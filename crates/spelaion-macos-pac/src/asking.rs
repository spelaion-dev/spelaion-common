//! The one thread that asks macOS, and the limit of time of each question.

use std::sync::mpsc::{Receiver, SyncSender, TrySendError, sync_channel};
use std::sync::{Mutex, PoisonError};
use std::thread;
use std::time::{Duration, Instant};

use crate::cfnetwork::{self, Asked};
use crate::{PacError, Proxy, Server};

/// Nobody waits longer than this, whatever limit is given.
const LONGEST: Duration = Duration::from_secs(300);

/// How long the thread waits for answers before it looks for new questions and for limits that
/// have passed, while there is any question open.
const TURN: Duration = Duration::from_millis(10);

/// How many questions can wait for the thread to take them, which it does at each turn. No app asks
/// this many at once: they only reach it if macOS holds the thread.
const WAITING: usize = 4096;

type Said = Result<Vec<Proxy>, PacError>;

struct Question {
    file: String,
    server: Server,
    until: Instant,
    answer: SyncSender<Said>,
}

/// A question that macOS has.
struct Open {
    number: usize,
    until: Instant,
    answer: SyncSender<Said>,
    /// Dropped with it, which is how macOS is told.
    _asked: Asked,
}

/// What the file will say.
#[derive(Debug)]
pub struct Answer {
    until: Instant,
    answer: Receiver<Said>,
}

impl Answer {
    /// Waits for it, until the limit it was asked with at most. This is what blocks: it is not for
    /// a thread that draws a window or runs `async` tasks.
    pub fn wait(self) -> Result<Vec<Proxy>, PacError> {
        use std::sync::mpsc::RecvTimeoutError::{Disconnected, Timeout};
        match self
            .answer
            .recv_timeout(self.until.saturating_duration_since(Instant::now()))
        {
            Ok(said) => said,
            Err(Timeout) => Err(PacError::TookTooLong),
            // The thread could not take the question, or it ended.
            Err(Disconnected) => Err(PacError::NotRun),
        }
    }
}

/// Asks what the automatic proxy file at the address `file` says for `server`, and returns at once.
///
/// There is an answer or an error before `limit`, which counts from now (five minutes at most). It
/// has to give time to download the file, the first time: macOS tries TLS before plain HTTP, and
/// waits a few seconds for a server that takes the connection and does not answer that.
pub fn ask(file: &str, server: &Server, limit: Duration) -> Answer {
    /// To the thread, once there is one.
    static THREAD: Mutex<Option<SyncSender<Question>>> = Mutex::new(None);

    let until = Instant::now() + limit.min(LONGEST);
    let (sender, answer) = sync_channel(1);
    let question = Question {
        file: file.to_owned(),
        server: server.clone(),
        until,
        answer: sender,
    };
    let mut thread = THREAD.lock().unwrap_or_else(PoisonError::into_inner);
    let sent = thread.get_or_insert_with(start).try_send(question);
    if let Err(TrySendError::Disconnected(question)) = sent {
        // It ended, or it could not start: another one. A question that is not sent is dropped,
        // and whoever waits for it is told.
        let _ = thread.insert(start()).try_send(question);
    }
    Answer { until, answer }
}

fn start() -> SyncSender<Question> {
    let (sender, questions) = sync_channel(WAITING);
    // If it does not start, `questions` is dropped and the sender says so.
    let _ = thread::Builder::new()
        .name("macos-pac".into())
        .spawn(move || work(&questions));
    sender
}

/// Every question is open at the same time in this thread's run loop, so one that takes long does
/// not keep the others waiting.
fn work(questions: &Receiver<Question>) {
    let mut open: Vec<Open> = Vec::new();
    let mut number = 0;
    loop {
        if open.is_empty() {
            let Ok(question) = questions.recv() else {
                return;
            };
            number += 1;
            open.extend(take(number, question));
        }
        while let Ok(question) = questions.try_recv() {
            number += 1;
            open.extend(take(number, question));
        }
        turn(&mut open);
    }
}

/// Lets go of each question that has an answer, and of each that passed its limit.
fn turn(open: &mut Vec<Open>) {
    for (number, said) in cfnetwork::run(TURN) {
        // One that is not there passed its limit.
        if let Some(found) = open.iter().position(|open| open.number == number) {
            // Whoever asked may have gone.
            let _ = open.swap_remove(found).answer.send(said);
        }
    }
    let now = Instant::now();
    for late in open.extract_if(.., |open| open.until <= now) {
        let _ = late.answer.send(Err(PacError::TookTooLong));
    }
}

/// Asks macOS. When it cannot be asked, the answer is already known.
fn take(number: usize, question: Question) -> Option<Open> {
    let Question {
        file,
        server,
        until,
        answer,
    } = question;
    if until <= Instant::now() {
        // It passed its limit in the queue.
        let _ = answer.send(Err(PacError::TookTooLong));
        return None;
    }
    match cfnetwork::ask(number, &file, &server) {
        Ok(_asked) => Some(Open {
            number,
            until,
            answer,
            _asked,
        }),
        Err(error) => {
            let _ = answer.send(Err(error));
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::TcpListener;

    use super::*;
    use crate::Scheme;

    /// Whoever waits is told by the clock alone, so only this sees that the thread does not go on
    /// with a question that nobody waits for.
    #[test]
    fn a_question_that_passes_its_limit_is_let_go() {
        // It takes the connection and never says anything.
        let silent = TcpListener::bind("127.0.0.1:0").unwrap();
        let (answer, said) = sync_channel(1);
        let until = Instant::now() + Duration::from_millis(300);
        let question = Question {
            file: format!("http://{}/proxy.pac", silent.local_addr().unwrap()),
            server: Server::new(Scheme::Https, "api.test", 443).unwrap(),
            until,
            answer,
        };
        let mut open = Vec::from_iter(take(1, question));
        turn(&mut open);
        assert_eq!(open.len(), 1);
        assert!(said.try_recv().is_err());

        thread::sleep(until.saturating_duration_since(Instant::now()));
        turn(&mut open);
        assert!(open.is_empty());
        assert_eq!(said.try_recv(), Ok(Err(PacError::TookTooLong)));
    }

    #[test]
    fn a_question_that_comes_past_its_limit_is_not_asked() {
        let (answer, said) = sync_channel(1);
        let question = Question {
            file: "http://127.0.0.1:1/proxy.pac".into(),
            server: Server::new(Scheme::Https, "api.test", 443).unwrap(),
            until: Instant::now(),
            answer,
        };
        assert!(take(1, question).is_none());
        assert_eq!(said.try_recv(), Ok(Err(PacError::TookTooLong)));
    }
}
