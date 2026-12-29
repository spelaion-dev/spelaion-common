//! A file that never ends: nobody waits past the limit, and nothing is left behind. One test, alone
//! in its process, because it counts the process's threads and memory.
#![cfg(target_os = "macos")]

mod server;

use std::process::Command;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use server::{Files, Reply, saying, script};
use spelaion_macos_pac::{PacError, Proxy, Scheme, Server, ask};

const LIMIT: Duration = Duration::from_secs(1);

/// How many threads this process has, and how much memory in KiB.
fn weight() -> (usize, usize) {
    let ps = |arguments: &[&str]| {
        let process = std::process::id().to_string();
        let output = Command::new("ps")
            .args(arguments)
            .arg(process)
            .output()
            .unwrap();
        String::from_utf8(output.stdout).unwrap()
    };
    // One line for each thread, after the header.
    let threads = ps(&["-M", "-p"]).lines().count() - 1;
    (threads, ps(&["-o", "rss=", "-p"]).trim().parse().unwrap())
}

#[test]
fn a_file_that_never_ends_costs_its_limit_and_nothing_more() {
    // macOS runs the file in a process of its own and does not stop it when nobody waits for it,
    // so one that truly never ended would keep a processor busy after the tests. These go on for
    // much longer than anybody here waits, and then end.
    let end = SystemTime::now() + Duration::from_secs(40);
    let end = end.duration_since(UNIX_EPOCH).unwrap().as_millis();
    let files = Files::serve(move |name| match name {
        "function.pac" => saying(&format!(
            "(function () {{ while (Date.now() < {end}) {{}} }})()"
        )),
        "outside.pac" => script(&format!("while (Date.now() < {end}) {{}}")),
        "silent.pac" => Reply::Silence,
        _ => saying("'PROXY p.test:3128'"),
    });
    let server = Server::new(Scheme::Https, "api.test", 443).unwrap();
    let good = |name: &str| {
        let start = Instant::now();
        let said = ask(&files.at(name), &server, Duration::from_secs(20)).wait();
        assert_eq!(
            said,
            Ok(vec![Proxy::Http {
                host: "p.test".into(),
                port: 3128
            }])
        );
        start.elapsed()
    };
    good("warm.pac");
    let (threads, memory) = weight();

    for name in ["function.pac", "outside.pac", "silent.pac"] {
        let start = Instant::now();
        let answer = ask(&files.at(name), &server, LIMIT);
        assert!(
            start.elapsed() < LIMIT / 4,
            "asking took {:?}",
            start.elapsed()
        );
        assert_eq!(answer.wait(), Err(PacError::TookTooLong), "{name}");
        let took = start.elapsed();
        assert!((LIMIT..LIMIT * 6).contains(&took), "{name} took {took:?}");
    }

    // Others are not kept waiting by one that goes on: neither for a file macOS knows nor for a new
    // one.
    drop(ask(
        &files.at("function.pac"),
        &server,
        Duration::from_secs(30),
    ));
    let took = good("warm.pac").max(good("new.pac"));
    assert!(took < Duration::from_secs(10), "a good file took {took:?}");

    // A crowd of them, and half of those who asked go away without waiting.
    let mut answers = Vec::new();
    for n in 0..1000 {
        let answer = ask(&files.at("function.pac"), &server, LIMIT);
        if n % 2 == 0 {
            answers.push(answer);
        }
    }
    let (crowded, _) = weight();
    assert!(
        crowded <= threads + 20,
        "{threads} threads became {crowded}"
    );
    let took = good("warm.pac").max(good("another.pac"));
    assert!(took < Duration::from_secs(10), "a good file took {took:?}");
    for answer in answers {
        assert_eq!(answer.wait(), Err(PacError::TookTooLong));
    }

    let (after, heavier) = weight();
    assert!(after <= threads + 20, "{threads} threads became {after}");
    let grown = heavier.saturating_sub(memory);
    println!("threads: {threads}, {crowded}, {after}; memory: {memory} KiB, {grown} KiB more");
    assert!(grown < 16 * 1024, "{grown} KiB more");
}
