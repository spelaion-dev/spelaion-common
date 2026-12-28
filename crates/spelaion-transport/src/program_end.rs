//! A session channel read as a byte stream whose program's end can still be asked for
//! ([`crate::SessionChannel::into_stream_and_end`]). A server sends the exit status after the
//! end of file (OpenSSH and Dropbear do), when who reads bytes has stopped reading, and
//! `russh`'s own stream stops listening to the channel there.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, ready};

use russh::client::Msg;
use russh::{Channel, ChannelMsg, ChannelReadHalf, ChannelWriteHalf};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::runtime::Handle;
use tokio::sync::oneshot;

use crate::connection::{SessionSlot, Shared, Signal};
use crate::route::ByteStream;
use crate::{ChannelStep, TransportError};

/// The wait for a channel's next message, which gives the channel's reading side back.
type Next = Pin<Box<dyn Future<Output = (ChannelReadHalf, Option<ChannelMsg>)> + Send>>;

fn next(mut channel: ChannelReadHalf) -> Next {
    Box::pin(async move {
        let message = channel.wait().await;
        (channel, message)
    })
}

/// A channel that is closed on the server once neither its stream nor its [`ProgramEnd`] is
/// left: closed at the stream's end, the server may never send the exit status.
struct Open {
    channel: Arc<ChannelWriteHalf<Msg>>,
    /// Counts the channel as a session while it is open.
    _slot: Option<SessionSlot>,
    /// Declared last: the close is sent before the connection can go.
    connection: Arc<Shared>,
}

impl Drop for Open {
    fn drop(&mut self) {
        if let Ok(runtime) = tokio::runtime::Handle::try_current() {
            let channel = self.channel.clone();
            runtime.spawn(async move {
                // A connection that is down has nothing left to close.
                let _ = channel.close().await;
            });
        }
    }
}

/// Reads what its stream left of a channel until it tells the exit status or closes, and throws
/// the rest away: left unread, it would fill the channel's buffer, and `russh` then stops the
/// whole connection until somebody reads it. It ends too once the [`ProgramEnd`] is dropped.
async fn read_to_status(mut unread: Next, mut told: oneshot::Sender<Option<u32>>) {
    let status = loop {
        let (channel, message) = tokio::select! {
            () = told.closed() => return,
            next = &mut unread => next,
        };
        match message {
            Some(ChannelMsg::ExitStatus { exit_status }) => break Some(exit_status),
            Some(ChannelMsg::Close) | None => break None,
            Some(_) => unread = next(channel),
        }
    };
    let _ = told.send(status);
}

/// How the program of a channel ended, asked once its stream ended or was dropped. While it is
/// kept, the channel stays open, and what the program goes on writing with no stream left is
/// read and thrown away, asked for or not; dropping it asks nothing. It is also how the program
/// is sent a signal while its channel is a stream.
pub struct ProgramEnd {
    status: oneshot::Receiver<Option<u32>>,
    open: Arc<Open>,
}

impl ProgramEnd {
    /// Sends `signal` to the program: [`crate::SessionChannel::signal`], for a channel that is
    /// now a stream. It gets in the way of nothing the stream is reading or writing.
    pub async fn signal(&self, signal: Signal) -> Result<(), TransportError> {
        let connection = &self.open.connection;
        connection.usable()?;
        let sent = self.open.channel.signal(signal.sig()).await;
        sent.map_err(|e| connection.failed(ChannelStep::Send, &e))
    }

    /// The program's exit status; `None` when the channel closes without one (a signal ended
    /// it, or the connection went). It waits for the stream to end and then for the server,
    /// which may never tell: the caller sets the limit. Output nobody read is thrown away.
    pub async fn exit_status(self) -> Option<u32> {
        self.status.await.ok().flatten()
    }
}

/// `channel` as a stream, and what tells how its program ended. Its slot and its connection live
/// as long as either.
pub(crate) fn stream_and_end(
    channel: Channel<Msg>,
    slot: Option<SessionSlot>,
    connection: Arc<Shared>,
) -> (ByteStream, ProgramEnd) {
    let (reading, writing) = channel.split();
    let writer = writing.make_writer();
    let open = Arc::new(Open {
        channel: Arc::new(writing),
        _slot: slot,
        connection,
    });
    let (told, status) = oneshot::channel();
    let stream = Stream {
        writer: Box::pin(writer),
        next: Some(next(reading)),
        data: None,
        status: None,
        told: Some(told),
        runtime: Handle::try_current().ok(),
    };
    (
        ByteStream::new(stream).keeping(open.clone()),
        ProgramEnd { status, open },
    )
}

struct Stream<W> {
    writer: Pin<Box<W>>,
    /// `None` once the channel has nothing more to read.
    next: Option<Next>,
    /// What arrived and was not read whole, and how much of it was.
    data: Option<(ChannelMsg, usize)>,
    status: Option<u32>,
    /// `None` once told, or once another task has to tell it.
    told: Option<oneshot::Sender<Option<u32>>>,
    /// Where what is left of the channel is read: a stream can be dropped outside any runtime.
    runtime: Option<Handle>,
}

impl<W> Stream<W> {
    /// Nothing more is read here. If the status is still to come, a task waits for it
    /// ([`read_to_status`]) while the [`ProgramEnd`] is kept.
    fn end(&mut self) {
        let (unread, Some(told)) = (self.next.take(), self.told.take()) else {
            return;
        };
        match (self.status, unread, &self.runtime) {
            (None, Some(unread), Some(runtime)) if !told.is_closed() => {
                runtime.spawn(read_to_status(unread, told));
            }
            // Known, or never to be known: then the channel's messages go nowhere, which does
            // not stop the connection.
            (status, _, _) => {
                let _ = told.send(status);
            }
        }
    }
}

impl<W> Drop for Stream<W> {
    fn drop(&mut self) {
        self.end();
    }
}

impl<W> AsyncRead for Stream<W> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        loop {
            if let Some((ChannelMsg::Data { data }, read)) = &mut self.data {
                let unread = data.get(*read..).unwrap_or_default();
                let taken = unread.len().min(buf.remaining());
                buf.put_slice(unread.get(..taken).unwrap_or_default());
                *read += taken;
                if *read >= data.len() {
                    self.data = None;
                }
                if taken > 0 {
                    return Poll::Ready(Ok(()));
                }
            }
            let Some(waiting) = &mut self.next else {
                return Poll::Ready(Ok(()));
            };
            let (channel, message) = ready!(waiting.as_mut().poll(cx));
            match message {
                Some(message @ ChannelMsg::Data { .. }) => {
                    self.data = Some((message, 0));
                    self.next = Some(next(channel));
                }
                Some(ChannelMsg::ExitStatus { exit_status }) => {
                    self.status = Some(exit_status);
                    self.next = Some(next(channel));
                }
                Some(ChannelMsg::Eof) => {
                    self.next = Some(next(channel));
                    self.end();
                }
                Some(ChannelMsg::Close) | None => {
                    self.next = None;
                    self.end();
                }
                // Error output, window changes, answers to nothing asked here (russh's enum is
                // not exhaustive).
                Some(_) => self.next = Some(next(channel)),
            }
        }
    }
}

impl<W: AsyncWrite> AsyncWrite for Stream<W> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        self.writer.as_mut().poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        self.writer.as_mut().poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        self.writer.as_mut().poll_shutdown(cx)
    }
}
