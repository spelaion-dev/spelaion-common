//! A web server for automatic proxy files, on a port of its own of this machine. The settings of
//! the machine that runs the tests are neither read nor changed.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

/// What a path of the server answers.
pub enum Reply {
    /// A status, with any more headers after it, and a file.
    Says(&'static str, String),
    /// Nothing: the connection stays open.
    Silence,
}

pub struct Files {
    address: String,
}

impl Files {
    /// A server that asks `reply` what to say for the name of each file.
    pub fn serve(reply: impl Fn(&str) -> Reply + Send + Sync + 'static) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = format!("http://{}", listener.local_addr().unwrap());
        let reply = Arc::new(reply);
        thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let reply = reply.clone();
                thread::spawn(move || answer(stream, &*reply));
            }
        });
        Self { address }
    }

    /// The address of a file of the server.
    pub fn at(&self, name: &str) -> String {
        format!("{}/{name}", self.address)
    }
}

fn answer(mut stream: TcpStream, reply: &dyn Fn(&str) -> Reply) {
    let mut request = Vec::new();
    let mut byte = [0];
    while !request.ends_with(b"\r\n\r\n") {
        match stream.read(&mut byte) {
            // macOS tries TLS first, on the port of an `http` address too, and waits some seconds
            // for a server that does not hang up.
            Ok(1) if request.is_empty() && !byte[0].is_ascii_uppercase() => return,
            Ok(1) => request.push(byte[0]),
            _ => return,
        }
    }
    let request = String::from_utf8_lossy(&request);
    let path = request.split(' ').nth(1).unwrap_or_default();
    let (status, text) = match reply(path.trim_start_matches('/')) {
        Reply::Says(status, text) => (status, text),
        Reply::Silence => {
            thread::sleep(Duration::from_secs(60));
            return;
        }
    };
    let _ = write!(
        stream,
        "HTTP/1.1 {status}\r\nContent-Type: application/x-ns-proxy-autoconfig\r\n\
         Content-Length: {}\r\nConnection: close\r\n\r\n{text}",
        text.len()
    );
}

/// A file.
pub fn script(text: &str) -> Reply {
    Reply::Says("200 OK", text.to_owned())
}

/// A file whose answer is the result of `expression`, which sees `url` and `host`.
pub fn saying(expression: &str) -> Reply {
    script(&format!(
        "function FindProxyForURL(url, host) {{ return {expression}; }}"
    ))
}
