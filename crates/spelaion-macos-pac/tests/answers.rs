//! Each kind of answer, given by macOS itself for files of a server of the test.
#![cfg(target_os = "macos")]

mod server;

use std::thread;
use std::time::{Duration, Instant};

use server::{Files, Reply, saying, script};
use spelaion_macos_pac::{PacError, Proxy, Scheme, Server, ask};

/// Long enough for a runner with everything else to do.
const LIMIT: Duration = Duration::from_secs(20);

fn https() -> Server {
    Server::new(Scheme::Https, "api.test", 443).unwrap()
}

fn plain() -> Server {
    Server::new(Scheme::Http, "api.test", 80).unwrap()
}

/// What macOS says for a file whose answer is `text`.
fn for_answer(text: &str, server: &Server) -> Result<Vec<Proxy>, PacError> {
    let text = format!("{text:?}");
    let files = Files::serve(move |_| saying(&text));
    ask(&files.at("proxy.pac"), server, LIMIT).wait()
}

fn http(host: &str, port: u16) -> Proxy {
    Proxy::Http {
        host: host.into(),
        port,
    }
}

fn socks(host: &str, port: u16) -> Proxy {
    Proxy::Socks5 {
        host: host.into(),
        port,
    }
}

#[test]
fn a_file_that_says_directly() {
    assert_eq!(for_answer("DIRECT", &https()), Ok(vec![Proxy::Directly]));
    assert_eq!(for_answer("DIRECT", &plain()), Ok(vec![Proxy::Directly]));
}

/// macOS calls the same proxy "HTTPS" when the server is an `https` one. It is spoken to in the
/// clear either way.
#[test]
fn a_file_that_names_an_http_proxy() {
    assert_eq!(
        for_answer("PROXY p.test:3128", &https()),
        Ok(vec![http("p.test", 3128)])
    );
    assert_eq!(
        for_answer("PROXY p.test:3128", &plain()),
        Ok(vec![http("p.test", 3128)])
    );
    assert_eq!(
        for_answer("PROXY 10.0.0.1:80", &https()),
        Ok(vec![http("10.0.0.1", 80)])
    );
}

/// macOS gives it the port 80, whatever the scheme of the server is.
#[test]
fn a_file_that_names_an_http_proxy_with_no_port() {
    assert_eq!(
        for_answer("PROXY p.test", &https()),
        Ok(vec![http("p.test", 80)])
    );
    assert_eq!(
        for_answer("PROXY p.test", &plain()),
        Ok(vec![http("p.test", 80)])
    );
}

/// A proxy spoken to over TLS: macOS does not know it, and says nothing at all.
#[test]
fn a_file_that_names_an_https_proxy_is_an_error() {
    assert_eq!(
        for_answer("HTTPS p.test:443", &https()),
        Err(PacError::NotUnderstood)
    );
    assert_eq!(
        for_answer("HTTPS p.test:443", &plain()),
        Err(PacError::NotUnderstood)
    );
}

#[test]
fn a_file_that_names_a_socks_proxy() {
    assert_eq!(
        for_answer("SOCKS s.test:1080", &https()),
        Ok(vec![socks("s.test", 1080)])
    );
    assert_eq!(
        for_answer("SOCKS s.test:1080", &plain()),
        Ok(vec![socks("s.test", 1080)])
    );
}

#[test]
fn a_file_that_names_several_in_order() {
    assert_eq!(
        for_answer(
            "PROXY a.test:1; SOCKS b.test:2; PROXY c.test:3; DIRECT",
            &https()
        ),
        Ok(vec![
            http("a.test", 1),
            socks("b.test", 2),
            http("c.test", 3),
            Proxy::Directly
        ])
    );
}

#[test]
fn an_answer_that_is_not_understood_is_an_error() {
    for text in [
        "",
        ";",
        "FOO x.test:1",
        "SOCKS4 s.test:1080",
        "SOCKS5 s.test:1080",
        "HTTP p.test:3128",
        "PROXY p.test:0",
        "PROXY p.test:abc",
        "PROXY p.test:-1",
        "PROXY p.test:99999",
        "PROXY [::1]:3128",
        "PROXY me:secret@p.test:3128",
        "PROXY http://p.test:3128",
        "PROXY 2001:470::1:3128",
        "PROXY p.test:0; DIRECT",
        "PROXY [::1]:3128; DIRECT",
    ] {
        assert_eq!(
            for_answer(text, &https()),
            Err(PacError::NotUnderstood),
            "{text:?}"
        );
    }
}

/// The limit of what can be seen from here, written down so that it is noticed the day it changes:
/// macOS leaves out what it does not know and does not say so. What is left is something the file
/// did say.
#[test]
fn macos_leaves_out_what_it_does_not_know_before_something_it_knows() {
    for text in ["FOO x.test:1; DIRECT", "HTTPS p.test:443; DIRECT"] {
        assert_eq!(
            for_answer(text, &https()),
            Ok(vec![Proxy::Directly]),
            "{text:?}"
        );
    }
}

/// The other one: it cuts an address at its first `:` and reads the port up to the first character
/// that is not a digit. So an IPv6 proxy, or one with a password, can come as another host.
#[test]
fn macos_cuts_an_address_it_does_not_understand() {
    for (text, host, port) in [
        ("PROXY fd00:470::1:3128", "fd00", 470),
        ("PROXY me:1234secret@p.test:3128", "me", 1234),
        ("PROXY p.test:3128abc", "p.test", 3128),
    ] {
        assert_eq!(
            for_answer(text, &https()),
            Ok(vec![http(host, port)]),
            "{text:?}"
        );
    }
}

#[test]
fn a_broken_file_is_an_error() {
    for text in [
        "",
        "function FindProxyForURL(url, host) { return",
        "function FindProxyForURL(url, host) { throw 'no'; }",
        "function FindProxyForURL(url, host) { return null; }",
        "function FindProxyForURL(url, host) {}",
        "function FindProxyForURL(url, host) { return FindProxyForURL(url, host); }",
        "function another(url, host) { return 'DIRECT'; }",
        "<html><body>Sign in to this network</body></html>",
    ] {
        let files = Files::serve(move |_| script(text));
        let said = ask(&files.at("proxy.pac"), &https(), LIMIT).wait();
        assert_eq!(said, Err(PacError::Failed), "{text:?}");
    }
}

#[test]
fn a_file_that_is_not_there_is_an_error() {
    for status in [
        "404 Not Found",
        "500 Internal Server Error",
        "403 Forbidden",
    ] {
        let files = Files::serve(move |_| {
            Reply::Says(
                status,
                "function FindProxyForURL() { return 'DIRECT'; }".into(),
            )
        });
        let said = ask(&files.at("proxy.pac"), &https(), LIMIT).wait();
        assert_eq!(said, Err(PacError::Failed), "{status}");
    }
    let files =
        Files::serve(|_| Reply::Says("401 Unauthorized\r\nWWW-Authenticate: Basic", String::new()));
    let said = ask(&files.at("proxy.pac"), &https(), LIMIT).wait();
    assert_eq!(said, Err(PacError::NeedsPassword));
}

#[test]
fn a_file_that_cannot_be_downloaded_is_an_error() {
    for file in [
        // Nobody listens on this port.
        "http://127.0.0.1:1/proxy.pac",
        "http://pac.invalid/proxy.pac",
        "nothing://pac.test/proxy.pac",
        "proxy.pac",
    ] {
        let said = ask(file, &https(), LIMIT).wait();
        assert!(
            matches!(said, Err(PacError::NotDownloaded { .. })),
            "{file}: {said:?}"
        );
    }
    let said = ask("http://pac.test/%", &https(), LIMIT).wait();
    assert_eq!(said, Err(PacError::NotAnAddress));
}

#[test]
fn a_server_that_says_nothing_is_an_error_at_the_limit() {
    let files = Files::serve(|_| Reply::Silence);
    let start = Instant::now();
    let said = ask(&files.at("proxy.pac"), &https(), Duration::from_secs(1)).wait();
    assert_eq!(said, Err(PacError::TookTooLong));
    assert!(
        start.elapsed() < Duration::from_secs(6),
        "{:?}",
        start.elapsed()
    );
}

/// The file gives back what it was told, with the characters a host cannot have as dashes.
#[test]
fn the_file_is_told_the_server_and_no_more() {
    let files = Files::serve(|_| {
        saying("'PROXY ' + (url + '.and.' + host).replace(/[^a-z0-9.]/g, '-') + ':1'")
    });
    let file = files.at("proxy.pac");
    let seen = |scheme, host: &str, port| {
        let server = Server::new(scheme, host, port).unwrap();
        ask(&file, &server, LIMIT).wait()
    };
    assert_eq!(
        seen(Scheme::Https, "api.test", 443),
        Ok(vec![http("https---api.test-.and.api.test", 1)])
    );
    assert_eq!(
        seen(Scheme::Https, "API.Test", 443),
        Ok(vec![http("https---api.test-.and.api.test", 1)])
    );
    assert_eq!(
        seen(Scheme::Http, "api.test", 8080),
        Ok(vec![http("http---api.test-8080-.and.api.test", 1)])
    );
    assert_eq!(
        seen(Scheme::Https, "::1", 8443),
        Ok(vec![http("https------1--8443-.and.--1", 1)])
    );
}

/// Each answer is for the question it was asked with, however many are open.
#[test]
fn questions_asked_together_are_not_mixed() {
    let files = Files::serve(|_| saying("'PROXY ' + host + ':1'"));
    let asking: Vec<_> = (0..100)
        .map(|n| {
            let file = files.at(&format!("{}.pac", n % 7));
            thread::spawn(move || {
                let host = format!("n{n}.test");
                let server = Server::new(Scheme::Https, &host, 443).unwrap();
                (ask(&file, &server, LIMIT).wait(), host)
            })
        })
        .collect();
    for asked in asking {
        let (said, host) = asked.join().unwrap();
        assert_eq!(said, Ok(vec![http(&host, 1)]));
    }
}
