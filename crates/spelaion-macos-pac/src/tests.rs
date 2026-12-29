//! What needs no Mac: what the system would be told, and how strictly its list is read.

use crate::list::{Entry, Kind, read};
use crate::{PacError, Proxy, Scheme, Server};

fn told(scheme: Scheme, host: &str, port: u16) -> String {
    Server::new(scheme, host, port).unwrap().to_string()
}

fn entry(kind: Kind, host: Option<&str>, port: Option<i64>) -> Entry {
    Entry {
        kind,
        host: host.map(str::to_owned),
        port,
    }
}

#[test]
fn the_system_is_told_an_address_with_no_path() {
    assert_eq!(
        told(Scheme::Https, "api.test", 8443),
        "https://api.test:8443/"
    );
    assert_eq!(
        told(Scheme::Http, "10.0.0.1", 8080),
        "http://10.0.0.1:8080/"
    );
}

/// Files compare the whole address (`shExpMatch(url, "https://api.test/*")`), and browsers never
/// write in it the port that goes without saying.
#[test]
fn a_port_that_goes_without_saying_is_not_told() {
    assert_eq!(
        told(Scheme::Http, "a_1.api-2.test.", 80),
        "http://a_1.api-2.test./"
    );
    assert_eq!(told(Scheme::Https, "api.test", 443), "https://api.test/");
    assert_eq!(told(Scheme::Http, "api.test", 80), "http://api.test/");
    assert_eq!(told(Scheme::Http, "api.test", 443), "http://api.test:443/");
    assert_eq!(told(Scheme::Https, "api.test", 80), "https://api.test:80/");
}

#[test]
fn an_ipv6_address_goes_in_brackets_however_it_comes() {
    assert_eq!(told(Scheme::Https, "::1", 443), "https://[::1]/");
    assert_eq!(
        told(Scheme::Http, "[2001:db8::1]", 8080),
        "http://[2001:db8::1]:8080/"
    );
}

/// Files compare text, and `API.Test` is the same server as `api.test`: a browser tells it so.
#[test]
fn a_host_is_told_in_lower_case() {
    assert_eq!(told(Scheme::Https, "API.Test", 443), "https://api.test/");
    let server = |host| Server::new(Scheme::Https, host, 443);
    assert_eq!(server("API.Test"), server("api.test"));
}

/// The host is the only text a caller gives, so it is the only way for more than a server to get
/// through.
#[test]
fn nothing_but_a_server_can_be_told() {
    for host in [
        "",
        "api.test/a/path",
        "api.test?a=query",
        "api.test#x",
        "me:secret@api.test",
        "me@api.test",
        "api.test:443",
        "api.test\\x",
        "api.test%2Fx",
        "api test",
        "api.test\n",
        "api.test\0",
        "[api.test]",
        "[::1",
        "::1]",
        "fe80::1%en0",
        "españa.test",
        "2001",
        "10.0.0.256",
        "api.1",
    ] {
        assert_eq!(
            Server::new(Scheme::Https, host, 443),
            Err(PacError::NotAServer),
            "{host:?}"
        );
    }
    assert_eq!(
        Server::new(Scheme::Https, "api.test", 0),
        Err(PacError::NotAServer)
    );
}

#[test]
fn the_list_is_read_in_its_order() {
    let list = vec![
        entry(Kind::Http, Some("a.test"), Some(3128)),
        entry(Kind::Socks, Some("b_1.test"), Some(1080)),
        entry(Kind::Http, Some("10.0.0.1"), Some(65535)),
        entry(Kind::Directly, None, None),
    ];
    assert_eq!(
        read(list).unwrap(),
        [
            Proxy::Http {
                host: "a.test".into(),
                port: 3128
            },
            Proxy::Socks5 {
                host: "b_1.test".into(),
                port: 1080
            },
            Proxy::Http {
                host: "10.0.0.1".into(),
                port: 65535
            },
            Proxy::Directly,
        ]
    );
}

/// An empty list is what macOS gives for a file that names only what it does not know.
#[test]
fn an_empty_list_is_an_error() {
    assert_eq!(read(Vec::new()), Err(PacError::NotUnderstood));
}

#[test]
fn one_entry_that_is_not_understood_spoils_the_list() {
    let bad = [
        entry(Kind::Other, None, None),
        entry(Kind::Other, Some("p.test"), Some(3128)),
        entry(Kind::Http, None, Some(3128)),
        entry(Kind::Http, Some("p.test"), None),
        entry(Kind::Http, Some(""), Some(3128)),
        // What macOS makes of `[::1]:3128`, `me:secret@p.test:3128` and `p.test:abc`.
        entry(Kind::Http, Some("["), Some(0)),
        entry(Kind::Http, Some("me"), Some(0)),
        entry(Kind::Socks, Some("p.test"), Some(0)),
        entry(Kind::Http, Some("p.test"), Some(-1)),
        entry(Kind::Http, Some("p.test"), Some(65536)),
        entry(Kind::Http, Some("p.test"), Some(99_999)),
        entry(Kind::Http, Some("p.test/x"), Some(3128)),
        entry(Kind::Http, Some("me@p.test"), Some(3128)),
        entry(Kind::Socks, Some("p test"), Some(3128)),
        // And of `2001:470::1:3128`: no name of a host ends in a number.
        entry(Kind::Http, Some("2001"), Some(470)),
    ];
    for bad in bad {
        let list = vec![bad.clone(), entry(Kind::Directly, None, None)];
        assert_eq!(read(list), Err(PacError::NotUnderstood), "{bad:?}");
        let list = vec![entry(Kind::Http, Some("p.test"), Some(3128)), bad.clone()];
        assert_eq!(read(list), Err(PacError::NotUnderstood), "{bad:?}");
    }
}

/// Every one, in the person's terms: what failed, with the code of macOS that says why.
#[test]
fn an_error_says_what_failed() {
    let error = PacError::NotDownloaded { code: -1004 };
    let text = "the automatic proxy file could not be downloaded (macOS error -1004)";
    assert_eq!(error.to_string(), text);
}
