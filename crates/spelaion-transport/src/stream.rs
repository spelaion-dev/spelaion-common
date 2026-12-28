//! A byte stream to a target over a route (`docs/contracts.md`, "Transport → core"): what a
//! Telnet session speaks over (ADR-012). From the route's last hop, a `direct-tcpip` channel;
//! with no hops, through the proxy; with neither, a plain TCP connection, knocked first when
//! the route says so.

use std::sync::Arc;

use tokio::net::TcpStream;

use crate::log::Log;
use crate::route::{ByteStream, Route};
use crate::{
    Interaction, KnownHosts, LogEvent, RouteSpec, RouteStage, Target, TransportError, knock,
};

/// A byte stream to `target`: from the route's last hop; with no hops, through the proxy; with
/// neither, a plain TCP connection. Every hop's key is checked as [`crate::connect`] checks it.
/// The route lives as long as the stream: dropping the stream closes every hop. Whichever way it
/// goes, the target has the route's [`crate::ConnectOptions::connect_timeout`] to answer.
pub async fn open_stream(
    route: &RouteSpec,
    known_hosts: &KnownHosts,
    target: &Target,
    interaction: Arc<dyn Interaction>,
    observer: impl Fn(RouteStage) + Send + Sync + 'static,
) -> Result<ByteStream, TransportError> {
    open_stream_logged(route, known_hosts, target, interaction, observer, |_| {}).await
}

/// [`open_stream`], telling `log` what each hop does as it happens (the connection log,
/// TERM-12). No [`LogEvent`] can hold a secret. A stream with no hop and no proxy is a plain
/// TCP connection, which has nothing to tell.
pub async fn open_stream_logged(
    route: &RouteSpec,
    known_hosts: &KnownHosts,
    target: &Target,
    interaction: Arc<dyn Interaction>,
    observer: impl Fn(RouteStage) + Send + Sync + 'static,
    log: impl Fn(LogEvent) + Send + Sync + 'static,
) -> Result<ByteStream, TransportError> {
    if route.hops.is_empty() && route.proxy.is_none() {
        return direct(route, target).await;
    }
    let opened = Route::connect_logged(
        route,
        None,
        known_hosts,
        interaction,
        &observer,
        Log::to(log),
    )
    .await?;
    let stream = opened
        .stream_within(target, route.options.connect_timeout)
        .await?;
    Ok(stream.keeping(Arc::new(opened)))
}

/// A plain TCP connection to `target`, within the route's connect timeout.
async fn direct(route: &RouteSpec, target: &Target) -> Result<ByteStream, TransportError> {
    if let Some(sequence) = &route.knock {
        knock(&target.host, sequence).await;
    }
    let failed = |message: String, timed_out: bool| TransportError::Target {
        host: target.host.clone(),
        port: target.port,
        message,
        timed_out,
    };
    let connecting = TcpStream::connect((target.host.as_str(), target.port));
    match tokio::time::timeout(route.options.connect_timeout, connecting).await {
        Ok(Ok(stream)) => {
            // A terminal's keys go out as they are typed.
            let _ = stream.set_nodelay(true);
            Ok(ByteStream::new(stream))
        }
        Ok(Err(error)) => Err(failed(error.to_string(), false)),
        Err(_) => Err(failed(
            format!(
                "no answer in {}",
                crate::route::seconds(route.options.connect_timeout)
            ),
            true,
        )),
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    use super::*;
    use crate::{ConnectOptions, NonInteractive};

    fn known_hosts() -> KnownHosts {
        KnownHosts {
            team_files: Vec::new(),
            user_file: None,
            app_file: std::env::temp_dir().join("spelaion-stream-test-known_hosts"),
        }
    }

    #[tokio::test]
    async fn with_no_hops_and_no_proxy_it_is_a_plain_tcp_connection() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("a port");
        let port = listener.local_addr().expect("its address").port();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.expect("a client");
            socket.write_all(b"login: ").await.expect("written");
            let mut answer = [0u8; 3];
            socket.read_exact(&mut answer).await.expect("read");
            answer
        });
        let target = Target {
            host: "127.0.0.1".into(),
            port,
        };
        let mut stream = open_stream(
            &RouteSpec::default(),
            &known_hosts(),
            &target,
            Arc::new(NonInteractive),
            |_| panic!("no part of a route to report"),
        )
        .await
        .expect("connected");
        let mut prompt = [0u8; 7];
        stream.read_exact(&mut prompt).await.expect("read");
        assert_eq!(&prompt, b"login: ");
        stream.write_all(b"ops").await.expect("written");
        assert_eq!(&server.await.expect("no panic"), b"ops");
    }

    #[tokio::test]
    async fn a_port_nothing_listens_on_names_the_target() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("a port");
        let port = listener.local_addr().expect("its address").port();
        drop(listener);
        let target = Target {
            host: "127.0.0.1".into(),
            port,
        };
        let route = RouteSpec {
            options: ConnectOptions {
                connect_timeout: Duration::from_secs(5),
                ..ConnectOptions::default()
            },
            ..RouteSpec::default()
        };
        let Err(error) = open_stream(
            &route,
            &known_hosts(),
            &target,
            Arc::new(NonInteractive),
            |_| {},
        )
        .await
        else {
            panic!("nothing listens there");
        };
        assert!(
            matches!(&error, TransportError::Target { host, port: p, timed_out: false, .. } if host == "127.0.0.1" && *p == port),
            "{error:?}"
        );
        assert!(
            error
                .to_string()
                .starts_with(&format!("could not reach 127.0.0.1:{port}"))
        );
    }
}
