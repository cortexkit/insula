//! Provider clients go through the proxy that this computer uses, and never around it.

use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::http::{self, JsonRequest};

const CHILD: &str = "INSULA_TEST_PROXY_CASE";
const LOCAL: &str = "INSULA_TEST_LOCAL_SERVER";
/// No resolver knows this name, so only a proxy can lead there.
const PROVIDER: &str = "https://provider.invalid/usage";

/// A server that gives every request the same answer and collects the first lines.
async fn server(answer: &'static str) -> (String, tokio::sync::mpsc::UnboundedReceiver<String>) {
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .unwrap();
    let address = format!("http://{}", listener.local_addr().unwrap());
    let (lines, received) = tokio::sync::mpsc::unbounded_channel();
    tokio::spawn(async move {
        loop {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut request = [0; 4096];
            let read = stream.read(&mut request).await.unwrap_or(0);
            let text = String::from_utf8_lossy(&request[..read]);
            let _ = lines.send(text.lines().next().unwrap_or_default().to_owned());
            let _ = stream.write_all(answer.as_bytes()).await;
            let _ = stream.shutdown().await;
        }
    });
    (address, received)
}

/// The variables belong to the whole process, so each case runs in one of its own.
#[tokio::test]
async fn providers_are_reached_through_the_proxy_and_this_computer_without_it() {
    let test = "computer_proxy_tests::providers_are_reached_through_the_proxy_and_this_computer_without_it";
    if std::env::var(CHILD).is_ok() {
        let local = std::env::var(LOCAL).unwrap();
        for client in [
            http::provider_client(),
            http::provider_client_without_redirects().unwrap(),
        ] {
            let error = JsonRequest::get(PROVIDER).send(&client).await.unwrap_err();
            assert_eq!(error.error_class(), "upstream_failed");
            assert!(!error.to_string().contains("hidden-word"), "{error}");
            let here = JsonRequest::get(&local).send(&client).await;
            assert_eq!(here.unwrap(), b"{}", "this computer needs no proxy");
        }
        return;
    }

    let (proxy, mut asked) = server("HTTP/1.1 403 Forbidden\r\ncontent-length: 0\r\n\r\n").await;
    let (local, _) =
        server("HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: close\r\n\r\n{}").await;
    let with_sign_in = proxy.replace("http://", "http://someone:hidden-word@");
    for (exceptions, expected) in [("", 2), ("provider.invalid", 0)] {
        let output = tokio::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", test, "--nocapture"])
            .env_remove("https_proxy")
            .env_remove("http_proxy")
            .env_remove("no_proxy")
            .env("HTTPS_PROXY", &with_sign_in)
            .env("HTTP_PROXY", &with_sign_in)
            .env("NO_PROXY", exceptions)
            .env(CHILD, "1")
            .env(LOCAL, &local)
            .output()
            .await
            .unwrap();
        assert!(
            output.status.success(),
            "{exceptions:?}: {}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        let lines: Vec<_> = std::iter::from_fn(|| asked.try_recv().ok()).collect();
        assert_eq!(
            lines,
            vec!["CONNECT provider.invalid:443 HTTP/1.1"; expected]
        );
    }
}
