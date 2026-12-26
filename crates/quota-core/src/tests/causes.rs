use super::*;
use crate::{
    causes::{KnownCause, Program},
    http::JsonRequest,
};
use tokio::{io::AsyncWriteExt, net::TcpListener};

const SECRET: &str = "synthetic-key-not-for-values";

struct StubProvider {
    handle: CredentialHandle,
    url: Arc<Mutex<String>>,
    status_first: bool,
}

#[async_trait]
impl UsageProvider for StubProvider {
    fn name(&self) -> &str {
        "antigravity"
    }

    fn handles(&self) -> Result<Vec<CredentialHandle>, HandlesError> {
        Ok(vec![self.handle.clone()])
    }

    async fn fetch_handle(&self, _: &CredentialHandle) -> FetchAttempt {
        let url = self.url.lock().unwrap().clone();
        let http = reqwest::Client::builder().no_proxy().build().unwrap();
        let request = JsonRequest::get(url).bearer(SECRET);
        let body = if self.status_first {
            request
                .send_provider_status_first(&http, "antigravity")
                .await
                .map(|response| response.body)
        } else {
            request.send(&http).await
        };
        let usage = body.and_then(|body| match body.as_slice() {
            b"ok" => Ok(Usage::default()),
            b"not set up" => Err(FetchError::NoSession("no credential".into())),
            b"unreadable" => Err(FetchError::CredentialUnusable(
                "invalid stored value".into(),
            )),
            b"no quota" => Err(FetchError::NoQuotaReported("no windows".into())),
            b"local stopped" => Err(FetchError::known(
                "the editor is closed".into(),
                KnownCause::ProgramNotRunning(Program::Antigravity),
            )),
            b"file unreadable" => Err(FetchError::known(
                "file unavailable".into(),
                KnownCause::unreadable_file(Program::Antigravity),
            )),
            b"panic" => panic!("synthetic defect"),
            _ => Err(FetchError::Decode("unexpected answer".into())),
        });
        let observed = Some(AccountObservation::new(None, None));
        match usage {
            Ok(usage) => FetchAttempt::success(observed, "oauth", usage),
            Err(error) => FetchAttempt::failure(observed, Some("oauth".into()), error),
        }
    }
}

async fn reply(
    status: u16,
    body: &'static str,
    extra: &'static str,
) -> (String, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let task = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let request = crate::loopback::read_request(&mut stream).await;
        assert!(request.contains(SECRET));
        stream.write_all(format!(
            "HTTP/1.1 {status} Stub\r\nContent-Length: {}\r\nConnection: close\r\n{extra}\r\n{body}", body.len(),
        ).as_bytes()).await.unwrap();
    });
    (url, task)
}

fn registry(url: Arc<Mutex<String>>, kind: &str, status_first: bool) -> Registry {
    let id = format!("{kind}:fixture");
    let handle = if kind == "local" {
        CredentialHandle::implicit()
    } else {
        CredentialHandle::scoped(&id, kind)
    };
    let mut registry = Registry::new(vec![Box::new(StubProvider {
        handle,
        url,
        status_first,
    })]);
    if kind != "local" {
        registry.install_vault_listing_for_test(scoped_snapshot(
            1,
            vec![scoped_row(&id, kind, 1, "active")],
        ));
    }
    registry
}

async fn row(registry: &Registry) -> ProviderUsage {
    tick(registry).await;
    let mut rows = registry.get_usage(None).await;
    assert_eq!(rows.len(), 1);
    rows.pop().unwrap()
}

#[tokio::test]
async fn causes_follow_published_failures_across_credential_kinds() {
    for (status, body, kind, status_first, expected) in [
        (200, "not set up", "oauth", true, "not_set_up"),
        (401, SECRET, "apikey", true, "key_refused"),
        (401, "expired", "oauth", true, "sign_in_ended"),
        (401, "expired", "cookie", true, "web_login_ended"),
        (401, "expired", "local", false, "local_login_ended"),
        (403, "no permission", "apikey", true, "key_lacks_right"),
        (403, "no permission", "oauth", true, "refused"),
        (200, "unreadable", "apikey", true, "key_unreadable"),
        (200, "unreadable", "cookie", true, "key_unreadable"),
        (200, "unreadable", "oauth", true, "sign_in_ended"),
        (503, "busy", "local", false, "provider_has_a_fault"),
        (200, "unexpected", "local", false, "answer_not_understood"),
        (200, "no quota", "local", false, "no_limits"),
        (200, "local stopped", "local", false, "program_not_running"),
        (
            200,
            "file unreadable",
            "local",
            false,
            "local_file_unreadable",
        ),
        (200, "panic", "local", false, "internal_fault"),
    ] {
        let (url, server) = reply(status, body, "").await;
        let registry = registry(Arc::new(Mutex::new(url)), kind, status_first);
        let entry = row(&registry).await;
        server.await.unwrap();
        assert!(entry.usage.is_none());
        let causes = entry.causes.expect(expected);
        assert_eq!(causes.len(), 1);
        assert_eq!(causes[0].code, expected);
        let encoded = causes[0].to_json_value();
        assert!(!encoded.to_string().contains(SECRET));
        if matches!(
            expected,
            "local_login_ended" | "program_not_running" | "local_file_unreadable"
        ) {
            assert_eq!(
                encoded["values"]["program"],
                serde_json::json!({"id":"antigravity"})
            );
        }
    }
}

#[tokio::test]
async fn causes_on_429_use_a_provider_time_only_when_known() {
    for (header, has_time) in [("", false), ("Retry-After: 120\r\n", true)] {
        let (url, server) = reply(429, "wait", header).await;
        let registry = registry(Arc::new(Mutex::new(url)), "local", false);
        let cause = row(&registry).await.causes.unwrap()[0].to_json_value();
        server.await.unwrap();
        assert_eq!(cause["code"], "provider_asks_to_wait");
        assert_eq!(cause["values"]["until"].is_u64(), has_time);
    }
}

#[tokio::test(start_paused = true)]
async fn causes_survive_a_transport_failure_and_clear_with_the_next_reading() {
    // Keep virtual time from advancing a request deadline while the OS is
    // delivering the loopback response. Only explicit advances move the clock.
    let hold_clock = tokio::spawn(async {
        loop {
            tokio::task::yield_now().await;
        }
    });
    let (healthy_url, healthy_server) = reply(200, "ok", "").await;
    let url = Arc::new(Mutex::new(healthy_url));
    let registry = registry(url.clone(), "local", false);
    let healthy = row(&registry).await;
    healthy_server.await.unwrap();
    assert!(healthy.causes.is_none());

    let closed = TcpListener::bind("127.0.0.1:0").await.unwrap();
    *url.lock().unwrap() = format!("http://{}", closed.local_addr().unwrap());
    drop(closed);
    tokio::time::advance(Duration::from_secs(180)).await;
    let stale = row(&registry).await;
    assert_eq!(stale.usage, healthy.usage);
    assert!(stale.stale.is_some());
    assert_eq!(stale.causes.unwrap()[0].code, "provider_unreachable");

    let (healthy_url, healthy_server) = reply(200, "ok", "").await;
    *url.lock().unwrap() = healthy_url;
    tokio::time::advance(Duration::from_secs(300)).await;
    let recovered = row(&registry).await;
    healthy_server.await.unwrap();
    assert!(recovered.stale.is_none() && recovered.causes.is_none());
    hold_clock.abort();
}
