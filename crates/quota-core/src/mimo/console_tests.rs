use super::token_plan_tests::{adapter, published};
use super::*;
use crate::loopback::{read_request, serve_once};
use crate::vercel::testkit::{credential, MockSource, Reports};
use tokio::io::AsyncWriteExt;
use tokio::net::TcpListener;

const NEW: &str = "cookie:mimo.mi.com:fixture";
const OLD: &str = "cookie:xiaomimimo.com:fixture";
/// The header and token-plan bodies follow CodexBar v0.88.0,
/// Tests/CodexBarTests/MiMoProviderTests.swift:14-32 and 475-502.
const HEADER: &str = "userId=456; mimo-mi-st_serviceToken=new-token; \
    api-platform_serviceToken=old-token; mimo-mi-st_ph=new-ph; mimo-mi-st_slh=new-slh; ignored=value";
const DETAIL: &str = r#"{"code":0,"message":"","data":{"planCode":"standard","currentPeriodEnd":"2026-05-04 23:59:59","expired":false}}"#;
const USAGE: &str = r#"{"code":0,"message":"","data":{"monthUsage":{"percent":0.0505,"items":[{"name":"month_total_token","used":10100158,"limit":200000000,"percent":0.0505}]}}}"#;

fn console(header: &str, usage: String, detail: String) -> (MimoProvider, Reports) {
    let (source, reports) = MockSource::serving(&[(NEW, credential(header, 17))]);
    let mut provider = adapter(&[(NEW, "cookie")], source);
    provider.test_urls.push((
        "https://mimo.mi.com/api/v1/tokenPlan/usage",
        format!("{usage}/api/v1/tokenPlan/usage"),
    ));
    provider.test_urls.push((
        "https://mimo.mi.com/api/v1/tokenPlan/detail",
        format!("{detail}/api/v1/tokenPlan/detail"),
    ));
    (provider, reports)
}

fn window(entry: ProviderUsage) -> RateWindow {
    entry
        .usage
        .unwrap_or_else(|| panic!("{:?}", entry.error))
        .primary
        .unwrap()
}

#[tokio::test]
async fn the_console_gets_only_its_own_cookies_with_its_origin_and_referer() {
    let (usage, usage_request) = serve_once(200, USAGE.into()).await;
    let (detail, detail_request) = serve_once(200, DETAIL.into()).await;
    let (provider, reports) = console(HEADER, usage, detail);

    let entry = published(provider).await;
    assert_eq!(entry.api_provider, None);
    assert_eq!(entry.source.as_deref(), Some("vault"));
    let window = window(entry);
    assert!((window.used_percent - 5.05).abs() < 1e-9);
    assert_eq!(window.resets_at.as_deref(), Some("2026-05-04T23:59:59Z"));
    assert_eq!(window.window_kind.as_deref(), Some("monthly"));

    for (request, path) in [
        (usage_request, "/api/v1/tokenPlan/usage"),
        (detail_request, "/api/v1/tokenPlan/detail"),
    ] {
        let request = request.await.unwrap();
        assert!(request.starts_with(&format!("GET {path} HTTP/1.1\r\n")));
        let header = |name: &str| {
            request
                .lines()
                .filter_map(|line| line.split_once(": "))
                .find(|(key, _)| key.eq_ignore_ascii_case(name))
                .map(|(_, value)| value)
        };
        assert_eq!(
            header("cookie"),
            Some("mimo-mi-st_ph=new-ph; mimo-mi-st_serviceToken=new-token; mimo-mi-st_slh=new-slh; userId=456")
        );
        assert_eq!(header("origin"), Some("https://mimo.mi.com"));
        assert_eq!(
            header("referer"),
            Some("https://mimo.mi.com/platform/console/balance")
        );
        assert_eq!(header("x-timezone"), Some("UTC+01:00"));
        assert!(!request.contains("old-token"));
    }
    assert!(reports.lock().unwrap().is_empty());
}

/// CodexBar v0.88.0, Tests/CodexBarTests/MiMoProviderTests.swift:84-91, rejects
/// incomplete, old-console and mixed sessions. The provider has no route to any
/// server here, so a request would surface as an internal error instead.
#[tokio::test]
async fn an_incomplete_or_mixed_session_is_refused_without_a_request() {
    for (header, class) in [
        ("userId=123", "credential_absent"),
        (
            "api-platform_serviceToken=old; userId=123",
            "credential_absent",
        ),
        ("mimo-mi-st_serviceToken=new", "credential_absent"),
        ("mimo-mi-st_serviceToken=; userId=123", "credential_absent"),
        (
            "userId=123; mimo-mi-st_serviceToken=new; userId=456",
            "credential_unusable",
        ),
    ] {
        let (source, reports) = MockSource::serving(&[(NEW, credential(header, 17))]);
        let entry = published(adapter(&[(NEW, "cookie")], source)).await;
        assert_eq!(entry.error_class.as_deref(), Some(class), "{header}");
        assert!(entry.usage.is_none());
        assert!(!entry.error.unwrap().contains("456"));
        assert!(reports.lock().unwrap().is_empty());
    }
    // The same value twice names one session.
    let jar = CookieJar::from_header("userId=1; mimo-mi-st_serviceToken=a; userId=1");
    assert_eq!(
        console_cookies(&jar).unwrap(),
        "mimo-mi-st_serviceToken=a; userId=1"
    );
}

#[tokio::test]
async fn a_refused_usage_request_fails_the_row_and_never_reaches_the_vault() {
    for (status, class) in [
        (302, "credential_rejected"),
        (401, "credential_rejected"),
        (403, "credential_rejected"),
        (500, "upstream_failed"),
    ] {
        let (usage, _usage_request) = serve_once(status, b"{}".to_vec()).await;
        let (detail, _detail_request) = serve_once(200, DETAIL.into()).await;
        let (provider, reports) = console(HEADER, usage, detail);
        let entry = published(provider).await;
        assert_eq!(entry.error_class.as_deref(), Some(class), "HTTP {status}");
        assert!(entry.usage.is_none());
        tokio::task::yield_now().await;
        assert!(reports.lock().unwrap().is_empty());
    }
}

/// CodexBar v0.88.3, Tests/CodexBarTests/MiMoProviderTests.swift: the sign-in answers and
/// the malformed JSON that must stay a parse failure.
#[tokio::test]
async fn a_sign_in_page_with_http_200_means_the_session_has_ended() {
    for (content_type, body, class) in [
        (
            "text/html; charset=utf-8",
            "Sign in",
            Some("credential_rejected"),
        ),
        (
            "application/json",
            "\u{feff}  <form>Login</form>",
            Some("credential_rejected"),
        ),
        ("application/json", "{bad-json", Some("decode_failed")),
        ("application/json", USAGE, None),
    ] {
        let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let usage = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            read_request(&mut stream).await;
            let reply = format!(
                "HTTP/1.1 200 OK\r\ncontent-type: {content_type}\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                body.len()
            );
            stream.write_all(reply.as_bytes()).await.unwrap();
        });
        let (detail, _detail_request) = serve_once(200, DETAIL.into()).await;
        let (provider, reports) = console(HEADER, usage, detail);
        let entry = published(provider).await;
        assert_eq!(
            entry.error_class.as_deref(),
            class,
            "{content_type}: {body}"
        );
        assert_eq!(entry.usage.is_some(), class.is_none());
        assert!(reports.lock().unwrap().is_empty());
    }
}

#[tokio::test]
async fn a_failing_detail_request_still_publishes_the_usage() {
    for (status, body) in [
        (302, ""),
        (401, r#"{"code":401}"#),
        (403, ""),
        // A refusal is not read even if its body looks like a detail reply.
        (500, DETAIL),
        (200, ""),
        (200, "not-json"),
        (200, r#"{"code":401,"data":null}"#),
    ] {
        let (usage, _usage_request) = serve_once(200, USAGE.into()).await;
        let (detail, detail_request) = serve_once(status, body.into()).await;
        let (provider, reports) = console(HEADER, usage, detail);
        let window = window(published(provider).await);
        tokio::time::timeout(Duration::from_secs(5), detail_request)
            .await
            .expect("the detail endpoint must be asked")
            .unwrap();
        assert!(
            (window.used_percent - 5.05).abs() < 1e-9,
            "HTTP {status}: {body}"
        );
        assert_eq!(window.resets_at, None, "HTTP {status}: {body}");
        assert!(reports.lock().unwrap().is_empty());
    }
}

#[tokio::test]
async fn a_slow_detail_request_still_publishes_the_usage() {
    let (usage, _usage_request) = serve_once(200, USAGE.into()).await;
    // Connections are accepted by the system but never answered.
    let silent = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let detail = format!("http://{}", silent.local_addr().unwrap());
    let (provider, _) = console(HEADER, usage, detail);
    let started = std::time::Instant::now();
    let window = window(published(provider).await);
    assert!((window.used_percent - 5.05).abs() < 1e-9);
    assert_eq!(window.resets_at, None);
    // Well short of the bound for a whole request, which is what the detail
    // request would run to without its own.
    assert!(started.elapsed() < REQUEST_TIMEOUT / 2);
    drop(silent);
}

/// Each server answers only after both requests have arrived, so running one
/// request after the other would lose the reset or never finish.
#[tokio::test]
async fn the_two_console_requests_run_side_by_side() {
    let both = Arc::new(tokio::sync::Barrier::new(2));
    let mut bases = Vec::new();
    for body in [USAGE, DETAIL] {
        let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        bases.push(format!("http://{}", listener.local_addr().unwrap()));
        let both = Arc::clone(&both);
        tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            read_request(&mut stream).await;
            both.wait().await;
            let reply = format!(
                "HTTP/1.1 200 OK\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                body.len()
            );
            stream.write_all(reply.as_bytes()).await.unwrap();
        });
    }
    let detail = bases.pop().unwrap();
    let (provider, _) = console(HEADER, bases.pop().unwrap(), detail);
    let window = window(published(provider).await);
    assert!((window.used_percent - 5.05).abs() < 1e-9);
    assert_eq!(window.resets_at.as_deref(), Some("2026-05-04T23:59:59Z"));
}

#[tokio::test(start_paused = true)]
async fn a_failed_usage_request_does_not_wait_for_the_detail_request() {
    let started = tokio::time::Instant::now();
    let result = usage_beside_detail(
        async { Err(FetchError::Unauthorized("HTTP 401".to_string())) },
        std::future::pending(),
    )
    .await;
    assert!(matches!(result, Err(FetchError::Unauthorized(_))));
    assert_eq!(started.elapsed(), Duration::ZERO);
}

/// A vault that must not be asked for anything.
struct UnusedVault;

#[async_trait]
impl CredentialSource for UnusedVault {
    async fn get_scoped(
        &self,
        id: &str,
        _min_ttl_ms: u64,
    ) -> Result<crate::credential_source::VaultCredential, VaultGetError> {
        panic!("{id} must not be read")
    }
}

#[tokio::test]
async fn old_console_sessions_ask_for_a_new_sign_in_without_being_read() {
    for rows in [
        &[(OLD, "cookie")][..],
        &[("cookie:xiaomimimo.com", "cookie")][..],
        &[
            (OLD, "cookie"),
            ("cookie:xiaomimimo.com", "cookie"),
            ("cookie:xiaomimimo.com:other", "cookie"),
        ][..],
    ] {
        let entry = published(adapter(rows, Arc::new(UnusedVault))).await;
        assert_eq!(entry.error_class.as_deref(), Some("credential_unusable"));
        assert!(entry.usage.is_none());
        assert_eq!(entry.api_provider, None);
        let error = entry.error.unwrap();
        assert!(error.contains("moved to mimo.mi.com"), "{error}");
        assert!(error.contains("sign in at mimo.mi.com"), "{error}");
    }
}

#[test]
fn an_old_console_session_is_ignored_beside_a_new_one() {
    let provider = adapter(
        &[
            (OLD, "cookie"),
            ("cookie:xiaomimimo.com", "cookie"),
            (NEW, "cookie"),
        ],
        Arc::new(UnusedVault),
    );
    assert_eq!(
        provider.handles().unwrap(),
        vec![CredentialHandle::scoped(NEW, "cookie")]
    );
    assert_eq!(provider.handle_loader.warning(), None);

    // Two sessions of the new console are refused as ambiguous. That is the
    // problem to report, not the move.
    let provider = adapter(
        &[
            (OLD, "cookie"),
            (NEW, "cookie"),
            ("cookie:mimo.mi.com", "cookie"),
        ],
        Arc::new(UnusedVault),
    );
    assert!(provider.handles().unwrap().is_empty());
    let warning = provider.handle_loader.warning().unwrap();
    assert!(warning.contains("cookie:mimo.mi.com"), "{warning}");
    assert!(!warning.contains("xiaomimimo"), "{warning}");
}

#[test]
fn a_plan_key_keeps_first_place_over_both_console_families() {
    for key in [
        "apikey:xiaomi-token-plan-cn",
        "apikey:xiaomi-token-plan-sgp",
    ] {
        for cookies in [&[OLD][..], &[NEW][..], &[OLD, NEW][..]] {
            let mut rows: Vec<_> = cookies.iter().map(|id| (*id, "cookie")).collect();
            rows.push((key, "apikey"));
            assert_eq!(
                adapter(&rows, Arc::new(UnusedVault)).handles().unwrap(),
                vec![CredentialHandle::scoped(key, "apikey")]
            );
        }
    }
}
