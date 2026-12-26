//! Reply bodies follow the sample data in CodexBar v0.88.0's
//! `Tests/CodexBarTests/CodexSpendControlsMonthlyUsageTests.swift`; every
//! account, person and token here is synthetic.

use super::*;
use crate::codex::{CodexProvider, ServedCodexContext};
use crate::codex_resets::{
    CreditsHttpResponse, RedemptionJournal, ResetCoordinator, ResetRequest, ResetTransport,
};
use crate::config::CodexConfig;
use crate::credential_source::{CredentialSource, VaultCredential, VaultGetError};
use crate::moment::Moment;
use crate::provider::{CredentialHandle, FetchAttempt, FetchError};
use crate::vault_handles::VaultHandleLoader;
use std::sync::atomic::{AtomicUsize, Ordering};
use tokio::io::AsyncWriteExt;

const ACCOUNT: &str = "acct-123";
/// Upstream's capped reply.
const CAPPED: &str = r#"{"current_month_usage":3046.4506806135178,"effective_monthly_limit":{
    "limit":7000,"enforcement_mode":"HARD_CAP","limit_mode":"amount_credits"}}"#;
/// Upstream's uncapped reply.
const UNCAPPED: &str =
    r#"{"balance_unit":"credit","current_month_usage":1234.5,"effective_monthly_limit":null}"#;

/// A usage body with `plan` and `extra` spliced in as raw JSON members.
fn usage_body(plan: &str, extra: &str) -> String {
    format!(
        r#"{{"account_id":"{ACCOUNT}",{plan}{extra}
            "rate_limit":{{"limit_reached":false,"primary_window":{{"used_percent":10,
                "reset_at":1786161204,"limit_window_seconds":18000}},"secondary_window":null}},
            "credits":{{"has_credits":true,"unlimited":false,"balance":"14"}}}}"#
    )
}

const EDUCATION: &str = r#""plan_type":"education","#;
const NO_LIMIT: &str = r#""spend_control":{"reached":false,"individual_limit":null},"#;

fn workspace() -> String {
    usage_body(EDUCATION, NO_LIMIT)
}

fn monthly(usage: &str, limit: &str, mode: &str) -> String {
    format!(
        r#"{{"current_month_usage":{usage},"effective_monthly_limit":{{
            "limit":{limit},"enforcement_mode":{mode},"limit_mode":"amount_credits"}}}}"#
    )
}

fn reply(body: &str) -> Option<Reply> {
    read_reply(body.as_bytes())
}

/// The minor units of a reply's total and remainder, and their exponent.
fn figures(body: &str) -> (i64, i64, u8) {
    match reply(body) {
        Some(Reply::Limit(pool)) => {
            let (total, remaining) = (pool.total.unwrap(), pool.remaining.unwrap());
            assert_eq!(total.exponent, remaining.exponent);
            assert_eq!(
                (total.unit.as_str(), remaining.unit.as_str()),
                ("credit", "credit")
            );
            (total.minor, remaining.minor, total.exponent)
        }
        other => panic!("{body} is not a limit: {other:?}"),
    }
}

fn wanted(body: &str) -> bool {
    lookup_wanted(&serde_json::from_str(body).unwrap())
}

#[test]
fn only_a_workspace_reply_without_a_usable_limit_asks_for_the_monthly_one() {
    let plan = |name: &str| format!(r#""plan_type":"{name}","#);

    for name in [
        "team",
        "business",
        "education",
        "quorum",
        "k12",
        "enterprise",
        "edu",
        "free_workspace",
        "not-a-plan",
    ] {
        assert!(wanted(&usage_body(&plan(name), NO_LIMIT)), "{name}");
    }
    assert!(wanted(&usage_body("", NO_LIMIT)), "no plan stated");
    assert!(wanted(&usage_body(r#""plan_type":7,"#, NO_LIMIT)));
    for name in [
        "guest", "free", "go", "plus", "pro", "prolite", "pro_lite", "promax", "pro_max",
    ] {
        assert!(!wanted(&usage_body(&plan(name), NO_LIMIT)), "{name}");
    }

    assert!(!wanted(&usage_body(EDUCATION, "")), "no spend_control key");
    for present in [
        r#""spend_control":null,"#,
        r#""spendControl":null,"#,
        r#""spend_control":{"individual_limit":{"limit":"unreadable"}},"#,
        r#""spend_control":{"individual_limit":{"limit":0}},"#,
    ] {
        assert!(wanted(&usage_body(EDUCATION, present)), "{present}");
    }
}

/// Upstream reads the limit from each of these places. No second request is made
/// for one, so the pool has to come from the usage reply itself: with its
/// amounts, or without them when they can't be read.
#[tokio::test]
async fn a_limit_is_published_from_every_place_that_can_state_it() {
    let with_amounts = r#"{"unit":"credit","limit":" 7000 ","remaining":12.5}"#;
    for (limit, left) in [(with_amounts, Some(125)), (r#"{"limit":7000}"#, None)] {
        for body in [
            usage_body(
                EDUCATION,
                &format!(r#""spend_control":{{"individual_limit":{limit}}},"#),
            ),
            usage_body(
                EDUCATION,
                &format!(r#""spend_control":{{"individualLimit":{limit}}},"#),
            ),
            usage_body(
                EDUCATION,
                &format!(r#""spendControl":{{"individual_limit":{limit}}},"#),
            ),
            usage_body(
                EDUCATION,
                &format!(r#""spend_control":null,"individual_limit":{limit},"#),
            ),
            usage_body(
                EDUCATION,
                &format!(r#""spend_control":null,"individualLimit":{limit},"#),
            ),
            usage_body(EDUCATION, r#""spend_control":null,"#).replace(
                r#""rate_limit":{"#,
                &format!(r#""rate_limit":{{"individual_limit":{limit},"#),
            ),
        ] {
            assert!(!wanted(&body), "{body}");
            let rig = Rig::new(body.clone(), Some((200, CAPPED))).await;
            let attempt = rig.fetch_as("person-a").await;
            let pool = limit_of(&attempt).unwrap_or_else(|| panic!("no pool: {body}"));
            let remaining = pool.remaining.as_ref().map(|amount| amount.minor);
            let total = pool.total.as_ref().map(|amount| amount.minor);
            assert_eq!((remaining, total), (left, left.map(|_| 70_000)), "{body}");
            assert_eq!(rig.backend.monthly_requests(), Vec::<String>::new());
        }
    }
}

#[test]
fn a_limit_pool_read_from_the_usage_reply_is_never_asked_for_again() {
    // A zero limit isn't usable by upstream's rule, but the usage reply's own
    // pool states it with exact amounts, so that statement stands.
    let body = usage_body(
        EDUCATION,
        r#""spend_control":{"individual_limit":{"unit":"credit","limit":"0","remaining":"0"}},"#,
    );
    assert!(wanted(&body));
    let snapshot = crate::codex::normalize_usage_snapshot(body.as_bytes()).unwrap();
    assert!(snapshot
        .pools
        .iter()
        .any(|pool| pool.id == "individual_limit"));
    assert!(!snapshot.monthly_limit_wanted);
}

#[test]
fn the_capped_sample_becomes_the_workspace_limit_pool_with_exact_amounts() {
    let Some(Reply::Limit(pool)) = reply(CAPPED) else {
        panic!("a capped seat has a limit");
    };
    assert_eq!(pool.id, "individual_limit");
    assert_eq!(pool.label, "Workspace credit limit");
    assert_eq!(pool.basis, PoolBasis::Derived);
    assert_eq!(pool.resets_at, None, "the reply states no reset");
    assert_eq!(pool.spendable, None);
    // 7000 - 3046.4506806135178 = 3953.5493193864822, cut at nine places.
    assert_eq!(figures(CAPPED), (7_000_000_000_000, 3_953_549_319_386, 9));
}

#[test]
fn what_is_left_is_never_overstated() {
    // The tenth decimal of the amount used rounds up, so less is left.
    assert_eq!(
        figures(&monthly("0.0000000001", "1", "null")),
        (1_000_000_000, 999_999_999, 9)
    );
    assert_eq!(
        figures(&monthly("250.5", "1000", "null")),
        (10_000, 7_495, 1)
    );
    assert_eq!(
        figures(&monthly(r#""12.25""#, r#"" 100 ""#, "null")),
        (10_000, 8_775, 2)
    );
    // Overspending a soft limit leaves nothing, not a debt.
    assert_eq!(
        figures(&monthly("7100", "7000", r#""SOFT_CAP""#)),
        (7000, 0, 0)
    );
    // A negative figure is a correction, not more than the whole limit.
    assert_eq!(
        figures(&monthly(r#""-20""#, r#""7000""#, "null")),
        (7000, 7000, 0)
    );
    assert_eq!(figures(&monthly("0", "7000", "null")), (7000, 7000, 0));
}

#[test]
fn amounts_with_an_exponent_keep_their_value() {
    assert_eq!(
        figures(&monthly("4e-6", "7e3", "null")),
        (7_000_000_000, 6_999_999_996, 6)
    );
    for (text, plain) in [
        ("1.25e1", "12.5"),
        ("+1.5E+3", "1500"),
        ("12e-1", "1.2"),
        ("12e0", "12"),
        ("7000.5", "7000.5"),
    ] {
        assert_eq!(
            plain_decimal(&text.into()).as_deref(),
            Some(plain),
            "{text}"
        );
    }
    for text in ["1e999999999", "1x2e3", "e5"] {
        assert_eq!(plain_decimal(&text.into()), None, "{text}");
    }
}

#[test]
fn active_and_unknown_enforcement_modes_apply_the_limit() {
    for mode in [r#""HARD_CAP""#, r#""SOFT_CAP""#, r#""future_mode""#, "null"] {
        assert!(
            matches!(reply(&monthly("12", "7000", mode)), Some(Reply::Limit(_))),
            "{mode}"
        );
    }
}

#[test]
fn a_reply_that_states_no_limit_in_force_is_read_as_no_limit() {
    for body in [
        UNCAPPED.to_string(),
        r#"{"current_month_usage":{"amount":12}}"#.to_string(),
        r#"{"current_month_usage":12,"effective_monthly_limit":{"enforcement_mode":"HARD_CAP"}}"#
            .to_string(),
        monthly("12", "0", r#""HARD_CAP""#),
        monthly("12", "0", r#"{"mode":"HARD_CAP"}"#),
        monthly("12", "7000", r#""NONE""#),
        monthly("12", "7000", r#""disabled""#),
        monthly("12", "7000", r#""OFF""#),
        monthly("12", "7000", r#""no_limit""#),
        monthly("12", r#"{"amount":7000}"#, r#""disabled""#),
    ] {
        assert_eq!(reply(&body), Some(Reply::NoLimit), "{body}");
    }
}

#[test]
fn a_stated_limit_that_cannot_be_read_is_neither_full_nor_absent() {
    for body in [
        monthly("null", "7000", r#""HARD_CAP""#),
        monthly(r#"{"amount":12}"#, "7000", r#""HARD_CAP""#),
        monthly(r#""NaN""#, "7000", r#""HARD_CAP""#),
        monthly("12", r#"{"amount":7000}"#, r#""HARD_CAP""#),
        monthly("12", r#""Infinity""#, r#""HARD_CAP""#),
        monthly("12", "7000", r#"{"mode":"HARD_CAP"}"#),
        monthly("0", "0.0000000001", r#""HARD_CAP""#),
        r#"{"balance_unit":"usd","current_month_usage":12,"effective_monthly_limit":{"limit":70}}"#
            .to_string(),
        r#"{"effective_monthly_limit":{"limit":7000}}"#.to_string(),
    ] {
        assert_eq!(reply(&body), Some(Reply::UnreadableLimit), "{body}");
    }
    for body in ["{}", r#"{"detail":"try later"}"#, "[]", "<html>"] {
        assert_eq!(reply(body), None, "{body} says nothing about a limit");
    }
}

#[test]
fn the_url_names_the_account_and_needs_a_chatgpt_backend() {
    assert_eq!(
        url("https://chatgpt.com/backend-api", ACCOUNT).as_deref(),
        Some("https://chatgpt.com/backend-api/accounts/acct-123/spend-controls/current-user/monthly-usage")
    );
    assert_eq!(url("https://example.com/api/codex", ACCOUNT), None);
    let odd = url("https://chatgpt.com/backend-api", "acct/a?b#c%2F").unwrap();
    assert!(
        odd.contains("/accounts/acct%2Fa%3Fb%23c%252F/spend-controls/"),
        "{odd}"
    );
    for dots in [".", ".."] {
        assert_eq!(url("https://chatgpt.com/backend-api", dots), None);
    }
}

fn token(claims: serde_json::Value) -> String {
    let payload = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(claims.to_string());
    format!("header.{payload}.signature")
}

#[test]
fn an_answer_belongs_to_one_account_and_one_person() {
    let user = |id: &str, nonce: u8| {
        token(serde_json::json!({
            "nonce": nonce, "https://api.openai.com/auth": {"chatgpt_user_id": id}
        }))
    };
    let seat = SeatPerson::new(ACCOUNT, None, &user("user-a", 1));
    assert_eq!(
        seat,
        SeatPerson::new(ACCOUNT, None, &user("user-a", 2)),
        "a renewed token"
    );
    assert_eq!(seat, SeatPerson::new(ACCOUNT, Some("user-a"), "opaque"));
    assert_ne!(seat, SeatPerson::new(ACCOUNT, None, &user("user-b", 1)));
    assert_ne!(seat, SeatPerson::new("acct-456", None, &user("user-a", 1)));
    assert_ne!(
        seat,
        SeatPerson::new(ACCOUNT, Some("user-b"), &user("user-a", 1))
    );

    let opaque = SeatPerson::new(ACCOUNT, None, "opaque-secret");
    assert_ne!(opaque, SeatPerson::new(ACCOUNT, None, "another-secret"));
    assert!(!format!("{opaque:?}").contains("opaque-secret"));
}

/// A stand-in for the ChatGPT backend: a usage reply and a monthly-usage reply
/// that can be changed. The second one is withheld with `None`.
struct Backend {
    base: String,
    usage: Arc<Mutex<String>>,
    monthly: Arc<Mutex<Option<(u16, String)>>>,
    requests: Arc<Mutex<Vec<String>>>,
}

impl Backend {
    async fn start(usage: String, reply: Option<(u16, &str)>) -> Self {
        let listener = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let base = format!("http://{}/backend-api", listener.local_addr().unwrap());
        let monthly = Arc::new(Mutex::new(
            reply.map(|(status, body)| (status, body.to_string())),
        ));
        let requests = Arc::new(Mutex::new(Vec::new()));
        let (replies, log) = (Arc::clone(&monthly), Arc::clone(&requests));
        let usage = Arc::new(Mutex::new(usage));
        let usage_reply = Arc::clone(&usage);
        tokio::spawn(async move {
            let mut withheld = Vec::new();
            loop {
                let (mut stream, _) = listener.accept().await.unwrap();
                let request = crate::loopback::read_request(&mut stream).await;
                let asks_monthly = request.contains("/monthly-usage ");
                log.lock().unwrap().push(request);
                let answer = if asks_monthly {
                    replies.lock().unwrap().clone()
                } else {
                    Some((200, usage_reply.lock().unwrap().clone()))
                };
                let Some((status, body)) = answer else {
                    // Kept open and unanswered.
                    withheld.push(stream);
                    continue;
                };
                let response = format!(
                    "HTTP/1.1 {status} Synthetic\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                    body.len()
                );
                stream.write_all(response.as_bytes()).await.unwrap();
            }
        });
        Self {
            base,
            usage,
            monthly,
            requests,
        }
    }

    fn answer(&self, status: u16, body: &str) {
        *self.monthly.lock().unwrap() = Some((status, body.to_string()));
    }

    fn monthly_requests(&self) -> Vec<String> {
        self.requests
            .lock()
            .unwrap()
            .iter()
            .filter(|request| request.contains("/monthly-usage "))
            .cloned()
            .collect()
    }
}

/// Counts auth-failure reports; never serves a credential.
#[derive(Default)]
struct Reports(AtomicUsize);

#[async_trait::async_trait]
impl CredentialSource for Reports {
    async fn get_scoped(&self, _: &str, _: u64) -> Result<VaultCredential, VaultGetError> {
        unreachable!("the tests hand the credential in")
    }

    async fn report_auth_failure_scoped(&self, _: &str, _: u16, _: u64) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}

/// One saved reset that could be used, and a count of attempts to use it.
#[derive(Default)]
struct Resets {
    posts: AtomicUsize,
}

#[async_trait::async_trait]
impl ResetTransport for Resets {
    async fn fetch_credits(&self, _: &ResetRequest) -> Result<CreditsHttpResponse, FetchError> {
        let expires = (chrono::Utc::now() + chrono::Duration::days(20)).to_rfc3339();
        Ok(CreditsHttpResponse {
            body: format!(
                r#"{{"credits":[{{"id":"synthetic-credit","status":"available",
                    "expires_at":"{expires}"}}],"available_count":1}}"#
            )
            .into_bytes(),
            date_header: None,
        })
    }

    async fn consume(
        &self,
        _: &ResetRequest,
        _: &str,
        _: Option<&str>,
    ) -> Result<Vec<u8>, FetchError> {
        self.posts.fetch_add(1, Ordering::SeqCst);
        Err(FetchError::Upstream("unexpected consume".to_string()))
    }
}

/// The provider's real fetch path against `backend`, with saved resets armed.
struct Rig {
    provider: CodexProvider,
    backend: Backend,
    reports: Arc<Reports>,
    resets: Arc<Resets>,
    _scratch: crate::tests::ResetTempDir,
}

impl Rig {
    async fn new(usage: String, reply: Option<(u16, &str)>) -> Self {
        let scratch = crate::tests::ResetTempDir::with_prefix("codex-monthly", "limit");
        let reports = Arc::new(Reports::default());
        let resets = Arc::new(Resets::default());
        let coordinator = ResetCoordinator::new(RedemptionJournal::new(
            scratch.path().join("redemptions.json"),
        ))
        .unwrap();
        let provider = CodexProvider::new_for_test(
            CodexConfig {
                auto_use_resets: 1,
                ..CodexConfig::default()
            },
            Some(Arc::clone(&reports) as Arc<dyn CredentialSource>),
            Arc::clone(&resets) as Arc<dyn ResetTransport>,
            Arc::new(coordinator),
            VaultHandleLoader::default(),
            scratch.path().to_path_buf(),
        );
        Self {
            provider,
            backend: Backend::start(usage, reply).await,
            reports,
            resets,
            _scratch: scratch,
        }
    }

    async fn fetch_as(&self, person: &str) -> FetchAttempt {
        let context = ServedCodexContext {
            bearer: "synthetic-bearer".to_string(),
            canonical_account_id: Some(ACCOUNT.to_string()),
            person_id: Some(person.to_string()),
            record_version: Some(1),
            email: None,
            org_name: None,
            vault_handle: Some(CredentialHandle::scoped("chatgpt:openai", "oauth")),
            is_oauth: true,
            source: "vault",
        };
        // Far below the request timeout, so a poll that waited for a withheld
        // monthly reply fails here.
        tokio::time::timeout(
            Duration::from_secs(10),
            self.provider
                .fetch_context(context, self.backend.base.clone(), Moment::now()),
        )
        .await
        .expect("the usage reading must not wait for the monthly limit")
    }

    /// Poll until the monthly reply has been taken in. The interval keeps these
    /// polls from asking again.
    async fn fetch_settled(&self, person: &str) -> FetchAttempt {
        let seat = SeatPerson::new(ACCOUNT, Some(person), "");
        self.fetch_as(person).await;
        for _ in 0..500 {
            let limits = &self.provider.monthly_limits;
            let settled = limits
                .seats
                .lock()
                .unwrap()
                .get(&seat)
                .is_some_and(|seat| seat.pool.is_some() || seat.trouble.is_some());
            if settled {
                return self.fetch_as(person).await;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("the monthly reply was never taken in");
    }
}

fn limit_of(attempt: &FetchAttempt) -> Option<&Pool> {
    let usage = attempt
        .usage
        .as_ref()
        .expect("the usage reading is healthy");
    assert_eq!(usage.primary.as_ref().unwrap().used_percent, 10.0);
    let pools = attempt.pools.as_ref().unwrap();
    assert!(pools.iter().any(|pool| pool.id == "credits"));
    let mut limits = pools.iter().filter(|pool| pool.id == "individual_limit");
    let limit = limits.next();
    assert_eq!(limits.next(), None, "one pool per id");
    limit
}

#[tokio::test]
async fn a_capped_seat_publishes_its_limit_from_one_request() {
    let rig = Rig::new(workspace(), Some((200, CAPPED))).await;
    let attempt = rig.fetch_settled("person-a").await;
    let pool = limit_of(&attempt).expect("the limit is published");
    assert_eq!(pool.total.as_ref().unwrap().minor, 7_000_000_000_000);
    assert_eq!(pool.remaining.as_ref().unwrap().minor, 3_953_549_319_386);
    assert_eq!(pool.spendable, None);

    let requests = rig.backend.monthly_requests();
    assert_eq!(
        requests.len(),
        1,
        "one request in the interval: {requests:?}"
    );
    let request = requests[0].to_ascii_lowercase();
    assert!(request.starts_with(
        "get /backend-api/accounts/acct-123/spend-controls/current-user/monthly-usage http/1.1"
    ));
    assert!(request.contains("authorization: bearer synthetic-bearer\r\n"));
    assert!(request.contains("chatgpt-account-id: acct-123\r\n"));
}

#[tokio::test]
async fn a_limit_the_provider_calls_reached_is_not_spendable() {
    let usage = workspace().replace(r#""reached":false"#, r#""reached":true"#);
    let rig = Rig::new(usage, Some((200, CAPPED))).await;
    let attempt = rig.fetch_settled("person-a").await;
    assert_eq!(limit_of(&attempt).unwrap().spendable, Some(false));
}

#[tokio::test]
async fn personal_plans_and_stated_limits_make_no_extra_request() {
    let stated = r#""spend_control":{"reached":false,"individual_limit":{"unit":"credit",
        "limit":"1000","used":"250.5","remaining":"749.5"}},"#;
    for (usage, limit) in [
        (usage_body(r#""plan_type":"pro","#, NO_LIMIT), None),
        (usage_body(r#""plan_type":"prolite","#, NO_LIMIT), None),
        (usage_body(r#""plan_type":"promax","#, NO_LIMIT), None),
        (usage_body(EDUCATION, stated), Some(7_495)),
    ] {
        let rig = Rig::new(usage.clone(), Some((200, CAPPED))).await;
        for _ in 0..2 {
            let attempt = rig.fetch_as("person-a").await;
            let left = limit_of(&attempt).map(|pool| pool.remaining.as_ref().unwrap().minor);
            assert_eq!(left, limit, "{usage}");
        }
        // The record of who was asked about is filled before a request starts.
        assert!(
            rig.provider.monthly_limits.seats.lock().unwrap().is_empty(),
            "{usage}"
        );
        assert_eq!(rig.backend.monthly_requests(), Vec::<String>::new());
    }
}

#[tokio::test]
async fn a_withheld_monthly_reply_does_not_hold_up_the_usage_reading() {
    let rig = Rig::new(workspace(), None).await;
    for _ in 0..2 {
        let attempt = rig.fetch_as("person-a").await;
        assert_eq!(
            limit_of(&attempt),
            None,
            "nothing is known, so nothing is claimed"
        );
    }
}

#[tokio::test]
async fn a_refused_monthly_request_changes_nothing_and_is_not_reported_to_the_vault() {
    for status in [401, 403, 404, 500] {
        let rig = Rig::new(workspace(), Some((status, "synthetic-bearer"))).await;
        let attempt = rig.fetch_settled("person-a").await;
        assert_eq!(limit_of(&attempt), None, "HTTP {status}");
        // Reports are sent from their own task, so give one time to land.
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(rig.reports.0.load(Ordering::SeqCst), 0, "HTTP {status}");
        assert_eq!(rig.backend.monthly_requests().len(), 1, "HTTP {status}");
    }
}

#[tokio::test]
async fn another_person_in_the_workspace_never_sees_the_first_ones_limit() {
    let rig = Rig::new(workspace(), Some((200, CAPPED))).await;
    assert!(limit_of(&rig.fetch_settled("person-a").await).is_some());
    rig.backend.answer(200, &monthly("1", "50", "null"));
    assert_eq!(limit_of(&rig.fetch_as("person-b").await), None);
    let second = rig.fetch_settled("person-b").await;
    assert_eq!(
        limit_of(&second).unwrap().remaining.as_ref().unwrap().minor,
        49
    );
    let first = rig.fetch_as("person-a").await;
    assert_eq!(
        limit_of(&first).unwrap().total.as_ref().unwrap().exponent,
        9
    );
    assert_eq!(rig.backend.monthly_requests().len(), 2);
}

/// Two people's sign-ins in one workspace that is published as one row. The
/// second person's limit is reached, and what is left of it can't be read.
#[tokio::test]
async fn a_remembered_limit_is_never_another_persons_and_never_hides_a_stop() {
    let stated = |reached: bool, left: &str| {
        let control = format!(
            r#""spend_control":{{"reached":{reached},"individual_limit":{{"unit":"credit",
                "limit":"1000"{left}}}}},"#
        );
        usage_body(EDUCATION, &control)
    };
    let rig = Rig::new(stated(false, r#","remaining":"749.5""#), None).await;
    let first = rig.fetch_as("person-a").await;
    let readable = limit_of(&first).unwrap().clone();
    assert_eq!(readable.remaining.as_ref().unwrap().minor, 7_495);
    assert_eq!(readable.spendable, None);

    *rig.backend.usage.lock().unwrap() = stated(true, "");
    let stopped = |pool: Pool| Pool {
        spendable: Some(false),
        ..pool
    };
    assert_eq!(
        limit_of(&rig.fetch_as("person-b").await),
        Some(&stopped(unstated_individual_limit_pool())),
        "nothing is known about this person's amounts"
    );
    assert_eq!(
        limit_of(&rig.fetch_as("person-a").await),
        Some(&stopped(readable.clone())),
        "the first person's own amounts, and the stop that holds now"
    );

    // The stop is the latest reply's word. It isn't remembered with the amounts.
    *rig.backend.usage.lock().unwrap() = stated(false, "");
    assert_eq!(limit_of(&rig.fetch_as("person-a").await), Some(&readable));
}

#[tokio::test]
async fn an_exhausted_monthly_limit_never_uses_a_saved_reset() {
    let usage = workspace().replace(r#""reached":false"#, r#""reached":true"#);
    let rig = Rig::new(
        usage,
        Some((200, &monthly("7000", "7000", r#""HARD_CAP""#))),
    )
    .await;
    let attempt = rig.fetch_settled("person-a").await;
    let pool = limit_of(&attempt).unwrap();
    assert_eq!(
        (pool.remaining.as_ref().unwrap().minor, pool.spendable),
        (0, Some(false))
    );
    assert_eq!(attempt.saved_resets.as_ref().unwrap().available_count, 1);
    assert_eq!(rig.resets.posts.load(Ordering::SeqCst), 0);
}

/// Reads one seat at chosen times and waits for the request each read starts.
struct Clock {
    limits: Arc<MonthlyLimits>,
    backend: Backend,
    start: Instant,
}

impl Clock {
    async fn new(status: u16, body: &str) -> Self {
        Self {
            limits: Arc::default(),
            backend: Backend::start(String::new(), Some((status, body))).await,
            start: Instant::now(),
        }
    }

    /// The pool known at `after`, and whether a request was made then.
    async fn read(&self, after: Duration) -> (Option<Pool>, bool) {
        let credentials = CodexCredentials {
            bearer: "synthetic-bearer".to_string(),
            account_id: Some(ACCOUNT.to_string()),
            email: None,
            is_oauth: true,
        };
        let (pool, task) = self.limits.read(
            SeatPerson::new(ACCOUNT, Some("person-a"), ""),
            url(&self.backend.base, ACCOUNT).unwrap(),
            &credentials,
            &crate::http::provider_client(),
            self.start + after,
        );
        let asked = task.is_some();
        if let Some(task) = task {
            task.await.unwrap();
        }
        (pool, asked)
    }
}

#[tokio::test]
async fn a_seat_is_asked_about_at_most_once_in_fifteen_minutes() {
    let minute = Duration::from_secs(60);
    for (status, body) in [(200, CAPPED), (500, "")] {
        let clock = Clock::new(status, body).await;
        assert!(clock.read(Duration::ZERO).await.1);
        assert!(!clock.read(minute).await.1, "HTTP {status}");
        assert!(
            !clock.read(15 * minute - Duration::from_secs(1)).await.1,
            "HTTP {status}"
        );
        assert!(clock.read(15 * minute).await.1, "HTTP {status}");
        assert_eq!(clock.backend.monthly_requests().len(), 2);
    }
}

#[tokio::test]
async fn the_last_readable_limit_stays_until_a_reply_says_there_is_none() {
    let clock = Clock::new(200, CAPPED).await;
    let mut now = Duration::ZERO;
    assert_eq!(clock.read(now).await.0, None);
    // Each refresh shows on the read after it, which starts the next refresh.
    for (status, body) in [
        (401, "".to_string()),
        (200, "{}".to_string()),
        (200, monthly("null", "7000", "null")),
        (200, UNCAPPED.to_string()),
    ] {
        clock.backend.answer(status, &body);
        now += INTERVAL;
        let pool = clock.read(now).await.0.expect("the last limit is kept");
        assert_eq!(
            pool.remaining.unwrap().minor,
            3_953_549_319_386,
            "before {body}"
        );
    }
    now += INTERVAL;
    assert_eq!(
        clock.read(now).await.0,
        None,
        "the reply said there is no limit"
    );
}

#[tokio::test]
async fn a_first_limit_that_cannot_be_read_is_published_without_amounts() {
    let clock = Clock::new(200, &monthly("null", "7000", "null")).await;
    clock.read(Duration::ZERO).await;
    let (pool, _) = clock.read(Duration::from_secs(1)).await;
    assert_eq!(pool, Some(unstated_individual_limit_pool()));
}

#[tokio::test]
async fn a_seat_not_read_for_a_day_starts_afresh() {
    let clock = Clock::new(200, CAPPED).await;
    clock.read(Duration::ZERO).await;
    assert!(clock
        .read(FORGET_AFTER - Duration::from_secs(1))
        .await
        .0
        .is_some());
    let later = FORGET_AFTER * 2;
    assert_eq!(clock.read(later).await, (None, true));
}

#[test]
fn a_readable_monthly_limit_replaces_an_unreadable_one_from_the_usage_reply() {
    let Some(Reply::Limit(limit)) = reply(CAPPED) else {
        panic!("a capped seat has a limit");
    };
    let mut pools = vec![unstated_individual_limit_pool()];
    publish(&mut pools, Some(limit.clone()));
    assert_eq!(pools.as_slice(), std::slice::from_ref(&limit));
    // An unreadable monthly limit is no better than what is already there.
    publish(&mut pools, Some(unstated_individual_limit_pool()));
    publish(&mut pools, None);
    assert_eq!(pools, [limit]);
}
