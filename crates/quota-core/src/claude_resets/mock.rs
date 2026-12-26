//! A local stand-in for Anthropic's usage, profile and redemption endpoints,
//! and a vault serving one synthetic Claude credential. For tests only.

use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use serde_json::{json, Value};
use tokio::io::AsyncWriteExt;

use crate::credential_source::{CredentialSource, VaultCredential, VaultGetError};

pub const ACCOUNT: &str = "synthetic-claude-account";
pub const ORGANIZATION: &str = "00000000-0000-4000-8000-0000000000a1";
pub const BEARER: &str = "synthetic-claude-token";
pub const RECORD_VERSION: u64 = 7;
pub const CREDENTIAL_ID: &str = "oauth:anthropic:synthetic";

/// A served usage body: both windows at their limit, with `cedar_ember`.
pub fn usage_body(cedar_ember: Value) -> String {
    json!({
        "five_hour": {"utilization": 100, "utilization_precise": 100.0, "resets_at": "2099-01-01T00:00:00Z"},
        "seven_day": {"utilization": 100, "utilization_precise": 100.0, "resets_at": "2099-01-02T00:00:00Z"},
        "cedar_ember": cedar_ember,
    })
    .to_string()
}

/// One usable grant: started, unexpired, unpaused, one reset left. `extra`
/// is merged in last, so it can name the kind or override any field.
pub fn grant(id: &str, ends_at: &str, extra: Value) -> Value {
    let mut grant = json!({
        "id": id,
        "label": "synthetic grant label",
        "resets_total": 1,
        "resets_left": 1,
        "starts_at": "2020-01-01T00:00:00Z",
        "ends_at": ends_at,
        "paused": false,
        "usable_now": true,
        "use_requires_limit": true,
        "unavailable_reason": null,
    });
    if let (Some(grant), Some(extra)) = (grant.as_object_mut(), extra.as_object()) {
        for (key, value) in extra {
            grant.insert(key.clone(), value.clone());
        }
    }
    grant
}

/// An eligible block holding `grants`.
pub fn eligible(grants: Vec<Value>, next_grant_id: Option<&str>) -> Value {
    json!({"eligible": true, "grants": grants, "next_grant_id": next_grant_id})
}

pub struct MockAnthropic {
    pub base: String,
    redeems: Arc<Mutex<Vec<String>>>,
    reply: Arc<Mutex<(u16, String)>>,
    usage: Arc<Mutex<String>>,
    usage_by_bearer: Arc<Mutex<HashMap<String, String>>>,
    redeem_gate: Arc<tokio::sync::Mutex<()>>,
    profile_gate: Arc<tokio::sync::Mutex<()>>,
    profile: Arc<Mutex<(u16, Option<Value>)>>,
    profiles: Arc<AtomicUsize>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for MockAnthropic {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl MockAnthropic {
    /// Serve `usage` from the usage endpoint and `{"result":"reset"}` from
    /// the redemption endpoint until told otherwise.
    pub async fn start(usage: String) -> Self {
        let listener = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let redeems = Arc::new(Mutex::new(Vec::new()));
        let reply = Arc::new(Mutex::new((200, r#"{"result":"reset"}"#.to_string())));
        let usage = Arc::new(Mutex::new(usage));
        let usage_by_bearer = Arc::new(Mutex::new(HashMap::<String, String>::new()));
        let redeem_gate = Arc::new(tokio::sync::Mutex::new(()));
        let profile_gate = Arc::new(tokio::sync::Mutex::new(()));
        let served_profile_gate = Arc::clone(&profile_gate);
        let profile = Arc::new(Mutex::new((200, Some(json!(ORGANIZATION)))));
        let served_profile = Arc::clone(&profile);
        let profiles = Arc::new(AtomicUsize::new(0));
        let (served_by_bearer, served_gate) =
            (Arc::clone(&usage_by_bearer), Arc::clone(&redeem_gate));
        let (served_redeems, served_reply, served_usage, served_profiles) = (
            Arc::clone(&redeems),
            Arc::clone(&reply),
            Arc::clone(&usage),
            Arc::clone(&profiles),
        );
        let task = tokio::spawn(async move {
            loop {
                let (mut socket, _) = listener.accept().await.unwrap();
                let request = crate::loopback::read_request(&mut socket).await;
                let mut words = request.split_whitespace();
                let (method, path) = (words.next().unwrap_or(""), words.next().unwrap_or(""));
                let (status, body) = match (method, path) {
                    ("GET", "/api/oauth/usage?cedar_ember=1") => {
                        let own = served_by_bearer
                            .lock()
                            .unwrap()
                            .iter()
                            .find(|(bearer, _)| request.contains(bearer.as_str()))
                            .map(|(_, usage)| usage.clone());
                        (
                            200,
                            own.unwrap_or_else(|| served_usage.lock().unwrap().clone()),
                        )
                    }
                    ("GET", "/api/oauth/profile") => {
                        served_profiles.fetch_add(1, Ordering::SeqCst);
                        (
                            200,
                            json!({"account": {"uuid": "00000000-0000-4000-8000-0000000000b2",
                                    "email_address": "claude@example.com"},
                                   "organization": {"uuid": ORGANIZATION}})
                            .to_string(),
                        )
                    }
                    // Any organization: tests assert which one the request named.
                    ("POST", path)
                        if path.starts_with("/api/organizations/")
                            && path.ends_with("/reset_rate_limits") =>
                    {
                        served_redeems.lock().unwrap().push(request.clone());
                        served_reply.lock().unwrap().clone()
                    }
                    _ => (404, "{}".to_string()),
                };
                let (status, body) = if path == "/api/oauth/profile" {
                    let (status, organization) = served_profile.lock().unwrap().clone();
                    let mut profile: Value = serde_json::from_str(&body).unwrap();
                    match organization {
                        Some(uuid) => profile["organization"]["uuid"] = uuid,
                        None => drop(profile.as_object_mut().unwrap().remove("organization")),
                    }
                    (status, profile.to_string())
                } else {
                    (status, body)
                };
                // Answered apart from the accept loop, so a held answer does
                // not hold the other endpoints.
                let gate = match (method, path) {
                    ("POST", _) => Some(Arc::clone(&served_gate)),
                    (_, "/api/oauth/profile") => Some(Arc::clone(&served_profile_gate)),
                    _ => None,
                };
                tokio::spawn(async move {
                    if let Some(gate) = gate {
                        drop(gate.lock().await);
                    }
                    if status == 0 {
                        return;
                    }
                    let _ = socket
                        .write_all(
                            format!(
                                "HTTP/1.1 {status} Mock\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                                body.len()
                            )
                            .as_bytes(),
                        )
                        .await;
                });
            }
        });
        Self {
            base,
            redeems,
            reply,
            usage,
            usage_by_bearer,
            redeem_gate,
            profile_gate,
            profile,
            profiles,
            task,
        }
    }

    /// Answer the next redemption requests with `status` and `body`.
    pub fn set_reply(&self, status: u16, body: &str) {
        *self.reply.lock().unwrap() = (status, body.to_string());
    }

    /// Read and record the consume request, then close without replying.
    pub fn drop_redeem_replies(&self) {
        self.set_reply(0, "");
    }

    /// Answer the next profile requests with `status` and `organization` as the
    /// login's organization uuid, or without an organization.
    pub fn set_profile(&self, status: u16, organization: Option<Value>) {
        *self.profile.lock().unwrap() = (status, organization);
    }

    pub fn set_usage(&self, usage: String) {
        *self.usage.lock().unwrap() = usage;
    }

    /// Serve `usage` to requests carrying `bearer` instead of the shared body.
    pub fn set_usage_for(&self, bearer: &str, usage: String) {
        self.usage_by_bearer
            .lock()
            .unwrap()
            .insert(bearer.to_string(), usage);
    }

    /// Leave redemption requests unanswered until the returned guard drops.
    pub fn hold_redeems(&self) -> tokio::sync::OwnedMutexGuard<()> {
        Arc::clone(&self.redeem_gate)
            .try_lock_owned()
            .expect("no redemption is being answered")
    }

    /// Leave profile requests unanswered until the returned guard drops. A
    /// held request already counts in [`Self::profile_reads`].
    pub fn hold_profiles(&self) -> tokio::sync::OwnedMutexGuard<()> {
        Arc::clone(&self.profile_gate)
            .try_lock_owned()
            .expect("no profile is being answered")
    }

    /// Every redemption request received, as raw HTTP text.
    pub fn redeems(&self) -> Vec<String> {
        self.redeems.lock().unwrap().clone()
    }

    pub fn profile_reads(&self) -> usize {
        self.profiles.load(Ordering::SeqCst)
    }
}

/// A vault serving one Claude OAuth credential for [`ACCOUNT`] (or for
/// `account_id` when set), recording the auth failures reported against it.
#[derive(Default)]
pub struct MockSource {
    pub reports: Mutex<Vec<(u16, u64)>>,
    pub account_id: Option<String>,
    /// Accounts for the next reads of [`CREDENTIAL_ID`], before `account_id`
    /// applies again.
    pub next_accounts: Mutex<Vec<&'static str>>,
    /// A second login: its credential id, bearer and account.
    pub other: Option<(&'static str, &'static str, &'static str)>,
}

#[async_trait]
impl CredentialSource for MockSource {
    async fn get_scoped(
        &self,
        credential_id: &str,
        _min_ttl_ms: u64,
    ) -> Result<VaultCredential, VaultGetError> {
        let mut bearer = BEARER;
        let mut account = self.account_id.as_deref().unwrap_or(ACCOUNT);
        match self.other {
            Some((id, other_bearer, other_account)) if id == credential_id => {
                (bearer, account) = (other_bearer, other_account);
            }
            _ => {
                let mut next = self.next_accounts.lock().unwrap();
                if credential_id == CREDENTIAL_ID && !next.is_empty() {
                    account = next.remove(0);
                }
            }
        }
        Ok(VaultCredential {
            person_id: None,
            payload: bearer.as_bytes().to_vec(),
            expires_at_ms: None,
            record_version: RECORD_VERSION,
            account_id: Some(account.to_string()),
            project_id: None,
            email: Some("claude@example.com".to_string()),
            org_name: None,
        })
    }

    async fn report_auth_failure_scoped(
        &self,
        _credential_id: &str,
        provider_status: u16,
        record_version: u64,
    ) {
        self.reports
            .lock()
            .unwrap()
            .push((provider_status, record_version));
    }
}
