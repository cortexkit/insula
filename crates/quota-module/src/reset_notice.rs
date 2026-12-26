//! Tells the person about each saved reset that insula used by itself, as a
//! notice in the module that keeps notices. It runs beside everything else:
//! whatever becomes of a notice changes nothing about the use.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use cortexkit_bus_trait::ContentDigest;
use quota_core::saved_resets::{AutomaticUse, Why};
use quota_core::{Registry, LOG_TAG};
use serde_json::{json, Value};
use tokio_util::sync::CancellationToken;

use crate::ids::NOTICES_MODULE_ID;
use crate::registration::ClaimMinter;
use crate::vault_client::{PostRoute, Undelivered};

const NOTICE_POST_OP: &str = "notice.post";
/// How long one notice is tried again.
const TRY_FOR: Duration = Duration::from_secs(60);
const FIRST_PAUSE: Duration = Duration::from_secs(5);
/// The longest account label shown, so that the title stays below the 120
/// characters that a notice allows.
const LABEL_CHARS: usize = 60;

/// The notice for one use. Its key comes from the request id, so repeating a
/// use never makes a second notice. With `one_of_several` accounts it also says
/// what is known of the used one when its label can't be shown.
pub fn notice(used: &AutomaticUse, one_of_several: bool) -> Value {
    let provider = match used.provider.as_str() {
        quota_core::codex::PROVIDER_NAME => "ChatGPT",
        _ => "Claude",
    };
    let id = used.credential_ref.as_deref();
    let account = id
        .and_then(label)
        .or_else(|| one_of_several.then(|| without_label(id).to_string()))
        .map(|label| format!(" ({label})"))
        .unwrap_or_default();
    let why = match used.why {
        Why::WorkWouldStop => "All accounts were at their limit.",
        Why::BeforeExpiry => "It would have expired soon.",
        Why::AccountAtLimit => "The account was at its limit.",
    };
    let left = match used.remaining {
        None => String::new(),
        Some(0) => " None left.".to_string(),
        Some(left) => format!(" {left} left."),
    };
    let id = ContentDigest::of_bytes(used.request_id.as_bytes()).to_string();
    let key = format!("saved-reset:{}.{}", used.provider, &id[..16]);
    json!({
        "title": format!("A saved reset was used for {provider}{account}"),
        "body": format!("{why}{left}"),
        "severity": "attention",
        "key": key,
        "client_id": key,
    })
}

/// The part of a vault id that names one of several accounts:
/// `oauth:anthropic:second` gives `second`. An email address is never shown.
fn label(credential_ref: &str) -> Option<String> {
    let label = quota_core::vault_handles::credential_label(credential_ref)?;
    let shown = !label.is_empty() && !label.contains('@') && !label.chars().any(char::is_control);
    shown.then(|| label.chars().take(LABEL_CHARS).collect())
}

/// Which sign-in it is, for an id whose label isn't shown. An address isn't
/// repeated, but "without a label" would point at another sign-in.
fn without_label(credential_ref: Option<&str>) -> &'static str {
    match credential_ref.and_then(quota_core::vault_handles::credential_label) {
        None | Some("") => "the sign-in without a label",
        Some(label) if label.contains('@') => "the sign-in whose label is an email address",
        Some(_) => "a sign-in whose label can't be shown",
    }
}

trait Post {
    fn post(&self, params: &Value) -> impl std::future::Future<Output = Result<(), Undelivered>>;
}

impl Post for PostRoute {
    async fn post(&self, params: &Value) -> Result<(), Undelivered> {
        PostRoute::post(self, NOTICE_POST_OP, params).await
    }
}

/// Post one notice, and log one line if that wasn't possible.
async fn deliver(route: &impl Post, used: &AutomaticUse, one_of_several: bool) {
    let params = notice(used, one_of_several);
    let tries = async {
        let mut pause = FIRST_PAUSE;
        loop {
            match route.post(&params).await {
                Err(Undelivered::Unavailable) => tokio::time::sleep(pause).await,
                done => return done,
            }
            pause *= 2;
        }
    };
    let reason = match tokio::time::timeout(TRY_FOR, tries).await {
        Ok(Ok(())) => return,
        Ok(Err(_)) => "refused",
        Err(_) => "not reachable",
    };
    eprintln!(
        "{LOG_TAG} the notice about a used {} saved reset was not posted: {NOTICES_MODULE_ID} {reason}",
        used.provider
    );
}

/// Post the notices of all automatic uses until `cancel`.
pub fn spawn(
    connection_file: PathBuf,
    claims: Option<ClaimMinter>,
    registry: Arc<Registry>,
    cancel: CancellationToken,
) -> tokio::task::JoinHandle<()> {
    let uses = registry.automatic_saved_reset_uses();
    tokio::spawn(async move {
        // Its connection is opened with the first notice.
        let route = PostRoute::new(NOTICES_MODULE_ID, connection_file, claims);
        post_pending_notices(
            &route,
            uses,
            cancel,
            |provider| registry.has_several_accounts(provider),
            |provider| eprintln!("{LOG_TAG} delivery of a {provider} saved reset notice was not confirmed before shutdown"),
        )
        .await;
    })
}

async fn post_pending_notices(
    route: &impl Post,
    mut uses: tokio::sync::mpsc::UnboundedReceiver<AutomaticUse>,
    cancel: CancellationToken,
    one_of_several: impl Fn(&str) -> bool,
    mut abandoned: impl FnMut(&str),
) {
    let in_flight = loop {
        let used = tokio::select! {
            biased;
            _ = cancel.cancelled() => break None,
            used = uses.recv() => match used {
                Some(used) => used,
                None => return,
            },
        };
        tokio::select! {
            biased;
            _ = deliver(route, &used, one_of_several(&used.provider)) => {}
            _ = cancel.cancelled() => break Some(used),
        }
    };
    uses.close();
    if let Some(used) = in_flight {
        abandoned(&used.provider);
    }
    while let Ok(used) = uses.try_recv() {
        abandoned(&used.provider);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    fn used(
        provider: &str,
        credential_ref: Option<&str>,
        why: Why,
        left: Option<u32>,
    ) -> AutomaticUse {
        AutomaticUse {
            provider: provider.into(),
            credential_ref: credential_ref.map(str::to_owned),
            request_id: "synthetic-request".into(),
            why,
            remaining: left,
        }
    }

    #[test]
    fn the_notice_names_the_provider_the_label_the_reason_and_what_is_left() {
        let work = used(
            "claude",
            Some("oauth:anthropic:second"),
            Why::WorkWouldStop,
            Some(1),
        );
        // The first 16 hex digits of the SHA-256 of `synthetic-request`,
        // computed outside this crate.
        let key = |provider| format!("saved-reset:{provider}.f07165b64216ae9a");
        assert_eq!(
            notice(&work, true),
            json!({
                "title": "A saved reset was used for Claude (second)",
                "body": "All accounts were at their limit. 1 left.",
                "severity": "attention",
                "key": key("claude"), "client_id": key("claude"),
            })
        );
        let expiring = used("codex", Some("chatgpt:openai"), Why::BeforeExpiry, Some(0));
        assert_eq!(
            notice(&expiring, false),
            json!({
                "title": "A saved reset was used for ChatGPT",
                "body": "It would have expired soon. None left.",
                "severity": "attention",
                "key": key("codex"), "client_id": key("codex"),
            })
        );
        let older = used("codex", None, Why::AccountAtLimit, None);
        assert_eq!(
            notice(&older, false)["body"],
            "The account was at its limit."
        );
    }

    #[test]
    fn the_key_belongs_to_the_use_and_fits_its_rules() {
        let first = used(
            "claude",
            Some("oauth:anthropic"),
            Why::WorkWouldStop,
            Some(1),
        );
        let mut repeated = first.clone();
        repeated.remaining = None;
        assert_eq!(notice(&first, false)["key"], notice(&repeated, true)["key"]);
        let mut other = first.clone();
        other.request_id = "another-request".into();
        assert_ne!(notice(&first, false)["key"], notice(&other, false)["key"]);
        let key = notice(&first, false)["key"].as_str().unwrap().to_owned();
        assert!(key.len() <= 128);
        assert!(key
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "._:-".contains(c)));
    }

    #[test]
    fn an_address_is_never_shown_and_the_title_is_one_short_line() {
        for (id, which) in [
            (
                "oauth:anthropic:somebody@example.com",
                "the sign-in whose label is an email address",
            ),
            (
                "oauth:anthropic:two\nlines",
                "a sign-in whose label can't be shown",
            ),
            ("oauth:anthropic:", "the sign-in without a label"),
            // The first sign-in of a provider.
            ("oauth:anthropic", "the sign-in without a label"),
        ] {
            let used = used("claude", Some(id), Why::WorkWouldStop, None);
            assert_eq!(
                notice(&used, false)["title"],
                "A saved reset was used for Claude",
                "{id:?}"
            );
            assert_eq!(
                notice(&used, true)["title"],
                format!("A saved reset was used for Claude ({which})"),
                "{id:?}"
            );
        }
        let long = format!("oauth:anthropic:{}", "x".repeat(500));
        let notice = notice(&used("claude", Some(&long), Why::WorkWouldStop, None), true);
        assert!(notice["title"].as_str().unwrap().chars().count() <= 120);
    }

    struct Fake {
        answers: Mutex<Vec<Result<(), Undelivered>>>,
        posted: Mutex<Vec<Value>>,
    }

    impl Post for Fake {
        async fn post(&self, params: &Value) -> Result<(), Undelivered> {
            self.posted.lock().unwrap().push(params.clone());
            let mut answers = self.answers.lock().unwrap();
            answers.pop().unwrap_or(Err(Undelivered::Unavailable))
        }
    }

    /// How often one notice is posted when these are the answers, and how long
    /// that takes. An exhausted list goes on as "not reachable".
    async fn tries(mut answers: Vec<Result<(), Undelivered>>) -> (usize, Duration) {
        answers.reverse();
        let route = Fake {
            answers: Mutex::new(answers),
            posted: Mutex::default(),
        };
        let started = tokio::time::Instant::now();
        let used = used("claude", None, Why::WorkWouldStop, None);
        deliver(&route, &used, false).await;
        let posted = route.posted.into_inner().unwrap();
        assert!(posted.windows(2).all(|two| two[0] == two[1]));
        (posted.len(), started.elapsed())
    }

    #[tokio::test(start_paused = true)]
    async fn a_notice_is_tried_again_for_a_minute_at_most() {
        assert_eq!(tries(vec![Ok(())]).await, (1, Duration::ZERO));
        assert_eq!(
            tries(vec![Err(Undelivered::Refused)]).await,
            (1, Duration::ZERO)
        );
        let later = vec![Err(Undelivered::Unavailable), Ok(())];
        assert_eq!(tries(later).await, (2, FIRST_PAUSE));
        let (count, took) = tries(vec![]).await;
        assert!(count > 2);
        assert_eq!(took, TRY_FOR);
    }

    #[tokio::test]
    async fn shutdown_reports_the_in_flight_and_queued_notices_by_provider() {
        struct Interrupted(CancellationToken);

        impl Post for Interrupted {
            async fn post(&self, _: &Value) -> Result<(), Undelivered> {
                self.0.cancel();
                std::future::pending().await
            }
        }

        let cancel = CancellationToken::new();
        let (sender, receiver) = tokio::sync::mpsc::unbounded_channel();
        sender
            .send(used(
                "claude",
                Some("oauth:anthropic:first"),
                Why::BeforeExpiry,
                None,
            ))
            .unwrap();
        sender
            .send(used(
                "codex",
                Some("chatgpt:openai:second"),
                Why::WorkWouldStop,
                None,
            ))
            .unwrap();
        let mut abandoned = Vec::new();
        post_pending_notices(
            &Interrupted(cancel.clone()),
            receiver,
            cancel,
            |_| false,
            |provider| {
                abandoned.push(provider.to_owned());
            },
        )
        .await;
        assert_eq!(abandoned, ["claude", "codex"]);
    }
}
