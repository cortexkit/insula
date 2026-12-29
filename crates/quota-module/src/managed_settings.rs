//! Declaration, review and delivery for the quota module's user settings.

use std::{collections::BTreeSet, sync::OnceLock, time::Duration};

use quota_core::config::{LiveQuotaConfig, QuotaConfig};
use quota_core::saved_resets::settings::{
    AT_LIMIT_BEFORE_EXPIRY_SECS, BEFORE_EXPIRY_SECS, MIN_WAIT_SECS,
};
use quota_core::saved_resets::SavedResetUse;
use serde::Serialize;
use serde_json::{json, Value};
use subc_config::{
    ApplyKind, FieldChange, Layer, LayerValue, RecordedValue, Refusal, RefusalRule, Schema,
    ValidationContext,
};
use subc_protocol::{
    config::{
        ConfigAppliedReply, ConfigAppliedRequest, ConfigApplyResult, ConfigChanged,
        ConfigDeclareReply, ConfigDeclareRequest, ConfigGetReply, ConfigGetRequest,
        ConfigReviewRefusal, ConfigReviewReply, ConfigReviewRequest, ConfigStatus, ConfigView,
        CONFIG_REVIEW_OP,
    },
    ErrorBody, Frame, FrameType,
};
use tokio::{sync::mpsc, time::Instant};

use crate::{control_flags, send, ModuleError, DEFAULT_MODULE_ID};

const CONTROL_DEADLINE: Duration = Duration::from_secs(30);
/// The pause before a call without an answer is made again. It doubles with each
/// further silence, up to a minute.
const FIRST_RETRY: Duration = Duration::from_secs(5);
const LONGEST_RETRY: Duration = Duration::from_secs(60);

fn leaf(mut shape: Value, title: &str, description: &str) -> Value {
    shape["title"] = json!(title);
    shape["description"] = json!(description);
    shape["x-ck-apply"] = json!("live");
    shape["x-ck-layers"] = json!(["user"]);
    if shape.get("default").is_none() {
        shape["x-ck-required"] = json!(false);
    }
    shape
}

fn object(title: &str, description: &str, properties: Value) -> Value {
    json!({
        "type": "object", "title": title, "description": description,
        "unevaluatedProperties": false, "properties": properties,
    })
}

/// A setting that only the settings file changes; the page doesn't show it.
fn hidden(mut shape: Value) -> Value {
    shape["x-ck-hidden"] = json!(true);
    shape
}

/// Texts on the settings page never name a file or a key in it.
fn saved_resets(provider: &str) -> Value {
    let choices: Vec<_> = SavedResetUse::ALL
        .iter()
        .map(|choice| json!({"const": choice.as_str(), "title": choice.title()}))
        .collect();
    leaf(
        json!({"type": "string", "oneOf": choices, "default": "by_hand"}),
        "Use saved resets",
        &format!("When Usage Limits may use one of your saved {provider} resets by itself."),
    )
}

pub(super) fn schema_document() -> Value {
    // Core before 0.25.64 refuses the entire file if it contains an undeclared
    // setting. Keep the old names so the person's other settings still apply.
    let seconds = || json!({"type":"integer", "minimum":0});
    let string = || json!({"type":"string"});
    // Without a declared default: the code has them, and a review of any other
    // change then doesn't list three settings that nobody wrote.
    let time = |title: &str, what: &str, default: u64| {
        let shape = json!({"type":"integer", "minimum":0});
        leaf(
            shape,
            title,
            &format!("{what} In seconds; {default} if it isn't set."),
        )
    };
    let times = hidden(object(
        "Saved resets",
        "Times for the use of saved resets",
        json!({
            "before_expiry_secs": time("Last chance before a reset ends",
                "A saved reset that ends within this time is used if part of its limit is used.", BEFORE_EXPIRY_SECS),
            "at_limit_before_expiry_secs": time("A reset that ends soon, at the limit",
                "A saved reset that ends within this time is used as soon as the account is at its limit.", AT_LIMIT_BEFORE_EXPIRY_SECS),
            "min_wait_secs": time("Shortest wait worth a reset",
                "No saved reset is used for a limit that comes back sooner than this.", MIN_WAIT_SECS),
        }),
    ));
    let mut root = object(
        "Usage Limits",
        "Settings for provider usage and limits",
        json!({
            "codex": object("ChatGPT", "Saved resets of your ChatGPT accounts", json!({
                "saved_resets": saved_resets("ChatGPT"),
                "auto_use_resets": hidden(leaf(seconds(), "Automatically use saved resets",
                    "No longer used. Choose when to use saved resets instead.")),
                "redeem_on_account_wall_min_reset_secs": hidden(leaf(seconds(), "Use a reset on a limited account",
                    "No longer used.")),
            })),
            "claude": object("Claude", "Saved resets of your Claude accounts", json!({
                "saved_resets": saved_resets("Claude"),
                "auto_use_resets": hidden(leaf(seconds(), "Automatically use saved resets",
                    "No longer used. Choose when to use saved resets instead.")),
            })),
            "saved_resets": times,
            "muse": object("Meta Muse", "The Meta team whose usage is shown", json!({
                "team_id": leaf(string(), "Team ID", "Only needed if more than one of your Meta teams fits your Muse plan."),
            })),
            "litellm": object("LiteLLM", "Usage of your own LiteLLM proxy", json!({
                "base_url": leaf(string(), "Proxy URL", "The web address of your LiteLLM proxy. Without it, LiteLLM usage isn't shown."),
            })),
        }),
    );
    root["$schema"] = json!("https://json-schema.org/draft/2020-12/schema");
    root
}

fn schema() -> &'static Schema {
    static SCHEMA: OnceLock<Schema> = OnceLock::new();
    SCHEMA.get_or_init(|| Schema::new(schema_document()).expect("quota settings schema is valid"))
}

/// Why the daemon refuses a person's settings. It then goes on with the ones that
/// it approved before.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum RefusedSetting {
    /// This setting has a value that isn't allowed. Empty for the whole file.
    Value(String),
    /// Something in this section isn't a setting. Empty for the top level. What it's
    /// called isn't said: a word that doesn't belong there can be a secret.
    Unknown(String),
}

/// What the daemon would refuse in the person's own settings `document`. It checks
/// them in the same way, against the schema that this module declares.
pub(super) fn refused_setting(document: Value) -> Option<RefusedSetting> {
    let layer = LayerValue::new(Layer::User, document);
    let context = ValidationContext::new(DEFAULT_MODULE_ID, None);
    let refusal = schema().review_tuple(&[layer], &context).err()?;
    // Validation goes down only through declared settings, so every part of the
    // path but an unknown last one is a name from the schema.
    let unknown = refusal.rule.as_deref() == Some(&RefusalRule::Undeclared);
    let path = if unknown {
        refusal
            .path
            .rsplit_once('/')
            .map_or("", |(section, _)| section)
    } else {
        refusal.path.as_str()
    };
    let place = path.trim_start_matches('/').replace('/', ".");
    Some(if unknown {
        RefusedSetting::Unknown(place)
    } else {
        RefusedSetting::Value(place)
    })
}

struct Invalid {
    path: String,
    reason: &'static str,
}

impl Invalid {
    fn document(reason: &'static str) -> Self {
        Self {
            path: String::new(),
            reason,
        }
    }

    fn reason_without_input(&self) -> String {
        // An undeclared key in a submitted document could itself be sensitive.
        match self.path.as_str() {
            "/codex"
            | "/claude"
            | "/muse"
            | "/litellm"
            | "/codex/auto_use_resets"
            | "/codex/redeem_on_account_wall_min_reset_secs"
            | "/claude/auto_use_resets"
            | "/codex/saved_resets"
            | "/claude/saved_resets"
            | "/saved_resets"
            | "/saved_resets/before_expiry_secs"
            | "/saved_resets/at_limit_before_expiry_secs"
            | "/saved_resets/min_wait_secs"
            | "/muse/team_id"
            | "/litellm/base_url" => format!("{}: {}", self.path, self.reason),
            _ => self.reason.to_owned(),
        }
    }
}

impl From<Refusal> for Invalid {
    fn from(error: Refusal) -> Self {
        Self {
            path: error.path,
            reason: "settings do not match the declared schema",
        }
    }
}

fn parse_effective(
    document: &Value,
    is_default: impl Fn(&str) -> bool,
) -> Result<QuotaConfig, Invalid> {
    // Schema validation runs first: the legacy parser intentionally tolerates
    // several bad field shapes in files read without the gate.
    let mut document = document.clone();
    for (provider, path) in [
        ("codex", "/codex/saved_resets"),
        ("claude", "/claude/saved_resets"),
    ] {
        // A missing source isn't proof that the daemon supplied the value.
        if is_default(path) {
            if let Some(fields) = document.get_mut(provider).and_then(Value::as_object_mut) {
                fields.remove("saved_resets");
            }
        }
    }
    serde_json::from_value(document).map_err(|_| Invalid::document("settings could not be decoded"))
}

fn parse_view(module: &str, view: &ConfigView) -> Result<QuotaConfig, Invalid> {
    if view.project_id.is_some()
        || !matches!(
            view.status,
            ConfigStatus::Active | ConfigStatus::Pending | ConfigStatus::Unstamped
        )
        || view
            .layers
            .iter()
            .any(|layer| layer.layer.known_layer().is_none())
    {
        return Err(Invalid::document("config.get returned an unusable view"));
    }
    schema().validate_layer(
        Layer::User,
        &view.effective,
        &ValidationContext::new(module, None),
    )?;
    parse_effective(&view.effective, |path| {
        view.sources.get(path) == Some(&Layer::Default)
    })
}

fn review(module: &str, request: &ConfigReviewRequest) -> ConfigReviewReply {
    match review_fields(module, request) {
        Ok(fields) => ConfigReviewReply::new(fields, vec![]),
        Err(error) => ConfigReviewReply::new(
            vec![],
            vec![ConfigReviewRefusal::new(
                "value_invalid",
                vec![error.path],
                vec![error.reason.to_owned()],
            )],
        ),
    }
}

fn review_fields(module: &str, request: &ConfigReviewRequest) -> Result<Vec<FieldChange>, Invalid> {
    let mut layers = Vec::new();
    for snapshot in &request.layers {
        if snapshot.module_id != module
            || snapshot.project_id.is_some()
            || snapshot.workspace_id.is_some()
            || snapshot.layer.known_layer() != Some(Layer::User)
        {
            return Err(Invalid::document(
                "settings must be an unscoped user layer for this module",
            ));
        }
        let Some(bytes) = &snapshot.bytes else {
            continue;
        };
        let text =
            std::str::from_utf8(bytes).map_err(|_| Invalid::document("settings are not UTF-8"))?;
        let json = subc_jsonc::jsonc_to_json(text)
            .map_err(|_| Invalid::document("settings are not valid JSONC"))?;
        let document = serde_json::from_str(&json)
            .map_err(|_| Invalid::document("settings are not a valid JSON document"))?;
        layers.push(LayerValue::new(Layer::User, document));
    }
    let tuple = schema().review_tuple(&layers, &ValidationContext::new(module, None))?;
    let proposed = parse_effective(&tuple.effective, |path| {
        tuple.sources.get(path) == Some(&Layer::Default)
    })?;

    let base = request.base.as_ref();
    let old = base.map_or(&Value::Null, |base| &base.effective);
    let current = base
        .map(|base| {
            parse_effective(&base.effective, |path| {
                base.sources.get(path) == Some(&Layer::Default)
            })
        })
        .transpose()?
        .unwrap_or_default();
    let mut paths = BTreeSet::new();
    for document in [old, &tuple.effective] {
        leaf_paths(document, "", &mut paths);
    }
    Ok(paths
        .into_iter()
        .filter_map(|path| {
            let (old_choice, new_choice);
            let (old_value, new_value) = if let Some(provider) = match path.as_str() {
                "/codex/saved_resets" => Some("codex"),
                "/claude/saved_resets" => Some("claude"),
                _ => None,
            } {
                old_choice = json!(current.saved_reset_use(provider).as_str());
                new_choice = json!(proposed.saved_reset_use(provider).as_str());
                (Some(&old_choice), Some(&new_choice))
            } else {
                (old.pointer(&path), tuple.effective.pointer(&path))
            };
            let old_source = base
                .and_then(|base| base.sources.get(&path))
                .copied()
                .unwrap_or(Layer::Default);
            let new_source = tuple.sources.get(&path).copied().unwrap_or(Layer::Default);
            if old_value == new_value && old_source == new_source {
                return None;
            }
            let mut field = FieldChange::new(
                module,
                path,
                RecordedValue::new(old_value.cloned().unwrap_or(Value::Null)),
                RecordedValue::new(new_value.cloned().unwrap_or(Value::Null)),
                ApplyKind::Live,
            );
            field.old_source = old_source;
            field.new_source = new_source;
            Some(field)
        })
        .collect())
}

fn leaf_paths(value: &Value, parent: &str, paths: &mut BTreeSet<String>) {
    if let Some(fields) = value.as_object() {
        for (key, value) in fields {
            let key = key.replace('~', "~0").replace('/', "~1");
            leaf_paths(value, &format!("{parent}/{key}"), paths);
        }
    } else if !parent.is_empty() {
        paths.insert(parent.to_owned());
    }
}

#[derive(Clone, Copy)]
enum Call {
    Declare,
    Get,
    Applied,
}

struct InFlight {
    call: Call,
    corr: u64,
    deadline: Instant,
}

/// A single outstanding settings call. Change hints coalesce while one is in
/// flight so old get replies cannot overwrite settings from newer calls.
pub(super) struct Delivery {
    module: String,
    live: LiveQuotaConfig,
    ver: u8,
    next_corr: u64,
    in_flight: Option<InFlight>,
    refresh_needed: bool,
    last_outcome: Option<ConfigAppliedRequest>,
    /// The outcome whose report failed, until the daemon accepts it or sends a
    /// different attempt. A second failure in a row turns the settings off.
    failed_report: Option<ConfigAppliedRequest>,
    /// Where the person's settings are, as declared.
    user_file: String,
    /// A call that got no answer in time, and when to make it again. The daemon
    /// sends a hint only when somebody changes a setting, so without this one slow
    /// answer would leave the settings off until then. A refusal is an answer.
    retry: Option<(Call, Instant)>,
    retry_after: Duration,
}

fn is_same_attempt(outcome: &ConfigAppliedRequest, view: &ConfigView) -> bool {
    Some(outcome.attempt) == view.attempt
        && outcome.generation == view.generation
        && outcome.project_id == view.project_id
}

impl Delivery {
    pub(super) fn new(module: &str, live: LiveQuotaConfig, ver: u8) -> Self {
        Self {
            module: module.to_owned(),
            live,
            ver,
            // Claims count up from 2; settings count down and cannot reuse a
            // claim's correlation, including when a late reply arrives.
            next_corr: u64::MAX,
            in_flight: None,
            refresh_needed: false,
            last_outcome: None,
            failed_report: None,
            user_file: String::new(),
            retry: None,
            retry_after: FIRST_RETRY,
        }
    }

    pub(super) async fn declare(
        &mut self,
        user_file: &str,
        writer: &mpsc::Sender<Frame>,
    ) -> Result<(), ModuleError> {
        self.user_file = user_file.to_owned();
        self.send_declare(writer).await
    }

    async fn send_declare(&mut self, writer: &mpsc::Sender<Frame>) -> Result<(), ModuleError> {
        let body = ConfigDeclareRequest::new(schema_document(), self.user_file.as_str(), vec![]);
        self.request(Call::Declare, &body, writer).await
    }

    async fn request(
        &mut self,
        call: Call,
        body: &impl Serialize,
        writer: &mpsc::Sender<Frame>,
    ) -> Result<(), ModuleError> {
        let corr = self.next_corr;
        self.next_corr -= 1;
        let frame = self.frame(FrameType::Request, corr, self.ver, body)?;
        let deadline = Instant::now() + CONTROL_DEADLINE;
        tokio::time::timeout_at(deadline, send(writer, frame))
            .await
            .map_err(|_| ModuleError::Message("config request writer timed out".into()))??;
        self.retry = None;
        self.in_flight = Some(InFlight {
            call,
            corr,
            deadline,
        });
        Ok(())
    }

    fn frame(
        &self,
        ty: FrameType,
        corr: u64,
        ver: u8,
        body: &impl Serialize,
    ) -> Result<Frame, ModuleError> {
        Frame::build_with_version(
            ver,
            ty,
            control_flags(),
            0,
            0,
            corr,
            serde_json::to_vec(body).map_err(ModuleError::Json)?,
        )
        .map_err(|error| ModuleError::Message(error.to_string()))
    }

    pub(super) fn deadline(&self) -> Option<Instant> {
        self.in_flight
            .as_ref()
            .map(|pending| pending.deadline)
            .or(self.retry.map(|(_, at)| at))
    }

    pub(super) async fn expire(&mut self, writer: &mpsc::Sender<Frame>) -> Result<(), ModuleError> {
        if let Some(pending) = self.in_flight.take() {
            self.call_failed(pending.call, "request timed out");
            if !matches!(pending.call, Call::Applied) {
                self.retry = Some((pending.call, Instant::now() + self.retry_after));
                self.retry_after = (self.retry_after * 2).min(LONGEST_RETRY);
            }
        } else if let Some((call, _)) = self.retry.take_if(|(_, at)| *at <= Instant::now()) {
            if matches!(call, Call::Declare) {
                return self.send_declare(writer).await;
            }
            self.refresh_needed = true;
        }
        self.start_refresh(writer).await
    }

    fn call_failed(&mut self, call: Call, reason: &str) {
        let op = match call {
            Call::Declare => "config.declare",
            Call::Get => "config.get",
            Call::Applied => "config.applied",
        };
        let reason = format!("{op}: {reason}");
        eprintln!("{} {reason}", quota_core::LOG_TAG);
        if matches!(call, Call::Applied) && self.failed_report.is_none() {
            // One lost report must not cost the settings that have nothing to
            // do with resets. The daemon's present view decides what is next.
            self.failed_report = self.last_outcome.clone();
            self.refresh_needed = true;
            return;
        }
        self.live.apply_managed(Err(reason));
        self.last_outcome = None;
    }

    async fn start_refresh(&mut self, writer: &mpsc::Sender<Frame>) -> Result<(), ModuleError> {
        if self.refresh_needed && self.in_flight.is_none() {
            self.refresh_needed = false;
            self.request(Call::Get, &ConfigGetRequest::new(), writer)
                .await?;
        }
        Ok(())
    }

    pub(super) async fn handle(
        &mut self,
        frame: &Frame,
        writer: &mpsc::Sender<Frame>,
    ) -> Result<bool, ModuleError> {
        if frame.header.channel != 0 || frame.header.epoch != 0 {
            return Ok(false);
        }
        let consumed = match frame.header.ty {
            FrameType::Response | FrameType::Error if frame.header.corr > self.next_corr => {
                if self
                    .in_flight
                    .as_ref()
                    .is_some_and(|pending| pending.corr == frame.header.corr)
                {
                    let call = self
                        .in_flight
                        .take()
                        .expect("matched an outstanding call")
                        .call;
                    self.handle_reply(call, frame, writer).await?;
                }
                true
            }
            FrameType::Push => {
                if let Ok(hint) = serde_json::from_slice::<ConfigChanged>(&frame.body) {
                    // Settings changes are rare, and their latency is otherwise
                    // invisible: the daemon stamps stderr when it reads it, not when
                    // it was written, so the line carries its own time.
                    eprintln!(
                        "{} settings change notice at {}: generation {}, fetch {}",
                        quota_core::LOG_TAG,
                        quota_core::rfc3339_canonical(chrono::Utc::now()),
                        hint.generation,
                        if self.in_flight.is_some() {
                            "queued behind a call in flight"
                        } else {
                            "starting now"
                        },
                    );
                    self.refresh_needed |= hint.project_id.is_none();
                    true
                } else {
                    false
                }
            }
            FrameType::Request
                if serde_json::from_slice::<Value>(&frame.body)
                    .is_ok_and(|body| body["op"] == CONFIG_REVIEW_OP) =>
            {
                let ver = frame.header.ver;
                let corr = frame.header.corr;
                let reply = match serde_json::from_slice::<ConfigReviewRequest>(&frame.body) {
                    Ok(request) => self.frame(
                        FrameType::Response,
                        corr,
                        ver,
                        &review(&self.module, &request),
                    ),
                    Err(_) => self.frame(
                        FrameType::Error,
                        corr,
                        ver,
                        &ErrorBody::new("invalid_request", "invalid config.review snapshots"),
                    ),
                }?;
                send(writer, reply).await?;
                true
            }
            _ => false,
        };
        self.start_refresh(writer).await?;
        Ok(consumed)
    }

    async fn handle_reply(
        &mut self,
        call: Call,
        frame: &Frame,
        writer: &mpsc::Sender<Frame>,
    ) -> Result<(), ModuleError> {
        if frame.header.ty == FrameType::Error {
            let gated = serde_json::from_slice::<ErrorBody>(&frame.body)
                .is_ok_and(|error| error.code == subc_protocol::error_codes::CONFIG_GATED);
            self.call_failed(
                call,
                if gated {
                    "configuration is gated"
                } else {
                    "request refused"
                },
            );
            return Ok(());
        }
        match call {
            Call::Declare if serde_json::from_slice::<ConfigDeclareReply>(&frame.body).is_ok() => {
                self.refresh_needed = true;
            }
            Call::Applied if serde_json::from_slice::<ConfigAppliedReply>(&frame.body).is_ok() => {
                self.failed_report = None;
            }
            Call::Get => match serde_json::from_slice::<ConfigGetReply>(&frame.body) {
                Ok(reply) => {
                    // Without an attempt nobody could confirm a pending view.
                    let view = reply
                        .pending
                        .filter(|view| view.attempt.is_some())
                        .or(reply.active);
                    eprintln!(
                        "{} settings fetched at {}: generation {}",
                        quota_core::LOG_TAG,
                        quota_core::rfc3339_canonical(chrono::Utc::now()),
                        view.as_ref()
                            .map_or_else(|| "none".to_owned(), |view| view.generation.to_string()),
                    );
                    if let Some(view) = view {
                        self.receive_view(view, writer).await?;
                    } else {
                        self.call_failed(call, "reply did not include a settings view");
                    }
                }
                Err(_) => self.call_failed(call, "invalid reply"),
            },
            _ => self.call_failed(call, "invalid reply"),
        }
        Ok(())
    }

    async fn receive_view(
        &mut self,
        view: ConfigView,
        writer: &mpsc::Sender<Frame>,
    ) -> Result<(), ModuleError> {
        self.retry_after = FIRST_RETRY;
        self.failed_report
            .take_if(|failed| !is_same_attempt(failed, &view));
        if let Some(outcome) = self
            .last_outcome
            .clone()
            .filter(|previous| is_same_attempt(previous, &view))
        {
            return self.request(Call::Applied, &outcome, writer).await;
        }

        let result = parse_view(&self.module, &view).map_err(|error| error.reason_without_input());
        let (disposition, reasons) = match &result {
            Ok(_) => (ConfigApplyResult::Ack, vec![]),
            Err(reason) => (ConfigApplyResult::Nack, vec![reason.clone()]),
        };
        self.live.apply_managed(result);
        self.last_outcome = None;
        if let Some(attempt) = view.attempt {
            let mut outcome =
                ConfigAppliedRequest::new(view.generation, attempt, disposition, reasons);
            outcome.project_id = view.project_id;
            self.request(Call::Applied, &outcome, writer).await?;
            self.last_outcome = Some(outcome);
        }
        Ok(())
    }
}
