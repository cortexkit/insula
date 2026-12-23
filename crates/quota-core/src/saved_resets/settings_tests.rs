//! The choice per provider, the three times, and what happens to values that
//! can't be used.

use serde_json::json;

use super::*;
use crate::config::{ConfigReloader, LiveQuotaConfig, QuotaConfig};
use crate::saved_resets::PROVIDERS;

fn parse(document: serde_json::Value) -> QuotaConfig {
    serde_json::from_value(document).unwrap()
}

fn live(document: serde_json::Value) -> LiveQuotaConfig {
    LiveQuotaConfig::new(parse(document))
}

#[test]
fn absent_leaves_the_older_settings_in_charge() {
    for provider in PROVIDERS {
        let off = live(json!({}));
        assert_eq!(
            off.saved_reset_policy(provider),
            SavedResetPolicy::OlderSettings
        );
        assert_eq!(off.saved_reset_use(provider), SavedResetUse::ByHand);
        let on = live(json!({provider: {"auto_use_resets": 3600}}));
        assert_eq!(
            on.saved_reset_policy(provider),
            SavedResetPolicy::OlderSettings
        );
        assert_eq!(on.saved_reset_use(provider), SavedResetUse::BeforeExpiry);
        assert!(on.codex().is_enabled() || on.claude().is_enabled());
        assert!(on.ignored_reset_settings(provider).is_empty());
    }
}

#[test]
fn once_set_the_choice_counts_and_the_older_settings_do_not() {
    for provider in PROVIDERS {
        for choice in SavedResetUse::ALL {
            let config = live(json!({provider: {
                "saved_resets": choice.as_str(), "auto_use_resets": 3600,
            }}));
            assert_eq!(config.saved_reset_use(provider), choice);
            assert!(!config.codex().is_enabled() && !config.claude().is_enabled());
            assert_eq!(config.claude().older_limit_secs(), 0);
            assert_eq!(
                config.ignored_reset_settings(provider),
                [format!("{provider}.auto_use_resets")]
            );
            let rule = config.saved_reset_policy(provider).rule();
            assert_eq!(rule.choice, choice);
            assert_eq!(rule.before_expiry, chrono::Duration::hours(2));
            assert_eq!(rule.at_limit_before_expiry, chrono::Duration::hours(48));
            assert_eq!(rule.min_wait, chrono::Duration::hours(3));
            // The other provider keeps its own settings.
            for other in PROVIDERS.into_iter().filter(|other| *other != provider) {
                assert_eq!(
                    config.saved_reset_policy(other),
                    SavedResetPolicy::OlderSettings
                );
            }
        }
    }
}

#[test]
fn a_value_that_is_not_known_uses_nothing_and_is_reported() {
    let temp = crate::tests::ResetTempDir::with_prefix("ck-saved-resets", "settings");
    let path = temp.path().join("insula.jsonc");
    let parse_text = |text: &str| serde_json::from_str(text).map_err(|error| error.to_string());
    let config = LiveQuotaConfig::new(QuotaConfig::default());
    let mut reloader = ConfigReloader::new(path.clone(), Box::new(parse_text), config.clone());
    let mut apply = |document: serde_json::Value| {
        std::fs::write(&path, document.to_string()).unwrap();
        reloader.check().unwrap_or_default()
    };
    for provider in PROVIDERS {
        for unknown in [json!("sometimes"), json!(1), json!(null), json!(true)] {
            let older = json!({"saved_resets": unknown, "auto_use_resets": 3600});
            let line = apply(json!({ provider: older }));
            assert!(line.contains(&format!("{provider}.saved_resets")), "{line}");
            assert_eq!(config.saved_reset_policy(provider).rule(), Rule::OFF);
            assert_eq!(config.saved_reset_use(provider), SavedResetUse::ByHand);
            assert!(!config.codex().is_enabled() && !config.claude().is_enabled());
            assert!(config.status().last_error.is_some());
        }
        for (name, bad) in [
            ("before_expiry_secs", json!(-1)),
            ("at_limit_before_expiry_secs", json!("a day")),
            ("min_wait_secs", json!(1.5)),
        ] {
            let line = apply(json!({
                provider: {"saved_resets": "when_work_stops"}, "saved_resets": {name: bad},
            }));
            assert!(line.contains(&format!("saved_resets.{name}")), "{line}");
            assert_eq!(config.saved_reset_policy(provider).rule(), Rule::OFF);
        }
        apply(json!({provider: {"saved_resets": "when_work_stops"}}));
        assert_eq!(config.status().last_error, None);
        assert_eq!(
            config.saved_reset_use(provider),
            SavedResetUse::WhenWorkStops
        );
        // A file that can't be read switches it off.
        std::fs::write(&path, "{").unwrap();
        let line = reloader_check(&mut reloader_of(&path, &config));
        assert!(line.contains("parse failed"), "{line}");
        assert_eq!(config.saved_reset_use(provider), SavedResetUse::ByHand);
        assert_eq!(config.saved_reset_policy(provider).rule(), Rule::OFF);
        apply(json!({}));
    }
}

fn reloader_of(path: &std::path::Path, config: &LiveQuotaConfig) -> ConfigReloader {
    let parse_text = |text: &str| serde_json::from_str(text).map_err(|error| error.to_string());
    ConfigReloader::new(path.to_path_buf(), Box::new(parse_text), config.clone())
}

fn reloader_check(reloader: &mut ConfigReloader) -> String {
    reloader.check().unwrap_or_default()
}

#[test]
fn the_times_can_be_changed_and_stay_within_thirty_days() {
    let rule = |times: serde_json::Value| {
        live(json!({"claude": {"saved_resets": "before_expiry"}, "saved_resets": times}))
            .saved_reset_policy("claude")
            .rule()
    };
    let changed = rule(json!({"before_expiry_secs": 60, "min_wait_secs": u64::MAX}));
    assert_eq!(changed.before_expiry, chrono::Duration::minutes(1));
    assert_eq!(changed.min_wait, chrono::Duration::days(30));
    assert_eq!(changed.at_limit_before_expiry, chrono::Duration::hours(48));
    assert_eq!(rule(json!("soon")), Rule::OFF);
}

#[test]
fn a_changed_choice_is_in_the_log_line_and_an_absent_one_is_not() {
    let temp = crate::tests::ResetTempDir::with_prefix("ck-saved-resets", "log-lines");
    let path = temp.path().join("insula.jsonc");
    let config = LiveQuotaConfig::new(QuotaConfig::default());
    let mut reloader = reloader_of(&path, &config);
    let mut line_after = |document: serde_json::Value| {
        std::fs::write(&path, document.to_string()).unwrap();
        reloader.check().unwrap_or_default()
    };
    assert!(!line_after(json!({})).contains("saved_resets"));
    assert_eq!(
        line_after(json!({"claude": {"saved_resets": "when_work_stops"}})),
        "[insula] config reloaded: codex.auto_use_resets 0 -> 0 (disarmed); \
         claude.saved_resets absent -> when_work_stops"
    );
    assert_eq!(
        line_after(json!({"claude": {"saved_resets": "when_work_stops"},
            "saved_resets": {"min_wait_secs": 60}})),
        "[insula] config reloaded: codex.auto_use_resets 0 -> 0 (disarmed); \
         claude.saved_resets when_work_stops; saved_resets times changed"
    );
}
