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
fn a_written_choice_overrides_an_old_number_and_keeps_the_shared_times() {
    for (provider, from_old) in [
        ("codex", SavedResetUse::WhenWorkStops),
        ("claude", SavedResetUse::BeforeExpiry),
    ] {
        assert_eq!(
            live(json!({})).saved_reset_use(provider),
            SavedResetUse::ByHand
        );
        assert_eq!(
            live(json!({provider: {"auto_use_resets": 0}})).saved_reset_use(provider),
            SavedResetUse::ByHand
        );
        assert_eq!(
            live(json!({provider: {"auto_use_resets": 3600}})).saved_reset_use(provider),
            from_old
        );
        for choice in SavedResetUse::ALL {
            let config = live(json!({provider: {
                "saved_resets": choice.as_str(), "auto_use_resets": 3600,
            }}));
            let rule = config.saved_reset_rule(provider);
            assert_eq!(rule.choice, choice);
            assert_eq!(rule.before_expiry, chrono::Duration::hours(2));
            assert_eq!(rule.at_limit_before_expiry, chrono::Duration::hours(48));
            assert_eq!(rule.min_wait, chrono::Duration::hours(3));
            for other in PROVIDERS.into_iter().filter(|other| *other != provider) {
                assert_eq!(config.saved_reset_use(other), SavedResetUse::ByHand);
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
            assert_eq!(config.saved_reset_rule(provider), Rule::OFF);
            assert_eq!(config.saved_reset_use(provider), SavedResetUse::ByHand);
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
            assert_eq!(config.saved_reset_rule(provider), Rule::OFF);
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
        assert_eq!(config.saved_reset_rule(provider), Rule::OFF);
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
            .saved_reset_rule("claude")
    };
    let changed = rule(json!({"before_expiry_secs": 60, "min_wait_secs": u64::MAX}));
    assert_eq!(changed.before_expiry, chrono::Duration::minutes(1));
    assert_eq!(changed.min_wait, chrono::Duration::days(30));
    assert_eq!(changed.at_limit_before_expiry, chrono::Duration::hours(48));
    assert_eq!(rule(json!("soon")), Rule::OFF);
}

#[test]
fn a_choice_from_an_old_number_is_logged_when_it_takes_effect() {
    let temp = crate::tests::ResetTempDir::with_prefix("ck-saved-resets", "log-lines");
    let path = temp.path().join("insula.jsonc");
    let config = LiveQuotaConfig::new(QuotaConfig::default());
    let mut reloader = reloader_of(&path, &config);
    let legacy = json!({"codex": {"auto_use_resets": 3600}, "claude": {"auto_use_resets": 1800}});
    std::fs::write(&path, legacy.to_string()).unwrap();
    let line = reloader.check().unwrap();
    assert!(
        line.contains("codex.saved_resets: when_work_stops (from the old setting)"),
        "{line}"
    );
    assert!(
        line.contains("claude.saved_resets: before_expiry (from the old setting)"),
        "{line}"
    );
    assert_eq!(reloader.check(), None);

    std::fs::write(
        &path,
        json!({"codex": {"auto_use_resets": 3600, "saved_resets": "by_hand"}}).to_string(),
    )
    .unwrap();
    let line = reloader.check().unwrap();
    assert!(line.contains("codex.saved_resets: by_hand"), "{line}");
    assert!(!line.contains("from the old setting"), "{line}");
}
