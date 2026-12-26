//! The usage output model — re-exported from the shared `cortexkit-provider-usage`
//! crate so the quota module and every wire consumer (ALF's router, astrocyte's
//! capacity axis, the `ck quota` renderer) compile against one definition of the
//! `usage.get` payload shape.
//!
//! The wire contract these types implement (camelCase keys, error-skipping,
//! optional `resetsAt`, the banked-reset relaxation fields) is documented on the
//! shared crate. Read-time transform behavior — the relaxation that zeroes
//! `used_percent` and populates `raw_used_percent` — lives in this crate's
//! registry (`lib.rs`), NOT in the types: the shared crate is shape, not policy.
//!
//! Prepaid balances travel as `Pool`s on `ProviderUsage::spend`, beside `usage`
//! rather than inside it. A window is a share of a period; a pool is an amount
//! with no period, and over-spending them fails in opposite directions -- one
//! throttles and recovers by waiting, the other bills and recovers by paying.
//! Keeping pools separate prevents money from entering quota pacing arithmetic;
//! `docs/consumer-contract.md` defines the public pool fields and safe defaults.

pub use cortexkit_provider_usage::{
    saved_reset_kind, AccountInfo, Amount, BreakdownRow, CreditExpiry, ExtraWindow, Pool,
    PoolBasis, PoolFunding, ProviderUsage, RateWindow, Regeneration, RegenerationRate,
    RegenerationStep, SavedResetKind, SavedResets, UnmeteredPool, Usage, UsageBreakdown,
};

/// Every rate window a `Usage` carries, in slot order then extras.
///
/// The slots are destructured rather than named field by field, so a slot added
/// to the shared wire type breaks this build instead of being silently skipped.
/// That failure is quiet and one-directional wherever it matters: a caller
/// summing usage sees *less* than the account has, so a walled account can read
/// as having room.
///
/// Use this anywhere a decision depends on all of an account's windows. Parsers
/// building a `Usage` from one provider's payload do not need it — they know
/// which slots they populate, and a compile error there would be noise.
pub fn windows(usage: &Usage) -> impl Iterator<Item = &RateWindow> {
    let Usage {
        primary,
        secondary,
        tertiary,
        extra_rate_windows,
        // Unmetered pools carry no window: nothing to walk.
        unmetered_pools: _,
    } = usage;

    [primary.as_ref(), secondary.as_ref(), tertiary.as_ref()]
        .into_iter()
        .flatten()
        .chain(
            extra_rate_windows
                .iter()
                .flat_map(|windows| windows.iter())
                .filter_map(|extra| extra.window.as_ref()),
        )
}

/// The absolute counts for a window, when the provider states both as whole
/// numbers.
///
/// SHARED BECAUSE THE RULE MUST NOT DRIFT, not for brevity. Two providers now
/// report counts beside a percentage -- zenmux as `used_flows`/`max_flows`,
/// jetbrains as `current`/`maximum` -- and a second hand-written copy of this
/// judgement is a second chance to get it wrong in only one of them.
///
/// INTEGRAL ONLY. The wire field is `f64`, so the whole-number check is not a
/// cast guard: it is what makes the value trustworthy. The rule came from the
/// qwen-cloud round, where a console percentage divided by a different
/// denominator than the one reported produced counts like `45.05` -- a
/// fractional "count" means the field is not the count it appears to be, and
/// publishing it invents a precision the upstream never claimed. Non-finite and
/// negative are refused on the same footing.
///
/// BOTH OR NEITHER. A used count with no total states a numerator whose
/// denominator the consumer has to guess, which is the shape this module refuses
/// everywhere else.
pub fn window_counts(used: f64, total: f64) -> (Option<f64>, Option<f64>) {
    match (whole_count(used), whole_count(total)) {
        (Some(used), Some(total)) => (Some(used), Some(total)),
        _ => (None, None),
    }
}

/// One count, where the provider states it on its own: whole and not negative,
/// or no count at all.
pub fn whole_count(value: f64) -> Option<f64> {
    (value.is_finite() && value >= 0.0 && value.fract() == 0.0).then_some(value)
}

/// Show use beyond the limit as a full window, in every entry about to be
/// published.
///
/// `usedPercent` is 0 to 100 on the wire, and several providers state overage
/// as more than 100. `rawUsedPercent` keeps the figure it was given.
pub fn cap_overage(entries: &mut [ProviderUsage]) {
    for usage in entries.iter_mut().filter_map(|entry| entry.usage.as_mut()) {
        for window in windows_mut(usage) {
            window.used_percent = window.used_percent.min(100.0);
        }
    }
}

/// Whether a used percentage is a reading. Below zero it is an upstream's
/// marker or a computing error, never a measured use.
pub(crate) fn is_reading(percent: f64) -> bool {
    percent.is_finite() && percent >= 0.0
}

/// Drop any window whose percent is not a number or is below zero, from every
/// entry about to be published.
///
/// `usedPercent` is a plain `f64` on the wire, and a non-finite one serializes
/// as `null`. A consumer decoding into a typed struct then fails on the WHOLE
/// response -- not the offending entry, the entire array -- so one provider
/// computing `0.0 / 0.0` would take every other provider's usage down with it.
///
/// Dropping the window keeps that blast radius at one window. The percent is the
/// load-bearing field, so a window without a usable one has nothing to say; the
/// alternative of substituting a number would state a capacity nobody measured,
/// and zero in particular would read as an idle account.
///
/// Every division that computes a percent guards its denominator today, so for
/// non-finite percents this is a backstop. It is here because those guards are
/// one correct decision per site and this is one decision for all of them, and
/// because the cost of a single missed guard is not a wrong number but a
/// response no typed consumer can read.
///
/// KNOWN CONSEQUENCE, and the reason this is not simply free: a dropped window
/// is indistinguishable on the wire from a window that never existed. Consumers
/// commonly reduce an account to its *most constrained* window, so a silently
/// dropped one biases that reading DOWNWARD -- an account is reported as having
/// more headroom than it has, which is the expensive direction.
///
/// A non-finite percent needs a missed denominator guard, and a negative one a
/// provider that sends it. The alternative -- an additional wire field marking
/// the entry as assembled from an incomplete window set -- is a change to a
/// published shared type with several consumers, for a signal that is almost
/// always absent. Documented for consumers in `docs/consumer-contract.md`
/// instead.
pub fn drop_uncomputable_windows(entries: &mut [ProviderUsage]) {
    for entry in entries {
        let Some(usage) = entry.usage.as_mut() else {
            continue;
        };
        let Usage {
            primary,
            secondary,
            tertiary,
            extra_rate_windows,
            // Unmetered pools carry no window: nothing to walk.
            unmetered_pools: _,
        } = usage;

        for slot in [primary, secondary, tertiary] {
            if slot.as_ref().is_some_and(|w| !is_reading(w.used_percent)) {
                *slot = None;
            }
        }
        if let Some(extras) = extra_rate_windows.as_mut() {
            for extra in extras.iter_mut() {
                if extra
                    .window
                    .as_ref()
                    .is_some_and(|w| !is_reading(w.used_percent))
                {
                    extra.window = None;
                }
            }
        }

        // `raw_used_percent` is optional on the wire, so a non-finite one
        // serializes as null in a field that already admits absence -- it costs
        // the annotation, not the response.
        for window in windows_mut(usage) {
            if window.raw_used_percent.is_some_and(|raw| !raw.is_finite()) {
                window.raw_used_percent = None;
            }
        }
    }
}

/// Cap on any single upstream-derived string published on an entry.
///
/// An order of magnitude above the longest value any provider produces today
/// (37 bytes, an account UUID), so it cannot truncate real data. It is a bound
/// on what an upstream can put on this wire, not a formatting rule.
const MAX_WIRE_STRING_BYTES: usize = 512;

/// Bound the upstream-derived strings on every entry about to be published.
///
/// Several fields are copied from upstream payloads with no length of their own:
/// a model or bucket identifier becomes an extra window's `id` and `title`, and
/// the account labels come from a token or a credential store. Nothing between
/// those sources and the wire caps them.
///
/// The cost of leaving them unbounded is not a large response. The frame layer
/// refuses a body over its maximum, so a sufficiently long string means the
/// whole reply cannot be sent -- every provider's usage lost to one upstream's
/// oversized label. Bounding each string keeps a bad value costing its own
/// field.
///
/// Truncation is announced rather than silent, for the same reason the error
/// text is: a value cut without saying so reads as a complete one, and an
/// identifier that quietly loses its tail can collide with a sibling.
///
/// Announcing the cut is only sufficient because every field bounded here is
/// PROSE OR AN IDENTIFIER. A truncated number would still be a valid number --
/// `36` cut to `3` is a plausible reading, not a visibly damaged one -- so a
/// marker elsewhere in the string would not protect it. The numeric fields on
/// this wire are typed rather than stringly, so they cannot reach this function
/// at all; that is what closes the hazard, not this bound. A future field
/// carrying a number as text would reopen it, and would need dropping whole
/// rather than truncating.
pub fn bound_wire_strings(entries: &mut [ProviderUsage]) {
    fn bound(value: &mut Option<String>) {
        if let Some(text) = value {
            bound_text(text);
        }
    }

    fn bound_text(text: &mut String) {
        if text.len() > MAX_WIRE_STRING_BYTES {
            *text = crate::text::truncate_for_wire(text, MAX_WIRE_STRING_BYTES);
        }
    }

    for entry in entries {
        bound(&mut entry.account);
        bound(&mut entry.label);
        if let Some(info) = entry.account_info.as_mut() {
            bound(&mut info.email);
            bound(&mut info.org_name);
            bound(&mut info.plan_type);
        }
        if let Some(usage) = entry.usage.as_mut() {
            if let Some(extras) = usage.extra_rate_windows.as_mut() {
                for extra in extras.iter_mut() {
                    bound(&mut extra.id);
                    bound(&mut extra.title);
                }
            }
            for pool in usage.unmetered_pools.iter_mut().flatten() {
                bound_text(&mut pool.id);
                bound(&mut pool.title);
                bound_text(&mut pool.charge);
            }
            // Reset timestamps are not all locally formatted. Most providers
            // build one from an epoch, but around a dozen carry the upstream's
            // own string through -- a provider that reports a reset as text
            // rather than a number has nothing between its response and this
            // field.
            for window in windows_mut(usage) {
                bound(&mut window.resets_at);
            }
        }
        // Pools carry three upstream strings. `unit` is the sharpest: deepseek
        // reads it straight from the payload's `currency` field, so an upstream
        // that returns a long value puts it on the wire unchanged.
        if let Some(pools) = entry.spend.as_mut() {
            for pool in pools.iter_mut() {
                bound_text(&mut pool.id);
                bound_text(&mut pool.label);
                for amount in [pool.remaining.as_mut(), pool.total.as_mut()]
                    .into_iter()
                    .flatten()
                {
                    bound_text(&mut amount.unit);
                }
            }
        }
        // `provider` and `api_provider` are this module's own names and
        // `fetched_at` is formatted here, so neither can carry an upstream's
        // length. `savedResets` timestamps are formatted from parsed values
        // too. `error` is bounded already, at the single point where a failure
        // becomes wire text.
    }
}

#[cfg(test)]
mod pool_bound_tests {
    use super::*;

    /// Every string a pool carries is bounded, including the unit.
    ///
    /// `unit` is the one that matters most and looks least like a risk: it
    /// reads as a currency code, but at least one provider takes it straight
    /// from the payload's `currency` field, so its length is the upstream's
    /// choice rather than ours.
    ///
    /// The cost of missing one is not local. The frame codec refuses a body
    /// over its maximum, so a single oversized string loses EVERY provider's
    /// usage in that reply, not just the field carrying it.
    #[test]
    fn a_pools_strings_are_all_bounded() {
        let long = "x".repeat(MAX_WIRE_STRING_BYTES * 2);
        let mut entry =
            ProviderUsage::healthy("deepseek", Some("acct".into()), "api", Usage::default());
        entry.spend = Some(vec![Pool {
            id: long.clone(),
            label: long.clone(),
            funding: PoolFunding::Unknown,
            remaining: Some(Amount {
                minor: 1,
                exponent: 2,
                unit: long.clone(),
            }),
            total: Some(Amount {
                minor: 2,
                exponent: 2,
                unit: long.clone(),
            }),
            basis: PoolBasis::Reported,
            spendable: None,
            resets_at: None,
            expires_at: None,
            unlimited: None,
        }]);

        let mut entries = [entry];
        bound_wire_strings(&mut entries);

        let pool = &entries[0].spend.as_ref().unwrap()[0];
        // Cut AND announced, matching every other bounded field here: a value
        // trimmed silently reads as a complete one, and an id that quietly
        // loses its tail can collide with a sibling pool.
        for (name, value) in [
            ("id", &pool.id),
            ("label", &pool.label),
            ("remaining unit", &pool.remaining.as_ref().unwrap().unit),
            // A separate field from `remaining`: bounding only the first would
            // leave this one through, and the entry would still be oversized.
            ("total unit", &pool.total.as_ref().unwrap().unit),
        ] {
            assert!(value.len() < long.len(), "{name} was not bounded at all");
            assert!(value.contains("more bytes]"), "{name} was cut silently");
        }
    }
}

/// [`windows`], mutably: the same enumeration for read-time transforms.
pub fn windows_mut(usage: &mut Usage) -> impl Iterator<Item = &mut RateWindow> {
    let Usage {
        primary,
        secondary,
        tertiary,
        extra_rate_windows,
        // Unmetered pools carry no window: nothing to walk.
        unmetered_pools: _,
    } = usage;

    [primary.as_mut(), secondary.as_mut(), tertiary.as_mut()]
        .into_iter()
        .flatten()
        .chain(
            extra_rate_windows
                .iter_mut()
                .flat_map(|windows| windows.iter_mut())
                .filter_map(|extra| extra.window.as_mut()),
        )
}

#[cfg(test)]
mod tests {

    /// Counts are published only as a whole-number pair.
    ///
    /// A fractional count is refused rather than rounded: a fraction means the
    /// field is not the count it looks like, and rounding would invent a
    /// precision the upstream never claimed. A count with no usable total, or a
    /// total with no usable count, is refused too, since the consumer would
    /// have to guess the missing half. Non-finite and negative values are
    /// refused on the same footing.
    #[test]
    fn window_counts_publish_only_a_whole_number_pair() {
        for (used, total, expected) in [
            (25.0, 100.0, (Some(25.0), Some(100.0))),
            (45.05, 100.0, (None, None)),
            (25.0, 99.5, (None, None)),
            (25.0, f64::NAN, (None, None)),
            (f64::INFINITY, 100.0, (None, None)),
            (-1.0, 100.0, (None, None)),
        ] {
            assert_eq!(window_counts(used, total), expected, "{used} of {total}");
        }
    }

    /// Overage is published as a full window. Where a saved reset already makes
    /// the published figure 0, `rawUsedPercent` keeps what the provider reported.
    #[test]
    fn overage_is_capped_and_the_raw_figure_is_kept() {
        let mut relaxed = window(0.0);
        relaxed.raw_used_percent = Some(110.0);
        let mut entries = vec![ProviderUsage::healthy(
            "codex",
            None,
            "oauth",
            Usage {
                primary: Some(window(110.0)),
                secondary: Some(relaxed),
                tertiary: Some(window(99.5)),
                ..Usage::default()
            },
        )];

        cap_overage(&mut entries);

        let read: Vec<_> = windows(entries[0].usage.as_ref().unwrap())
            .map(|window| (window.used_percent, window.raw_used_percent))
            .collect();
        assert_eq!(read, [(100.0, None), (0.0, Some(110.0)), (99.5, None)]);
    }

    /// `accountInfo`'s emitted key set is CLOSED, in both directions.
    ///
    /// This type lives in the shared `cortexkit-provider-usage` crate, so a field
    /// added there reaches this wire on a version bump with nothing in this
    /// repository reddening. That is fine for most fields and NOT fine for this
    /// one, because `accountInfo` is where personally-identifying values live.
    ///
    /// The consumer that makes it load-bearing: `ck quota --redact` strips email,
    /// orgName and the account id so a quota screenshot can be published. Its
    /// filter is a DENY-LIST -- it names the fields to remove -- so a NEW
    /// identifying field defaults to VISIBLE, its tests stay green, and the only
    /// symptom is a name in an image nobody can unpublish. A deny-list downstream
    /// cannot defend against a field it has never heard of, so the producer's key
    /// set has to be closed at the source. The credential store pinned its identity
    /// block for the same reason on the same day.
    ///
    /// Both directions matter. A MISSING key breaks a renderer; an EXTRA one is the
    /// privacy case above, and it is the direction a test written for schema
    /// stability would usually forget.
    ///
    /// WHAT THIS DOES NOT COVER, because the next reader will otherwise overestimate
    /// it: every `AccountInfo` built here is a struct literal, so a field added in
    /// commons breaks the BUILD at each construction site, loudly, before any test
    /// runs. This pin is not the first line of defence. It catches the narrower
    /// case where nothing fails to compile -- a field arriving through
    /// `..Default::default()`, a builder, or `#[serde(flatten)]` -- and simply
    /// appears on the wire. Two mechanisms, different populations.
    ///
    /// When this reddens: decide whether the new field identifies a person. If it
    /// does, tell SUBC before it ships, then widen this list. If it does not, widen
    /// the list. Never delete the assertion.
    #[test]
    fn the_account_info_key_set_is_closed() {
        let info = AccountInfo {
            email: Some("a@example.test".into()),
            org_name: Some("Example Org".into()),
            plan_type: Some("pro".into()),
            subscription_renews_at: Some("2026-11-01".into()),
            subscription_ends_at: Some("2026-12-01T00:00:00Z".into()),
        };
        let value = serde_json::to_value(&info).expect("serialises");
        let mut keys: Vec<&str> = value
            .as_object()
            .expect("an object")
            .keys()
            .map(String::as_str)
            .collect();
        keys.sort_unstable();
        assert_eq!(
            keys,
            [
                "email",
                "orgName",
                "planType",
                "subscriptionEndsAt",
                "subscriptionRenewsAt"
            ],
            // NAMES THE CONSEQUENCE, not just the diff. A message saying "the key
            // set changed" makes the reader go and find out why that matters, and
            // the cheapest resolution is to widen the list and move on. SUBC's
            // equivalent pin does this and theirs was the better message.
            "accountInfo gained or lost a key. If the new field identifies a person \
             it reaches `ck quota --redact`, whose filter removes fields BY NAME and \
             will pass an unknown one straight through into a published screenshot. \
             Classify it and notify SUBC before widening this list."
        );
    }
    use super::*;

    fn window(used_percent: f64) -> RateWindow {
        RateWindow {
            window_kind: None,
            used_percent,
            raw_used_percent: None,
            resets_at: None,
            window_minutes: None,
            used_count: None,
            total_count: None,
            regeneration: None,
            breakdown: None,
            model_scope: None,
        }
    }

    /// A percent that is not a number costs its own window and nothing else.
    ///
    /// `usedPercent` is a plain `f64` on the wire, so a non-finite value
    /// serializes as `null`, and a consumer decoding into a typed struct fails
    /// on the entire array -- every sibling window and every other provider's
    /// entry lost with it.
    #[test]
    fn a_window_whose_percent_is_not_a_number_is_dropped_alone() {
        for bad in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY, -1.0] {
            let mut entries = vec![
                ProviderUsage::healthy(
                    "broken",
                    None,
                    "oauth",
                    Usage {
                        primary: Some(window(bad)),
                        secondary: Some(window(40.0)),
                        extra_rate_windows: Some(vec![
                            ExtraWindow {
                                id: Some("bad-extra".into()),
                                title: None,
                                window: Some(window(bad)),
                            },
                            ExtraWindow {
                                id: Some("good-extra".into()),
                                title: None,
                                window: Some(window(55.0)),
                            },
                        ]),
                        ..Usage::default()
                    },
                ),
                ProviderUsage::healthy(
                    "healthy",
                    None,
                    "oauth",
                    Usage {
                        primary: Some(window(10.0)),
                        ..Usage::default()
                    },
                ),
            ];

            drop_uncomputable_windows(&mut entries);

            let broken = entries[0].usage.as_ref().unwrap();
            assert!(broken.primary.is_none(), "{bad} was published");
            assert!(broken.extra_rate_windows.as_ref().unwrap()[0]
                .window
                .is_none());

            // Not vacuous: only the unusable windows go, so this cannot pass by
            // discarding the entry.
            assert_eq!(broken.secondary.as_ref().unwrap().used_percent, 40.0);
            assert_eq!(
                broken.extra_rate_windows.as_ref().unwrap()[1]
                    .window
                    .as_ref()
                    .unwrap()
                    .used_percent,
                55.0
            );
            assert_eq!(
                entries[1]
                    .usage
                    .as_ref()
                    .unwrap()
                    .primary
                    .as_ref()
                    .unwrap()
                    .used_percent,
                10.0,
                "a sibling entry lost its usage"
            );

            // The published bytes are what matter: no null reaches the wire.
            let json = serde_json::to_string(&entries).unwrap();
            assert!(!json.contains("null"), "a null reached the wire: {json}");
        }
    }

    /// An unusable relaxed annotation costs the annotation, not the window.
    ///
    /// `rawUsedPercent` is optional on the wire, so its absence is a state
    /// consumers already handle -- unlike `usedPercent`, dropping it is cheap.
    #[test]
    fn an_unusable_raw_percent_costs_the_annotation_not_the_window() {
        let mut bad_raw = window(30.0);
        bad_raw.raw_used_percent = Some(f64::NAN);
        let mut entries = vec![ProviderUsage::healthy(
            "codex",
            None,
            "oauth",
            Usage {
                primary: Some(bad_raw),
                ..Usage::default()
            },
        )];

        drop_uncomputable_windows(&mut entries);

        let primary = entries[0]
            .usage
            .as_ref()
            .unwrap()
            .primary
            .as_ref()
            .expect("the window survives");
        assert_eq!(primary.raw_used_percent, None);
        assert_eq!(primary.used_percent, 30.0);
    }

    /// An upstream string long enough to break the reply is cut to its own
    /// field.
    ///
    /// A model or bucket identifier becomes an extra window's `id` and `title`
    /// with no length of its own, and the account labels come from a token or a
    /// credential store. The frame layer refuses a body over its maximum, so
    /// without a bound one upstream's oversized label costs every provider's
    /// usage: the reply cannot be sent at all.
    #[test]
    fn an_oversized_upstream_string_is_cut_to_its_own_field() {
        let huge = "A".repeat(4096);
        let mut entries = vec![ProviderUsage::healthy(
            "antigravity",
            Some(huge.clone()),
            "oauth",
            Usage {
                primary: Some(window(10.0)),
                extra_rate_windows: Some(vec![ExtraWindow {
                    id: Some(huge.clone()),
                    title: Some(huge.clone()),
                    window: Some(window(20.0)),
                }]),
                ..Usage::default()
            },
        )];
        entries[0].account_info = Some(AccountInfo {
            email: Some(huge.clone()),
            org_name: Some(huge.clone()),
            plan_type: Some(huge),
            subscription_renews_at: None,
            subscription_ends_at: None,
        });

        bound_wire_strings(&mut entries);

        let entry = &entries[0];
        let info = entry.account_info.as_ref().unwrap();
        let usage = entry.usage.as_ref().unwrap();
        let extra = &usage.extra_rate_windows.as_ref().unwrap()[0];
        for (name, value) in [
            ("account", entry.account.as_deref()),
            ("email", info.email.as_deref()),
            ("orgName", info.org_name.as_deref()),
            ("planType", info.plan_type.as_deref()),
            ("extra.id", extra.id.as_deref()),
            ("extra.title", extra.title.as_deref()),
        ] {
            let value = value.expect("the field survives");
            assert!(
                value.len() <= 600,
                "{name} was published at {} bytes",
                value.len()
            );
            // Announced rather than silent: a value cut without saying so reads
            // as a complete one, and an identifier that quietly loses its tail
            // can collide with a sibling.
            assert!(value.contains("more bytes]"), "{name} was cut silently");
        }

        // Not vacuous: the measurements are untouched, so this cannot pass by
        // discarding the entry.
        assert_eq!(usage.primary.as_ref().unwrap().used_percent, 10.0);
        assert_eq!(extra.window.as_ref().unwrap().used_percent, 20.0);
    }

    /// Ordinary values pass through byte-identical, so the bound cannot pass by
    /// rewriting everything it touches.
    /// A reset timestamp is bounded like any other upstream string.
    ///
    /// Most providers build this field from an epoch number, so it cannot carry
    /// an upstream's length -- but around a dozen pass the upstream's own text
    /// through, and for those there is nothing between the response and the
    /// wire. The longest real one observed is 32 bytes.
    #[test]
    fn an_oversized_reset_timestamp_is_cut_like_any_other_string() {
        let huge = "9".repeat(4096);
        let mut slot = window(10.0);
        slot.resets_at = Some(huge.clone());
        let mut extra_window = window(20.0);
        extra_window.resets_at = Some(huge.clone());

        let mut entries = vec![ProviderUsage::healthy(
            "anthropic",
            None,
            "oauth",
            Usage {
                primary: Some(slot),
                extra_rate_windows: Some(vec![ExtraWindow {
                    id: Some("weekly".into()),
                    title: None,
                    window: Some(extra_window),
                }]),
                ..Usage::default()
            },
        )];

        bound_wire_strings(&mut entries);

        let usage = entries[0].usage.as_ref().unwrap();
        for (label, window) in [
            ("primary", usage.primary.as_ref().unwrap()),
            (
                "extra",
                usage.extra_rate_windows.as_ref().unwrap()[0]
                    .window
                    .as_ref()
                    .unwrap(),
            ),
        ] {
            let reset = window.resets_at.as_deref().expect("the field survives");
            assert!(
                reset.len() <= MAX_WIRE_STRING_BYTES + 32,
                "{label} reset published {} bytes",
                reset.len()
            );
            // Not vacuous: the cut is announced, so a truncated timestamp
            // cannot be mistaken for a complete one.
            assert!(reset.contains("more bytes]"), "{label}: {reset}");
            // And the rest of the window is untouched.
            assert_eq!(
                window.used_percent,
                if label == "primary" { 10.0 } else { 20.0 }
            );
        }
    }

    #[test]
    fn an_ordinary_string_is_published_unchanged() {
        let mut entries = vec![ProviderUsage::healthy(
            "codex",
            Some("291f5165-0a65-4635-b437-5174415ed928".into()),
            "vault",
            Usage {
                primary: Some(window(10.0)),
                extra_rate_windows: Some(vec![ExtraWindow {
                    id: Some("gemini-2.5-flash-lite".into()),
                    title: Some("gemini-2.5-flash-lite".into()),
                    window: Some(window(20.0)),
                }]),
                ..Usage::default()
            },
        )];
        let before = serde_json::to_string(&entries).unwrap();

        bound_wire_strings(&mut entries);

        assert_eq!(serde_json::to_string(&entries).unwrap(), before);
    }

    /// A filled slot after an empty one must still be reached.
    ///
    /// The slots are independent positions rather than a contiguous list, and
    /// upstreams report each of their windows separately: one provider fills
    /// `tertiary` from a field that can arrive while the field behind
    /// `secondary` is absent, so a hole is a shape this module really emits.
    ///
    /// This matters because these helpers feed decisions rather than displays.
    /// One decides whether an account has hit its wall, which spends a banked
    /// reset credit; the other rewrites what consumers pace on. Both read the
    /// account's worst window, so a window skipped here reads as *less* usage
    /// than the account has -- a walled account looking like it has room.
    #[test]
    fn a_gap_between_slots_does_not_stop_the_walk() {
        let usage = Usage {
            unmetered_pools: None,
            primary: Some(window(10.0)),
            secondary: None,
            tertiary: Some(window(99.0)),
            extra_rate_windows: None,
        };

        let percents: Vec<f64> = windows(&usage).map(|w| w.used_percent).collect();

        // Not vacuous: the 99 is the whole point. An implementation that stopped
        // at the empty slot would collect only [10.0] and report an account at
        // 10% when it is at 99%.
        assert_eq!(percents, vec![10.0, 99.0]);
    }

    #[test]
    fn extra_windows_are_walked_after_the_slots() {
        let usage = Usage {
            unmetered_pools: None,
            primary: Some(window(1.0)),
            secondary: None,
            tertiary: None,
            extra_rate_windows: Some(vec![
                ExtraWindow {
                    title: Some("named".into()),
                    id: Some("named".into()),
                    window: Some(window(50.0)),
                },
                // An entry naming a limit whose figure could not be read. It
                // must not end the walk: the entries after it are real.
                ExtraWindow {
                    title: Some("unreadable".into()),
                    id: Some("unreadable".into()),
                    window: None,
                },
                ExtraWindow {
                    title: Some("last".into()),
                    id: Some("last".into()),
                    window: Some(window(88.0)),
                },
            ]),
        };

        let percents: Vec<f64> = windows(&usage).map(|w| w.used_percent).collect();
        assert_eq!(percents, vec![1.0, 50.0, 88.0]);
    }

    /// The mutable walk must reach exactly the same windows as the shared one.
    ///
    /// They are separate implementations of one rule, so nothing but a test
    /// keeps them in step: a window the read-time transform misses would be
    /// published with the provider's raw percent as its effective one.
    #[test]
    fn the_mutable_walk_reaches_the_same_windows() {
        let mut usage = Usage {
            unmetered_pools: None,
            primary: Some(window(10.0)),
            secondary: None,
            tertiary: Some(window(99.0)),
            extra_rate_windows: Some(vec![
                ExtraWindow {
                    title: None,
                    id: None,
                    window: Some(window(7.0)),
                },
                ExtraWindow {
                    title: None,
                    id: None,
                    window: None,
                },
            ]),
        };

        let read: Vec<f64> = windows(&usage).map(|w| w.used_percent).collect();
        let written: Vec<f64> = windows_mut(&mut usage).map(|w| w.used_percent).collect();
        assert_eq!(read, written);
        assert_eq!(read, vec![10.0, 99.0, 7.0]);
    }

    #[test]
    fn an_empty_usage_walks_nothing() {
        let usage = Usage::default();
        assert_eq!(windows(&usage).count(), 0);
    }
}
