//! Parsing money and credit amounts off a provider's wire.
//!
//! Every provider examined sends amounts as decimal strings or as integer minor
//! units, and none sends a float -- which is the right instinct, because a
//! balance is compared against zero on every routing decision that reads it and
//! binary floating point cannot hold ordinary decimal amounts exactly.
//!
//! Shared rather than written per provider: two providers parsing money with
//! independently drifting rules is how one of them ends up lenient, and the
//! lenient direction here silently misstates somebody's balance.

use crate::model::Amount;

/// Restate both amounts at the larger exponent so callers can compare them
/// without rounding. An overflow leaves the pair unknown.
pub(crate) fn common_exponent(a: Amount, b: Amount) -> Option<(Amount, Amount)> {
    let exponent = a.exponent.max(b.exponent);
    let rescale = |amount: Amount| -> Option<Amount> {
        let factor = 10i64.checked_pow(u32::from(exponent - amount.exponent))?;
        Some(Amount {
            minor: amount.minor.checked_mul(factor)?,
            exponent,
            unit: amount.unit,
        })
    };
    Some((rescale(a)?, rescale(b)?))
}

/// Parse a decimal string into integer minor units.
///
/// The provider's own precision is preserved rather than normalised: `"110.00"`
/// becomes 11000 at exponent 2, `"0.5"` becomes 5 at exponent 1, and `"10"`
/// becomes 10 at exponent 0. Rounding to a fixed two places would invent
/// precision for a provider that reports less and silently truncate one that
/// reports more.
///
/// Anything not exactly a decimal number is refused rather than salvaged, and
/// that matters more than it looks. A grouped figure like `"1,000.00"` parses to
/// `1` under a lenient reader — a thousandfold understatement that reads as a
/// perfectly ordinary balance, with no error anywhere. Refusing leaves the pool
/// unpublished, which a consumer treats as unknown; guessing produces a number
/// it would spend against.
pub fn parse_amount(raw: &str, unit: &str) -> Option<Amount> {
    let text = raw.trim();
    if text.is_empty() {
        return None;
    }

    let (sign, digits) = match text.strip_prefix('-') {
        Some(rest) => (-1i64, rest),
        None => (1i64, text.strip_prefix('+').unwrap_or(text)),
    };

    let (whole, fraction) = match digits.split_once('.') {
        Some((whole, fraction)) => (whole, fraction),
        None => (digits, ""),
    };

    // Both halves must be digits only. This is what rejects grouped thousands,
    // currency symbols, exponent notation, and a second decimal point.
    if whole.is_empty() && fraction.is_empty() {
        return None;
    }
    if !whole.chars().all(|c| c.is_ascii_digit()) {
        return None;
    }
    if !fraction.chars().all(|c| c.is_ascii_digit()) {
        return None;
    }

    // A cap on stated precision, not a limit of the arithmetic. Nine decimal
    // places is far past what any money or credit figure carries, so a longer
    // fraction means the field is not the decimal number it appears to be, and
    // publishing it would give a consumer a figure whose scale nobody intended.
    // The digits themselves are concatenated and parsed, so an over-long value
    // would fail the `i64` parse below anyway -- this refuses it by its shape
    // rather than by whether it happens to fit.
    let exponent = u8::try_from(fraction.len()).ok()?;
    if exponent > 9 {
        return None;
    }

    let combined = format!("{whole}{fraction}");
    let magnitude: i64 = combined.parse().ok()?;

    Some(Amount {
        minor: sign * magnitude,
        exponent,
        unit: unit.to_string(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_common_exponent_preserves_minor_units_without_overflow() {
        let whole = parse_amount("90", "credit").unwrap();
        let decimal = parse_amount("12.34", "credit").unwrap();
        let (whole, same_decimal) = common_exponent(whole, decimal.clone()).unwrap();
        assert_eq!(
            (whole.minor, whole.exponent, whole.unit.as_str()),
            (9000, 2, "credit")
        );
        assert_eq!(same_decimal, decimal);

        let large = parse_amount("9223372036854775807", "credit").unwrap();
        assert!(common_exponent(large, decimal).is_none());
    }

    /// Amounts keep the precision the provider stated, in integer minor units.
    #[test]
    fn amounts_parse_to_minor_units_at_the_stated_precision() {
        assert_eq!(
            parse_amount("110.00", "USD"),
            Some(Amount {
                minor: 11_000,
                exponent: 2,
                unit: "USD".to_string()
            })
        );
        // Fewer decimals is not padded: reporting exponent 2 here would claim a
        // precision the provider did not state.
        assert_eq!(
            parse_amount("0.5", "USD"),
            Some(Amount {
                minor: 5,
                exponent: 1,
                unit: "USD".to_string()
            })
        );
        assert_eq!(
            parse_amount("10", "credits"),
            Some(Amount {
                minor: 10,
                exponent: 0,
                unit: "credits".to_string()
            })
        );
        // A negative balance is a real state (an account in arrears) and must
        // survive as one rather than being clamped to zero, which would read as
        // an account that simply has nothing left.
        assert_eq!(
            parse_amount("-1.50", "USD"),
            Some(Amount {
                minor: -150,
                exponent: 2,
                unit: "USD".to_string()
            })
        );
    }

    /// Precision past any real money is refused, not published rescaled.
    ///
    /// The exponent scales the figure by a power of ten, so it is not cosmetic:
    /// a consumer that divides correctly still gets the right answer, while one
    /// that ignores the exponent is wrong by that factor. Nine decimal places is
    /// past any currency or credit precision, so a longer fraction means the
    /// field is not the decimal number it appears to be.
    ///
    /// The boundary is asserted from both sides. Only the reject side existed
    /// implicitly before, and it was defended by nothing: raising the ceiling to
    /// 99 left every test green, because no fixture carried a fraction longer
    /// than two digits.
    #[test]
    fn a_fraction_longer_than_any_real_precision_is_refused() {
        // Nine decimals is accepted: at the boundary, not past it.
        assert_eq!(
            parse_amount("1.234567890", "USD"),
            Some(Amount {
                minor: 1_234_567_890,
                exponent: 9,
                unit: "USD".to_string()
            })
        );

        // Ten is not, and the digits are all valid -- so only the length rule
        // can be what rejects this.
        assert_eq!(parse_amount("1.2345678901", "USD"), None);
    }

    /// A number this cannot read is refused, never salvaged.
    ///
    /// The grouped case is the one that matters and the reason the parse is
    /// strict rather than tolerant: `"1,000.00"` under a lenient reader becomes
    /// 1, a thousandfold understatement that looks like an ordinary balance and
    /// raises nothing. Refusing leaves the pool unpublished, which a consumer
    /// treats as unknown; salvaging produces a figure it would spend against.
    #[test]
    fn an_unreadable_amount_is_refused_rather_than_guessed() {
        for bad in [
            "1,000.00", // grouped thousands
            "$10.00",   // currency symbol
            "1e3",      // exponent notation
            "1.2.3",    // two decimal points
            "",         // empty
            "   ",      // whitespace only
            "abc",      // not a number
            ".",        // a point and no digits
        ] {
            assert_eq!(
                parse_amount(bad, "USD"),
                None,
                "{bad:?} must not parse to a spendable figure"
            );
        }
    }

    /// Explicit positive sign and surrounding whitespace are parsed cleanly.
    ///
    /// An upstream that sends an explicit `+` prefix (e.g. `+1.50`) or whitespace
    /// padding must not fail to parse. Failing returns `None`, unpublishing the
    /// pool and hiding a spendable credit balance.
    #[test]
    fn explicit_positive_sign_and_whitespace_are_parsed() {
        assert_eq!(
            parse_amount("+1.50", "USD"),
            Some(Amount {
                minor: 150,
                exponent: 2,
                unit: "USD".to_string()
            })
        );
        assert_eq!(
            parse_amount("  10.00  ", "USD"),
            Some(Amount {
                minor: 1_000,
                exponent: 2,
                unit: "USD".to_string()
            })
        );
    }

    #[test]
    fn decimal_point_may_have_digits_on_either_side() {
        for (raw, minor, exponent) in [("-.05", -5, 2), ("+5.", 5, 0), ("-0.00", 0, 2)] {
            assert_eq!(
                parse_amount(raw, "credits"),
                Some(Amount {
                    minor,
                    exponent,
                    unit: "credits".to_string(),
                }),
                "{raw:?}"
            );
        }
    }

    #[test]
    fn signs_and_whitespace_are_only_allowed_around_the_whole_amount() {
        for raw in [
            "+", "-", "+.", "--1", "+-1", "+ 1", "1 .2", "1. 2", ".+2", "１２", "1.٢",
        ] {
            assert_eq!(parse_amount(raw, "USD"), None, "{raw:?}");
        }
    }

    #[test]
    fn minor_units_stay_exact_past_binary_float_precision() {
        for (raw, minor) in [
            ("90071992547409.95", 9_007_199_254_740_995),
            ("-90071992547409.93", -9_007_199_254_740_993),
        ] {
            assert_eq!(
                parse_amount(raw, "USD"),
                Some(Amount {
                    minor,
                    exponent: 2,
                    unit: "USD".to_string(),
                }),
                "{raw:?}"
            );
        }
    }

    #[test]
    fn minor_units_must_fit_the_signed_magnitude() {
        for (raw, minor) in [
            ("9223372036.854775807", i64::MAX),
            ("-9223372036.854775807", -i64::MAX),
        ] {
            assert_eq!(
                parse_amount(raw, "USD"),
                Some(Amount {
                    minor,
                    exponent: 9,
                    unit: "USD".to_string(),
                }),
                "{raw:?}"
            );
        }
        // The parser bounds the magnitude before applying the sign, so it
        // refuses even the extra negative value that i64 can represent.
        for raw in ["9223372036.854775808", "-9223372036.854775808"] {
            assert_eq!(parse_amount(raw, "USD"), None, "{raw:?}");
        }
    }

    #[test]
    fn a_fraction_length_cannot_wrap_to_a_shorter_exponent() {
        let raw = format!("0.{}1", "0".repeat(255));
        assert_eq!(parse_amount(&raw, "USD"), None);
    }
}
