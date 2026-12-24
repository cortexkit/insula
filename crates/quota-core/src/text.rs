//! Small text helpers shared by the HTML/text-scraping providers.

/// Round `index` down to the nearest UTF-8 character boundary in `text`.
///
/// Slicing a `&str` at an arbitrary byte offset panics when the offset lands
/// inside a multibyte character, and any provider response can carry
/// user-chosen text. Scrapers that bound a search window by a fixed BYTE budget
/// (rather than by a match position, which is always a boundary) must pass that
/// budget through here before slicing.
///
/// Returns `text.len()` when `index` is past the end, so callers can clamp and
/// round in one step.
pub(crate) fn floor_char_boundary(text: &str, index: usize) -> usize {
    if index >= text.len() {
        return text.len();
    }
    let mut end = index;
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    end
}

/// Bound a string that is about to be published, keeping the front and naming
/// what was dropped.
///
/// Text destined for the wire can be upstream-controlled and arbitrarily long:
/// a decode failure quotes the value it choked on verbatim, so a response with
/// a one-megabyte string where a number belonged produces a one-megabyte error
/// message. Consumers store these, so the size has to be bounded here rather
/// than trusted to stay small.
///
/// The suffix is deliberate. Silent truncation reads as a complete message that
/// happens to end oddly, which sends a reader looking for a parsing bug that
/// does not exist; naming the dropped byte count says the text was cut and how
/// much is missing.
pub fn truncate_for_wire(text: &str, limit: usize) -> String {
    if text.len() <= limit {
        return text.to_string();
    }
    let end = floor_char_boundary(text, limit);
    format!("{}… [{} more bytes]", &text[..end], text.len() - end)
}

/// Trim `raw`, strip one matching pair of surrounding ASCII quotes, and trim
/// again. Returns `None` when nothing is left.
///
/// `env::first_env` applies this to every environment variable it reads, so a
/// provider needs it only for a value from elsewhere: a settings file, a deposited
/// key, or the rest after a prefix such as `Bearer `. A value pasted into a JSON blob
/// routinely arrives wrapped in quotes.
///
/// The subtlety is why this is shared rather than repeated: a one-character
/// input of `"` satisfies BOTH `starts_with('"')` and `ends_with('"')` — the
/// same character answers both — so the obvious strip computes `value[1..0]`
/// and panics on a backwards range. A panicking fetch is classified
/// non-transient, which clears the provider's cached window and suppresses it
/// for the backoff, so a stray quote in a config file reads downstream as a
/// provider that has stopped existing rather than one that is misconfigured.
pub(crate) fn strip_wrapping_quotes(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    // A single quote character is its own opening AND closing quote, so the pair
    // must be two DISTINCT characters before anything is stripped.
    let unwrapped = if trimmed.len() >= 2
        && ((trimmed.starts_with('"') && trimmed.ends_with('"'))
            || (trimmed.starts_with('\'') && trimmed.ends_with('\'')))
    {
        &trimmed[1..trimmed.len() - 1]
    } else {
        trimmed
    };
    let cleaned = unwrapped.trim();
    (!cleaned.is_empty()).then(|| cleaned.to_string())
}

/// Fold any run of whitespace into a single space, and trim the ends.
///
/// For values that ride a SINGLE-LINE surface -- a health metric, a log line, a
/// dashboard cell -- where an embedded newline truncates the reader rather than
/// the string. Anthropic's 429 body arrives as indented JSON, so an operator
/// grepping the metric saw `HTTP 429: {` and the `rate_limit_error` that made it
/// actionable was on line three.
///
/// Not for the wire's `error` field, which is a diagnosis surface: there the
/// upstream's own formatting is evidence, and a consumer renders it.
pub fn collapse_whitespace(value: &str) -> String {
    value.split_whitespace().collect::<Vec<_>>().join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_lone_quote_character_is_not_treated_as_a_wrapping_pair() {
        // The regression this helper exists for: `"` starts with a quote and ends
        // with a quote because it IS one character, so an unguarded strip slices
        // [1..0] and panics.
        assert_eq!(strip_wrapping_quotes("\""), Some("\"".to_string()));
        assert_eq!(strip_wrapping_quotes("'"), Some("'".to_string()));
        assert_eq!(strip_wrapping_quotes("  \"  "), Some("\"".to_string()));
    }

    #[test]
    fn a_matching_pair_is_stripped_once() {
        assert_eq!(
            strip_wrapping_quotes("\"token\""),
            Some("token".to_string())
        );
        assert_eq!(strip_wrapping_quotes("'token'"), Some("token".to_string()));
        assert_eq!(
            strip_wrapping_quotes("  \"  token  \"  "),
            Some("token".to_string())
        );
        // Only one pair: a doubly-wrapped value keeps its inner quotes.
        assert_eq!(
            strip_wrapping_quotes("\"\"token\"\""),
            Some("\"token\"".to_string())
        );
    }

    #[test]
    fn mismatched_or_one_sided_quotes_are_left_alone() {
        assert_eq!(
            strip_wrapping_quotes("\"token"),
            Some("\"token".to_string())
        );
        assert_eq!(
            strip_wrapping_quotes("token\""),
            Some("token\"".to_string())
        );
        assert_eq!(
            strip_wrapping_quotes("\"token'"),
            Some("\"token'".to_string())
        );
    }

    #[test]
    fn empty_and_quote_only_values_are_none() {
        assert_eq!(strip_wrapping_quotes(""), None);
        assert_eq!(strip_wrapping_quotes("   "), None);
        assert_eq!(strip_wrapping_quotes("\"\""), None);
        assert_eq!(strip_wrapping_quotes("''"), None);
        assert_eq!(strip_wrapping_quotes("\"   \""), None);
    }

    #[test]
    fn multibyte_content_is_not_sliced_mid_character() {
        assert_eq!(
            strip_wrapping_quotes("\"caf\u{e9}\""),
            Some("caf\u{e9}".to_string())
        );
        // A multibyte character alone: len() >= 2 in BYTES but it is one char, so
        // the quote test must fail on content rather than on length.
        assert_eq!(strip_wrapping_quotes("\u{e9}"), Some("\u{e9}".to_string()));
        assert_eq!(
            strip_wrapping_quotes("\u{1f600}"),
            Some("\u{1f600}".to_string())
        );
    }

    #[test]
    fn boundary_index_is_unchanged() {
        assert_eq!(floor_char_boundary("abcdef", 3), 3);
        assert_eq!(floor_char_boundary("héllo", 1), 1);
    }

    #[test]
    fn index_inside_a_multibyte_scalar_rounds_down() {
        // "é" occupies bytes 1..3, so byte 2 is interior.
        let text = "aéb";
        assert_eq!(floor_char_boundary(text, 2), 1);
        assert!(text.is_char_boundary(floor_char_boundary(text, 2)));
    }

    #[test]
    fn index_past_the_end_clamps_to_the_length() {
        assert_eq!(floor_char_boundary("abc", 99), 3);
        // A 4-byte scalar: every interior index must round back to 0.
        let emoji = "\u{1f600}";
        for index in 1..emoji.len() {
            assert_eq!(floor_char_boundary(emoji, index), 0);
        }
    }

    #[test]
    fn every_index_of_a_mixed_string_yields_a_sliceable_offset() {
        let text = "aé中\u{1f600}z";
        for index in 0..=text.len() + 2 {
            let end = floor_char_boundary(text, index);
            // Safe to slice at: a non-boundary would panic here.
            let _ = &text[..end];
            // And the GREATEST such offset: never past the index, and no
            // boundary lies between it and the index. Returning 0 every time
            // would pass the slice above and fail here.
            let bound = index.min(text.len());
            assert!(end <= bound, "index {index}: {end}");
            assert!(
                (end + 1..=bound).all(|later| !text.is_char_boundary(later)),
                "index {index}: {end} is not the nearest boundary below it"
            );
        }
    }

    #[test]
    fn a_string_within_the_limit_is_returned_unchanged() {
        assert_eq!(truncate_for_wire("short", 64), "short");
        // Exactly at the limit is still unchanged: the bound is inclusive.
        let exact = "x".repeat(64);
        assert_eq!(truncate_for_wire(&exact, 64), exact);
    }

    #[test]
    fn an_oversized_string_is_cut_and_says_how_much_was_dropped() {
        let text = "y".repeat(5_000);
        let out = truncate_for_wire(&text, 100);

        assert!(out.len() < text.len(), "it must actually shrink");
        assert!(out.starts_with(&"y".repeat(100)), "the front is kept");
        // Not vacuous: an empty or placeholder return would satisfy "shrinks",
        // so pin that the retained prefix and the reported remainder together
        // account for the whole input.
        assert!(out.contains("[4900 more bytes]"), "unexpected: {out}");
    }

    #[test]
    fn truncation_lands_on_a_character_boundary() {
        // A multibyte character straddling the limit would panic a naive slice.
        let text = format!("{}中中中中", "a".repeat(30));
        for limit in 28..36 {
            let out = truncate_for_wire(&text, limit);
            // The kept front is the longest whole-character prefix within the
            // limit, and the suffix accounts for every byte dropped.
            let kept = floor_char_boundary(&text, limit);
            assert!(
                kept <= limit && kept + 3 > limit,
                "limit {limit}: kept {kept}"
            );
            assert_eq!(
                out,
                format!("{}… [{} more bytes]", &text[..kept], text.len() - kept),
                "limit {limit}"
            );
        }
    }
}
