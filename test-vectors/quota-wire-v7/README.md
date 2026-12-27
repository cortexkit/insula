# Quota wire v7: structured causes

`usage-get.json` shows a failed row and a stale row with its last good figures.
`bus-failed.json` and `bus-stale.json` are those two rows as bus samples, with
the event key, digest and headers that they have without causes, except the
digest, which covers the body.
`error-kind_needed.json` is a refusal before sending a consume request;
`error-reset_not_on_plan.json` and `error-reset_refused.json` are decided
refusals from the provider, the second one in its own words.
`error-reset_answer_missing.json` follows a consume POST that received no reply.
`nothing-to-reset.json` comes from a complete, empty grant inventory. The receipt
time is pinned to keep this sample independent of the test clock.

`health-vault-locked.json` shows a locked vault and an unreadable settings file.
`health-ok.json` has no causes. Both are channel-0 `health.check` response bodies;
the build commit and process-wide counters affected by other tests are pinned.

These are synthetic accounts and a loopback provider, not live quotas or resets.
