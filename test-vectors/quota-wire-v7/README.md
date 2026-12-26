# Quota wire v7: structured causes

`usage-get.json` shows a failed row and a stale row with its last good figures.
`error-kind_needed.json` is a refusal before sending a consume request;
`error-reset_refused.json` is a decided refusal from the provider.
`error-reset_answer_missing.json` follows a consume POST that received no reply.
`nothing-to-reset.json` comes from a complete, empty grant inventory. The receipt
time is pinned to keep this sample independent of the test clock.

These are synthetic accounts and a loopback provider, not live quotas or resets.
