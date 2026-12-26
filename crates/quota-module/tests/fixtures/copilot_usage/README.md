# GitHub Copilot quota (`copilot-usage/v1`)

These are synthetic `Response` frame bodies from the management route for
`{"method":"credential.copilot_usage","params":{"credential_id":"copilot:github"}}`.
The daemon's `copilot_usage_tests` run the real dispatcher and compare its replies
with these files using a fake GitHub transport and a fixed clock.

- `premium.json`: modern snapshot quotas, without the provider's account identity.
- `free.json`: older monthly and limited user quotas.
- `token-based.json`: token-based billing with an unlimited chat quota.
- `subscription-ended.json`: a plan marker without quotas or a login state change.
- `refusal.json`: GitHub returns 403; only status and observation time are passed on.
- `throttled.json`: the vault refuses a second attempt immediately after the first.
- `not-found.json`: the uniform refusal for an ineligible caller, grant or login.
