# Quota wire v4: one Codex row per person

Synthetic identities only: workspace `workspace-synthetic-shared`, persons
`person-synthetic-first` and `person-synthetic-second`, emails at example.com, principal
`reserved:callosum`, harness `fed-phone:synthetic-fp`. No credentials. Every clock is fixed
at 2026-07-14T12:00:00Z.

Two people in one ChatGPT workspace each have their own Codex allowance. The vault names
both sign-ins by the workspace (`account`) and, once it knows them, by the person
(`personId`). A workspace is published one row per person only when every sign-in of the
workspace has a person; while any sign-in lacks one, the workspace is one row without
`personId`, as before persons existed.

`usage-get-seats.json` is the `usage.get` reply for a workspace whose two sign-ins name
two people: two rows with the same `account` and their own `personId`.
`usage-get-merged.json` is the same workspace while one sign-in has no person yet: one
row and no `personId`. An absent `personId` only ever appears on such a merged row.

`use-saved-reset-request.json` is the routed request envelope for one seat; its `params`
names the seat with `person_id`. `success-reset.json` answers it and echoes `person_id`.
`success-replay.json` answers the same request id and person again from the journal,
without spending. `error-person_required.json` answers the same request without
`person_id` while the workspace has two known people; nothing is spent.
`error-unknown_account.json` answers a request naming a person while the workspace is one
merged row: a named person is never widened to the workspace, and nothing is spent.

Generated in process by the Rust wire tests, including SHA256SUMS. Regenerate with:
`INSULA_WRITE_VECTORS=1 cargo test -p quota-module --bin ck-insula committed_quota_wire_v4_vectors_match`

v1, v2 and v3 remain as they are. Consumers may verify SHA256SUMS with `shasum -a 256 -c SHA256SUMS`.
