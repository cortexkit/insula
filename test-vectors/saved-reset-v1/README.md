# Saved resets v1: routing's question, insula's answer, and `savedResetUse`

Invented ids only, and fixed times. Every file is made by the code that insula runs.

`question.json` and `question-model-windows.json` are the whole request of
`usage.request_saved_reset`; only AI Model Routing may send it (`error-forbidden.json`).
`credential_refs` are the accounts that the waiting work may use. The list says nothing
about the provider's other accounts.

`answer-used-claude.json` and `answer-used-codex.json` are the answer after a use. `kind`
is only there for Claude, and `remaining` only when it is known (the ChatGPT sample has
none). Give the account work only once its next reading shows room, not because of this
answer.

`answer-none-<reason>.json` is one answer per reason. `retry_after_ms` is optional. Treat
an unknown `reason` like `failed`, and an unknown `outcome` like `none`.

`usage-get-*.json` are replies of `usage.get` without accounts, for the member
`savedResetUse`: `by_hand`, `before_expiry` or `when_work_stops` per provider. An absent
member or an unknown value means `by_hand`.

Regenerate with:
`INSULA_WRITE_VECTORS=1 cargo test -p quota-module --bin ck-insula committed_saved_reset_v1_vectors_match`

Consumers may verify SHA256SUMS with `shasum -a 256 -c SHA256SUMS`.
