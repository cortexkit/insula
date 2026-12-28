# The `usage.get` consumer contract

What a consumer of this module can rely on, what it must not infer, and the test
that holds each rule in place. It covers the `usage.get` envelope, the
`usage.watch` subscription, the `usage.drops` and `usage.observe` operations and
the `health.check` metrics.

**This document owns the wire.** Field meanings, error classes, freshness and
staleness semantics, and what a consumer may infer are settled here. Where any
other document in this repository states one of those facts differently, this
one wins and the other is wrong. How the module produces these answers is in
[`architecture.md`](architecture.md); the provider inventory is in
[`provider-matrix.md`](provider-matrix.md); the gate procedure is in
`verifying.md`.

Each section ends with **Proven by**: the tests that fail if the rule stops
holding, named by function. Registry-wide tests are in
`crates/quota-core/src/tests.rs`, a provider's parsing tests are in that
provider's module, scheduling and drop tests are in `refresh.rs`, `store.rs`
and `quota_drop.rs`, and tests marked `main.rs` are in
`crates/quota-module/src/main.rs`. `cargo test -p <crate> <name>` runs one.

## Contents

1. [Scope and the kinds of silence](#1-scope-and-the-kinds-of-silence)
2. [The core rule](#the-core-rule)
3. [Response shapes](#the-six-response-shapes)
   - [`usage.watch`: route-level change notices](#34-usagewatch-route-level-change-notices)
4. [Freshness](#freshness-comes-from-the-producer-never-from-the-poll)
5. [Error classes](#degraded-means-we-cannot-read-it-not-the-provider-is-down)
6. [Windows](#the-window-slots-are-positions-not-a-ranking)
7. [Spend pools](#spend-is-money-and-it-fails-in-the-opposite-direction-from-a-window)
8. [Account fields and keys](#fields-on-the-account-not-the-window)
9. [Accounts and completeness](#an-absent-account-is-never-a-statement-that-the-account-is-gone)
10. [`usage.drops`](#usagedrops--recently-observed-decreases)
11. [Health](#health-is-a-separate-axis)
12. [Observed provider behaviour](#measured-behaviour-is-recorded-here-not-stamped-on-the-wire)
13. [Quota sample notices on ck-bus](#13-quota-sample-notices-on-ck-bus)

## 1. Scope and the kinds of silence

<a id="three-kinds-of-quiet"></a>
<a id="why-this-file-exists"></a>

A producer and a consumer can each be locally correct and still disagree about
what a response means, because the meaning lives at the boundary. The rules
live here so a change on either side is reviewed against the same text.

Where this document is silent, the silence has a category:

| Category | Meaning |
|---|---|
| specified | guaranteed behaviour, stated in a section below |
| deliberately unspecified | a non-guarantee you should rely on: for example, `fetchedAt` values in one response do not share an instant, so build nothing on cross-entry alignment |
| undocumented | unstable ground, such as the prose of an `error` string; nothing marks it, so relying on it is unsafe |

A field changes category only by an explicit change to this document, never by
being observed on the wire. A consumer's reasonable inference from an
underspecified field is not a guarantee.

**Decode permissively.** This producer adds envelope fields, entry fields,
error classes, `source` values, `funding` and `basis` values and window kinds
without notice. A decoder that rejects unknown fields
(`serde(deny_unknown_fields)` and equivalents) or unknown enum values turns
each addition into an outage on the consumer side.

<a id="the-core-rule"></a>

## 2. The core rule

**A well-formed response is always a successful poll.** One provider's failure
never fails the array: each failure is in-band, in that provider's entry. *Did
the poll succeed* and *is this data fresh* are different questions with
different sources.

Response assembly is in `crates/quota-module/src/main.rs`, the array is built by
`Registry::usage_snapshot` in `crates/quota-core/src/lib.rs`, and the entry type
comes from the published `cortexkit-provider-usage` crate.

**Proven by:** `panicking_provider_is_contained_and_other_provider_resolves`,
`cancellation_contains_a_provider_future_drop_panic`.

<a id="the-six-response-shapes"></a>

## 3. Response shapes

### Structured causes

`causes` is an optional list of facts on a `usage.get` row and the corresponding
`events_get` quota sample body. It is absent from healthy rows. A failed row or a
stale row with retained figures carries the cause of the last failed poll when
known. Another sign-in’s cause does not follow a row that was selected instead.
The list supplements `errorClass`, `error` and `stale`; their existing meanings
and the ck-bus event key and headers are unchanged.

A saved-reset refusal may carry `detail.causes` alongside the existing detail.
An answer reporting no reset to use can carry `result.causes` beside `outcome`.
The outer codes and outcome words do not change. `started: "no"` means nothing
was sent or the provider confirmed nothing was used; `"unknown"` means the request
may have used a reset. `"yes"` on `reset_not_recorded` means the provider confirmed
the use even though it could not be recorded. An absent cause is not proof that
nothing was sent.

A `health.check` answer carries `causes` next to `status`, `detail` and
`metrics` when a module-level cause applies. It lists all applicable causes
in this order: internal failure, stalled refresher, one vault verdict (no
access, locked, then silent), and automatic resets held back by settings.
`readings_stopped` gives the last tick's wall time, or the process start if it
never ticked. Automatic resets can be held back while health is `ok`; provider
counts and missing provider setup are not causes. `ck doctor` carries `causes`
on individual findings for callers that advertise `causes/v1`, not on the
check as a whole. Older callers get the same findings without that member.

Consumers should decode the shared [`cortexkit-causes`](https://crates.io/crates/cortexkit-causes)
format, ignore unknown causes and use the shared renderer for the person’s
language. `provider` and `program` values contain an id, not a display name.
A time value is Unix milliseconds. Technical response text and credentials are
not values; only a saved-reset refusal may quote a sanitized provider reason.
`ck-insula --causes` prints the full catalog
without reading settings or contacting the vault.

| Code | Group | Values |
|---|---|---|
| `account_gone` | `not_found` | — |
| `address_not_allowed` | `settings` | `provider` |
| `answer_not_understood` | `update` | `provider` |
| `failed_inside` | `defect` | — |
| `internal_fault` | `defect` | — |
| `key_lacks_right` | `permission` | `provider` |
| `key_refused` | `sign_in` | `provider` |
| `key_unreadable` | `sign_in` | `provider` |
| `kind_needed` | `input` | — |
| `local_file_unreadable` | `disk` | `program` |
| `local_login_ended` | `sign_in` | `provider`, `program` |
| `needs_owner` | `permission` | `provider` |
| `no_limits` | `other` | `provider` |
| `no_recent_reading` | `wait` | `program` |
| `no_reset_left` | `limit` | `provider` |
| `not_from_here` | `permission` | — |
| `not_set_up` | `not_found` | `provider` |
| `old_settings_file` | `settings` | — |
| `payment_method_missing` | `provider` | `provider` |
| `person_needed` | `input` | — |
| `program_not_running` | `wait` | `program` |
| `provider_asks_to_wait` | `wait` | `provider`, `until` (optional) |
| `provider_has_a_fault` | `provider` | `provider` |
| `provider_unreachable` | `connection` | `provider` |
| `readings_stopped` | `defect` | `since` |
| `refused` | `provider` | `provider` |
| `reset_answer_missing` | `connection` | `provider` |
| `reset_not_on_plan` | `provider` | `provider` |
| `reset_not_recorded` | `disk` | `provider` |
| `reset_refused` | `provider` | `provider`, `said` (optional) |
| `reset_used_recently` | `wait` | `provider`, `until` (optional) |
| `resets_held_back` | `settings` | — |
| `settings_incomplete` | `settings` | `provider`, `setting` (optional) |
| `sign_in_ended` | `sign_in` | `provider` |
| `vault_locked` | `vault_locked` | — |
| `vault_no_access` | `permission` | — |
| `vault_refused` | `sign_in` | `provider` |
| `vault_silent` | `wait` | — |
| `web_login_ended` | `sign_in` | `provider` |
| `workspace_closed` | `sign_in` | `provider` |

**Proven by:** `cause_catalog_matches_the_committed_list_and_contract` and
`committed_quota_wire_v7_vectors_match`.


| Shape | Meaning | Consumer action |
|---|---|---|
| entries, some usable | normal, including mid-sweep | use them; never infer anything from the count |
| entries, all degraded | every credential path was reached and none is usable | price as known-bad, not as no signal |
| empty array | no capacity information at all | see [3.3](#an-empty-array-is-not-nothing-configured); this is not "nothing configured" |
| malformed body | not producible on the success path | transport corruption; report it |
| error frame | this module answered and refused | retry per your own policy |
| no answer at all | the daemon refused before reaching this module | see [3.2](#a-refused-call-is-not-a-poll-at-all); carries no information about capacity |

Results publish as each provider completes, so a partial array is normal. A
provider missing from one poll and present in the next has not necessarily
changed state; it may simply have finished. **Nothing in the array is a
delta.**

<a id="a-partial-array-can-look-settled-for-seconds"></a>

### 3.1 A partial array can look settled for seconds

The array does not fill smoothly. Providers with no credential fail in
microseconds and arrive at once; providers doing network work arrive seconds
later, and the array can stay unchanged between the two. Two identical polls
seconds apart do not mean the sweep has finished.

The `pending` health metric answers it: it counts providers whose first fetch
has not completed, and reaches 0 when the last one lands. Never infer
completeness from a count that is stable across polls.

<a id="a-refused-call-is-not-a-poll-at-all"></a>

### 3.2 A refused call is not a poll at all

If the daemon has no module registered under the id being dialled,
`route.open` fails with `unknown_module` and nothing reaches this module. That
is distinct from both entries and error frames:

- a **degraded entry** is a verdict: this module reached a credential path and
  concluded it was unusable;
- an **absent entry** is unfinished: the sweep has not got there yet;
- a **refused call** is neither. No verdict was reached and no work is pending.
  Nothing appears in this module's output, metrics or logs, and its
  `health.check` reads normal.

**A refused call carries no information about capacity.** Retain what you last
knew and retry; do not age, degrade or prune anything because of it. It
authorises nothing about account sets: `completeProviders` cannot arrive on a
refused call. Handle it at transport level, before any body is interpreted.

The usual cause is a module id changed on one side only.

<a id="render-it-differently-from-an-empty-result"></a>

#### Render it differently from an empty result

A UI that hides providers without credentials is right to, and that is what
makes a refused call dangerous: a display with no rows looks the same whether
there is nothing to show or the route is dead. Render a refused call as its own
state ("limits unavailable"), never as an empty list.

<a id="the-module-id-is-the-contract-and-insula-is-the-durable-one"></a>

#### The module id is the contract

The subc module id is `insula`. Pin it. Do not resolve the module by
capability (the `ManagementSurface` with a `usage.get` operation in
`catalog.list`): that describes a shape, not an identity, and selects the wrong
module as soon as a second one declares the same operation. Treat a failure to
open the route as the distinct condition above.

<a id="an-empty-array-is-not-nothing-configured"></a>

### 3.3 An empty array is not "nothing configured"

Degraded entries are entries, so a host with no usable credential returns a
full array of degraded entries. An empty array means one of three narrower
states:

| State | Meaning | Resolves |
|---|---|---|
| cold | the refresher has not published a first result; slots exist but hold no entry | within the first turns after a start |
| structural | providers resolved no credential handles, so there are no slots | when a credential appears |
| withheld | entries exist but each is suppressed because its account identity is unverified | within a refresh cycle |

Withheld is deliberate: serving usage under an identity that may have changed
is the one error this module refuses to risk.

Which states are plausible depends on the request. An **unfiltered** query is
empty only if every provider is cold, handle-less or withheld at once, which in
practice means cold or structural. A query **filtered to one provider** is
empty whenever that provider is in any of the three, and withheld is ordinary
there.

Tell cold from structural with the health metrics, never from the array:
`withoutHandles` names providers that resolved no handle, `pending` counts
those whose first fetch has not completed, and `lastTickAgeSecs` says whether
the refresher has ticked at all. Cold is not "before the first tick": the
refresher admits a bounded number of fetches per turn, so a provider can stay
cold for several turns. Do not decide this on elapsed time.

**Proven by:** `no_provider_is_complete_before_the_first_turn`,
`a_usage_bearing_entry_is_withheld_while_identity_is_unverified`,
`a_labeled_entry_is_withheld_while_its_identity_is_in_flux`,
`cancelled_tick_leaves_slots_pending_without_hanging`.

<a id="freshness-comes-from-the-producer-never-from-the-poll"></a>

### 3.4 `usage.watch`: route-level change notices

Host plugins subscribe on their existing insula route rather than reading
ck-bus. Send a `REQUEST` with body `{"method":"usage.watch"}`. The method makes
it a subscription: the `SUBSCRIPTION` flag (bit 7) is accepted but not
required, because the TypeScript subc client doesn't send it yet. No parameters
or provider filter are required; each stream covers all entries. At most 64
watches may be open in one insula process, with additional requests refused as
`usage_watch_limit`.

The reply is a held-open stream on the request's correlation, channel and
binding epoch, not a `RESPONSE`. Every notice is one JSON `STREAM_DATA` frame
with `ADMISSION=2` (sheddable):

```json
{"kind":"changed","epoch":"process-drops-epoch","seq":1}
{"kind":"changed","epoch":"process-drops-epoch","seq":2,"provider":"codex","account":"work"}
{"kind":"changed","epoch":"process-drops-epoch","seq":3,"provider":"deepseek","credentialRef":"apikey:deepseek:server"}
```

Notice 1 is queued immediately, with no entry identity: read `usage.get` now.
Later notices name a changed or removed entry, or just a provider that gained or lost completeness or whose automatic
saved-reset policy (`savedResetUse`) changed.
They use `credentialRef` when the entry has no `account`, if available, and add `personId` only for
one seat of a Codex workspace split per person (section 8.5). They carry no quota data or
account metadata. An unchanged turn emits nothing, and account metadata alone
does not trigger a notice. Removals do not enqueue a `quota_sampled` body
(section 13). These are invalidations, not account-deletion events; all
completeness and absence rules for `usage.get` still apply.

`seq` starts at 1 **per watch**, not per account. `epoch` is the same opaque
process-lifetime epoch returned by `usage.drops`, not the frame's route-binding
epoch. Re-read `usage.get` on every notice. On a sequence gap (including a
first sequence other than 1), or a different epoch, re-read the entire
snapshot instead of just the named account. Reconnect by opening a new watch;
there is no replay cursor.

Each watch retains at most 16 notices. A full queue drops the **oldest**;
sequence numbers still advance so loss remains visible to readers. Serving
and refreshing never await a watcher. Ordinary replies take precedence over
queued notices. Neither this stream nor ck-bus is a durable history; a
consumer needing periodic backstop snapshots may continue taking them.

Send a pure-header `CANCEL` on the same channel, binding epoch and correlation
to stop a watch and free its queue. Frames already in transport may still be
in flight; ignore them after local cancellation. Route `GOODBYE` frees all
watches on that binding. On module shutdown, active watches receive
`STREAM_END` with `LAST=1` and normal admission (terminal frames are never
sheddable). An insula predating this method replies `unknown_method` with an
"unknown method" message: fall back to polling `usage.get`.

**Proven by:** `usage_watch_immediate_notice_has_no_ids`,
`usage_watch_changed_entry_names_its_identity`,
`usage_watch_unchanged_turn_is_quiet`,
`usage_watch_cancel_stops_the_correlation`,
`usage_watch_cancel_discards_queued_notices_in_receive_order`,
`usage_watch_shutdown_sends_a_reliable_terminal`,
`usage_watch_overflow_keeps_newest_and_prioritizes_usage_get`,
`usage_watch_stalled_transport_does_not_stall_serving`,
`usage_watch_eof_ends_watches_and_reaps_writer` and
`usage_watch_limit_and_route_goodbye_release_state`
(`crates/quota-module/src/usage_watch_tests/mod.rs`, through the real frame loop).

### `usage.use_saved_reset`: explicit phone redemption

This **Mutate** operation spends one Codex or Claude saved reset. A Codex spend
names the credit that ends first by the account's newest poll, and a repeat of the
same request names the same one. If that poll couldn't read the credits, or none
has more than a minute left, the request names none and OpenAI chooses. Send the
`account` from the provider's `usage.get` row, not its email or a vault credential id:

```json
{"method":"usage.use_saved_reset","params":{"provider":"codex","account":"synthetic-codex-id","request_id":"phone-request-0001"}}
```

A Claude spend also names `kind`, one of the `savedResets.kinds` values
(`session`, `weekly`, `full`, `model_weekly`); a missing or unknown `kind` is
`invalid_request`. Codex ignores `kind`:

```json
{"method":"usage.use_saved_reset","params":{"provider":"claude","account":"synthetic-claude-account","request_id":"phone-claude-0001","kind":"session"}}
```

A Codex row that carries `personId` (section 8.5) is one person's seat of a
shared workspace. Send that `personId` as `person_id` to spend that seat's
saved reset:

```json
{"method":"usage.use_saved_reset","params":{"provider":"codex","account":"workspace-synthetic-shared","person_id":"person-synthetic-first","request_id":"phone-seat-0001"}}
```

- The workspace has rows for two or more people and `person_id` is missing:
  `person_required`, nothing is spent.
- `person_id` names a person the account's rows don't carry, or the account is
  one row without `personId`: `unknown_account` once every sign-in of the provider
  is known, `provider_unavailable` before that; nothing is spent. A named
  person is never widened to the whole workspace.
- `person_id` is omitted and the account is one row (with or without
  `personId`): as before.

The success reply echoes `person_id` when the request sent it. Claude ignores
`person_id`.

Of that account's grants of that kind that Claude's latest poll stated as usable
now, the module spends Claude's next grant when it is one of them (Claude
refuses any other), otherwise the one expiring soonest. With none, the reply is
`nothing_to_reset` and nothing is sent. The grants are held in memory from the
latest poll, so right after a restart a new Claude spend answers
`provider_unavailable` until that account has been polled once.

Two kinds of route may call this operation:

- **The phone:** daemon-attested principal `reserved:callosum` **and** a
  `route.bind` identity `harness` beginning with the literal `fed-phone:`. A phone
  identity without that principal grants nothing.
- **The local desktop app:** a route with no scope stamp that the daemon has
  stamped `operator_app` (insula declares `operator-app/v1`). Nothing the caller
  chooses stands in for the stamp: a `direct` principal, a harness or a session
  naming the desktop app grants nothing. Daemons that don't stamp operator apps
  yet send no stamp, so until one does, the desktop app cannot use a saved reset.

Every other route (simulator, Mac, unknown or missing harness, any scoped route,
any other principal, and any unstamped local caller) receives `forbidden` before parameters are decoded or any
reservation is made. Scope ownership is not caller attestation. Bind permission
is scoped to the route channel and epoch and is revoked on rebind or route
goodbye.

Generate one `request_id` per deliberate press: 8–128 ASCII letters, digits or
hyphens (`[A-Za-z0-9-]`), and at most 64 for Claude. Persist it on the phone until the reply is known. **Resend
the same id after a lost reply**, including after either side restarts. The durable
journal returns a resolved id's stored outcome without another consume POST, also
when no sign-in for the account has been read since a start; a pending id resumes the provider's redemption with that exact request id. Manual
results remain in the journal beyond automatic record retention. A recent resolved
redemption blocks any consuming POST for that account for 30 minutes, regardless
of outcome, including a retry of another pending id. A fresh id is also refused
while a pending reservation is inside the bound. If the pending reservation is
older, the fresh press resumes it under its original provider id rather than
starting another spend. A resumed request sends the reset that the original one
named. Both request ids then replay the same stored outcome and time. After a refusal with an
HTTP 4xx status, which used nothing, a fresh press past the 30 minutes starts its own
request for the credit that ends first by then. 408, 409 and 425 are the exception:
they can also answer a request that is being carried out, so the next press resumes it.
A retry does not become a new intent when the bound expires.

**Stop offering the repeat after 24 hours.** The journal keeps a person's
`request_id` for good, also over updates, but it's a file on that computer and no
part of a CortexKit backup. A computer that was set back to an earlier day or set up
anew doesn't know the id, and the same bytes would then be a new spend. After a day,
drop the id, show fresh figures, and let the person decide on a new press.
The journal and the bound are kept per provider and account, so a Claude spend
never blocks a Codex account or the automatic Codex policy. For a Codex
workspace split per person, "account" here means one seat: request-id replay,
the 30-minute bound and the automatic rules (sibling room, the account whose
wall lifts latest, the ten-minute spacing) count each person as its own
account. One exception keeps the switch between forms safe: a spend made while
the workspace was one row may have used any seat's sign-in, so it holds every
seat of that workspace for its 30 minutes, and a seat's spend holds the one-row
form the same way.

The operation works whatever the settings say about automatic use. Automation can defer
when another Codex account still has capacity, and it spaces new redemptions
across Codex accounts by at least ten minutes. Manual intent bypasses those
automatic rules, **not** the account bound or journal. Its reservation still
counts toward the automatic rules. The chosen credential lane is re-resolved and its current Codex
identity checked before spending, so a rotated credential cannot spend for a stale
row. Vault-backed Codex requests use OpenAI's default endpoint; the Codex CLI's
`chatgpt_base_url` applies only to its local login. An absent `config.toml` uses
the default endpoint. An unreadable one stops both polling and redemption for the
local login before any request is sent. After a provider attempt, all
lanes for that account are made due for refresh;
the normal refresher publishes the new row and `usage.watch` invalidation. The
operation reply does not wait for that refreshed reading.

Success Response frame bodies are:

```json
{"result":{"outcome":"reset","request_id":"phone-request-0001","redeemed_at":"2026-07-14T12:00:00.000000000+00:00"}}
```

`outcome` is one of `reset`, `nothing_to_reset`, `no_credit`, `already_redeemed`.
All four are completed outcomes and are replayed as stored. Claude's answers map
onto them: `reset` is `reset`, `already_used` is `already_redeemed`, and
`not_limited` is `nothing_to_reset` (a grant that needs its limit hit was spent
while it was not).

Every success includes `redeemed_at`, the time the outcome was first decided,
in canonical RFC 3339 UTC with nanosecond precision and `+00:00`, like
`detail.last_reset_at` and `detail.cooldown_until`. A fresh redemption carries its
resolution time; a resolved `request_id` replays the original resolution time,
not the retry's time. For older journal records without a resolution timestamp,
`last_attempt_at` is the closest recorded decision time. Claude's local
`nothing_to_reset` answer for a new spend when no grant is available is not
journaled and is decided afresh on each call. A pending Claude redemption resumes
with the grant recorded when it was reserved, even when that grant no longer
appears in the latest inventory. Its outcome comes from the provider's reply.
The exception is a request Claude decided against (`ineligible` or
`unavailable`), which spent nothing: after the 30-minute bound, a fresh id for
another grant marks it abandoned and starts its own spend. Any other failure,
`cooldown` included, is finished first.
An older journal may have a pending Claude request without a recorded grant:
it cannot be retried and returns `provider_unavailable` without a POST. Once its
30-minute bound expires it is marked abandoned and no longer blocks a fresh id.
Retrying that abandoned id still cannot POST or claim a reset outcome.

Persist the send time alongside the request id. A `redeemed_at` earlier than that
send time identifies a result decided before this request, so show that an earlier
redemption finished rather than claiming a reset happened now. Account for clock
skew between the client and the module when comparing timestamps. The timestamp
does not replace the request-id retry rule: never mint a new id merely because
a reply was lost or replayed.

Failures use the normal
Error frame body (`code`, `message`, optional `detail`, the `subc_protocol::ErrorBody` field); branch on `code`, not prose:

| Code | Meaning |
|---|---|
| `invalid_request` | malformed request, missing fields, invalid `request_id`, or a Claude spend without a known `kind` |
| `forbidden` | route is not an attested callosum phone route |
| `unsupported_provider` | provider is not `codex` or `claude` |
| `unknown_account` | every sign-in of that provider is known and none is this account's, or `person_id` names no current seat of it. The request can be dropped |
| `person_required` | the Codex account has rows for two or more people and the request has no `person_id` |
| `recently_reset` | a different reservation is inside the 30-minute bound; `detail.last_reset_at` is its RFC 3339 timestamp (latest attempt, or creation if unattempted). For Claude also Anthropic's own `cooldown` answer, with `detail.cooldown_until` when Anthropic gave it |
| `provider_refused` | the provider refused the redemption, for ChatGPT with any 4xx status including 429, or returned an unrecognized outcome; `detail.excerpt` contains a scrubbed excerpt of at most 200 characters. Claude's `ineligible` and `unavailable` answers instead carry `detail.result` and `detail.reason` (Claude's reason code, such as `tier` or `paused`, or `unrecognized`) |
| `provider_unavailable` | timeout, transport failure, 5xx, for Claude 429, or unavailable journal/credential/organization; also while the account can't be read, while it isn't known yet whose every sign-in of the provider is (after insula has started, or while the vault doesn't answer), when the sign-in that was asked was just replaced and another one has the account, or when a request without `person_id` was first sent for one person of a workspace that is one row now. Retry the same id |

An unsuccessful provider attempt leaves the record pending rather than guessing
whether a credit was spent. For example:

```json
{"code":"recently_reset","detail":{"last_reset_at":"2026-07-14T11:48:00.000000000+00:00"},"message":"account has a reservation within 30 minutes"}
```

Generated synthetic request, every outcome/error and before/after rows (saved-reset
`availableCount` 2 → 1) are pinned in `test-vectors/quota-wire-v2/`, with in-process
SHA256SUMS and a drift test. v1 is unchanged. The Claude request, a `kinds` sample
and Claude's replies are pinned the same way in `test-vectors/quota-wire-v3/`,
including fresh and older replay `redeemed_at` examples. v2 retains its historical
success shape before `redeemed_at`; current success replies always carry the field.
Rows split per person, the one-row form, and the seat spend, replay,
`person_required` and `unknown_account` replies are pinned in
`test-vectors/quota-wire-v4/`.

### `usage.request_saved_reset`: routing asks, insula decides

This **Mutate** operation is for AI Model Routing only: a route whose principal the
daemon attests as `reserved:striatum`. Every other caller gets `forbidden` before
its parameters are read. It isn't offered to phones or apps.

```json
{"method":"usage.request_saved_reset","params":{"provider":"claude","credential_refs":["oauth:anthropic","oauth:anthropic:second"],"model_window_ids":["seven_day_opus"]}}
```

- `provider`: `codex` or `claude`.
- `credential_refs`: 1 to 64 vault ids, as in `credentialRef`: the accounts that the
  waiting work may use. A reset is used only on one of these. The list says nothing
  about the provider's other accounts; insula looks at all that it knows.
- `model_window_ids`: 0 to 16 ids from `extraRateWindows`, the model limits that the
  work counts against. Optional. An id that no listed account reports is ignored.

Unknown members are ignored. A malformed request gets `invalid_request`.

insula polls each account whose own poll is older than 60 seconds or used a
credential version older than the one the vault now lists. It waits 15 seconds
at most. A failed vault listing or unreadable local source leaves the account set or reading
unknown for this decision. On a [computer without a vault](#computer-without-a-vault)
the local sign-ins are the whole account set. Insula decides by
[its own rule](#saved-resets-one-rule-for-chatgpt-and-claude). The answer comes
within 45 seconds:

```json
{"result":{"outcome":"used","provider":"claude","credential_ref":"oauth:anthropic:second","kind":"weekly","request_id":"auto-weekly-1798761600-1-0123456789abcdef","redeemed_at":"2026-12-23T14:55:55.037000000+00:00","remaining":0}}
{"result":{"outcome":"none","reason":"comes_back_soon","retry_after_ms":5400000}}
```

`kind` is absent for `codex`, and `remaining` when it isn't known. After `used` the
account may take work again only once its next reading shows room. This answer alone
doesn't allow that.

| `reason` | Meaning |
|---|---|
| `switched_off` | the setting isn't `when_work_stops`, or the settings or their file can't be used |
| `account_has_room` | an account of the provider isn't at its limit, or Claude states only a rounded 100% for it |
| `reading_unknown` | an account couldn't be read, so it may have room |
| `comes_back_soon` | a limit comes back in less than 3 hours; `retry_after_ms` says when |
| `reset_time_unknown` | a limit doesn't say when it comes back, or OpenAI reports a limit and nothing says which: no window is at 100%, and there are several or the only one is below 99% |
| `no_fitting_reset` | no listed account has a saved reset that brings back all its used-up limits |
| `recently_used` | one was used less than 10 minutes ago for this provider, or 30 minutes for this account; `retry_after_ms` says how long to wait |
| `declined` | the provider didn't accept it; nothing was used |
| `in_doubt` | the question didn't finish in time, so don't assume no reset was used; if a send may have reached the provider, insula records its answer or repeats the same request |
| `failed` | something else; nothing was sent |

Treat an unknown `reason` like `failed`, and an unknown `outcome` like `none`. A lost
connection says nothing about a use. Ask again: the use goes on without the caller,
and the journal prevents a second one. While a question runs, an identical one gets
its answer. A different one for the same provider gets `recently_used` with 10
seconds.

Samples: `test-vectors/saved-reset-v1/`.

**Proven by:** `only_routing_may_ask_for_a_saved_reset`,
`the_answer_after_a_use_has_exactly_the_agreed_members`,
`an_identical_question_gets_the_running_ones_answer_and_another_one_waits` and
`committed_saved_reset_v1_vectors_match`.

## 4. Freshness

### `usage.observe`: reply-reading writer contract

The daemon-attested writers are `reserved:broca` (direct) and `reserved:claustrum`
(enrolled-plugin relay, vouched). Every
other caller receives a route error `forbidden` **before row decoding**. A
client-supplied identity or scope owner cannot grant admission; scope attribution
does not change the attested caller. Binding epochs prevent stale writers.

```json
{"method":"usage.observe","params":{"observations":[{
  "provider":"codex","credentialId":"chatgpt:openai:synthetic",
  "account":"synthetic-account","observedAtMs":1793600000000,
  "headers":{"x-codex-primary-used-percent":"41",
             "x-codex-primary-window-minutes":"10080",
             "x-codex-primary-reset-at":"1793774164"}
}]}}
```

`credentialId` is required for every row: it is the vault record id that served the
call, **not** an account id. A missing key is `invalid_observation`.
It selects only a `CredentialHandle::Vault` slot for the stated provider. Optional
`account` must equal that slot's resolved account id. `observedAtMs` is the reply's
Unix-millisecond value time, not delivery time. `headers` is an optional lowercase
string map; `frame` is an optional JSON object. Rows are decoded independently and
capped at 16 KiB when serialized. Bad rows do not refuse siblings.

After the identity behind a credential id changes, a reply without `account`
is ignored for 15 minutes. A reply whose value time is at or before the change
is still ignored after those 15 minutes. For a ChatGPT workspace with several
people, the same rule applies even with `account`, which names only the workspace.

Claustrum must supply `vouched: {"principal":"enrolled:synthetic",
"credentialId":"chatgpt:openai:synthetic"}`. The vouched credential must equal
the row's key. No other writer may carry `vouched`. The vouched principal is
counted for diagnostics, never used for admission or slot selection.

Reply: `{"result":{"accepted":1,"ignored":[]}}`. Ignored rows carry `reason` and
`credentialId` when the row supplied a string key.

| Reason | Meaning |
|---|---|
| `forbidden` | caller is not an admitted attested writer (route error, before rows) |
| `invalid_observation` | malformed row, timestamp, frame, missing key, or row over 16 KiB |
| `unsupported_provider` | no parser; only `claude` and `codex` are supported |
| `unknown_credential` | no matching vault slot for this provider/key |
| `account_mismatch` | supplied account differs from the slot's resolved account, or the reply cannot distinguish identities after a replacement |
| `no_poll_reading_yet` | no successful usable poll with resolved identity |
| `future_reading` | value time is more than 60 seconds ahead of insula's clock |
| `older_than_held` | value time is older than or equal to the held reading |
| `no_usable_window` | no usable reading matches a window held by the poll |
| `window_regressed` | reset moves earlier, same-period usage is more than 1 point below the poll, or usage falls in a period only replies have measured |
| `early_new_period` | reset moved later and use fell before the held reset passed at the reading's own time |
| `vouch_mismatch` | missing/wrong Claustrum vouch, or any vouch from another writer |

Claude parses `anthropic-ratelimit-unified-5h-*` and `7d-*`: finite utilization
fractions become percentages of at most 100, one below zero is no reading, and
epoch-second resets become RFC 3339 Z.
Its headers state whole percents and its poll states tenths. A whole percent below
100 that is less than one point from a held tenth keeps the held figure and
advances only the reading's time.
Codex parses only default `x-codex-primary-*` / `x-codex-secondary-*` headers
(`used-percent`, `window-minutes`, `reset-at`), or a `codex.rate_limits` frame's
`rate_limits.primary/secondary` (`used_percent`, `window_minutes`, `reset_at`).
A used-percent header takes precedence over the frame for that slot, without
mixing periods. Codex percentages must be finite and within 0–100. Reset values
accept epoch seconds, milliseconds or ISO dates. A zero-use slot without positive
minutes or a reset (including `window-minutes: 0`, `reset-at: ""`) is absent.
Missing or malformed resets stay absent; relative reset-after values are ignored.
HTTP 429 readings use the same parser as HTTP 200 readings.

The Codex writer header allowlist is every `x-codex-*` header except
`x-codex-turn-state`, plus `x-*-primary-*`, `x-*-secondary-*` and `x-*-limit-name`.
Non-default families never override default windows. Credits, promo, allowed,
limit_reached, code-review limits and additional model limits are ignored.

Readings only refresh windows the poll holds; they never add or remove inventory.
**Codex matches by window length**, not primary/secondary position. A reset
earlier than the held reset refuses the whole row. A later reset can establish
a new period once it is at least 60 seconds later and the held reset has
passed at `observedAtMs`. A reply without a reset keeps the held reset time.
Within the same period, the 1-point rounding allowance is measured from the
poll, not the previous reply. A reply that establishes a new period or supplies
the first reset for an undated window retires the poll's rounding allowance
for that window. Decreases then wait for another poll. Applied readings advance
`fetchedAt` and clear stale-serving, preserving source, account metadata,
errorClass, completeness, model scope, breakdowns, tertiary/extra windows, saved resets,
spend pools and vault-auth reporting. They reuse poll drop accounting, quota
samples and `usage.watch` invalidations.

**Reports never spend money:** only Codex's own poll constructs reset-policy
facts. A report's 100% or `limit_reached: true` never reaches the reset coordinator
or authorizes a consume POST. A Codex report with any held window at 99% or
higher revokes existing saved-reset output relaxation; reports never grant that
eligibility. Lower readings leave the poll's latch unchanged. While accepted
readings keep arriving, a healthy poll waits until one normal poll interval after
the newest one, and never past 15 minutes after the last poll. So an entry stays
within about one interval old whether it was last refreshed by a report or a poll,
and call silence restores normal cadence within one interval; endpoint
failure/429 backoff is never shortened. A Claude reply that says 100% for a window
that the last poll had below it doesn't hold the next poll, once per period: replies
state whole percents, and 100 can stand for 99.1. **Codex exception:** live `codex.auto_use_resets` being armed keeps the
normal Codex poll cadence, so every sibling is read within 600 seconds. Config
reloads change this decision without a restart.

**Proven by:** `usage_observe_admits_broca_and_claustrum_before_decoding_rows`,
`usage_observe_forbids_untrusted_scoped_writers_before_row_decoding`,
`credential_id_is_required_even_with_a_matching_account`,
`claustrum_requires_matching_vouch`, `only_claustrum_may_vouch`,
`early_new_period_refuses_whole_row_for_both_providers`,
`codex_matches_length_not_primary_slot_and_never_adds_periods`,
`reported_codex_wall_never_reaches_armed_coordinator_or_consume`,
`observation_sources_cannot_call_reset_policy`,
`codex_cadence_exception_tracks_live_config`,
`committed_usage_observe_vectors_match`.

### 4.1 `fetchedAt` dates the reading

Each entry carries `fetchedAt`: the wall-clock time at which the served reading
was **obtained from its source**. Failed attempts do not change it. Anchor
per-entry freshness on it, never on your poll time.

Usually that is when this module fetched. Where a provider's figure comes from
a source this module reads rather than polls, `fetchedAt` is when that source
produced the value. For `antigravity`, the plugin lane reads the non-secret
sidebar v2 state file (`ANTIGRAVITY_AUTH_SIDEBAR_STATE_FILE`, else
`$XDG_STATE_HOME/cortexkit/antigravity-auth/sidebar-state.json`, else
`~/.local/state/cortexkit/antigravity-auth/sidebar-state.json`) and publishes
the observation time recorded there; a matching live local editor still wins.
That lane identifies accounts only by genuine non-empty emails, never by
positional ids or display labels, and never reads the plugin's account store or
exchanges its refresh tokens.

For `copilot` sign-ins, the Credential Vault reads GitHub and supplies the observation
time and quota fields, not the token. The account comes from the vault listing,
when named. As elsewhere, only one unlabelled reading per provider is served.

Guarantees:

- **No upper bound on age**, except for an Antigravity sidebar reading
  ([4.2](#sizing-a-staleness-threshold)). On a transient failure this module keeps
  serving the last healthy window. Retries back off to at most 15 minutes,
  but that caps how often it retries, not how long it serves: a provider down
  for six hours serves a six-hour-old window. `fetchedAt` is the only age, and
  it is authoritative without limit.
- **Per entry, never a common instant.** Two accounts of one provider are
  separate slots on separate schedules.
- **Deterministic within a process.** The value is recorded once with the
  reading, so the same reading renders the same string on every read.
- **Nanosecond precision**, so two distinct successes cannot collide.
- **On a degraded entry it dates the last success**, not the failure and not
  anything now in the entry. It is absent only where the slot has never
  succeeded, or where a credential verdict means nothing may be attributed to
  the current credential ([5.4](#verdict-versus-unfinished)). Test `usage` for
  usability, never the presence of `fetchedAt`.

Two mistakes to avoid, which are the same rule: never reset an entry's age on
your own activity (stamping poll time makes data look younger the more often
you poll), and never pause it on the producer's silence (a window you preserve
across a response that did not mention it keeps aging on its `fetchedAt`).

**Parsing.** A timestamp carries nine fractional digits:

```
2026-09-18T22:43:31.664189000+00:00
```

Python's `datetime.fromisoformat` rejects more than six; JavaScript's `Date`
truncates; Go's RFC 3339 parser accepts it. An ad-hoc reader can truncate the
fraction first:

```python
re.sub(r"\.(\d{6})\d*", r".\1", stamp)   # keep the dot: r"\1" alone drops it
```

Never treat an unparseable timestamp as an absent one: an absent `fetchedAt`
means the entry never succeeded.

**Restarts.** A restart discards every slot, so the same underlying window is
fetched again and gets a new `fetchedAt`: a genuine new observation, with
`stale` unset. On a cache-backed lane a restart can also step `fetchedAt`
**backwards**: within one process, a fetched reading older than the one already
served is discarded and the entry is disclosed `stale`, but a new process has
nothing to compare against. The same step back happens once after this computer's
clock was set back: a served reading dated more than 60 seconds ahead of the clock
is replaced by the next one. A consumer differencing a value series must treat a
pair whose later `fetchedAt` is earlier than the former as not comparable,
which is what this module's own drop detector does. The `usage.drops` `epoch`
changing is the signal that a restart happened.

**Proven by:** `fetched_at_is_stable_for_fresh_and_stale_slot_entries`,
`a_degraded_entry_keeps_the_timestamp_of_its_last_success`,
`entries_for_a_never_successful_slot_have_no_fetched_at`,
`transient_failure_keeps_serving_last_good_window`,
`a_blip_on_the_fresher_lane_does_not_republish_an_older_reading`,
`a_backward_wall_step_does_not_manufacture_continuity`.

<a id="sizing-a-staleness-threshold"></a>

### 4.2 Sizing a staleness threshold

A slot is normally refetched 60 s after its last success, and a fetch may run up to 35 s
before it is abandoned, so a healthy entry's age reaches up to about 95 s. A
threshold must clear that sum, not the interval alone; below it, every healthy
provider reads stale for part of every cycle, all at once, which looks like a
producer-wide outage. This module itself counts an entry as fresh for 120 s
(`FRESH_HORIZON`). Claude polls every 180 s instead, with a health freshness
horizon of 215 s. An account whose call readings keep arriving defers its next
poll until one interval after the newest reading, and never past fifteen minutes
after its last completed poll. Once calls stop, its ordinary schedule resumes
within one interval; cold accounts are never deferred. After a saved reset was
used, readings defer nothing until a poll that started after the use has been taken
in. Codex keeps its normal cadence while live `auto_use_resets`
is armed. Failure backoff and vault-repair acceleration take precedence
over this deferral: an account backing off after a 429 polls on the backoff
schedule even while call readings arrive.

**Proven by:** `claude_call_cadence_defers_only_recent_observations_and_keeps_backoff`,
`a_reply_after_a_used_reset_does_not_put_off_the_poll`.

**A Claude usage-endpoint 429 uses Anthropic's `retry-after`, within bounds.** Anthropic
rate-limits `GET /api/oauth/usage` per account, and asking again early only
extends the refusal. When a 429 carries a `retry-after` header (delta-seconds
or an HTTP-date) between 0 s and one day, the account's next attempt is that
many seconds after the failed attempt completed, but never sooner than the
180 s poll interval and never later than one hour. Without a believable
`retry-after`, consecutive 429s wait 5, 10, 20, then 30 minutes (capped at
30). A negative value, a date a second or more in the past, or a value over
a day counts as absent. The last good reading keeps serving through the wait with `stale`
set and `class: "upstream_failed"`, as for any transient failure. Only Claude
429s are scheduled this way. Other providers' 429s keep the generic transient
backoff (60, 120, 240, then 300 s), and every other failure keeps its usual
transient or non-transient delay.

When a 429 carries `retry-after` or any `anthropic-ratelimit-*` response
headers, the failure's message starts with them, for example `provider returned HTTP
429: [retry-after: 600; anthropic-ratelimit-unified-status: rejected] {...}`,
so `lastStaleEpisode` and a degraded entry's `error` show what Anthropic said;
with neither present the message is unchanged. Each value is cut to 80
characters and the header text to 512 bytes (plus a truncation marker when
cut), and no other response header or any request header is ever included. The bracket is
evidence, not an API; don't parse it. The module logs these headers when an
account starts being rate limited, when the set of headers changes, and once
when the endpoint answers again. A host whose only previously-working lanes
are Claude accounts can pass the 1800 s `fetchBlackout` horizon
([11.4](#114-health-metrics)) while it honours a long `retry-after` or sits at
the 30-minute step.

**Proven by:** `a_429_with_retry_after_600_schedules_the_next_attempt_600_seconds_out`,
`a_429_with_an_http_date_retry_after_schedules_from_that_date`,
`a_claude_429_without_retry_after_backs_off_from_five_minutes_to_thirty`,
`an_absurd_retry_after_falls_back_to_the_claude_429_ladder`,
`a_codex_429_keeps_the_generic_backoff`,
`a_429_records_its_rate_limit_headers_in_the_error_message`.

**Copilot vault sign-ins are read every 15 minutes.** Waking from sleep or a
failed attempt does not advance that schedule. If the vault gives a retry time
for a throttled sign-in, the module waits for that deadline. It keeps the
last usable reading with the ordinary `stale` disclosure, or says to wait a few
minutes if it has no reading yet. GitHub's HTTP refusal is not reported as a
rejected sign-in. Only an older vault that doesn't implement the quota read lets
a configured environment token take over; the module checks again on a new
vault route. The environment lane keeps its ordinary cadence.

The threshold is a floor on time since the last *success*, so a provider
retrying through failures legitimately ages past it. An entry aging past your
bound is a reason to discount the reading, never evidence that the producer is
failing; whether the producer is failing is answered by health
([11](#health-is-a-separate-axis)).

**Sidebar-backed readings age by design.** The Antigravity plugin polls quota
and publishes a sidebar snapshot. A quota group is served only while its
observation `checkedAt` is at most 3600 s old (`CACHED_QUOTA_MAX_AGE`), also when
no later poll succeeds: the entry then keeps its account and `fetchedAt`, without
`usage`, as `local_source_unavailable`. An undated group means no reading yet.
Groups age independently, and `fetchedAt` carries the oldest served group's
`checkedAt`, never the file's publication time or the time this module read it. So
when the oldest served group reaches the limit, the whole entry is without `usage`
until the next successful poll, normally within a minute; that one serves the groups
that are still recent enough. A sidebar read error is transient, not
evidence that there are no plugin accounts. The sidebar must resolve to a
regular file at most 4 MiB; a symlink to such a file is supported.
Sidebar versions other than v2 (including v1) need a plugin update.
Only enabled accounts can keep the sidebar roster current. Quota observations
more than five minutes ahead of insula's clock do not count for that decision.
Changing `CACHED_QUOTA_MAX_AGE` is a contract change: consumers
(astrocyte's `window_sample` insert) rely on over-age readings being withheld.

For the vault lane, `tier.paidId` present and not `free-tier` is positive
paid-tier evidence, so a matching fresh sidebar outranks the cloud's standard
pool. An absent tier is unknown, not paid.

**Proven by:** `a_healthy_slot_stays_fresh_across_its_whole_refresh_cycle`,
`freshness_is_computed_from_last_success`,
`a_held_sidebar_reading_is_withheld_after_one_hour_and_a_live_one_is_not`.

### 4.3 `stale`: a reading preserved through failure

Prefer the `stale` field to any age threshold, because it says directly that a
reading is being preserved through failure:

```json
"fetchedAt": "2026-08-13T10:00:00Z",
"stale": { "since": "2026-08-13T10:02:00Z", "class": "upstream_failed" }
```

`fetchedAt` is when the served reading was obtained; `since` is when the
producer first failed to refresh it. The gap between them is how long the
producer has been unable to look, which is the quantity a staleness policy
wants. `since` is always later than `fetchedAt`. `class` uses the `errorClass`
vocabulary and is optional: render "stale, cause unstated" rather than
suppressing it.

`stale` absent means the entry is a fresh success or a cache-served entry that
is healthy and older than a poll. It is not a fault signal: preserving a
reading through a brief upstream failure is correct behaviour.

**Proven by:** `a_verdict_discloses_no_staleness_while_a_stale_served_window_does`,
`an_unchanged_unlabeled_record_still_stale_serves_through_a_flap`.

<a id="degraded-means-we-cannot-read-it-not-the-provider-is-down"></a>

## 5. Error classes

### 5.1 Degraded means "we cannot read it", not "the provider is down"

A degraded entry carries `error` (prose) and `errorClass` (machine-readable),
and no `usage`. Which failures degrade is decided by `classify` in
`crates/quota-core/src/refresh.rs`; read it there rather than trusting a copy:

| Failure | Classified | On a slot that has served before |
|---|---|---|
| HTTP 401 or 403 | non-transient | degrades |
| no session, credential unusable, unauthorized | non-transient | degrades |
| no quota reported | non-transient | degrades |
| decode failure | non-transient | degrades |
| a contained panic in a provider fetch | non-transient | degrades |
| HTTP 429, any 5xx, network error | transient | keeps serving the last window, marked `stale`, if identity is unchanged |
| fetch deadline | transient | keeps serving the last window, marked `stale`, if identity can still be attributed (see below) |
| a local source (editor, app) not reachable | transient | keeps serving the last window, marked `stale`; a sidebar reading for one hour at most ([4.2](#sizing-a-staleness-threshold)) |

A transient failure on a slot that has **never** succeeded has nothing to
serve, so it degrades like any other: a provider whose first fetch times out
publishes a degraded entry carrying a timeout error.

Two kinds of failure don't confirm whose sign-in it was: a fetch that exceeds the
scheduler's deadline, and one for which the vault didn't hand out the sign-in because
it was busy, silent, locked or away. A vault slot then keeps its prior window, and its
account if it has one, if the vault's last good listing shows the same sign-in: its
record has no newer version than the one the slot last observed, or it still names the
same account and, for Codex, the same person. A Codex workspace whose people the vault
doesn't all name is never the same under a newer version: that could be another
person's sign-in. An older version is
normal, because the vault doesn't list again when it refreshes a token, and a newer one
can come from such a refresh. While the vault can't be listed, the listing before that
counts. The slot serves that window with `stale.class: "upstream_failed"`, and the
failure does not by itself remove the provider from `completeProviders`.
Otherwise a previously attributed slot withholds
its old account and window and publishes an unlabelled error instead. A slot
without an account keeps its window; at a deadline only if the listing shows no newer
version. Local handles cannot use the vault's listing.

A non-transient failure is retried after a fixed 300 s
(`NON_TRANSIENT_BACKOFF`), except that a missing local sign-in
(`credential_absent` without a vault record) is looked for every 60 s, JetBrains
excepted. A transient one is retried after an exponential backoff from
60 s capped at 300 s (`MAX_TRANSIENT_BACKOFF`). When the fetch failed because the
credential vault itself couldn't be read (no connection, or no answer in time), the
retries come after 5, 10, 20, 40 and 60 s first. What the vault says about a
credential isn't such a case.

**Proven by:** `classify_splits_transient_from_non_transient`,
`a_transient_failure_with_no_prior_success_degrades`,
`non_transient_failure_replaces_a_prior_healthy_entry`,
`transient_failure_keeps_a_prior_healthy_entry`,
`non_transient_backoff_is_fixed`, `transient_backoff_is_exponential_and_capped`,
`a_vault_that_could_not_be_read_is_asked_again_within_seconds`,
`a_missing_local_sign_in_is_looked_for_every_minute`,
`a_deadline_overrun_is_attributed_to_the_upstream_and_stays_transient`,
`vault_timeout_with_matching_listed_version_keeps_label_and_completeness`,
`vault_timeout_with_newer_listed_version_withholds_label`,
`an_account_stays_as_stale_while_the_vault_withholds_its_sign_in`,
`timeout_without_vault_version_evidence_withholds_label`,
`vault_timeout_while_the_listing_fails_goes_by_the_last_good_one`.

<a id="not-every-degraded-entry-is-a-problem"></a>

### 5.2 The `errorClass` vocabulary

`errorClass` is on the wire on every degraded entry and absent on every healthy
one: branch on `error` for health, never on this field's presence. The
self-recovery column decides between two messages to a person, *wait* or
*act*; `no_quota_reported` is the one row where "no" means nothing is wrong.

| class | meaning | self-recovers? |
| --- | --- | --- |
| `credential_absent` | no credential is configured for this provider on this host | no — steady state |
| `credential_unusable` | a credential is present but cannot be used as one | no |
| `credential_rejected` | the credential was sent and refused (401/403) | no — needs re-authentication |
| `no_quota_reported` | the credential works; the account reports no quota | no, and nothing is wrong |
| `local_source_unavailable` | a local source this provider reads usage from cannot be reached — a program that is not running, or data this process is not permitted to read | yes — when the program runs again, or the permission is granted |
| `upstream_failed` | the provider's endpoint failed (429, 5xx, network) | yes |
| `decode_failed` | a response arrived in an unexpected shape | yes |
| `internal_error` | a fault in this module, contained rather than crashing | sometimes |

Notes on single rows:

- `credential_unusable` is also what a vault credential reports once the vault
  has marked it as needing re-authentication; this module does not refresh
  OAuth tokens itself.
- `credential_unusable` also covers a working sign-in that somebody has to do
  something for: a Muse Code account without a payment method, a Mistral key
  without budget access, and a ChatGPT workspace that OpenAI has closed (HTTP 402
  naming `deactivated_workspace`; any other 402 is `upstream_failed`).
- `local_source_unavailable` exists so that `credential_absent` keeps one
  meaning. A provider that reads a running application would otherwise appear
  and disappear as someone opens and closes it, while `credential_absent` is a
  stable fact about the host that a consumer may act on.
  For OpenCode's `auth.json`, the Antigravity sidebar, and credential files
  read through the shared local credential reader, a non-regular target or
  a file larger than 4 MiB is `local_source_unavailable`,
  not `credential_absent`.
- `upstream_failed` and `local_source_unavailable` are rare on a degraded entry,
  because both are transient: seeing either means the slot never had a healthy
  window to fall back on, or that a sidebar reading passed its one-hour limit.
- For DeepSeek's local OpenCode auth-store fallback, a missing API key is
  `credential_absent`; a store read or decode fault retains the store's error
  class (`local_source_unavailable` or `credential_unusable`).
- `internal_error` means the provider may be healthy and this module failed
  reading it. It is *sometimes* because a panic on one response clears on the
  next fetch, while a deterministic bug repeats until fixed here; nothing on the
  wire separates them.

**The vocabulary grows.** Decode `errorClass` as an open string. Render an
unrecognised class as a degraded entry with an unknown reason; never drop the
entry and never fold it into a known class.

**No class authorises removing an account.** A degraded entry names an account
that exists and is currently unusable, `credential_absent` included. Account
removal is authorised only by `completeProviders`
([9.3](#completeproviders-is-how-an-account-may-be-removed)).

**The `error` string is prose with no stability promise**, and its wording has
changed between releases. Use it for display and logs; branch on `errorClass`.
HTTP refusal excerpts retain the status and diagnostic words, with credentials
and token-shaped values removed before publication, including in stale-episode
health messages.

**Proven by:** `every_wire_error_class_has_a_documented_row` (this table against
`FetchError::error_class`, both directions), `a_degraded_entry_publishes_its_error_class`,
`a_healthy_entry_publishes_no_error_class`,
`a_contained_panic_is_attributed_to_this_module_not_the_upstream`.

### 5.3 Which degraded entries need attention

`errorClass` says how a fetch failed, not whether anything is wrong:

- a provider nobody configured on this host fails every fetch forever, and that
  is the correct steady state;
- a credential that worked and was then refused fails identically on the wire,
  and needs attention;
- a working credential whose account has no quota is neither absent nor broken.

On a typical host most degraded entries are the first kind, so an
undifferentiated count of degraded entries mostly measures how many providers
are unconfigured. The health check applies the split at the provider level
(`degraded` versus `unconfigured`, [11.2](#health-is-a-separate-axis)); a
surface rendering accounts should group on `errorClass`.

<a id="verdict-versus-unfinished"></a>

### 5.4 Verdict versus unfinished

A degraded entry is a **verdict**: this module concluded the credential or
payload is unusable. An absent entry is **unfinished**. Retaining a
last-known-good value through an absent entry is correct; retaining it through
a degraded entry overrides a conclusion already reached. If you keep anything,
age it hard rather than dropping it, since some classes self-recover.

Read `errorClass` and `fetchedAt` together:

| `errorClass` | `fetchedAt` | What happened |
| --- | --- | --- |
| absent | present | served |
| present | present | a provider call failed; the timestamp is the last success |
| present | **absent** | the slot never succeeded, or a credential verdict was reached and nothing about earlier readings may be attributed to the credential now in place |

The last row covers a slot whose identity is unverified: a credential that was
replaced, or one the vault has latched. One failure can pass through both
degraded rows: a vault credential going bad is first refused by the provider
(`credential_rejected` beside a frozen `fetchedAt`), and once the vault
reaches its own verdict this module stops calling the provider
(`credential_unusable`). `fetchedAt` stays there as long as the vault's listing
names the same account, and disappears where it names none or another one. So a
class change on one account is not necessarily a state change: recognise the
vault's verdict by `errorClass`, not by `fetchedAt`. And a disappearing `fetchedAt`
does not mean the account never worked; it means nothing here may be attributed to
the current credential.

**Proven by:** `a_vault_latch_on_an_identity_less_credential_publishes_a_verdict`,
`seats_that_end_after_a_reading_keep_their_people`,
`entries_for_a_never_successful_slot_have_no_fetched_at`,
`transient_failure_after_degradation_stays_degraded`.

<a id="recovery-after-a-latch-is-backoff-gated-not-immediate"></a>

### 5.5 Recovery after a credential is repaired

A slot in non-transient backoff is retried after 300 s at the latest. A vault
credential recovers sooner:

| Repair | When the slot is fetched again |
|---|---|
| the vault record is re-sealed (its `record_version` increases) | on the first refresher turn whose vault listing shows the new version |
| the vault record is reactivated (`needs_reauth` cleared) | on the first turn whose listing shows it reactivated |
| a vault-backed slot is in non-transient backoff | it also asks the vault for the credential's status once per 60 s, and a replaced record ends the backoff |
| a vault slot whose record was never read, so its version isn't known | after the 300 s backoff |

A record in `needs_reauth` is not fetched at all until it is repaired. Its entry
says `credential_unusable` from the first listing that shows that state, also right
after a start of insula or after another failure, until the vault shows the repair.
It carries `account` and `personId` where the vault's listing names them.
(Proven by `a_sign_in_that_ended_before_the_start_has_its_entry_without_a_fetch`,
`an_ended_sign_in_replaces_an_earlier_failure`,
`seats_that_end_after_a_reading_keep_their_people`.)

A record in the vault's `retired` state is dropped from the listing before
anything reads it: it produces no entry, no account id and no handle, exactly
like a record that was deleted. If it was a provider's only login, that provider
leaves the payload as unconfigured. A `needs_reauth` record, or one in a state
this build doesn't know, still produces its `credential_unusable` entry.
(Proven by `a_retired_record_is_neither_polled_nor_counted_as_an_account`.)

**Proven by:** `replaced_record_acceleration_needs_a_version_basis_and_reports_only_real_backoff`,
`enumeration_version_and_reactivation_accelerate_while_needs_reauth_suppresses_fetch`,
`refresh_loop_reactivated_handle_is_admitted_within_one_discovery_interval`,
`scoped_non_transient_backoff_polls_status_once_per_base_interval`,
`an_advanced_record_version_clears_non_transient_backoff`,
`a_replaced_cookie_is_read_at_once_and_an_unchanged_dead_one_waits`.

<a id="the-window-slots-are-positions-not-a-ranking"></a>

## 6. Windows

### 6.1 The window slots are positions, not a ranking

A `usage` object carries up to three slots, `primary`, `secondary` and
`tertiary`, plus `extraRateWindows`, a list of named windows for anything that
does not fit three.

**No field identifies the binding limit**, and the producer does not compute
one. To know how much headroom an account has, take the maximum `usedPercent`
across every slot and every `extraRateWindows` entry, or apply your own policy
deliberately.

- **`primary` is usually the shortest window, not the most constrained one.**
  Most adapters fill slots in cadence order (session or five-hour in `primary`,
  weekly in `secondary`). A short window refills quickly and often reads low
  while the weekly window is well used.
- **Slots can have holes.** Each comes from its own optional upstream field, so
  `secondary` can be absent while `tertiary` is present. An absent slot means
  that window was not reported; never that it exists at zero, and never that
  the slots after it are empty.
- **Slots and named extras are disjoint.** A limit is published once, either in
  a slot or as an extra, never both.
- **A provider may publish only extras.** `antigravity` publishes one named
  window per pool and cadence and no slot, so a consumer reading `primary`
  alone gets nothing for it.
- **Slots are not comparable across providers.** One provider's `primary` may be
  five hours and another's a month. Read `windowKind`, falling back to
  `windowMinutes`.

<a id="a-maximum-over-an-incomplete-set-is-biased-downward"></a>

### 6.2 A maximum over an incomplete set is biased downward

A window missing from the set can only lower a maximum, and the result looks
exactly like a genuine reading. Two kinds of absence exist:

- **not reported by the upstream**: the account has no such limit, or the
  provider does not expose it. Nothing is lost;
- **reported but unusable**: a window whose percent is no reading is dropped
  rather than published. That is a non-finite number, which serializes as
  `null` and would fail a typed decode of the whole array, or one below zero.
  Use beyond a limit is a reading: it is published as 100, and no
  `rawUsedPercent` is added to state the excess.

The same applies to a consumer's own decoder: one that discards a window it
cannot parse turns *unreadable* into *absent* and reports a smaller number.
Prefer marking a reading as built from an incomplete set.

<a id="a-window-set-carries-no-completeness-claim"></a>

### 6.3 A clean entry carries every window

There is no per-entry flag saying a window set is complete, because the
producer guarantees it instead:

- a window set is complete unless the entry carries an error or the provider's
  contract documents independently validated windows (see
  [Mistral budgets](#69-mistral-api-and-vibe-budgets));
- a lane that cannot enumerate an account's windows reports that through the
  error classes (`no_quota_reported` if the upstream states there is nothing,
  `decode_failed` if its answer could not be read) rather than publishing what
  it managed to read;
- absent a documented exception, a consumer may treat the windows on an entry
  without `error` as all of them.

<a id="the-other-window-fields"></a>

### 6.4 Window fields

| Field | Meaning | Absent means |
|---|---|---|
| `usedPercent` | share of the window used, 0 to 100; the effective figure after banked-reset relaxation ([6.6](#usedpercent-can-be-lower-than-what-the-provider-reported)) | (always present) |
| `rawUsedPercent` | what the upstream reported, present only when it differs from `usedPercent` | the two agree |
| `resetsAt` | when the window resets, as the upstream stated it | no reset was stated ([6.7](#an-exhausted-window-may-carry-no-reset-at-all)) |
| `windowMinutes` | the window's length, when the upstream states a cadence or its field name implies one | no stated length; never "unlimited" |
| `windowKind` | the period named by the upstream's own label, key or field: `hourly`, `five_hour`, `daily`, `weekly` or `monthly` | not named; never "some other kind" |
| `modelScope` | which models draw on the window, from the provider's reply | not stated; never `all` |
| `usedCount`, `totalCount` | the absolute figures behind the percentage, where the upstream reports them | not reported |
| `breakdown` | who consumed the window ([6.5](#breakdown-who-consumed-a-window)) | no split published |

`windowKind` is set only from the upstream's own naming. A numeric duration
alone does not name a period: Codex's `limit_window_seconds` leaves
`windowKind` absent even when `windowMinutes` is 300. The wire type is an open
string; this producer emits only the five values above. A calendar month has no
fixed length, so a monthly window carries `windowKind: "monthly"` and no
`windowMinutes`.

MiniMax keeps a reported window even if it has no usable absolute end time.
It does not infer `resetsAt` from the size of a remaining-time countdown.

`usedCount` and `totalCount` are whole numbers; the wire type is `f64` for
range only. `usedCount` is published only where the upstream reports a count,
never reconstructed from the percentage and the cap, because an upstream can
compute its percentage against a different cap from the one it reports. Do not
compute one from the other. `totalCount` alone is still useful: a change in it
is a cap change.

#### Named extra windows

Each `extraRateWindows` entry has an optional `id`, `title` and `window`. Match
on `id`, render `title`, and handle an entry whose `window` is absent: that is a
limit the provider named without a readable figure. A consumer that ignores
`extraRateWindows` ignores real limits.

- **Key on `(provider, id)`, never `id` alone.** Ids are not drawn from a
  shared vocabulary, and providers sharing an upstream can share ids for
  different quota pools.
- **Ids can differ between lanes of one provider.** `antigravity` reads one
  account through the live editor, the vault cloud summary and the plugin's
  sidebar snapshot; all three publish `gemini-5h`, `gemini-weekly`, `3p-5h`
  and `3p-weekly`, with titles derived from cadence. When the summary endpoint
  refuses, a per-model fallback that states no cadence publishes one window per
  pool named for the pool (`Gemini Models`) with no `windowMinutes`. A consumer
  matching ids must accept every lane's form.
- **Never match on `title`.** It is display text and may carry mutable detail
  such as a model count. List the ids you want rather than the ones to skip; a
  skip list passes every form nobody anticipated.
- Ids this module constructs are stable and change only with notice; ids passed
  through from an upstream change when the upstream does.

#### Model scope

`modelScope` is an open string. `all` means every model in the account's plan
counts against the window. `subset` means only some models count and the
window does not enumerate them. An omitted field means insula did not state a
scope, whether it could not determine the scope or the window is not a model
quota. Treat absence and unrecognized strings as unknown, never as `all`.
Reply readings and banked-reset relaxation do not change the poll's scope.
The same field appears in `quota_sampled` bodies served by `events_get`.

For named `subset` windows, use `(provider, id)` to identify the pool, not the
slot or the display title. Antigravity summary/sidebar ids beginning with
`gemini-` and `3p-` identify the Gemini and Claude/GPT families respectively;
use the full id to distinguish cadences and separate buckets such as
`gemini-argon-wtu-weekly`. The per-model fallback uses its pool names as ids.
Claude's named extras use the upstream model id if present or its display
name (for example `Fable`). An unnamed `subset` slot cannot be keyed by id;
its scope alone does not tell you which models draw on it.

| Provider | `all` | `subset` | Not stated |
|---|---|---|---|
| `alibaba` | Coding Plan 5h, weekly, monthly | — | — |
| `amp` | Free-tier usage | — | — |
| `antigravity` | — | Every quota-summary/sidebar bucket and every per-model fallback pool | — |
| `chatbox` | Plan compute-point window | — | — |
| `claude` | `five_hour` (primary), `seven_day` (secondary) | Model-specific weekly extras; legacy weekly tertiary (Opus preferred, otherwise Sonnet; no model id on the wire) | — |
| `clinepass` | Plan 5h, weekly, monthly | — | — |
| `codebuff` | Credit usage and subscription weekly | — | — |
| `codex` | `rate_limit` primary and secondary | — | Other upstream limits, such as code review, are not published |
| `copilot` | — | — | Premium interactions/completions and chat are feature quotas, not named model groups |
| `cursor` | Individual plan cycle and unified-account shared weekly quota | — | — |
| `doubao` | Coding Plan windows | — | Agent Plan windows (the reply names no models); Ark request headers don't identify the scope of the cap |
| `elevenlabs` | Subscription character allowance | — | — |
| `factory` | — | Standard and Core 5h/weekly/monthly pools, including named Core extras | — |
| `grok` | Grok Build billing-period utilization | — | — |
| `jetbrains` | Tariff quota, including local log fallback | — | — |
| `kilo` | Kilo Pass allowance | — | — |
| `kimi` | Code-plan windows, membership monthly and Code 7-day extras | — | — |
| `kimi-for-coding` | Coding-plan windows and monthly/Code 7-day extras | — | — |
| `langdock` | Personal plan session and weekly | — | — |
| `llmproxy` | — | Binding upstream provider quota group | — |
| `manus` | Refilling account allotment | — | — |
| `mimo` | Token Plan billing-period window in both lanes | — | — |
| `minimax` | — | Windows from explicitly named models or groups | The `general` row doesn't say whether media models share it; a blank or missing model name also leaves scope unknown |
| `muse` | 5h and weekly, including the verified team lane | — | — |
| `neuralwatt` | Subscription energy quota | — | Key dollar allowance doesn't state what models the key can use |
| `ollama` | Free/monthly usage, session, weekly and API included-credit allowance | — | — |
| `opencode` | Legacy Zen subscription windows | — | — |
| `opencodego` | Rolling, weekly, monthly, in every lane | — | — |
| `opendesign` | Workspace Coding Plan 5h and weekly | — | — |
| `qoder` | Combined member base/shared credits | — | — |
| `qwen-cloud` | Personal 5h, weekly, monthly; Team Token Plan shared credit allowance | — | — |
| `sakana` | Subscription 5h and weekly, in both lanes | — | — |
| `soniox` | — | — | Organization budget reports dollars but not its model coverage |
| `stepfun` | Rolling 5h and weekly | — | Subscription credit-only reply doesn't state model coverage |
| `sub2api` | Key's reported rate-limit windows | — | — |
| `synthetic` | Named rolling 5h and weekly plan quotas | — | Hourly search is a feature allowance; generic legacy quota objects don't name the resource |
| `vercel` | — | — | Token Pass 5h window: the reply doesn't say which models draw on it |
| `vercel-budget` | Personal AI Gateway budget | — | — |
| `warp` | Account request allowance | — | — |
| `zai` | Token and credit limits | — | `TIME_LIMIT` meters MCP tools such as web search |
| `zenmux` | Subscription 5h and 7-day request quotas | — | — |

Other registered providers publish no rate windows. Spend and credit pools are
unchanged and do not carry `modelScope`.

For `minimax`, the vault's `apikey:minimax-code` and `apikey:minimax-code-cn`
are the International and mainland Token Plan keys. Each is sent only to its
own region. A listed `apikey:minimax-coding-plan` takes precedence over either,
and the International key takes precedence over the mainland key, even if the
preferred key is unreadable. The ordinary inference keys are not used to read
the plan.

The mainland plan reports the 5-hour and weekly windows in `primary` and
`secondary`, respectively, with reset times taken from the reported Unix
milliseconds. A window the plan does not have is absent; the other window stays
in its usual slot. An exhausted window reports 100% used even when the response's
percentage is lower. This lane does not publish a non-text window or wallet pools.

**Proven by:** `scoped_weekly_limits_become_named_extra_windows`,
`every_bucket_is_published_as_its_own_named_window`,
`a_versioned_gemini_group_title_does_not_repeat_its_name_or_cadence`,
`the_remote_lane_folds_models_into_the_same_pools_the_local_probe_publishes`,
`duration_only_windows_stay_unnamed`,
`model_scope_is_all_on_account_wide_fixture_windows`,
`call_observation_preserves_poll_inventory_and_publishes_drop_and_value_time`,
`relaxation_is_read_time_only_and_expires_at_the_freshness_horizon`, and
`cached_body_digest_matches_notice` (`crates/quota-module/src/bus.rs`).

#### Provider-specific window shapes

- **`claude`** `usedPercent` is Claude's exact figure, with one decimal, where Claude
  sends one. Claude's own page and its whole percent are rounded up, so they can
  show up to one point more (33 for 32.2, or 100 for 99.1).
- **`claude`** five-hour `primary` and weekly `secondary` may come from model-call
  readings and then be fresher than Fable (`extraRateWindows`), tertiary, saved
  resets, breakdowns and Extra usage. Those poll-only fields are at most about
  fifteen minutes old during healthy operation; failed polls can leave them
  older. `fetchedAt` dates the newest applied reading, not every retained field.
- **`alibaba`** publishes the windows of the plan that is running, not those of an
  ended plan listed beside it. A running plan listed without quota is
  `no_quota_reported`, and so is an account whose quota Alibaba shows only in its
  console: the gateway then asks an API key to sign in. The China gateway is asked when
  the international one refuses the key, knows no plan for it or gives that answer, and
  a reading from there counts. A refusal stated inside an HTTP 200 reply has the
  class of the status it states. Fixture-verified only.
- **`synthetic`** publishes the weekly credit pool as `secondary` and hourly
  search as `tertiary`, without moving either into an empty `primary`. A
  readable `planWeeklyLimit` at the root or under `data` suppresses the retired
  rolling five-hour `primary`, even when the server still sends it. An absent
  or unreadable new-plan block does not suppress rolling; legacy
  `weeklyTokenLimit` plus rolling responses retain both windows. Named percent
  fields stay on a 0–100 scale, including values below 1. The weekly pool's
  `nextRegenAt` and valid `nextRegenPercent` describe the next regeneration
  step, never `resetsAt`. These mappings are fixture-verified only.
- **`qwen-cloud`** tries the Team Token Plan before the personal plan. An active
  Team plan publishes exactly one named extra, `id: "team"`, `title: "Team"`,
  with all three slots empty. It is the shared subscription's `credit_value`
  allowance, with `usedPercent` derived as `(total − surplus) / total × 100`
  only when both figures are present and the total is positive. It carries the
  stated cycle reset when available, and no invented duration, kind, counts or
  duplicate spend pool; seat allocation has no field. With no active Team plan,
  a failed Team discovery, or a Team refusal (401/403, sign-in redirects, login
  codes), it publishes personal windows: five-hour `primary`, weekly
  `secondary`, and monthly as `primary` when alone or as the named `monthly`
  extra otherwise. Only the personal path reports an expired session as
  `credential_rejected`: a 401 or 403, a redirect to an Alibaba sign-in host, or an
  HTTP 200 reply that says the session has ended. Team coverage is fixture-verified only.
- **`ollama`** page lane: `Monthly usage` publishes `windowKind: "monthly"` with
  no `windowMinutes`; a legacy `Session usage` block in the same slot names the
  five-hour allowance (`windowKind: "five_hour"`). Use the kind, not the slot,
  to tell them apart. The page's `Free usage` label and the API-key lane
  (`apikey:ollama-cloud`, `GET /api/balance`) name no period, so they set
  neither `windowKind` nor `windowMinutes`. The API lane publishes the included
  allowance in `primary` with
  `usedPercent = min(100, max(0, allowance_usd - balance_usd) / allowance_usd * 100)`
  only when both amounts are stated and the allowance is positive, and takes
  `resetsAt` from `included.period.until` when parseable. On a legacy plan the
  API states `included.session` and `included.weekly` instead of dollars; they
  publish as on a legacy page, session in `primary` (`windowKind: "five_hour"`,
  `windowMinutes: 300`) and weekly in `secondary` (`windowKind: "weekly"`,
  `windowMinutes: 10080`), with `usedPercent = 100 - remaining_percent` and
  `resetsAt` from `resets_at` when parseable. A non-finite or out-of-range
  `remaining_percent` suppresses that limit's window, without suppressing a
  readable sibling window or purchased pool. A numeric string remains a decode
  error; an API body yielding neither a window nor a pool is `decode_failed`.
  A key replaces the cookie lane for that account. `Monthly credits used` and relative
  `Next refill` prose have no denominator or absolute time and are not
  published as a window or reset.
- **`cursor`** publishes the plan's monthly window as `primary`
  (`windowMinutes: 43200`, reset at the billing cycle's end), except on an
  account on The X Subscription, whose real limit is a weekly pool shared
  across Cursor and Grok while the monthly figure goes stale (often at 100%).
  After a successful summary read, each refresh also POSTs Cursor's Grok Bot
  usage status
  (`/api/dashboard/get-sand-usage-status` on `cursor.com`, same session,
  5-second timeout). When that reply carries `isUnified: true`, a paid
  allowance (`includedLimitZero: false`, or `hasNonZeroIncludedLimit: true`
  when that field is absent), a `usagePercent` and a `nextResetTimestampUtc`
  still in the future, the pool replaces the monthly window as `primary`:
  `usedPercent` from `usagePercent` (clamped to 0-100), `resetsAt` the stated
  reset, `windowMinutes: 10080`. `windowKind` is absent: the reply states a
  reset time but names no period, and the seven-day length is the known
  cadence of paid Grok Bot allowances rather than something the reply says.
  Any other reply, a trial, a reset already past, or a failed read publishes
  the monthly window exactly as before, and never changes the entry's error
  class.
- **`zai`** publishes its longest token or credit limit as `primary`, the
  shortest of several as `tertiary`, and its limit for tools such as web search
  as `secondary`, or as `primary` when it is the only kind. Any further limit is
  a named extra whose id is made of its kind and length in minutes, such as
  `tokens-1440m` or `tools-1440m`.
  The vault's `apikey:zai` and `apikey:zhipu-coding-plan` keys are read only at
  their respective international and mainland quota endpoints. If both families
  are listed, the international key takes precedence. URL and team overrides and
  the separate personal balance request apply only to the environment key. So
  `Z_AI_API_KEY` is read instead of any stored key when it is set together with
  `Z_AI_BIGMODEL_ORGANIZATION`, `Z_AI_BIGMODEL_PROJECT`, `Z_AI_QUOTA_URL` or
  `Z_AI_API_HOST`.
- **`vercel`** publishes one `primary` window, the Token Pass 5-hour window, only
  for a team whose pass has one. A full window is not always a stop; see
  [7.13](#vercel-and-vercel-budget-the-team-balance-and-a-personal-budget).
- **`kimi-for-coding`** publishes a weekly window only when the plan has one. Kimi
  still sends an old weekly counter at 0% for a plan without it, and that isn't
  published: `primary` is then absent, and the 5-hour window stays in `secondary`.
  The vault's `oauth:kimi` sign-in and `apikey:kimi-code-plan-cn` key read these
  same windows. Either older Kimi coding key family takes precedence over the
  sign-in, which takes precedence over `apikey:kimi-code-plan-cn`. The sign-in's
  entry names the account only when the vault listing does.
- **`kimi-for-coding`** and **`kimi`** publish the membership's monthly total as
  the named extra `kimi-monthly`, with `windowKind: "monthly"` and no
  `windowMinutes`, whether the coding usage API or a web session supplied it.
  For `kimi-for-coding`, the usage API's reading wins when both have one.
  **A missing `kimi-monthly` means the monthly total is unknown, not free.** With
  only the coding credential, Kimi can leave the monthly total out of its reply
  while it refuses calls because that limit is reached, so the five-hour and weekly
  windows can show room that is not usable. A `cookie:kimi.com` deposit can
  supply the total; when that optional request fails, or several deposits leave
  open which one belongs to the coding credential, the total is missing again
  and the entry carries no error. A month whose stated end has passed is not
  published either, from any of the three replies that can state one, so a full
  month that is over never reads as a stop. If it was the only window, the entry
  is `no_quota_reported`.
- **`vercel-budget`** publishes one `primary` window for the user's personal AI
  Gateway budget, including a cumulative budget with no reset, length or kind;
  see [7.13](#vercel-and-vercel-budget-the-team-balance-and-a-personal-budget).
- **`elevenlabs`** publishes one `primary` window for the subscription's
  character allowance (`modelScope: "all"`), resetting at the reported
  `next_character_count_reset_unix` when one is given. It reads `apikey:elevenlabs`
  or `apikey:elevenlabs:<label>` from the vault (`source: "vault"`), sent as
  `xi-api-key` only to `https://api.elevenlabs.io/v1/user/subscription`. Without a
  listed vault key it reads `ELEVENLABS_API_KEY`, then `XI_API_KEY`
  (`source: "api"`), at `ELEVENLABS_API_URL` when that variable is set. When both
  an environment key and `ELEVENLABS_API_URL` are set, that environment pair
  goes first: `ELEVENLABS_API_URL` belongs to the environment key and never
  receives a vault key. A vault deposit with no key is `credential_unusable` and
  sends nothing; no key anywhere is `credential_absent`. Each listed key has its
  own line. Reading the
  subscription needs ElevenLabs' `user_read` permission: a 401 or 403 whose
  `detail.code` or `detail.status` names `missing_permissions` or
  `insufficient_permissions` (`code` before `status`, string or null only) is
  `credential_rejected` and is never reported to the vault, because the key is
  still live. Other 401s on a vault key are `credential_rejected` and reported
  once; 403s are `credential_rejected` and not reported. 429 and 5xx are
  `upstream_failed` and keep the last reading served. Verified with
  [CodexBar v0.88.3](https://github.com/steipete/CodexBar/blob/v0.88.3/TestsPlugin/ElevenLabsPluginTests.swift)
  subscription and refusal fixtures and loopback stubs; the allowance and its reset
  also with a real key, the refusals not. Tests:
  `a_vault_key_wins_over_the_environment_key`,
  `the_environment_key_works_when_the_vault_has_none`,
  `an_own_environment_address_and_key_belong_together_and_never_touch_vault_keys`,
  `only_a_rejected_vault_key_401_is_reported_and_missing_rights_never_are`,
  `two_elevenlabs_keys_refuse_the_real_provider_without_sending_any_key`.
- **`soniox`** publishes one `primary` window for an organization's monthly
  budget, only when the budget is positive; see
  [7.14](#soniox-an-organizations-prepaid-balance-and-monthly-budget).
- **`chatbox`** publishes one `primary` window for a usable Chatbox AI plan,
  with the stated next refresh as `resetsAt` only when it is still ahead and
  before the license ends, and neither `windowMinutes` nor `windowKind`; its
  other allowances are pools. See
  [7.15](#chatbox-a-licenses-plan-window-and-its-separate-credit-pools).
- **`stepfun`** publishes the rolling five-hour window as `primary` and the
  weekly one as `secondary` when the reply states a live reset for either.
  Otherwise it is a credit plan when the reply states a credit rate (inside
  `plan_credit_rate_limit` or at the root, as International does), lists credit
  buckets, or has `plan_family: 2`. A credit plan publishes one `primary` window
  with neither `windowMinutes` nor `windowKind`. `usedPercent` is weighted from
  the buckets when all of them are readable, otherwise from the subscription
  rate, then the top-up rate, then the root rate. `resetsAt` is the
  subscription's stated reset, never a bucket's. An unreadable balance publishes
  no window. Accounts from mainland China and International both have
  `provider: "stepfun"`, and the entry doesn't say which service answered.
  Checked against CodexBar v0.88.0 fixtures only.
- **`doubao`** with a Volcengine signing pair reads the Coding Plan and the Agent
  Plan, two separate allowances that are never added up. A single active plan
  uses `primary` (5 hours), `secondary` (week) and `tertiary` (month). With both,
  the Coding Plan keeps those slots and the Agent Plan's windows are the named
  extras `agent-5h`, `agent-weekly` and `agent-monthly`. **An Agent Plan's window
  can thus move between a slot and an extra** when a Coding Plan starts or ends.
  Agent Plan windows carry `windowKind`, `usedCount` and `totalCount` (a
  fractional count is left out), and no `modelScope`. A quota that is missing or
  not above zero is no window, never 0%. If one plan can be read and the other
  request fails, the entry is that failure rather than half of the account's
  limits. Without an active plan the Ark key is read when there is one,
  otherwise the entry is `no_quota_reported`. The daily Agent Plan quota Ark also
  states is not published. Fixture-verified only.
- **`doubao`** Ark key lane: `primary` comes from the `x-ratelimit-*-requests`
  response headers of a tiny model request, on HTTP 200 and 429. That request can
  use up quota or cost money, so its answer is used for 15 minutes, a missing or
  unreadable quota included. A used-up quota is used no longer than until the reset
  that Ark states, but at least for a minute. `fetchedAt` stays the time of the
  request. A restart or another key asks anew. It needs a readable limit above
  zero and a readable remaining count; a 429 with a limit and no readable
  remaining count is 100% used. Anything less is `decode_failed`, never an
  invented 0% or 100%. An HTTP 200 with 0 requests left is not believed on its
  own, because Ark sends that to some accounts it never limits: insula asks the
  same model once more. If that is a 429, the limit is used up and `primary` is
  100% used. If it is a 200 with requests left, that count is published. If it is
  a 200 with 0 left again, the headers say nothing about the quota and the entry
  is `no_quota_reported`: the key works. Any other failure of the second request
  is published as that failure. The reset header may be an RFC 3339 date, bare seconds, or
  `d`/`h`/`m`/`s`/`ms` components with optional decimals, in any case. A missing
  or not fully understood one leaves only `resetsAt` absent. Fixture-verified
  only.

**Proven by:** `a_monthly_usage_block_publishes_its_percent_without_a_fabricated_cadence`,
`a_page_with_monthly_and_session_blocks_publishes_both`,
`readable_plan_weekly_suppresses_rolling_and_preserves_other_lanes`,
`unreadable_plan_weekly_keeps_rolling`,
`legacy_weekly_and_search_do_not_suppress_rolling`,
`active_team_plan_publishes_one_distinct_credit_window`,
`a_monthly_window_beside_the_rolling_windows_is_an_extra`,
`an_x_subscription_account_publishes_the_weekly_pool_as_primary`,
`an_account_without_the_unified_flag_keeps_its_monthly_window_byte_for_byte`,
`unified_readings_that_are_not_a_current_paid_pool_are_ignored`,
`a_plan_described_only_by_buckets_publishes_its_credit_window`,
`root_credit_fields_publish_the_credit_window`,
`an_international_token_goes_only_to_the_international_service`,
`the_web_monthly_window_names_its_period`,
`normalizes_subscription_stats_into_two_extra_windows`,
`monthly_ratio_pool_decodes_upstream_fixture`,
`web_enrichment_cannot_duplicate_or_replace_coding_monthly_pool`,
`no_usages_retains_complete_legacy_fixture`,
`a_missing_or_malformed_reset_keeps_the_window_without_one`,
`a_429_with_a_limit_and_no_remaining_is_fully_used`,
`unreadable_counts_are_a_decode_error_whatever_the_reset_says`,
`nothing_left_on_http_200_is_believed_only_after_a_refusal`,
`a_failed_recheck_publishes_its_own_error_and_tries_no_other_model`,
`an_agent_plan_alone_takes_the_usual_slots`,
`an_agent_plan_beside_a_coding_plan_becomes_named_extras`,
`one_failing_plan_beside_a_readable_one_is_a_failure`,
`without_an_active_plan_the_ark_key_is_used_or_no_quota_reported`,
`an_ended_membership_month_is_not_published`,
`an_ended_month_from_the_api_key_is_not_published`,
`an_ended_month_from_the_web_session_is_not_published`,
`an_ended_api_month_still_lets_the_web_session_supply_its_windows`.

<a id="breakdown-who-consumed-a-window"></a>

### 6.5 `breakdown`: who consumed a window

`breakdown` is optional on every window. These windows carry it today:

- `claude`'s weekly all-models window (`secondary`, `windowMinutes: 10080`),
  read from `seven_day_breakdown` on Anthropic's `/api/oauth/usage`.
- the monthly total (`kimi-monthly`) of `kimi-for-coding` and `kimi`, with one
  row, `limit_month_code`: the part Kimi Code used. The rest was used by other
  benefits of the same Kimi membership, so this row alone does not sum to 100.
  It is not a limit of its own. A row whose own stated end has passed is left
  out. The row has the same key and meaning whether the
  total came from the API key's reply (`limit_month_code`) or from a kimi.com web
  session (`kimiCodeUsedRatio`), and always comes from the reply that supplied
  the total.

The Claude form:

```json
"breakdown": {
  "asOf": "2026-09-27T08:37:37.083733+00:00",
  "windowStartedAt": "2026-09-23T14:00:00.060894+00:00",
  "rows": [
    { "key": "claude_code", "sharePercent": 100 },
    { "key": "chat", "sharePercent": 0 },
    { "key": "cowork", "sharePercent": 0 },
    { "key": "other", "sharePercent": 0 }
  ]
}
```

- **`sharePercent` is a share of consumption, not a used percent.** Claude's rows
  sum to about 100 whatever the window's `usedPercent`; the part of `usedPercent` a
  surface accounts for is `usedPercent * sharePercent / 100`. Every published
  share is within 0..=100.
- **`key` is the upstream's category key, verbatim** and open-ended. Handle
  keys you do not know. The upstream's `display_name` is not carried; a row
  without a key is dropped.
- **Absence means unpublished, never zero.** No `breakdown` means the upstream
  sent none, sent one this module could not read, or sent no usable rows. A row
  without `sharePercent` had no usable figure. A malformed split never fails
  the fetch. `asOf` (when the split was computed) and `windowStartedAt` (when
  its window began, which places a split relative to a reset) are each omitted
  when unstated.
- Which key traffic from third-party OAuth clients is attributed to is not
  documented by Anthropic; do not build on a mapping without confirming it for
  your own traffic.

**Proven by:** `a_breakdown_row_without_a_percent_publishes_no_share_not_zero`,
`a_malformed_breakdown_publishes_no_split_and_leaves_the_windows_alone`,
`the_code_part_of_the_monthly_total_is_a_breakdown_and_never_a_window`,
`the_web_code_share_has_the_api_form_and_is_never_a_window`,
`an_unusable_web_code_share_leaves_the_monthly_window_alone`,
`the_api_monthly_total_never_borrows_the_web_code_share`,
`the_membership_code_share_is_a_breakdown_and_never_a_window`,
`an_unusable_membership_code_share_leaves_the_monthly_window_alone`,
`an_ended_code_share_leaves_a_live_month_without_a_split`.

<a id="100-used-does-not-mean-requests-are-being-refused"></a>

### 6.6 100% used does not mean requests are being refused

`usedPercent` is a capacity reading, not an enforcement state. A provider can
serve past a reported 100% (soft limits, grace, an allowance the figure does
not cover), and can refuse below it (an enforced cap that differs from the one
the figure is computed against, for example after a plan change). **No field on
this wire states that a provider is refusing requests.** Treat 100% as *expect
no headroom* and let the provider's own error prove refusal.

<a id="usedpercent-can-be-lower-than-what-the-provider-reported"></a>

#### `usedPercent` can be lower than what the provider reported

Everything in this part belongs to the older settings `codex.auto_use_resets`,
`codex.redeem_on_account_wall_min_reset_secs` and `claude.auto_use_resets`. Once
`codex.saved_resets` is set, with any of its values, there is no relaxation:
`usedPercent` is OpenAI's own figure and `rawUsedPercent` is absent.
[The next part](#saved-resets-one-rule-for-chatgpt-and-claude) has the rule that
then applies.

Codex grants banked quota-reset credits (`savedResets`), and when
`codex.auto_use_resets` is above zero this module may spend one. It spends one
in exactly two cases:

- **the account is at its wall**: the upstream itself reports the limit as
  reached. A `usedPercent` near 100 is not the wall, and a response that does
  not say whether the limit is reached is treated as not at the wall. Even then
  by default the credit is kept while any other account of the provider may have room: one
  whose fresh reading does not report its limit reached, or one not read
  recently. At most one account redeems at a time; among several walled
  accounts it is the one whose own reset is furthest away;
- **a credit is about to expire**, within the configured window, whether or not
  the account is at its wall, because an expired credit is lost either way.

A request whose answer never came is sent again under its own id. While its credit
is still listed, or if the request named none, that happens only when a new use would
be allowed now (the account is at its wall, or the credit is about to expire) and at
least ten minutes after every other request: if the first one never arrived, the
repeat is what uses the credit. Once the credit is gone from the list, the repeat is
harmless and needs neither.

With [`codex.redeem_on_account_wall_min_reset_secs`](installing.md#configuration)
above zero, the wall trigger can also apply despite a sibling with room or an
unknown reading. The walled account must report a saved reset, and the latest
`resetsAt` among its windows at their limit must be at least that many seconds
away. If any such window lacks a reset time, the exception does not apply.
Among accounts that qualify for the exception, the one with the latest such
reset redeems first. The exception does not arm redemption, change the expiry
trigger, or bypass the spending limits. Redemption restarts the window at the
time of redemption instead of keeping the account's original reset schedule.

While an account holds an unspent credit and is clear of its wall by a margin
(the upstream affirms the limit is not reached and every window is below 99%),
its published `usedPercent` is **zero**, and the upstream's figure moves to
`rawUsedPercent`. A window at 99% or more is always published as reported. The
relaxation is applied at read time and only to a fresh, healthy entry.

- `usedPercent` is the effective number: pace, route and price on it.
- `rawUsedPercent` is what the upstream said: show it where a zero beside real
  consumption would look like a bug. Do not pace on it; routing away from an
  account with a credit to spend wastes the credit.
- An account can jump from 0% to a high number in one poll when its credits run
  out or the conditions stop holding. That is a correct reading.

Claude also publishes a `savedResets` inventory. This module spends a Claude
saved reset when a caller asks through `usage.use_saved_reset`. When
[`claude.auto_use_resets`](installing.md#configuration) is above zero (it is off
by default), it also spends one that ends within that many seconds. Claude must
say that the reset can be used now, and a window that it restores must be at
least 1% used:

- `session`: the 5-hour window;
- `weekly`: the weekly window for all models;
- `full`: either of these two;
- `model_weekly`: a weekly window of one model (`extraRateWindows`).

If several resets meet these conditions, the one that Claude names as its next
reset is used first. If Claude names none, the one that ends first is used. If
Claude names one that does not meet the conditions, nothing is sent. A reset in
its last 60 seconds is not used, because the request could arrive too late.

Anything unknown means that nothing is used: an end time that cannot be read, a
missing `usable_now`, settings that cannot be read or applied, or an organization
that cannot be determined.

An earlier request comes first. If Claude has not decided it, it is repeated
under its own id and grant, unless Claude still lists that grant in a form that
cannot be read. If Claude declined it (`ineligible` or
`unavailable`), it is repeated only for the same grant. For another grant it is
marked abandoned and the new request starts. Either way at least 30 minutes pass
between two requests.

Claude can answer `not_limited`: that reset works only while its limit is
reached. Nothing was used, so the reset is asked for again after the 30 minutes,
under a new request id that ends in a number (`-2`, `-3`, ...). `reset` and
`already_used` are final.

When a reset inside the time limit is not used, the log says why, once until the
reason changes:
`claude reset withheld for account_id=<id> reason=<code>: ...`. The codes are:

| Code | Meaning |
|---|---|
| `window_not_used` | no window that the reset restores is at least 1% used |
| `not_usable_now` | Claude does not say that the reset can be used now |
| `not_next_grant` | Claude names another reset as the next one |
| `spend_bound` | a request for this account was sent in the last 30 minutes |
| `limit_not_reached` | Claude answered in the last 30 minutes that this reset needs its limit reached (`not_limited`) |
| `backoff` | the last automatic request failed; it waits until the cooldown that Claude stated ends, or for 30 minutes |
| `pending` | an earlier request is not finished, and its own reset does not meet the conditions or cannot be read |
| `already_answered` | the request for this use has its final answer |
| `account_changed` | the credential now belongs to another account; tried again after 5 minutes |
| `lookup_failed` | the credential or the organization could not be read; tried again after 5 minutes |
| `journal_unusable` | the redemption journal could not be read or written |

The account does not have to be at its limit. After each automatic request the
account is polled again at once. Both ways to spend share the
30-minute bound and the journal. Claude windows are never relaxed: `usedPercent`
is always what Claude reported.

**Proven by:** `relaxation_is_read_time_only_and_expires_at_the_freshness_horizon`,
`degraded_slots_and_other_providers_never_relax`,
`real_codex_account_spends_its_reset_only_once_its_limit_is_reported`,
`an_absent_limit_reached_is_not_the_wall`,
`a_walled_account_withholds_when_sibling_is_stale_or_unaffirmed`,
`account_wall_policy_live_reload_posts_once_with_a_roomy_sibling`,
`the_expiry_trigger_still_spends_on_an_account_not_at_its_wall`,
`redemption_journal_reuses_pending_id_after_restart`,
`a_repeat_that_could_use_a_credit_needs_what_a_new_use_needs`,
`an_expiring_weekly_grant_is_used_once_under_its_deterministic_id`,
`of_two_qualifying_grants_the_one_named_next_is_used_first`,
`nothing_is_sent_while_the_grant_named_next_does_not_qualify`,
`automatic_use_is_off_by_default_and_at_zero`,
`the_time_window_opens_at_the_setting_and_not_before`,
`the_time_window_closes_sixty_seconds_before_the_end`,
`the_time_window_includes_the_setting_and_excludes_sixty_seconds`,
`a_pending_request_whose_grant_is_unreadable_is_not_repeated`,
`a_failed_lookup_is_tried_again_after_five_minutes`,
`no_spend_when_the_end_time_is_unreadable`,
`no_spend_when_usable_now_is_missing`,
`no_spend_when_the_settings_cannot_be_read_or_applied`,
`no_spend_when_the_organization_cannot_be_determined`,
`a_declined_request_is_not_repeated_for_a_different_grant`,
`a_declined_request_for_the_same_grant_is_repeated_once_in_30_minutes`,
`a_manual_and_an_automatic_use_block_each_other_for_30_minutes`,
`not_limited_first_and_reset_later_uses_the_grant_once`,
`the_number_of_a_request_after_not_limited_survives_a_restart`,
`a_lost_reply_after_not_limited_repeats_the_newest_id`,
`the_published_reading_is_the_same_with_the_setting_on_and_off`.

<a id="saved-resets-one-rule-for-chatgpt-and-claude"></a>

#### Saved resets: one rule for ChatGPT and Claude

`codex.saved_resets` and `claude.saved_resets` say when insula uses a saved reset
by itself: `by_hand` (never), `before_expiry`, or `when_work_stops`, which
includes the second. The rule is the same for both providers. Every state that
isn't clear ends in using nothing.

**At its limit.** For ChatGPT only OpenAI's own `limit_reached` counts. A window
at 100% without it isn't at its limit, whether OpenAI says `false` or nothing.
Without AI Model Routing such an account can stay like that until OpenAI refuses a
request. For Claude it's a window at 100%: the five hours, the week, or a model's
week that the waiting work counts against. Only Claude's exact figure counts for that.
Claude rounds its whole percent up, so a whole 100 without the exact figure can stand
for 99.1, and the account counts as one with room. That holds also when another of its
windows is at an exact 100%: nobody knows then which limits a reset would have to end.

**Which reset fits.** It must bring back every limit that is reached. For ChatGPT a
credit fits when the week is reached, and never for the five hours alone. For
Claude:

| At its limit | Kinds that fit |
|---|---|
| the five hours only | `session` |
| the week only | `weekly`, `full` |
| both | `full` |
| a model's week only | `model_weekly` |

Claude must say that the reset can be used now, and if it names a next reset, only
that one is used. A reset in its last 60 seconds is not used.

**When work would stop** (`when_work_stops`). Every account of the provider that
insula knows must be at its limit, by insula's own poll of the last minute. An
account that can't be read may have room. One whose sign-in the provider (HTTP
401) or the vault rejected doesn't count. The first account to come back must be
at least three hours away. The account that comes back last gets the reset, and on
it the reset that ends first is used. AI Model Routing says when work waits, with
[`usage.request_saved_reset`](#usagerequest_saved_reset-routing-asks-insula-decides).
If it hasn't called insula in the first ten minutes after the start, insula
applies the rule itself after its polls, until routing calls.

**Before it expires** (`before_expiry` and `when_work_stops`), whatever the other
accounts have:

- the account is at its limit for three more hours or longer, and a fitting reset
  ends within 48 hours;
- a reset ends within 2 hours, and a limit that it brings back is at least 1% used.
  For ChatGPT that is the week.

Of several accounts the one whose reset ends first is served first, and if they end
together, the one whose limit comes back last.

**Bounds.** At most one use in 10 minutes per provider and in 30 minutes per
account. Every request counts, also a manual one and one that used nothing. A
person's own press isn't held back by the 10 minutes.

**An answer that never arrives.** insula sends the same request again under the
same id, after 1, 2, 4, 8, 16 and then every 30 minutes, also after a restart. It
does so only if the reset is gone from the list, so that a repeat is harmless, or
if insula would decide the same use again now. For that it doesn't wait for AI Model
Routing to ask again, nor for the ten minutes after a start: the accounts, the
setting and the bounds decide, and the reset can be used while no work waits.
Meanwhile it starts no other use for that provider for 30 minutes.

insula names the reset that it uses (`credit_id`, `grant_id`). The only exception is
a [press for a ChatGPT reset](#usageuse_saved_reset-explicit-phone-redemption) while
the account's list can't be read. After a use it
reads the account again at once. The person gets a notice from the module that keeps
notices, never with an email address. On orderly shutdown, insula logs the provider
for each notice whose delivery was not confirmed, without naming the account.

The log has one line per new use, with what it was decided on, because the poll
afterwards replaces that reading: the reset's kind and end, the windows with their
percent and return time, and the age of the oldest reading. For work that would
stop these are the windows at their limit, and before the end those that the reset
brings back. The line has no reset id.

**Proven by:** `only_a_reset_that_brings_back_every_limit_fits`,
`an_account_with_room_that_is_not_listed_prevents_the_use`,
`chatgpt_at_100_percent_without_openais_word_has_room`,
`chatgpts_only_window_is_the_limit_that_is_reached`,
`a_rounded_100_is_not_the_limit`,
`the_account_that_comes_back_last_uses_the_reset_that_ends_first`,
`one_use_in_ten_minutes_per_provider_and_in_thirty_per_account`,
`a_use_in_doubt_is_repeated_under_its_id_after_a_restart`,
`once_routing_has_called_only_its_question_counts` and
`the_zero_percent_relaxation_belongs_to_the_older_setting`.

<a id="an-exhausted-window-may-carry-no-reset-at-all"></a>

### 6.7 An exhausted window may carry no reset at all

`resetsAt` is never fabricated. A window is published from its percent alone,
and a reset only when the upstream reports one, so **a window at 100% with no
`resetsAt` is a legal shape**. At least one upstream moves the reset out of an
exhausted window's block, and others omit it. A live sample rarely shows this
case, which is not evidence that it cannot occur.

A stated reset that can't be a reset counts as none. Servers send `0`,
`1970-01-01T00:00:00Z` or `0001-01-01T00:00:00Z` for a quota with nothing
scheduled. The shared epoch-seconds conversion drops every value at or before the
Unix epoch, as do the date strings of `antigravity`, `doubao` and `kilo`; the
window stays.

Any logic that sorts or selects on reset time must decide what an absent reset
means. Treating it as "soonest" makes a provider with no evidence of recovery
win every retry; treating it as "never" excludes it from recovery permanently.

### 6.8 `mimo`: regional Token Plan credits

A Token Plan key is sent as a Bearer token on `GET /v1/platform/token_plan`
only to the origin named by its vault family:

| Vault family | Origin | `apiProvider` |
|---|---|---|
| `apikey:xiaomi-token-plan-cn` | `https://token-plan-cn.xiaomimimo.com` | `xiaomi-token-plan-cn` |
| `apikey:xiaomi-token-plan-sgp` | `https://token-plan-sgp.xiaomimimo.com` | `xiaomi-token-plan-sgp` |

Both lanes publish `provider: "mimo"` with no `account`: the response does not
verify an owner and a credential suffix is not an identity. Each listed key
has its own row, including errors, and the keys outrank the console sessions.
There are no redirects or cross-region retries. With no key, the console
sessions below serve without `apiProvider`.

The primary window carries the exact used and total credit counts. A MiMo
Token Plan `usedCount` may exceed `totalCount`: this is measured overage,
and `usedPercent` remains 100. The key lane emits no `rawUsedPercent` or spend
pool. The period's reported end is `resetsAt` in UTC; `windowMinutes` appears
only if both boundaries give a positive whole number of minutes. No window
kind is inferred. A valid zero allowance is `no_quota_reported`; a missing
or invalid count or invalid boundary is `decode_failed`, never a zero reading.
HTTP 401 is `credential_rejected` and is reported to the vault with the served
record version. A 403 is `upstream_failed` (permission to read quota may be
missing) and is not reported; other non-200 statuses are also `upstream_failed`.

**Console session.** With no key, a `cookie:mimo.mi.com[:<account>]` deposit reads
`https://mimo.mi.com/api/v1/tokenPlan/usage`. The primary window is `monthly`
and carries a percentage without counts. `resetsAt` comes from a second request,
`/api/v1/tokenPlan/detail`, which runs beside the first for at most 3 seconds. If
it fails, is refused or is too slow, the usage is published without `resetsAt`.
Only the usage request decides the row's error: HTTP 401, 403, a redirect to the
sign-in page or a web page answered with HTTP 200 is `credential_rejected`, never
reported to the vault. A deposit
without `mimo-mi-st_serviceToken` or `userId` is `credential_absent`; one with
two different values for a cookie insula sends is `credential_unusable`. Neither
is sent.

MiMo moved its console from `platform.xiaomimimo.com` to `mimo.mi.com`, and old
sessions don't work there. Any number of `cookie:xiaomimimo.com` deposits publish
one `credential_unusable` row that asks for a session of `mimo.mi.com`.
insula neither reads nor sends them, and ignores them completely once a
`cookie:mimo.mi.com` deposit or a Token Plan key is listed.

**Proven by:** `selected_regional_key_owns_the_row_and_uses_only_its_endpoint`,
`vault_read_failure_does_not_fall_back_to_cookie`,
`both_keys_outrank_the_cookie_and_cookie_alone_keeps_its_lane`,
`a_token_plan_key_does_not_follow_redirects`,
`refusals_fail_the_key_lane_and_only_401_reports_the_served_record`,
`exhausted_and_over_cap_credit_counts_are_preserved`,
`mimo_primary_can_report_exact_overage_but_the_other_bounds_hold`,
`only_exact_reported_utc_boundaries_define_the_period`,
`missing_or_invalid_counts_and_dates_do_not_become_usage`,
`zero_allowance_reports_no_quota_without_inventing_a_window`,
`the_console_gets_only_its_own_cookies_with_its_origin_and_referer`,
`an_incomplete_or_mixed_session_is_refused_without_a_request`,
`a_refused_usage_request_fails_the_row_and_never_reaches_the_vault`,
`a_sign_in_page_with_http_200_means_the_session_has_ended`,
`a_failing_detail_request_still_publishes_the_usage`,
`a_slow_detail_request_still_publishes_the_usage`,
`the_two_console_requests_run_side_by_side`,
`a_failed_usage_request_does_not_wait_for_the_detail_request`,
`old_console_sessions_ask_for_a_new_sign_in_without_being_read`,
`an_old_console_session_is_ignored_beside_a_new_one`, and
`a_plan_key_keeps_first_place_over_both_console_families`.

### 6.9 `mistral`: API and Vibe budgets

`mistral` publishes `apiProvider: "mistral"`. Deposit a plain API key with
`see_org_inference_usage` as `apikey:mistral` or `apikey:mistral:<account>`.
The deposit suffix labels a key, not a verified account. Insula sends each key as `x-api-key` only on
`GET https://api.mistral.ai/v1/billing/budget`. It does not follow redirects,
read an environment key or browser session, or make a model request.

- `api_budget` is `usage.primary`; `vibe_budget` is the named extra window
  `mistral-monthly-plan` (title `Monthly Plan`). Each uses its reported
  `usage_percentage`, capped at 100. A readable `reset_at` supplies `resetsAt`.
  Neither the title nor a reset date establishes a cadence, so `windowMinutes`
  and `windowKind` are absent. These are allowances, not prepaid money: no
  `spend` pool, monetary amounts, or inferred counts are published.
- The budgets are validated independently. A valid budget is served even if its
  sibling is absent, null, or malformed. An omitted window does not mean zero
  usage. If both budgets are absent or null, a 200 reply means
  `no_quota_reported`. If the JSON is unreadable, is not an object, or has a
  malformed non-null budget and no valid budget, it means `decode_failed`.
- An HTTP 401 is `credential_rejected` and is reported to the vault with the
  served record version. A 403 is `credential_unusable` (somebody has to give the
  key budget access) and does not invalidate the key. Other non-200 statuses are
  `upstream_failed`. No refusal quotes the body or key.

Unlike [CodexBar v0.87.0](https://github.com/steipete/CodexBar/blob/v0.87.0/TestsLinux/MistralBudgetAPITests.swift),
insula deliberately distinguishes permission refusal from a dead key and an
unreadable reply from a reply without budgets. Verified with the tagged test
data and local mock responses, not a live account.

### 6.8 `unmeteredPools`: quota the provider doesn't measure

Some accounts have quota that the provider states exists but never measures.
The first known case is a Google Workspace (enterprise) Antigravity login:
Google's quota answer for it has no usage figures, only a note that Gemini use
"draws from your quota" and that third-party models are "billed
pay-as-you-go". Such pools are listed in `usage.unmeteredPools`:

| field | meaning |
| --- | --- |
| `id` | stable id, unique in the entry (`gemini`, `3p` for Antigravity) |
| `title` | display name for the kind of pool (for Antigravity, insula's own fixed names, never copied from the provider) |
| `charge` | `included` (covered by the plan, usage unknown) or `pay_as_you_go` (every use is billed). Open: read an unknown value as `pay_as_you_go` |
| `modelScope` | as on a window |

- A pool listed here is **neither 0% nor 100% used**. Show it as "quota
  unknown" (`included`) or "pay as you go". Never count it in a utilization
  sum.
- An entry whose usage has only unmetered pools is a reading, not a failure:
  it carries no `errorClass`, has `fetchedAt`, and counts toward
  `completeProviders`.
- A router treats an `included` pool as usable until its own record says the
  account is exhausted, and never chooses a `pay_as_you_go` pool by itself.
- Antigravity publishes only the two group kinds above this way. Any other
  bucketless group is left out, because guessing `included` could send paid
  work to it.
- Samples, one with an unknown `charge`: `test-vectors/quota-wire-v5/`.

<a id="spend-is-money-and-it-fails-in-the-opposite-direction-from-a-window"></a>

## 7. Spend pools

Some providers sell credit beside a plan, or instead of one. Credit is an
amount with no period (no percentage, no reset, no window length), so it is
published separately as `spend`, never as a window:

```json
"spend": [
  { "id": "granted_balance",   "label": "Granted credit",
    "funding": "granted",   "basis": "reported",
    "remaining": { "minor": 0,    "exponent": 2, "unit": "CNY" } },
  { "id": "topped_up_balance", "label": "Purchased credit",
    "funding": "purchased", "basis": "reported",
    "remaining": { "minor": 2402, "exponent": 2, "unit": "CNY" } }
]
```

Over-consuming a window gets an account throttled until it resets.
Over-consuming a balance gets it **billed**, so nothing in a pool is a
percentage and nothing carries a window's semantics.

`claude-console` publishes each non-expired, positive-sized credit grant as a
reported pool, in subscription / purchased / other promotional order. Subscription
API credit uses `funding: subscription`, purchased tranches use `purchased`, and
other promotional tranches use `granted`. Exhausted remainders stay at zero; a
negative remainder is clamped to zero. The aggregate balance appears only when
the response lists no grants, never beside its constituent grants. `usage` has
no rate windows. Grant expiry is not a reset: it is published as `expiresAt`,
never `resetsAt`. Monthly spend
is not fetched because the wire has no field for cumulative spending this month.

### TypeSafe billing balance

`typesafe` reads `GET https://console.typesafe.ai/api/billing/overview` using
only a vault `cookie:console.typesafe.ai[:<account>]` request-header deposit.
There is no browser extraction, environment or API-key lane: `apikey:typesafe`
cannot read billing and remains unrouted. Capture against the API URL in the
cookie table, not the older `/settings/billing` page. A browser-style user agent
avoids the console's rejection of command-line user agents. Redirects are never
followed, even to another route on the same host, so the flattened cookie header
is sent only to the billing endpoint.

The reading publishes exactly one reported USD pool, `id: balance`, with
`funding: unknown` and exact `billing.balance` as `remaining`, including zero.
The aggregate and its grants overlap; grants are never added as separate pools.
`expiresAt` is set only when exactly one grant has positive remaining credit and
a readable expiry; otherwise it stays absent because one grant's expiry does
not date the whole aggregate. There is no total, spendability flag, reset or rate
window. `spent` and `cycleLabel` describe consumption, not remaining capacity,
and are not published. Optional upstream `plan` is `accountInfo.planType`.
The response supplies no account identity, and a deposit suffix is not one.

HTTP 401, an explicit login redirect/final URL, or a login HTML response means
`credential_rejected`. A 403 means `upstream_failed`, not a dead session;
429 and server failures are also transient. A non-login route redirect, non-login
HTML or unreadable billing payload means `decode_failed`, never absent credit
or a fabricated zero. Refusal bodies are not echoed and cookie lanes never
report authentication failures to the vault.

Verification is limited to CodexBar v0.84.0 fixture data and local transport
fixtures, not a live TypeSafe session.

**Proven by:** `billing_is_one_exact_reported_balance_not_spent_or_summed_grants`,
`zero_negative_and_high_precision_balances_remain_exact`,
`only_one_positive_grant_with_readable_expiry_dates_the_aggregate`,
`missing_or_unreadable_payloads_are_decode_failures_not_absence_or_zero`,
`login_evidence_is_rejected_but_permission_and_integration_failures_are_not`,
`billing_get_uses_the_deposit_and_browser_ua_without_inventing_identity`,
`cookie_header_is_never_forwarded_to_any_redirect_destination`,
`refused_bodies_never_echo_secrets_or_report_cookie_auth_to_the_vault`.

### OpenAI Platform API credits

`openai-platform` reads only `GET /v1/dashboard/billing/credit_grants` at
`api.openai.com`, with a browser session key (`sess-…`) sent as a Bearer token
from vault `apikey:openai-session` or `apikey:openai-session:<account>`. This
lane is live-verified. Ordinary API keys and organization Admin keys are
refused by the endpoint; `apikey:openai` and `apikey:openai-admin` deliberately
route nowhere. There is no environment or local-file lane. Session keys never
route to `codex`, which reads ChatGPT subscription credentials.
The polling interval is fifteen minutes per credential.

Each successful reading publishes one reported `spend` pool, `id: credits`,
`label: API credits`, with exact USD decimal amounts: `remaining` is
`total_available` and `total` is `total_granted` only when positive. The
aggregate does not identify its funding, so `funding` is `unknown`.
`expiresAt` is the earliest strictly future grant expiry, when present (integer
and fractional epoch seconds are accepted);
expired grants do not contribute an expiry. There are no rate windows or
`resetsAt`. Organization costs are not fetched.

Only an account identity supplied by the vault is used; the deposit's account
suffix is not an identity. Set the OpenAI user id and email on the vault record
to identify accounts. A session with no account has its own row with its vault
`credentialRef`, including on failure. No `apiProvider` inference-provider slug
is assigned. Separate sessions may read the same organization's balance. Do not sum them.

HTTP 401 means `credential_rejected`, but is not reported as an auth failure to
the vault: browser sessions cannot be refreshed there. HTTP 403 remains
`credential_unusable`. The upstream message is
preserved in `error`, with key material redacted. HTTP 429, 5xx and transport
failures mean `upstream_failed`; an unparseable successful body means
`decode_failed`. Per-credential outcome changes log the vault id, HTTP status
(absent when no response arrived), and non-2xx `message`, `type`, `code` fields,
never the bearer or balance amounts. Session keys can act on the whole
organization: grant exact `read` and `list` operations to `reserved:insula`,
never through a category. See [deposit instructions](credentials.md#openai-platform-browser-session-keys).

<a id="amounts-are-integer-minor-units"></a>

### 7.1 Amounts are integer minor units

`{ minor: 2402, exponent: 2, unit: "CNY" }` is 24.02 CNY: `minor / 10^exponent`.
Compare in minor units; binary floats cannot hold decimal amounts exactly.
`unit` is a free string: a currency code where the provider states one,
otherwise the provider's own word for its credits. **Two pools are not
comparable because both carry an amount.**

<a id="funding-says-what-a-pool-costs-to-spend"></a>

### 7.2 `funding` says what a pool costs to spend

| value | meaning |
| --- | --- |
| `granted` | given by the provider; spending it costs nothing |
| `purchased` | bought; spending it costs money |
| `subscription` | included in a plan already paid for |
| `unknown` | the provider separates this pool but does not say what funds it |

`unknown` is a correct answer, not a failure, and it is also how an
unrecognised value from a newer producer should decode. "Spend only free
credit" must mean *only pools stated as `granted`*, never *everything not
stated as `purchased`*.

<a id="basis-says-whether-remaining-is-exact"></a>

### 7.3 `basis` says whether `remaining` is exact

| value | meaning |
| --- | --- |
| `reported` | the provider states this pool's remainder directly — exact |
| `derived` | computed against a consumption figure covering several pools — a **ceiling** |
| `unstated` | not stated, or a value this consumer does not recognise — treat as a **ceiling** |

Providers often report grants per pool and consumption against their sum,
which makes a per-pool remainder underivable.

<a id="spendable-and-what-absence-means"></a>

### 7.4 `spendable`, and what absence means

`spendable` is read from the provider, never inferred from `remaining > 0`: a
pool can be non-empty and closed. The reverse is allowed: for Claude's extra
usage, a used-up limit makes it `false`. When it is absent the provider did not
say:

| Reader | Treat absent as | Why |
| --- | --- | --- |
| about to spend | **not spendable** | spending from a closed pool costs money and cannot be undone |
| rendering to a person | **unknown** | hiding a live pool misleads someone who could act on it |

<a id="decode-funding-and-basis-permissively"></a>

### 7.5 Decode `funding` and `basis` permissively

Both sets will gain values. Decode them as strings or as an enum with a
catch-all. A strict decode of one pool's `funding` fails the whole entry and
takes the account's rate windows with it. An unrecognised `funding` means the
same as `unknown`, and an unrecognised `basis` the same as `unstated`; both
land on the conservative side without special handling.

<a id="finding-out-what-your-build-cannot-decode"></a>

### 7.6 Finding out what your build cannot decode

The wire types live in the `cortexkit-provider-usage` crate, tagged per release
in `cortexkit/commons`. To see what changed since the version you decode
against:

```
git diff cortexkit-provider-usage-v<yours>..cortexkit-provider-usage-v<latest> \
  -- crates/cortexkit-provider-usage/src/lib.rs
```

<a id="absent-empty-and-present"></a>

### 7.7 Absent, empty, and present

- `spend` **absent**: nothing to report about pools, either because the
  provider has none or because the pool fetch failed. Silence.
- `spend: []`: the provider was asked and reports none. A statement, except
  that a `codex` workspace row may still lack its credit limit
  ([7.9](#codex-the-workspace-credit-limit-as-the-individual_limit-pool)).
- **A pool with no `remaining`**: the pool exists and the provider did not say
  how much is in it; its `basis` is `unstated`. Read it as "credits exist,
  amount unknown", never as zero. `codex` publishes this shape for an account
  whose plan has credits but whose balance is `null`.
- **Pools and no windows**: a provider that sells only credit publishes
  `usage: {}` beside a non-empty `spend`, and the entry is healthy. `qoder`
  publishes the same shape for a member with no personal allowance whose
  organization pool has credits left, when the member window would read 100%
  used: that member has nothing to use up, so the window is left out rather
  than shown as full ([section 7.23](#qoder-organization-credits)).
- **A pool without `resetsAt`** means the period was not stated, never that the
  pool does not renew.
- **`expiresAt`** is when unused credit in the pool lapses, as the provider
  stated it. It is not a reset: what is left is lost and the pool does not
  refill. A later grant (next month's plan credit, say) arrives as a separate
  pool. Spend expiring credit first. Absent means not stated, never "does not
  expire". `claude-console` publishes it on every grant that states one.

**Proven by:** `a_null_balance_publishes_a_pool_with_no_amount_and_no_basis`,
`an_absent_has_credits_publishes_no_pool`, `deepseek_pools_are_reported_not_derived`,
`each_grant_publishes_its_expiry_and_no_reset`.

<a id="claude-paid-overage-as-the-extra_usage-pool"></a>

### 7.8 `claude`: paid overage as the `extra_usage` pool

A Claude account with extra usage enabled keeps serving past 100% of its
windows and bills the overage, published as one pool beside the windows:

```json
"spend": [
  { "id": "extra_usage", "label": "Extra usage",
    "funding": "unknown", "basis": "derived", "spendable": true,
    "total":     { "minor": 10000, "exponent": 2, "unit": "USD" },
    "remaining": { "minor": 8723,  "exponent": 2, "unit": "USD" } }
]
```

- `total` is the stated overage limit; `remaining` is that limit minus the
  overage used, never below zero. `basis: derived`, because the provider states
  a limit and a usage figure, not a remainder.
- `spendable: true` means overage is switched on, Claude doesn't report the
  limit as reached, **and** the overage used is below it. `false` means one of
  the three stopped it, which can happen while `remaining` is above zero. The
  amounts count because Claude can keep reporting an open limit after it is used
  up. Absent when none of them closes it and a switch is not stated.
- `funding: unknown` here means post-paid: billed after use. Spending it costs
  money, which is what the conservative reading of `unknown` already assumes.
- No reset: the provider states no period.
- No pool, and `spend` absent, when the provider sends no overage figures, a
  shape this producer cannot read, or a limit and usage in different currencies
  or scales. The windows are published as usual.

**Proven by:** `captured_overage_account_publishes_one_extra_usage_pool`,
`disabled_overage_is_not_spendable`,
`a_used_up_overage_limit_is_not_spendable_whatever_the_switches_say`.

<a id="codex-the-workspace-credit-limit-as-the-individual_limit-pool"></a>

### 7.9 `codex`: the workspace credit limit as the `individual_limit` pool

Codex team and enterprise workspaces can cap each member's monthly credit
spend. When the account reports that cap, it is published beside the windows
and beside any `credits` pool:

```json
"spend": [
  { "id": "individual_limit", "label": "Workspace credit limit",
    "funding": "unknown", "basis": "reported",
    "total":     { "minor": 10000, "exponent": 1, "unit": "credit" },
    "remaining": { "minor": 7495,  "exponent": 1, "unit": "credit" },
    "resetsAt": "2026-10-01T00:00:00Z" }
]
```

- `total` is the workspace's limit and `remaining` what the provider says is
  left, at one exponent. `unit` is the provider's own; no pool is published if
  it names none.
- `funding: unknown`: an admin-set cap is not a grant, a purchase or a
  subscription allowance.
- `spendable: false` when the provider says the limit is reached; otherwise
  absent, which is not a promise that the pool can be drawn on.
- `resetsAt` is the provider's period end for the limit. The pool is still
  published, without `resetsAt`, when the reset is missing or unreadable.
- Amounts keep at most nine decimal places. The provider renders them from
  floats with up to 14 places of noise, so a longer fraction is cut toward a
  floor: `remaining` is never overstated. A negative amount smaller than one
  minor unit floors to `minor: -1`, not zero.
- **A workspace seat whose usage reply states no limit** (`spend_control` is
  present without one, and the plan isn't a personal one) is asked about
  separately: `GET /backend-api/accounts/{id}/spend-controls/current-user/monthly-usage`,
  at most once every 15 minutes per account and person. The answer appears on
  the next poll as this same pool, with two differences: `basis` is `derived`,
  because the provider states the limit and the amount used but not what is
  left, and there is no `resetsAt`, because it states no reset. The amount used
  is rounded up at nine decimal places and an overspent limit has `remaining`
  zero, so what is left is never overstated. A failed request changes nothing
  else in the row, and the last readable limit stays until a later answer
  replaces it.
- **What a missing pool means** depends on the plan:
  - On a personal plan (`guest`, `free`, `go`, `plus`, `pro`, `prolite`,
    `pro_lite`, `promax`, `pro_max`), no
    pool means no limit, and a remembered budget can be cleared. The same holds
    for a workspace plan whose usage reply states a readable limit: the pool is
    there for as long as the limit is.
  - On a workspace plan whose usage reply states no readable limit, a missing
    pool means either that the seat has no limit, or that the limit hasn't been
    read yet (the first poll after a restart) or couldn't be. The row doesn't
    say which, even after a readable answer has said "no limit". Don't clear a
    remembered budget on a missing pool alone.
- **Use without a limit isn't published.** It is spend, not capacity.
- **A limit that is stated but can't be read** (a field missing or not a plain
  decimal) never drops the pool. It republishes the last readable pool of the
  same person in the workspace, or, with nothing remembered (a first reading, or
  after a restart), a pool with `basis: unstated` and no amounts: a budget
  exists, amount unknown.

**Proven by:** `a_populated_individual_limit_publishes_a_pool_with_its_reset`,
`a_null_individual_limit_publishes_no_pool_and_keeps_the_windows`,
`a_reached_limit_marks_the_pool_unspendable`,
`an_unreadable_reset_publishes_the_pool_without_one`,
`an_over_long_wham_fraction_publishes_the_limit_floored`,
`an_unreadable_first_budget_publishes_an_unstated_pool`,
`only_a_workspace_reply_without_a_usable_limit_asks_for_the_monthly_one`,
`a_capped_seat_publishes_its_limit_from_one_request`,
`what_is_left_is_never_overstated`,
`a_seat_is_asked_about_at_most_once_in_fifteen_minutes`,
`the_last_readable_limit_stays_until_a_reply_says_there_is_none`,
`a_refused_monthly_request_changes_nothing_and_is_not_reported_to_the_vault`.

<a id="jetbrains-the-purchased-top-up-as-the-topupquota-pool"></a>

### 7.10 `jetbrains`: the purchased top-up as the `topUpQuota` pool

`fetchedAt` is the quota XML's modification time or the selected log record's
timestamp, not poll time or the log file's modification time. An older reading
can still be served; consumers decide how much age to tolerate. When XML is
unreadable, only a newer quota record from the same IDE may replace it.

JetBrains splits AI quota into a tariff that refills at `nextRefill` and a
purchased top-up that does not renew and is drawn only after the tariff is
spent. The primary window is the **tariff alone** (its `usedPercent`,
`usedCount`, `totalCount`, and `windowMinutes` when the payload states a
period: `PT720H` is 43200). The top-up is a pool:

```json
"spend": [
  { "id": "topUpQuota", "label": "Top-up quota",
    "funding": "purchased", "basis": "reported",
    "total":     { "minor": 207000000, "exponent": 3, "unit": "jetbrains-ai-quota" },
    "remaining": { "minor": 207000000, "exponent": 3, "unit": "jetbrains-ai-quota" } }
]
```

- A window at 100% beside a non-empty pool means the refilling allowance is
  spent and the account is drawing purchased quota.
- `unit` is a label, not a currency.
- No pool, and `spend` absent, when the payload has no `topUpQuota` or states
  it in a form that does not parse exactly. Without a readable `tariffQuota`
  the window is the summed balance, with no `windowMinutes` and no pool.

**Proven by:** `a_spent_tariff_reads_full_while_the_top_up_stays_untouched`,
`an_unreadable_top_up_publishes_no_pool_and_leaves_the_window`.

### 7.11 `ollama`: the credit balance as the `purchased` pool

The page's `Credit balance` and the API's `purchased.balance_usd` publish a
pool `id: "purchased"`, `label: "Credit balance"`, funding `purchased`, in exact
USD minor units. A stated remainder has basis `reported`; an API `purchased`
section with a missing or null amount has no remainder and basis `unstated`,
never a zero balance. No total, `spendable` flag or refill time is inferred.
A page with credits and no rate window is valid.

<a id="cursor-monthly-on-demand-spend-as-the-on_demand-pool"></a>

### 7.12 `cursor`: monthly on-demand spend as the `on_demand` pool

A Cursor account on a unified personal plan (`membershipType` starting with
`unified_`, `limitType: user`) is billed for on-demand use past its plan.
For those accounts only, insula makes one extra request to Cursor's dashboard
(`/api/dashboard/v2/usage-status?scope=user`, same session, 5-second timeout)
and publishes the month's on-demand spend beside the plan window:

```json
"spend": [
  { "id": "on_demand", "label": "On-demand spend (monthly)",
    "funding": "unknown", "basis": "reported",
    "total":     { "minor": 1000, "exponent": 2, "unit": "USD" },
    "remaining": { "minor": 907,  "exponent": 2, "unit": "USD" },
    "resetsAt": "2026-11-01T00:00:00Z" }
]
```

- `total` is the account's monthly on-demand limit and `remaining` that limit
  minus the month's on-demand spend, never below zero, both from Cursor's
  whole-cent figures. `basis: reported`: the spend figure covers this pool
  alone, so the remainder is exact rather than a ceiling.
- `funding: unknown` here means post-paid: on-demand use is billed after it
  happens. Spending it costs money.
- `resetsAt` is Cursor's own end of the monthly period. `spendable` is absent:
  Cursor states no on/off switch in this reading.
- The pool is published only when Cursor marks the reading `available`, both
  cents figures are finite, non-negative whole numbers no greater than 2^53,
  both period dates parse as RFC 3339 times, and the present falls inside the
  period (`periodStart <= now < resetsAt`). A reading for another month is
  never published as this month's.
- **No pool, and `spend` absent**, when the account is on any other plan
  (including a unified team budget, `limitType: team`; no spend request is
  made), or when the extra request fails, times out or returns a reading
  that fails a check above. The plan window and the entry's error class are
  exactly what they would be without the extra request: its failure is never
  the entry's failure.

**Proven by:** `a_unified_account_publishes_the_on_demand_pool_beside_the_window`,
`a_non_unified_account_makes_no_spend_request`,
`a_reading_outside_its_period_publishes_no_pool_and_keeps_the_window`,
`an_unusable_spend_reading_publishes_no_pool_and_keeps_the_window`.

<a id="vercel-and-vercel-budget-the-team-balance-and-a-personal-budget"></a>

### 7.13 `vercel` and `vercel-budget`: the team balance, Token Pass and a personal budget

Vercel's AI Gateway is read by two providers with two credentials, and neither
credential is ever sent to the other's host. They are separate providers
because the balance carries no account identity: as two credentials of one
provider, the identity-less one would collapse both into one unlabelled entry
([9.1](#an-absent-account-is-never-a-statement-that-the-account-is-gone)).
Each entry fails, goes stale and recovers on its own.

**`vercel`**, from the AI Gateway key, sent only to `ai-gateway.vercel.sh`.
The vault reads `apikey:vercel` before `apikey:vercel-ai-gateway`; it reads
`AI_GATEWAY_API_KEY` only when neither family is listed. An unreadable or
rejected preferred key does not switch the reading to another key:

```json
"usage": {},
"spend": [
  { "id": "balance", "label": "Team credit balance",
    "funding": "unknown", "basis": "reported",
    "remaining": { "minor": 9550, "exponent": 2, "unit": "USD" } }
]
```

- `remaining` is the team's balance exactly as stated, at the provider's own
  precision. Zero and negative balances are published as they are.
- `basis: reported`: the endpoint states the remainder itself.
  `funding: unknown`: one figure covers whatever credit the team holds, bought
  or given.
- `balance` has no `total`, `spendable` or `resetsAt`. The endpoint's lifetime
  spend is not the pool's size, a positive balance is not an enable flag, and no
  period is stated.
- There is no account: the key's answer names none.
- A missing or malformed balance is `decode_failed`, never a zero balance.

A team with a Token Pass, Vercel's monthly subscription for featured models,
gets a window and a second pool from the same answer. A team without one
publishes exactly the entry above.

```json
"usage": {
  "primary": { "usedPercent": 31.25, "resetsAt": "2026-11-15T17:00:00Z",
               "windowMinutes": 300, "windowKind": "five_hour" }
},
"spend": [
  { "id": "balance", "label": "Team credit balance",
    "funding": "unknown", "basis": "reported",
    "remaining": { "minor": 9550, "exponent": 2, "unit": "USD" } },
  { "id": "token_pass", "label": "Token Pass monthly credit",
    "funding": "subscription", "basis": "reported",
    "remaining": { "minor": 1234, "exponent": 2, "unit": "USD" },
    "resetsAt": "2026-12-01T00:00:00Z" }
]
```

- **`primary`** is the fixed 5-hour window: `used / limit × 100`, capped at 100.
  The amounts are dollars, not a count of things, so `usedCount` and
  `totalCount` are absent. An idle window has no `resetsAt`, because it starts
  on the next request. A pass without a window, or one with a zero limit, has no
  `primary`.
- **`token_pass`** is what is left of the month's included credit, with the
  month's reset. For some teams Vercel also states the credit granted for the month;
  that exact amount is `total`. There is no `total` when it is missing, unreadable,
  zero, or smaller than what is left. No percentage window is published for the
  month. When Vercel can't say how much is left, `basis` is `unstated` and
  `remaining` is absent.
- **The two limits apply together, and neither is folded into the other.** The
  month can have less credit left than the window: `usedPercent` still describes
  only the window. Check `token_pass.remaining` as well before relying on room
  in the window. Don't add the window to the pool; both draw on the same credit.
- **Reaching either limit is not always a stop.** Vercel documents that a
  standard key then draws on the team's `balance` for eligible requests, which
  costs money. A key limited to the Token Pass is refused instead. The answer
  doesn't say which kind of key read it.
- **An unreadable Token Pass never costs the balance.** The `token_pass` pool is
  still published, without the field that couldn't be read. A window whose
  `used` or `limit` is unreadable is not published. One stderr line names the
  fields, never their values. So a `token_pass` pool without `primary` doesn't
  prove that the pass has no 5-hour window.

**`vercel-budget`**, from an access token and team id (`apikey:vercel-budget`
holding `{"token", "team_id"}`, or `VERCEL_ACCESS_TOKEN` with `VERCEL_TEAM_ID`),
sent only to `api.vercel.com`. It publishes the user's personal budget in that
team as `primary`:

| `refreshPeriod` | `resetsAt` | `windowMinutes` | `windowKind` |
| --- | --- | --- | --- |
| `daily` | next 00:00 UTC | `1440` | `daily` |
| `weekly` | next Monday 00:00 UTC | `10080` | `weekly` |
| `monthly` | the 1st of next month, 00:00 UTC | absent | `monthly` |
| `none` | absent | absent | absent |

- `usedPercent` is `currentSpend / limitAmount × 100`, capped at 100.
- `none` is a cumulative budget that never resets. All three fields are absent,
  and absent here means the allowance does not come back by waiting.
- `account` is the Vercel user id; `accountInfo.orgName` is the team id and
  `accountInfo.email` the user's email when Vercel sends one.
- No budget for this user in the team is `no_quota_reported`, never a 0%
  window.
- The remaining allowance is not what can be spent. Team, project and key
  budgets, or the team's balance, can stop requests first.
- **`vercel-budget` carries no `apiProvider`.** `vercel` publishes the
  models.dev slug `vercel`, and slugs are unique per provider
  ([8.3](#which-field-to-key-on)). A consumer that joins on `apiProvider`
  reaches only the balance. To use the budget for the same gateway, join it by
  `provider`, so the two entries are never double-joined as one.

Both providers' failures take the shared classes: no credential is
`credential_absent`; a deposit that is not the documented JSON, a token without
a team, or a team id outside 1-128 letters, digits, `_` or `-` is
`credential_unusable` and sends nothing; 401 and 403 are `credential_rejected`,
and only a 401 on a vault credential is reported to the vault (a 403 is
Vercel refusing permission, for example a Contributor reading budgets); 429 and
5xx are `upstream_failed` and keep the last reading served; an unexpected
answer, ambiguous budgets, non-Boolean flags, repeated cursors and a 21st page
are `decode_failed`. Both are tested only against fixtures shaped from upstream
CodexBar (`vercel` v0.88.0, the month's size v0.88.3, `vercel-budget` v0.79.0),
not against a live Vercel account.

**Proven by:** `the_documented_balance_is_one_reported_usd_pool_of_unknown_funding`,
`zero_and_negative_balances_are_published_as_stated`,
`a_team_without_a_token_pass_publishes_the_same_bytes_as_before`,
`a_token_pass_adds_its_window_and_pool_and_leaves_the_balance_alone`,
`a_nearly_spent_month_does_not_rewrite_the_five_hour_window`,
`the_window_share_is_exact_capped_and_absent_for_a_zero_limit`,
`unknown_credit_and_an_idle_window_stay_unknown_and_are_not_zero`,
`an_unreadable_pass_keeps_the_balance_and_shows_a_pool_with_no_amount`,
`a_stated_month_size_completes_the_pool_and_changes_nothing_else`,
`a_month_size_without_a_remainder_is_published_alone`,
`an_unreadable_monthly_field_leaves_the_window_and_the_other_field`,
`an_unreadable_window_field_leaves_the_monthly_credit`,
`unreadable_fields_are_logged_by_name_once_until_they_change`,
`each_period_resets_at_its_documented_utc_boundary`,
`a_cumulative_none_budget_has_no_reset_length_or_period`,
`a_budget_names_the_user_by_bare_or_usr_prefixed_id_only`,
`no_budget_for_this_user_is_no_quota_reported_not_zero`,
`neither_credential_ever_reaches_the_other_lanes_host`,
`a_failure_on_one_lane_never_costs_the_other_its_reading`.

<a id="soniox-an-organizations-prepaid-balance-and-monthly-budget"></a>

### 7.14 `soniox`: an organization's prepaid balance and monthly budget

`soniox` reads two answers with one organization API key (`apikey:soniox` or
`SONIOX_ORG_API_KEY`), sent only to `api.soniox.com`:
`GET /v1/organization/balance`, then `GET /v1/organization/usage/monthly`. A
prepaid organization with a budget publishes:

```json
"usage": {
  "primary": { "usedPercent": 6.0, "resetsAt": "2026-11-01T00:00:00Z",
               "windowKind": "monthly" }
},
"spend": [
  { "id": "balance", "label": "Prepaid balance",
    "funding": "unknown", "basis": "reported",
    "remaining": { "minor": 1850, "exponent": 2, "unit": "USD" } }
]
```

- `primary` is the month's spend against the organization's monthly budget,
  `usage_usd / monthly_budget_usd × 100`, clamped to 0-100. It resets at 00:00
  UTC on the 1st of the month after the month Soniox reports, and carries no
  `windowMinutes` because a month has no fixed length. It is published only
  when the budget is positive: a zero budget has no denominator, so there is no
  window rather than a 0% or 100% one.
- The budget is a spending cap, not money held, so it is never a pool.
- The `balance` pool is the prepaid balance exactly as stated, including zero,
  sub-cent and negative amounts. `basis: reported`; `funding: unknown`,
  because Soniox does not say whether the credit was bought or given. No
  `total`, `spendable` or `resetsAt` is stated.
- An organization on invoice billing publishes `spend: []`: its balance is not
  money it holds, so a zero there is never read as exhausted credit. With no
  budget either, the entry is `no_quota_reported`.
- There is no account: the key's answers name none.
- No key is `credential_absent`; a blank deposit is `credential_unusable` and
  sends nothing. 401 and 403 are `credential_rejected`. A 403 means a project
  key or an organization key without the Balance and spend and Usage and
  limits permissions. Only a 401 on a vault key is reported to the vault. 429
  and 5xx are `upstream_failed` and keep the last reading served. Any field
  Soniox's documented shape does not allow (an amount that is not a decimal
  string, a negative spend or budget, a non-Boolean `invoice_billing_enabled`,
  a `month` that is not `YYYY-MM`) is `decode_failed`, never a zero. A balance
  with more than nine decimal places is also `decode_failed`, because amounts
  are published at most at exponent 9.
- Tested against fixtures shaped from upstream CodexBar v0.80.0, not against a
  live Soniox account.

**Proven by:** `a_prepaid_organization_publishes_its_budget_window_and_balance_pool`,
`invoice_billing_publishes_the_window_and_no_balance_pool`,
`a_zero_budget_has_no_window_and_an_exceeded_one_reads_full`,
`invoice_billing_with_no_budget_is_no_quota_reported`,
`malformed_billing_is_decode_failed_rather_than_zero_usage`,
`each_status_maps_to_its_class_and_only_a_vault_401_is_reported`,
`a_vault_deposit_routes_to_soniox_and_replaces_the_environment_lane`.

<a id="chatbox-a-licenses-plan-window-and-its-separate-credit-pools"></a>

### 7.15 `chatbox`: a license's plan window and its separate credit pools

`chatbox` reads one answer with a Chatbox AI license key (`apikey:chatbox` or
`CHATBOX_LICENSE_KEY`), sent only to `api.chatboxai.app` as the whole
`Authorization` header, with no `Bearer` prefix:
`GET /api/license/detail/realtime`. An active plan with rewards, a top-up
and image generations publishes:

```json
"usage": {
  "primary": { "usedPercent": 20.0, "resetsAt": "2026-11-01T00:00:00Z",
               "usedCount": 200.0, "totalCount": 1000.0 }
},
"accountInfo": { "planType": "Chatbox AI Pro",
                 "subscriptionEndsAt": "2027-01-01T00:00:00Z" },
"spend": [
  { "id": "aggregated_reward", "label": "Credits",
    "funding": "granted", "basis": "derived",
    "total":     { "minor": 500, "exponent": 0, "unit": "chatbox-compute-point" },
    "remaining": { "minor": 400, "exponent": 0, "unit": "chatbox-compute-point" } },
  { "id": "expansion_pack", "label": "Top-up credits",
    "funding": "purchased", "basis": "derived",
    "total":     { "minor": 400, "exponent": 0, "unit": "chatbox-compute-point" },
    "remaining": { "minor": 350, "exponent": 0, "unit": "chatbox-compute-point" } },
  { "id": "image", "label": "Image Generation",
    "funding": "unknown", "basis": "derived",
    "total":     { "minor": 20, "exponent": 0, "unit": "chatbox-image" },
    "remaining": { "minor": 17, "exponent": 0, "unit": "chatbox-image" } }
]
```

- **The window is the plan, and only the plan.** `primary` is the single
  `type: "plan"` item of `unified_token_usage_details`, `token_usage /
  token_limit × 100`, clamped to 0-100, with both counts. It is published only
  while the plan is usable: `status` absent or `active`, the license not
  expired, and a positive limit. A trial, an expired, disabled, refunded or
  unrecognised plan, or a zero plan limit publishes no window.
- **The reset is conditional.** `resetsAt` is `token_next_refresh_time` only
  when it is in the future and before the license ends. Otherwise the window
  has no `resetsAt`. Chatbox states when the plan refreshes but never how
  often, so there is no `windowMinutes` and no `windowKind`, even when the
  refreshes happen to be a month apart.
- **The license's end is not a reset.** `token_expire_time` (else
  `expires_at`) is published as `accountInfo.subscriptionEndsAt`, even when it
  is already past. Nothing refills at that time. `planType` is the license's
  `name`.
- **Everything else is a pool, and no pool carries a reset.** These are
  allowances that do not refill with the plan, counted in Chatbox's compute
  points or in images, never money. `basis` is `derived`, because Chatbox
  states a limit and a used figure, and `remaining` is the limit minus the used
  figure, never below zero:
  - `aggregated_reward` (Credits, `funding: granted`): the
    `aggregated_reward_details` counters, or when that object is absent, the
    sum of the non-plan detail items that have not expired.
  - `expansion_pack` (Top-up credits, `funding: purchased`). Upstream shows it
    as a second meter. It is a pool here because it has no period.
  - `image` (Image Generation, `funding: unknown`).
  - `unified_token` (Quota, `funding: unknown`): the combined
    `unified_token_usage` / `unified_token_limit`, published only when the
    answer has no plan item (an older answer). The combined counters already
    include the plan and the rewards, so they are never published beside a plan
    and never add to it. Beside `aggregated_reward` they overlap: do not sum the
    two.
- A pool whose used figure and limit are both zero is not published. With no
  window and no pool left (an expired plan and nothing else, or every
  allowance at zero) the entry is `no_quota_reported`, not a rejected key.
- There is no account: the license key's answer names none.
- No key is `credential_absent`; a blank deposit is `credential_unusable`. A
  key that Chatbox's client would never send (whitespace or control characters,
  or more than 4096 UTF-16 code units) is `credential_unusable` and is not sent. 401
  and 403 are `credential_rejected`, and only a 401 on a vault key is reported
  to the vault. 429 and 5xx are `upstream_failed` and keep the last reading
  served; any other status (a 409 conflict, say) is `upstream_failed` too.
  Refusal bodies are never quoted. An answer that is not a JSON object with a
  `data` object, carries an `error`, has a counter that is not a non-negative
  whole number up to 2^53 − 1, has a second `type: "plan"` item after one
  with readable counters, or states no counter at all is
  `decode_failed`, never a zero.
- Timestamps without a zone offset are read as absent, so a reset never
  depends on the host's time zone.
- Tested against fixtures from upstream CodexBar v0.81.0, not against a live
  Chatbox license.

**Proven by:** `the_fixture_publishes_the_plan_window_and_each_credit_pool_apart`,
`no_pool_ever_carries_the_plan_reset`,
`the_plan_and_the_combined_total_are_never_added_together`,
`trials_and_the_legacy_total_never_invent_a_recurring_plan`,
`expired_disabled_and_unknown_plans_keep_their_pools_without_a_window`,
`an_expired_plan_with_nothing_else_is_no_quota_reported`,
`malformed_answers_are_decode_failed_without_echoing_them`,
`each_status_maps_to_its_class_and_only_a_vault_401_is_reported`,
`a_vault_deposit_replaces_the_environment_lane`.

### 7.16 `litellm`: self-hosted personal, member and team budgets

`litellm` reads a virtual key from `apikey:litellm[:<account>]`, or
`LITELLM_API_KEY` only when no vault deposit exists and `litellm.base_url` is set.
LiteLLM's own tools read that variable too, so on its own it leaves the provider
unconfigured (`credential_absent`). The proxy is chosen separately
in the live-reloaded quota config, shared by all LiteLLM keys on the host:

```json
{"litellm":{"base_url":"https://proxy.example.com"}}
```

There is no URL environment fallback or default public proxy. A trailing `/v1`
is stripped before requesting `/key/info`, then `/user/info` and/or `/team/info`.
The URL must use HTTPS, except HTTP is allowed on localhost, loopback, RFC 1918,
IPv6 unique-local, link-local addresses and `.local` names. Userinfo, query and
fragment are refused as `credential_unusable` without sending the key. All
redirects are disabled, including redirects to another host. Config edits take
effect on the next fetch, not halfway through a sequence of budget requests.

Each positive cap publishes a separate USD money pool with `basis: "derived"`,
`funding: "unknown"`, `total` equal to `max_budget` and `remaining` equal to
`max(0, max_budget − max(0, spend))`. A cap whose spend the proxy doesn't state
keeps its `total`, has no `remaining` and says `basis: "unstated"`: the limit
exists and what is left of it is unknown. Personal capacity uses `id: "personal"`.
If no positive personal cap exists, a matching member's override, then the team's
default member budget can supply `id: "member"` instead. Only that user's spend
in that team may be compared with a member cap; user-wide spend is never used.
An override from `/user/info` wins over `/team/info` overrides and defaults.
The matching team's own budget is a separate `id: "team"` pool, also used alone
for team-only keys. These are overlapping constraints, not additive balances.
Each pool carries only its own stated `budget_reset_at`; no reset cadence,
expiration, spendable flag or rate window is invented.

Optional membership discovery failures preserve budgets already read. With no
positive cap there is no capacity to publish: the result is `no_quota_reported`,
not spend alone or a zero-cap pool. The provider does not request a separate
spend report when budget information is unavailable. Key-info 401/403 means
`credential_rejected`; transport/429/5xx means `upstream_failed`. Fixtures from
CodexBar v0.83.0 cover this behavior; no live LiteLLM proxy was available.
LiteLLM does not invent an account id from a credential suffix. Each stored key
has its own line (section 9.1).

**Proven by:** `team_default_member_budget_becomes_personal_capacity`,
`own_member_override_needs_no_team_request`,
`fallback_overrides_precede_defaults_but_not_user_overrides`,
`user_wide_spend_is_never_used_for_a_member_budget`,
`optional_team_info_failures_preserve_known_budgets`,
`configured_url_allows_https_and_private_http_only`,
`redirects_are_never_followed_to_another_host`,
`live_config_is_read_again_on_the_next_fetch`.

### 7.17 `tripo`: available credits and frozen reservations

`tripo` reads `GET https://openapi.tripo3d.ai/v3/account/balance` with a
Bearer API key from `apikey:tripo` or `apikey:tripo:<account>`. This lane is
vault-only: no environment, local-file or browser-session fallback. The response
names no account, so the credential suffix cannot identify one. Each deposit
has its own line.
The entry carries no `apiProvider` pricing-join slug: this 3D-generation service
has no models.dev counterpart.

The response's `data.balance` publishes a `balance` pool (Available credits),
and `data.frozen` a separate `frozen` pool (Reserved credits), both with
`basis: reported`, `funding: unknown` and unit `tripo-credit`. **Balance already
means available credits:** frozen is never subtracted from it a second time,
and the pools must not be added together as spendable capacity. The frozen
pool has `spendable: false`; the available pool's flag is absent because no
enable switch is stated. Neither carries a `total`, reset or expiry. `usage`
is empty: the API states no rate window or cadence.

Both amounts are required finite, non-negative JSON numbers. Exact decimal
text, including scientific notation, is converted to integer minor units without
float rounding, up to nine decimal places and the signed 64-bit minor-unit
range. Unsupported precision or magnitude, missing/null amounts, strings,
Booleans, negative values or malformed envelopes mean `decode_failed`, never
zero. Stated zero amounts remain healthy, present pools. A nonzero integer API
`code` means `upstream_failed`, not `no_quota_reported` or a rejected key.

Only HTTP 200 is a successful reading. HTTP 401 means `credential_rejected`
and is reported to the vault with the served record version. HTTP 403 means
`upstream_failed`, with no auth-failure report: permission refusal does not prove
the key is dead. Other HTTP failures, transport errors and empty successful
bodies also mean `upstream_failed`. Refusal bodies are bounded by the shared
transport and never quoted in diagnostics. No deposit means `credential_absent`;
an unreadable vault is not treated as absence. An empty or malformed key deposit
means `credential_unusable` and sends no request.

Verified only against CodexBar v0.84.0's `TestsPlugin/TripoPluginTests.swift`
fixtures and local loopback transport, not a live Tripo account.

**Proven by:**
`available_credits_and_frozen_reservations_are_separate_pools_without_windows`,
`decimal_credits_keep_exact_minor_units_without_float_rounding`,
`stated_zero_credits_remain_present_and_healthy`,
`malformed_balances_are_decode_failed_without_echoing_the_payload`,
`nonzero_api_codes_are_upstream_failed_not_missing_quota_or_dead_keys`,
`only_a_401_rejects_and_reports_the_served_vault_key`,
`missing_or_unusable_keys_send_nothing_and_vault_absence_is_not_inferred`.

### 7.18 `neuralwatt`: reported prepaid USD beside kWh and key allowances

`neuralwatt` reads `GET https://api.neuralwatt.com/v1/quota` once with the
stored `apikey:neuralwatt`. It uses `NEURALWATT_API_KEY` only when there is no
vault deposit. A URL override applies only to the environment key. Alongside the subscription kWh window and
key-allowance extra window, a reported `balance.credits_remaining_usd`
publishes:

```json
"spend": [
  { "id": "prepaid_balance", "label": "NeuralWatt prepaid balance",
    "funding": "unknown", "basis": "reported",
    "remaining": { "minor": 326774, "exponent": 4, "unit": "USD" } }
]
```

- The remainder is an exact nonnegative decimal JSON number, including zero
  and sub-cent precision, preserved as integer minor units without passing
  through a binary float. Quoted numbers, exponent notation, unsupported
  precision (more than nine decimal places), and amounts outside the minor-unit
  range are `decode_failed`, not rounded or replaced with zero.
- Missing or `null` remaining credit leaves `spend` absent, not `[]` or zero.
  No remainder is derived from `total_credits_usd - credits_used_usd`.
  Negative remaining credit is not published, matching upstream's
  nonnegative-balance rule; other valid balance fields can still accompany
  the existing windows.
- The pool has no `total`, `spendable`, `unlimited`, `resetsAt` or `expiresAt`.
  Upstream's display-only `limit: 0` is not a cap, and neither its prepaid
  label nor `accounting_method` proves whether credit was bought or granted.
  The key allowance and subscription are not the pool's total or reset.
- A balance-only response publishes `usage: {}` and the pool. No extra
  request, credential source, identity or HTTP error classification is added.
- Verified only against CodexBar v0.84.0 fixtures in
  `TestsPlugin/NeuralWattPluginTests.swift`, not a live NeuralWatt account.

**Proven by:** `reported_balance_is_separate_from_subscription_and_key_windows`,
`reported_balances_keep_exact_decimals_and_zero`,
`absent_remaining_is_not_derived_or_zero`,
`balance_only_accounts_publish_pools_without_windows`,
`malformed_reported_balances_are_decode_failed_without_echoing_payloads`.

### 7.19 `siliconflow` and `siliconflow-cn`: regional prepaid balances

These are separate providers, named after their models.dev slugs. Both can read
`GET /v1/user/info` with a vault API key as a Bearer token. Only `siliconflow-cn`
also reads a deposited console session:

| Provider / `apiProvider` | Vault family | Only upstream origin | Pool currency |
|---|---|---|---|
| `siliconflow` | `apikey:siliconflow[:<account>]` | `https://api.siliconflow.com` | `USD` |
| `siliconflow-cn` | `apikey:siliconflow-cn[:<account>]` | `https://api.siliconflow.cn` | `CNY` |
| `siliconflow-cn` | `cookie:cloud.siliconflow.cn[:<account>]` | `https://cloud.siliconflow.cn` | `CNY` |

No region is inferred from an account suffix, key or payload. There is no origin
override and no retry against the other region. The China API contract fixture
publishes:

```json
"usage": {},
"spend": [
  { "id": "balance", "label": "Account balance",
    "funding": "unknown", "basis": "reported",
    "remaining": { "minor": 8888, "exponent": 2, "unit": "CNY" } }
]
```

- `remaining` is the required `totalBalance`, at the stated decimal precision,
  including zero and negative debt. Strings and JSON numbers are read without
  binary floating-point arithmetic; more than nine fractional places or a
  magnitude that cannot fit integer minor units is `decode_failed`.
- The optional `chargeBalance` (purchased) and `balance` (bonus) fields are
  validated but not published as extra pools: they overlap the aggregate, and
  summing all three would double-count money. Missing components stay absent,
  never zero. The aggregate's funding is therefore `unknown`.
- No rate window, `total`, reset, expiry or `spendable` is invented. Account
  `status`, including `overdue`, is not a per-pool enable flag.
- `account` is the nonblank `data.id` only when the response states it. Vault
  labels and credential metadata never supply an identity. No descriptive
  account information is published.
- Only vault deposits are read. A vault that has not answered enumeration is
  unfinished, not empty. A blank deposit is `credential_unusable` and sends
  nothing. Each region retains the shared API-key family's single-deposit guard.
- HTTP 401 and API code 30014 mean `credential_rejected`; only an actual HTTP
  401 is reported to the vault, with the served record version. HTTP 403 is
  `upstream_failed`, not evidence of a dead key. HTTP 410 and API code 20092 mean
  the balance query was refused or retired: `upstream_failed`, never
  `no_quota_reported` or a healthy zero. HTTP 429, 5xx and other unsuccessful
  statuses are also `upstream_failed`. Refusal bodies are bounded and never
  quoted. A nonempty unreadable payload, a missing required balance or an
  unsuccessful/malformed envelope is `decode_failed`.
- API reads are verified with CodexBar v0.84.0 fixtures in
  `TestsPlugin/SiliconFlowPluginTests.swift`, not with a live SiliconFlow account.

**China console session.** If a China API key is present, it is the only lane,
even if it fails. To use the console after retirement of the China key balance
API, remove the `apikey:siliconflow-cn` deposit and deposit the console cookie
using [the capture URL below](#depositing-a-session-cookie-which-url-to-capture-against).
The International provider never uses the cookie. There is no browser-store
access or automatic fallback between credentials.

- The China console reads `GET /me/expensebill` for the response `x-subject-id`,
  then reads `GET /walletd-server/api/v1/subject/profile/peek` with that subject
  and the same deposited `Cookie` header. Neither request follows redirects;
  both go only to `cloud.siliconflow.cn`. The subject scopes the wallet request
  and is not published as `account`.
- The single reported `balance` pool comes from the wallet's signed integer
  string `data.financialInfo.balance`, in picoyuan (10⁻¹² CNY). Zero and debt
  are preserved.
  Trailing zeros are removed; amounts finer than nine decimal places are
  floored at nine places so remaining credit never increases and debt never
  shrinks. Other wallet fields do not create pools or windows. A missing or
  malformed subject or amount is `decode_failed`, not zero.
- Console HTTP 401 or a redirect to `https://account.siliconflow.cn/login`
  means `credential_rejected`; re-capture the session. HTTP 403 means
  `upstream_failed`; check billing permissions. Other unsuccessful statuses are
  also `upstream_failed`. Console errors never quote the redirect or refusal
  body and never report cookie authentication failures to the vault.
- Console reads are verified with CodexBar v0.85.0
  `TestsPlugin/SiliconFlowWebPluginTests.swift` and insula fixtures only, not a
  live China account.

**Proven by:** `regional_vault_reads_publish_only_the_reported_total_and_verified_identity`,
`negative_overdue_balances_and_unstated_identity_are_preserved`,
`decimal_strings_and_json_numbers_keep_exact_precision_without_floats`,
`malformed_or_missing_balances_never_turn_into_zero_or_absence`,
`refusals_keep_their_classes_and_only_http_401_reports_a_dead_key`,
`unusable_or_cross_region_deposits_send_nothing`,
`siliconflow_regions_route_only_at_the_family_boundary`,
`console_binds_wallet_to_the_billing_page_subject_and_same_cookie`,
`console_picoyuan_preserves_exact_values_and_floors_credit_and_debt`,
`console_login_and_permission_refusals_stay_distinct_and_redacted`,
`console_never_follows_redirects_even_on_the_same_host`,
`console_never_takes_over_for_a_retired_china_key`.

### 7.20 `trustedrouter`: per-key budget

`trustedrouter` publishes `apiProvider: "trustedrouter"` and one `key_budget`
spend pool from the bearer-authenticated `GET https://api.trustedrouter.com/v1/key`.
It reads only a vault deposit, `apikey:trustedrouter` or
`apikey:trustedrouter:<account>`, one key per host. The budget belongs to the
key, not to a verified account or the account's balance.

- A capped key gives `remaining` and `total` as exact microdollar amounts
  (`unit: "USD"`, `exponent: 6`) with `basis: "reported"`. The remainder already
  excludes in-flight reservations: neither reservations nor usage are subtracted
  again. A zero remainder with a positive total is exhausted; two zero amounts
  are a stated zero cap.
- Two explicit `null` limit fields give `unlimited: true`, `basis: "unstated"`,
  and neither amount. Missing, malformed, or inconsistent fields, including a
  remainder above the cap, are `decode_failed`.
- No spending window, reset timestamp, expiry, funding source, or spendability
  is inferred. A `limit_reset` cadence alone does not state a reset timestamp.
  Historical spend is not budget capacity and is not published.
- HTTP 401 is `credential_rejected` and is reported to the vault with the
  served record version. HTTP 403 is `upstream_failed` with no vault report,
  as are 429, 5xx and other unsuccessful statuses. Error messages do not quote
  response bodies.

Budget amounts and refusal handling were checked against [CodexBar v0.85.0's
tests](https://github.com/steipete/CodexBar/blob/v0.85.0/TestsPlugin/TrustedRouterPluginTests.swift)
and insula fixtures, not a live account.

### 7.21 `morse`: key budget and account balance

`morse` sends one bearer-authenticated `GET https://inference.trymorse.ai/v1/key`
without following redirects. It reads only `apikey:morse` or
`apikey:morse:<account>` from the vault. The response names no account; the
deposit suffix is not an identity. Multiple Morse deposits on one host are
refused rather than choosing an arbitrary key.

- A capped key publishes `key_budget`: `total` is `spend_limit.limit_micros`
  and `remaining` is `spend_remaining.micros`, never recomputed from spend.
  Exhaustion and a stated zero cap remain distinct. A missing or null
  `spend_limit` publishes no key budget pool.
- A stated `account.balance_micros` publishes `account_balance`, with no
  `total`. A negative amount represents debt; a missing or null balance
  does not publish a pool. If both pools are present, they are overlapping
  constraints, not additive. Never sum them or treat the account balance as
  headroom beyond the key budget.
- Both pools preserve integer microdollars (`unit: "USD"`, `exponent: 6`),
  with `basis: "reported"`, `funding: "unknown"` and no `spendable` flag.
  The `*_credits` display fields are not used. Only the key budget can carry
  `resetsAt`, from a readable `spend_limit.resets_at` when `reset` is not
  `"never"`. No expiry, rate window or cadence is inferred.
- A missing required amount, including the reported key remainder or the
  cap's `spent_micros` counter, is `decode_failed`, as are malformed amounts
  and responses with neither a budget nor a balance. No zero is synthesized.
- HTTP 401 is `credential_rejected` and is reported to the vault with the
  served record version. HTTP 403, 429, 5xx and other unsuccessful statuses
  are `upstream_failed` with no vault report. Diagnostics do not quote
  refusal bodies. An unfinished vault enumeration is not credential absence.

Verified against [CodexBar v0.86.0's Morse plugin tests](https://github.com/steipete/CodexBar/blob/v0.86.0/TestsPlugin/MorsePluginTests.swift)
and loopback fixtures, not a live account.

### 7.22 `venice`: DIEM and USD balances

`venice` publishes `apiProvider: "venice"` and reads one plain bearer API key
from vault `apikey:venice` or `apikey:venice:<account>`. It tries
`GET https://api.venice.ai/api/v1/billing/balance` first. Only if billing returns
HTTP 401 or 403 does it try `GET /api/v1/api_keys/rate_limits` on the same origin
with the **same key**. Inference keys need no Admin permission for the second
route. Neither request follows redirects, and no other deposit, cookie, or
environment key is tried. The responses name no account, so the deposit suffix
does not identify one. Each deposit has its own line.

- Pools `diem` and `usd` carry separate DIEM and USD amounts, never added or
  converted. The reported remainder keeps its exact decimal precision, including
  zero and negative debt. A positive billing `diemEpochAllocation` supplies
  only the DIEM pool's `total`; a pool with just this total has no `remaining`
  and `basis: unstated`. Other pools have `basis: reported`, and both use
  `funding: unknown`. The key route does not state an allocation. There is no
  rate window or reset date, and bundled credits and consumption priority are
  not published.
- `canConsume: false` (billing) or `accessPermitted: false` (key scope) sets
  `spendable: false` on both pools without changing the amounts. True means
  calls are permitted, not that any individual pool is spendable, so its flag
  is absent.
- Missing, null, and empty-string amounts do not become zero. An answer with
  no reportable amount means `no_quota_reported`. Malformed envelopes, missing
  or non-Boolean access gates, and invalid or unrepresentable signed decimals
  mean `decode_failed`. Amounts with more than nine decimal places are not
  rounded.
- A billing refusal alone does not reject the key. A 401 on the key route is
  `credential_rejected` and is reported to the vault with the served record
  version. A 403 on that route, 429, and server failures are `upstream_failed`.
  If both routes return unsuccessful HTTP statuses, the error names both but
  never quotes their response bodies.

Verified against [CodexBar v0.86.0's Venice tests](https://github.com/steipete/CodexBar/blob/v0.86.0/Tests/CodexBarTests/VeniceUsageFetcherTests.swift)
and local mock servers, not a live account.

<a id="qoder-organization-credits"></a>

### 7.23 `qoder`: Teams and enterprise organization credits

Qoder uses only its existing `cookie:qoder.com` deposit. When the member
endpoint returns a valid zero combined base/shared credit cap, insula tries
`GET https://qoder.com/sash/api/v2/me/usage` once with the same cookie and
origin. Its `displayMode` decides where the organization credits are read:

- **`qoder`**: the organization package in that response, for a Teams or
  enterprise member. A Personal response never publishes an organization pool.
- **`enterprise`**: `GET
  https://qoder.com/api/v1/me/organization-shared-usages/big_model_credits`,
  using only `shared_quota.quota_summary`, the member's own share. The
  `organization_pool` beside it covers the whole organization and is never
  published. After a readable share, `GET https://qoder.com/api/v1/me/userplan`
  supplies the date.

Each optional request has a three-second timeout, does not follow redirects and
is skipped once 16 seconds of the poll have passed. None is made after a failed
member read or for a positive member cap, even if those member credits are
exhausted.

A readable balance appears as one `spend` pool, `organization_credits`, with
unit `credits` (not a currency) and `funding: unknown`. Its stated remainder,
including zero, is exact and has `basis: reported`. Positive reported credit
takes precedence over an exceeded flag. If the flag is set with no numeric
remainder, the pool has `spendable: false`, `basis: unstated`, and no
`remaining`. Otherwise, when the remainder is unstated and both counters are
readable, insula derives it from cap minus usage, floored at zero, with
`basis: derived`. An enterprise share that states more credits left than its
limit is not published.

A package read from the `qoder` dashboard has no reset or expiry. An enterprise
share has `resetsAt` from the plan's `next_refresh_date` or, when no usable
refresh date is stated, `expiresAt` from its `end_date`; never both. If the plan
can't be read, the balance is published without a date.

The member window and its reset always come from the member endpoint, even
when a supplemental response supplies refresh or expiry dates. **In one case the
member window is left out:** the member's cap is zero, the window would read 100%
used, and the organization pool has credits left. The entry is then healthy with
`usage: {}` beside the pool ([section 7.7](#absent-empty-and-present)). A member
with no personal allowance has nothing to use up, and a full window would steer
consumers away from an account with credits. A zero-cap window that Qoder states
below 100% stays, and so does any window beside a pool that is exhausted or
whose balance is unknown.

A date at or below zero, as a number or as text such as `1970-01-01T00:00:00Z`,
means the date was not stated.

An unavailable or unreadable organization balance or a failed optional request
leaves `spend` absent without affecting the member reading or the cookie's
status. **One exception:** if the zero-cap window would read 100% used and the
request for the organization's credits got no answer, a 429 or a 5xx, or was skipped,
nobody knows whether there are any. The poll then fails as `upstream_failed`, and the
last reading stays, marked as stale. Any other status, such as 403 or 404 for a person
without an organization, means that there are none. Verified against
[CodexBar v0.88.0's organization balance fixtures](https://github.com/steipete/CodexBar/blob/v0.88.0/TestsPlugin/QoderTeamsOrgBalanceTests.swift)
and local mock servers, not a live account.

### 7.24 `meshy`: API credit balance

`meshy` sends one bearer-authenticated `GET https://api.meshy.ai/openapi/v2/balance`.
The key comes from vault `apikey:meshy` or `apikey:meshy:<account>`
(`source: vault`); `MESHY_API_KEY` is read only when no deposit is listed
(`source: api`). The response names no account, and the deposit suffix is not an
identity. Each deposit has its own line. There is
no `apiProvider`: models.dev has no Meshy provider.

- The response's `balance` publishes one `balance` pool with `exponent: 0`, unit
  `meshy-credit`, `basis: reported` and `funding: unknown`. These are credits,
  never converted to money. Zero is a healthy reading.
- The balance covers the account or the shared team pool the key belongs to. It
  already contains the monthly and permanent credits the response may list
  beside it, so those parts are not published. The reset time for the monthly
  part is not published either, because it does not reset the whole balance.
  There is no `total`, `spendable`, expiry or rate window, and `usage` is empty.
- A missing or null balance, a string, a Boolean, a fraction, a negative number,
  exponent notation, or a number beyond a signed 64-bit integer is
  `decode_failed`, never zero.
- HTTP 401 is `credential_rejected`, reported to the vault with the served record
  version when the key came from the vault. HTTP 403 is `upstream_failed` with no
  vault report, because a refused permission does not prove the key is dead. 429,
  5xx, any other status except 200, and transport failures are also
  `upstream_failed`. Error messages never quote a response body.
- No key anywhere is `credential_absent`. A vault that has not answered yet is
  not absence. An empty or malformed key is `credential_unusable` and sends no
  request.

Verified against [CodexBar v0.88.0's Meshy tests](https://github.com/steipete/CodexBar/blob/v0.88.0/TestsPlugin/MeshyPluginTests.swift)
and local mock servers, not a live account.

**Proven by:** `the_balance_is_one_credit_pool_without_total_reset_or_window`,
`a_zero_balance_is_a_healthy_reading`, `whole_balances_keep_every_digit`,
`missing_or_invalid_balances_are_decode_failed_and_never_echoed`,
`only_a_401_rejects_and_reports_the_served_vault_key`,
`an_environment_401_is_rejected_and_never_reported_to_the_vault`,
`a_vault_deposit_replaces_the_environment_key`,
`no_key_anywhere_is_credential_absent_and_sends_nothing`,
`an_unusable_key_sends_nothing_and_is_not_an_absent_one`,
`a_vault_that_has_not_answered_is_not_an_absent_credential`.

### 7.25 `sakana`: API key quota and pay-as-you-go balance

`sakana` publishes `apiProvider: "sakana"` and reads one of two lanes, never
both:

| Lane | Credential | Request | `source` |
|---|---|---|---|
| Key | vault `apikey:sakana[:<account>]`, otherwise `CODEXBAR_SAKANA_API_KEY` | `GET https://api.sakana.ai/v1/usage`, bearer, no redirects | `vault` or `api` |
| Cookie | `SAKANA_COOKIE`, only when no key exists | `GET https://console.sakana.ai/billing` | `web` |

Neither credential names an account, so a key replaces the cookie instead of
adding a second row, and `account` is always absent. There is no fallback: a
refused or unusable key, or a deposit the vault cannot serve, is published as
that failure and the billing page is not read. Several `apikey:sakana` deposits
on one host are refused together: none is read, one `credential_unusable` entry
says so ([9.2](#a-provider-can-leave-the-array-entirely-and-that-is-not-a-fault)),
vault health names the family, and neither environment credential is used. An
unfinished vault enumeration is not credential absence.

**Key lane.**

- When `billing_mode` is `subscription` or `subscription_then_payasyougo`,
  `window_usage` is `primary` (`windowKind: "five_hour"`, `windowMinutes: 300`)
  and `weekly_usage` is `secondary` (`windowKind: "weekly"`,
  `windowMinutes: 10080`). `usedPercent` is `usage_percent`; a value above 100
  is published as 100. `resetsAt` is `reset_at` in UTC, absent when it is
  missing or unreadable. In any other billing mode the window objects are not
  published. An unstated window is absent, never zero.
- A stated `pay_as_you_go.available_amount_micro_usd` is one pool in every
  billing mode, exact in integer micro-dollars. Zero is a stated balance; an
  unstated balance has no pool:

```json
"spend": [
  { "id": "pay_as_you_go", "label": "Pay-as-you-go balance",
    "funding": "purchased", "basis": "reported",
    "remaining": { "minor": 12345678, "exponent": 6, "unit": "USD" } }
]
```

- The pool has no `total`, reset, expiry or `spendable` flag. The billing mode
  itself is not published.
- An invalid percentage, or a balance that is negative, fractional or not a
  number, fails the whole reading as `decode_failed`. An answer with neither a
  window nor a balance is `no_quota_reported` in a known billing mode and
  `decode_failed` otherwise.
- HTTP 401 and 403 are `credential_rejected`; only a 401 on a deposited key is
  reported to the vault, with the served record version. 429, 5xx and other
  unsuccessful statuses, redirects included, are `upstream_failed`. Errors do
  not quote response bodies.

**Cookie lane.** It publishes the same two windows from the billing page and no
pool. Its failures are never reported to the vault.

The key lane is verified against [CodexBar v0.88.0's Sakana
tests](https://github.com/steipete/CodexBar/blob/v0.88.0/TestsPlugin/SakanaPluginTests.swift)
and local mock servers, not a live account.

**Proven by:** `a_deposited_key_publishes_both_windows_and_the_exact_balance`,
`windows_outside_a_subscription_are_not_published_and_a_zero_balance_is`,
`malformed_figures_are_decode_failures_without_echoing_the_body`,
`nothing_reported_is_no_quota_only_in_a_known_billing_mode`,
`an_overrun_percentage_reads_as_used_up_and_resets_are_utc_or_absent`,
`a_key_is_the_only_lane_even_when_it_fails`,
`without_a_key_the_cookie_lane_reads_the_billing_page`,
`both_deposits_keep_their_own_lane_instead_of_the_cookie`,
`an_unanswered_vault_is_not_read_as_no_key`,
`each_status_maps_to_its_class_and_only_a_401_is_reported`,
`the_key_request_follows_no_redirect`.

<a id="fields-on-the-account-not-the-window"></a>

## 8. Account fields and keys

### 8.1 Fields on the account, not the window

| Field | Meaning |
|---|---|
| `account` | the account id this module **verified** for the fetch; absent when unverified or when the provider exposes no identity. For `antigravity` it is the email address, whatever the lane: exactly as the vault's listing spells it, or in lower case when the vault doesn't list it. If the vault lists one address in several spellings, the record whose id sorts first decides. `accountInfo.email` keeps the lane's own spelling |
| `accountInfo` | optional `email`, `orgName`, `planType`, and for Claude `subscriptionRenewsAt` / `subscriptionEndsAt`; descriptive only |
| `source` | the lane that produced the reading ([8.2](#82-source-says-how-a-reading-was-obtained)) |
| `credentialRef` | the vault record id the reading was fetched with (`apikey:opencode-go`, `oauth:anthropic:<label>`); absent for every non-vault lane |
| `label` | the user-supplied suffix of `credentialRef`, after the whole family; absent when there is no suffix; cut after 512 bytes, with a note of how many are missing |
| `sameKey` | the vault's opaque cross-computer equality marker for the stored key, always 32 lowercase hex characters, compared as they stand; absent when unavailable |
| `savedResets` | banked quota-reset credits held by this account |

**Until every public app keeps such lines apart, insula folds them.** If a
provider has two or more entries without an `account` that come from stored keys
or web sessions, the published program sends one row for them instead: without
`credentialRef` or figures, class `credential_unusable`, asking to keep one of
them. If none of them has figures, it sends the first one as it is. The provider
is then not in `completeProviders`. What this document says about several such
lines, here and in the provider sections, holds once the fold is gone.

**One line per entry.** Key a verified account by `(provider, account)` and its
`personId` when applicable. When a deposit has no `account`, key it by
`(provider, credentialRef)` on that computer. Its failure uses the same key.
`credentialRef` names a record, not its owner; never join it to an account id.
On an account read through two lanes, it names the lane whose reading won.
Hide `label` wherever you hide `credentialRef`: either can contain an address.

For accountless entries on different computers, join only on equal, present
`sameKey`, never on `credentialRef`, `label` or the quota figures. Unequal or
missing markers leave separate lines. Don't key history by `sameKey`: replacing
a credential can change it without changing the local line.

**`accountInfo` is not an identity.** Nothing in this module derives behaviour
from it, and `planType` is the upstream's own label, not comparable across
providers. It can be present while `account` is absent: `account` is withheld
from sign-in and local lanes when one of those lanes is serving usage without
an identity, because it may be one of the labelled accounts reached
through a second credential. The single unlabelled entry then published may
carry an email, which names whichever account's numbers were selected, not the
set the entry stands for. Render it; never key, join or resolve identity on it.

**Claude subscription dates.** `subscriptionRenewsAt` is the next charge of an
active or trialing subscription with no scheduled end; `subscriptionEndsAt` is
the scheduled end of an active, trialing or cancelled one, and takes precedence.
Each is an RFC 3339 date-time, or a date `YYYY-MM-DD` when the upstream gives
only a day; preserve that meaning rather than converting it to midnight. They
are billing metadata, not quota resets. They are added to the OAuth entry only
after the deposited claude.ai session's owner and organization match the owner
of that entry's OAuth bearer; the deposit's id suffix selects a candidate but
proves nothing. They are fetched in the background at most hourly per account,
so a cold poll may lack them; a failed fetch leaves them absent or keeps the
last good answer for the same credential, and never changes windows or
`errorClass`. A changed or unverifiable owner withholds them. When an account has
several sign-ins and the one whose reading is published has no dates, the entry
carries those of another one, both from the same sign-in. This path is
fixture-verified only.

**`savedResets`** carries `availableCount` (credits held), `soonestExpiresAt`
(the next expiry), `credits` (each with its own `expiresAt`) and, where the
provider says what each credit restores, `kinds`. Credits are granted to one
account, never to a provider. Codex credits can be redeemed by this module
automatically ([6.6](#usedpercent-can-be-lower-than-what-the-provider-reported))
and on request, through
[`usage.use_saved_reset`](#usageuse_saved_reset-explicit-phone-redemption). The
same is true of Claude credits, which are used automatically only shortly before
they end.
Claude's inventory counts unpaused, started, unexpired grants with resets left
on an eligible account (paused, future, expired and ineligible grants are
excluded); a grant Claude marks not usable right now still counts. A credit
without a stated expiry counts toward `availableCount` with no expiry row.
**Absent `savedResets` does not mean zero credits**: the inventory lookup is
separate from the usage fetch and may fail without degrading the entry.
`soonestExpiresAt` absent means no credit has a stated expiry.

**`kinds`** groups the same credits by what a reset restores: one entry per kind
with `kind`, `availableCount` and, when any of them states one,
`soonestExpiresAt`. The entries' counts add up to `availableCount`. `kinds` is
omitted when the provider states no kind (Codex today); that means the kinds are
unknown, not that there is one. `kind` is an open vocabulary, render an unknown
value rather than dropping it:

| `kind` | Restores |
|---|---|
| `session` | the five-hour window |
| `weekly` | the weekly window(s) |
| `full` | both the five-hour and the weekly windows |
| `model_weekly` | the weekly limit of one model (Claude's "fable" grants) |

Claude's kind follows Claude Code's own rule: a grant that gives back a model's
weekly limit is `model_weekly`; otherwise its stated type; otherwise the windows it
clears (only the five-hour window is `session`, weekly windows without it are
`weekly`, anything else is `full`). Grant ids and labels never reach the wire.

### 8.2 `source` says how a reading was obtained

| value | how the credential was obtained | what fixes it when it stops working |
| --- | --- | --- |
| `vault` | served by the credential vault | re-authenticate that vault record |
| `oauth` | an OAuth token or session found on this machine | log in with the tool that owns it |
| `api` | an API key from the environment or a config file | supply or replace the key |
| `cli` | OpenCode Go's active OpenCode CLI key or OAuth login | log in with OpenCode CLI |

The set is open. `source` is observability only: one account read through two
lanes (a local file and a vault credential) can publish `vault` on one poll and
`oauth` on the next with nothing changed. Never key on it or alert on a change.
`account` must not change with the lane; `source` may.

**Cookie providers publish `vault`.** Providers that read quota from a
logged-in web page take their session cookie only from a vault deposit
([11.5](#depositing-a-session-cookie-which-url-to-capture-against)). A host with
no deposit has no lane for such a provider: it is unconfigured, not a
`credential_absent` entry. `cursor` can also serve from Cursor's own sign-in on
the machine and publishes `oauth` then. The value `cookie`, published by
earlier releases that read browser stores, is retired.

Identity for a provider with two lanes is resolved independently of the lane
that fetched, and only on proof: `cursor`'s deposited session and its local
store each name a user id, and the email is attached only when the two ids are
equal.

**Proven by:** `every_cookie_provider_publishes_the_vault_source_label`,
`identical_readings_publish_a_stable_source_label`,
`adapter_distinguishes_absent_label_from_unavailable_observation`.

<a id="which-field-to-key-on"></a>

### 8.3 Which field to key on

Two fields name the provider, in different namespaces:

- `provider` is this module's own name for the upstream;
- `apiProvider` is the canonical models.dev slug, present only where one
  exists.

Key on the field whose namespace your lookup uses. A key from one namespace
matched against the other matches nothing silently, or worse, lands on a
different real entry:

| `provider` | `apiProvider` | what it is |
|---|---|---|
| `alibaba` | `alibaba-coding-plan` | the coding-plan subscription |
| `qwen-cloud` | `alibaba-token-plan` | the token-plan console |
| `antigravity` | `google` | the Antigravity subscription; its models are the catalog's `google/antigravity-*` rows |

`alibaba` and `qwen-cloud` are separate upstreams with separate credentials.
`antigravity` shares `google` with plain Gemini API keys, so a consumer that
needs to tell the two apart keys on `provider` as well.
Prefer the published
`apiProvider` over a local mapping table.

**Proven by:** `every_api_provider_key_names_a_registered_provider`.

<a id="sibling-keys-on-the-envelope-may-be-invisible-to-you"></a>

### 8.4 Sibling keys on the envelope may be invisible to you

`completeProviders` sits beside `result` on the envelope, and this module adds
envelope keys rather than new operations. A consumer that narrows the response
to the array (a request helper that unwraps `result`, or a mapping step that
passes only `envelope["result"]` inward) loses every sibling key from that
point on.

That is harmless for a display-only consumer and not for one that reconciles
stored accounts, because `completeProviders` is the only thing that authorises
deleting one. Trace one response from the socket to the code that would act on
it and find where the object first becomes an array. If nothing narrows it,
nothing to do; if code you own narrows it, adopting a key is local; if a shared
library narrows it, adoption means changing code other consumers depend on.

<a id="personid-one-codex-row-per-person"></a>

### 8.5 `personId`: one Codex row per person

Two people in one ChatGPT workspace each have their own Codex allowance. The
vault names both sign-ins by the workspace, which is `account`, and, once it
knows them, by the person, which is `personId`.

- A workspace is published **one row per person** only when every sign-in the
  vault holds for it names its person. Each row has the same `account` and its
  own `personId`; two sign-ins of one person (a copy of a login and its
  original) are one row.
- If every sign-in names the same person, the workspace is one row with that
  `personId`.
- While any sign-in of the workspace has no person yet (including a signed-out
  or `needs_reauth` one), the workspace is **one row without `personId`**,
  exactly as before persons existed. So an absent `personId` only ever means
  "one merged row", never one seat of a split workspace.
- The local `~/.codex` login never carries `personId` and is not published for
  a workspace whose people are known.

Key Codex rows on `(provider, account, personId)`. Absent `personId` is not
"the same person as another row". `credentialRef` stays per sign-in and
`accountInfo` is that seat's own sign-in. A split workspace is still a known
account set for `completeProviders`. Every other provider omits `personId`.
Like `account`, it is an identity: hide it wherever you hide identifying
details.

<a id="an-absent-account-is-never-a-statement-that-the-account-is-gone"></a>

## 9. Accounts and completeness

### 9.1 An absent account is never a statement that the account is gone

An entry is per account, so a provider can publish some accounts and omit
others in one response, with nothing marking the response as partial:

- **a labelled sibling is withheld**: its identity became unverified, so its
  entry is cleared while the others stay labelled;
- **a new account briefly collapses the provider**: a credential added for a
  second account has no identity until its first fetch completes; if that fetch
  succeeds before the identity resolves, the provider publishes one unlabelled
  entry until it settles;
- **labelled entries beside one unlabelled entry**: one credential of a
  multi-account provider fails while the others serve. The failing one is a
  single unlabelled entry carrying its error and no usage, and its siblings
  keep their names. A handle whose credential was deleted while the handle
  remains configured reaches the same shape and does not clear on its own.

The sign-in and local fallback still emits at most one unnamed representative.
Hand-deposited keys and web sessions with no verified account have separate
entries: their figures may describe the same allowance. Never add, average or
compare those figures as accounts, and never count those lines as accounts.
`handlesWithoutAccount` diagnoses unresolved sign-ins, not these deposits.

**Do not reconcile by provider.** Update entries by their own identities,
and leave the rest to age on their own
`fetchedAt`.

**Proven by:** `a_withheld_account_leaves_its_labeled_siblings_published`,
`unresolved_multi_handle_provider_emits_one_unlabeled_entry_then_deduplicates`,
`a_failing_identity_less_handle_does_not_unlabel_its_siblings`,
`one_identity_less_handle_suppresses_the_labels_of_every_other_handle`.

<a id="a-provider-can-leave-the-array-entirely-and-that-is-not-a-fault"></a>

### 9.2 A provider can leave the array entirely

Entries are emitted per credential handle, so a provider that resolves zero
handles emits nothing. The ordinary case is a vault that is wired but has not
answered a listing yet (`vaultHandleState: "awaiting"`, normally one turn
after a restart): every vault-aware provider is held back as unfinished and
publishes no entries, not even from a local lane, because a local credential
usually resolves no identity and would replace every labelled account with one
unlabelled row. Such providers are listed in `withoutHandles`. **Retain, do not
prune**: the accounts are not gone, and a provider that emitted nothing cannot
be named in `completeProviders`.

All stored keys or web sessions of the winning family are read independently.
Adding a key does not replace a sibling's line, and a failure does not hide it.
Family precedence still applies: an OpenCode Go key takes priority over its
web sessions. For ordinary local fallback the vault takes precedence; a key
deliberately configured with an address of its own still goes first.

**Proven by:** `an_error_before_any_install_preserves_an_existing_vault_slot`,
`known_handles_from_a_failed_enumeration_serve_without_claiming_completeness`,
`a_second_stored_key_keeps_the_first_and_swapping_removal_do_not_mix_readings`,
`every_failed_key_has_its_own_verdict_and_does_not_hide_a_working_key`,
`multi_deposit_families_still_obey_lane_precedence`,
`an_environment_key_outranks_both_sessions_and_the_cli_login`.

<a id="completeproviders-is-how-an-account-may-be-removed"></a>

### 9.3 `completeProviders` is how an account may be removed

```json
{ "result": [ ... ], "completeProviders": ["codex", "claude"] }
```

A provider named there has had its **whole entry set** published in the same
response, so a consumer may remove identities not present. A provider is named only
when all of these hold:

- its latest handle enumeration succeeded. A vault that stops answering later
  doesn't end the claim: the last list it gave still holds;
- each lane has a verdict and either a verified account or a `credentialRef`
  from a family that doesn't name accounts;
- nothing was withheld or still pending. Multiple credentials for one account
  still resolve to one entry; completeness is not an entry count.

A family that can name an account but did not in the current reading (such as a
failed OpenRouter key) withholds the claim, even when its credential line is visible.

A successful enumeration that finds no credentials names the provider with no
entries; that is the only way a provider is cleared outright.

A provider **not** named is **unknown, never empty**. Its entries are as usable
as any other. A cold start names nobody. A provider that can read from the vault
cannot claim completeness until the vault answers a listing with permission to
enumerate credentials. Local readings may still be shown.

<a id="computer-without-a-vault"></a>
On a computer without a vault the local sign-ins are the whole set, so these
providers can be complete there. That is the case once the service has answered
only that it has no vault module, for a minute since the start. Any other answer
ends it at once. If that answer came from a vault, even a refusal, it doesn't
return before insula's next start; after a silence the minute starts again.

- **The survivor set is every entry that says whose or which it is** (an
  `account`, or a `credentialRef` without one), including degraded ones.
  Usability decides which windows you store, never which entries you keep.
- **Only a consumer performing a destructive action should read it.** A
  display-only consumer that gated on it would hide live data. A consumer that
  cannot see the key has no deletion authority, which is safe.
- **An entry with neither `account` nor `credentialRef` rules the claim out.**
  Such a provider reads a sign-in outside the vault and never enters a store
  that is keyed by account. Expect that to be most providers.
- Health cannot substitute: its counts are per provider and a provider with one
  healthy and one withheld account reads as serving.

Reference envelopes for each case come from
`cargo run -p quota-core --example completeness-envelopes`. Pin the pair
genuine-removal and withheld-account: their `result` arrays are identical and
only the claim differs.

**Proven by:** `no_provider_is_complete_before_the_first_turn`,
`a_withheld_account_forfeits_the_claim`, `a_pending_account_forfeits_the_claim`,
`an_identity_less_provider_is_never_complete`,
`a_provider_with_no_credentials_left_is_complete_with_no_entries`,
`a_removed_account_leaves_a_complete_claim_naming_only_the_survivor`,
`an_enumeration_failure_withdraws_completeness_but_keeps_the_entries`,
`duplicate_handles_resolving_one_account_stay_complete`,
`a_degraded_account_is_named_and_keeps_the_provider_complete`,
`without_a_vault_the_local_sign_ins_are_all_there_are`,
`any_other_answer_says_that_there_may_be_a_vault`; CI also runs the
`completeness-envelopes` example.

<a id="what-whole-is-measured-against-and-where-it-can-fall-short"></a>

#### What "whole" is measured against

The claim is over **the credentials this module could enumerate**: the vault
records granted to it plus its local lanes. A credential the vault holds but
has not granted to this module is invisible here, so the claim can name a
provider while an account you know about is missing. Where a consumer can keep
a tombstone rather than delete outright, the asymmetry favours it: a wrongly
pruned account comes back only when someone notices it is gone.

When a vault listing fails after one has succeeded, the last installed listing
is kept and completeness is computed against it. `vaultEnumerationFailure` is
then non-null and `retainedVaultSnapshotAgeSecs` gives the retained listing's
age. A consumer that prunes accounts can read both to judge how current the
claim is.

Each reply uses one vault listing for identities and display names. If that
listing is newer than the slot inventory, vault-backed providers do not claim
completeness until that inventory has been reconciled.

#### `savedResetUse` says when saved resets are used

`usage.get` has a third member beside `result` and `completeProviders`:

```json
{"savedResetUse":{"codex":"by_hand","claude":"when_work_stops"}}
```

It says per provider when insula uses a saved reset by itself: `by_hand`,
`before_expiry` or `when_work_stops`. An absent member or an unknown value means
`by_hand`. While a provider's `saved_resets` isn't set, its older setting shows as
`before_expiry` when it is on. Settings that can't be read show as `by_hand`. The
answer `switched_off` to a question always wins over an older `savedResetUse`.

**Proven by:** `usage_get_says_when_each_providers_resets_are_used`.

<a id="telling-an-identity-transition-from-a-broken-handle"></a>

### 9.4 Telling an identity transition from a broken handle

```
you hold labelled rows for P
AND this response has an unlabelled entry for P
AND that entry is USABLE (no `error`, carries `usage`)
AND this response has no labelled entries for P
=> P currently resolves no identity
```

Your labelled rows are then from an earlier state: not wrong, but undated.
Nothing replaces them, because an unlabelled entry never stands for an account
and a provider serving one is never in `completeProviders`. The third clause
matters: an unlabelled entry carrying an error can sit beside labelled serving
siblings ([9.1](#an-absent-account-is-never-a-statement-that-the-account-is-gone)).
**Mark, do not delete.** If the provider resolves identities again it becomes
labelled and completable, and ordinary reconciliation applies.

<a id="usagedrops--recently-observed-decreases"></a>

## 10. `usage.drops`

A second query operation on the same route. `usage.get` states current state;
a drop is an event, with its own retention rules.

```jsonc
{
  "epoch": "20260825T081500.123456789",
  "oldestRetained": 41,       // absent when the ring is empty
  "next": 57,
  "drops": [
    { "seq": 56, "at": "…", "provider": "codex",
      "account": "291f5165-…",   // absent when the credential resolves no identity
      "observedContinuously": true }
  ]
}
```

Poll with `{"method": "usage.drops", "params": {"since": 56}}`; omit `since` to
get everything retained.

| Field | Guarantee |
|---|---|
| `epoch` | identifies the ring, which lives in memory and dies with the process. A changed `epoch` means resynchronize; a held cursor is meaningless across it. It is formatted from the wall clock when the ring was created, so it is an identifier, not a start time: compare it for change only |
| `oldestRetained` | the oldest `seq` still held. A cursor older than it means records were evicted between your polls; without it an empty page and a lost cursor would look the same |
| `next` | the `seq` the next record will get |
| `seq`, `at` | every record carries both, so a consumer that lost its cursor can re-derive its position from its own log |
| `account` | the same key `usage.get` entries carry; absent when the credential resolves no identity |
| `credentialRef` | the vault record id, when the drop has no `account` and was observed on a vault lane |
| `personId` | the seat's person, as on the `usage.get` row, for a Codex workspace split per person (section 8.5); absent everywhere else |
| `observedContinuously` | whether the two readings either side were taken across a continuous poll interval |

**It is a gap-closer, not an archive.** The ring holds the newest 100 records;
its job is that a drop between two consecutive polls is not missed. Keep the
durable record yourself. The supervisor, not this module, reports when the
module started (`ck module status insula`).

<a id="what-a-drop-is-and-is-not"></a>

### 10.1 What a drop is, and is not

A drop is an account's used percent going **down** between two readings. It
names an observation, not a cause: a window rollover, a redeemed reset credit,
a goodwill grant, a plan change and an upstream correction look the same.

These do not count as drops:

- a decrease across an account change (two accounts are not one series), or
  across a change of the team whose allowance is read (`vercel-budget`, and
  `muse` readings from a dev.meta.ai team);
- a lower figure in a slot that now holds another allowance, shown by another
  `modelScope` (a `doubao` slot when a Coding Plan starts or ends) or by a
  `windowMinutes` of another kind (a week in place of a month, for `cursor`; months
  of different length are one kind). `factory` shows neither, so a Standard pool
  that starts or ends beside a Core pool can still count as a drop;
- a decrease on a window that states a continuous `drip` or a stepped `step`
  regeneration (Synthetic's weekly credit pool returns in steps, and each step
  lowers the reading);
- a decrease under one percentage point;
- less use beyond a limit, where both readings are published as 100;
- a reading whose `fetchedAt` is earlier than the previous one.

**`observedContinuously: false`** means the readings either side were taken
across a gap: host suspend, a fetch blackout, a long backoff, or a switch
between lanes whose readings describe different moments (`antigravity` reads
one account through a live editor, the plugin's sidebar snapshot and a cloud
endpoint). A gap hides magnitude: a drop followed by consumption reads smaller,
and a drop followed by a refill reads as nothing. **Filter on
`observedContinuously` before counting.**

**Collapse by `(provider, account, personId)` before counting events.** Detection runs
per credential, and one account reached through two credentials can emit two
records for one reset. A second decrease for the same `(provider, account, personId)`
within 60 seconds is folded into the first, in both the ring and the
`quotaDropsByProvider` count. Records without an `account` are never folded,
because two identity-less credentials cannot be shown to be one account.

**Proven by:** `a_cursor_that_fell_off_the_ring_is_distinguishable_from_a_quiet_interval`,
`a_new_store_gets_a_new_epoch`, `a_decrease_across_one_interval_is_an_observed_drop`,
`the_same_decrease_across_a_gap_is_not_observed_continuously`,
`a_suspend_shaped_clock_disagreement_is_not_observed_continuously`,
`a_switch_to_an_older_source_is_a_drop_without_confidence`,
`a_changed_account_is_never_a_drop`,
`a_change_of_team_is_no_drop_and_keeps_no_figure_of_the_other_team`,
`ordinary_consumption_is_not_a_drop`,
`a_plan_that_starts_or_ends_is_not_a_quota_drop`,
`a_slot_that_changes_from_a_month_to_a_week_is_not_a_quota_drop`,
`relaxation_engaging_is_not_a_drop`,
`the_fold_window_folds_siblings_and_spares_a_later_reset`,
`the_refresher_attributes_a_drop_to_the_account_it_observed`.

<a id="health-is-a-separate-axis"></a>

## 11. Health

### 11.1 Status

Module health comes from `health.check`, not from the array:

| Status | When |
|---|---|
| `failing` | the slot store is poisoned (a serving or refresher task panicked while holding it) |
| `degraded` | `refresherStalled` or `fetchBlackout` is true, or `vaultEnumerationFailure` is `principal is not granted` (the vault gives insula no permission) or `the vault is locked`, or the vault has given no usable answer for more than a minute since insula started (`vaultHandleState` stays `awaiting`) |
| `ok` | otherwise |

Per-provider failures never change the module status: most providers lack
credentials on any given host, so the module would be permanently degraded.
`fetchBlackout` reports `degraded`, not `failing`: `failing` asks the
supervisor to restart the module, and the signal states what is true without
acting on a guess about why.

**Proven by:** `stalled_refresher_reports_degraded`,
`a_lane_that_stops_succeeding_for_hours_reports_degraded`,
`a_host_that_never_fetched_anything_is_not_a_blackout`,
`health_check_control_request_returns_domain_report` (`main.rs`).

### 11.2 Provider buckets and the conservation identity

**Health counts providers; the array carries accounts.** A provider with
several accounts contributes several entries to `usage.get` and one to the
buckets. When its accounts disagree, the best one decides: any fresh account
makes it `fresh`, otherwise any stale one makes it `stale`, and it is
`degraded` or `unconfigured` only when every account failed.

```
fresh + stale + pending + len(degraded) + len(unconfigured) + len(withoutHandles)
  == providersTotal
```

`fresh`, `stale` and `pending` are numbers; `degraded`, `unconfigured` and
`withoutHandles` are arrays of provider names, so take their lengths. A
language that coerces (`7 + 0 + [..names..]` in JavaScript is a string) makes
the identity false forever.

- **Alert on `degraded`, not on `unconfigured`.** `unconfigured` names
  providers whose every account is an expected absence, the normal state for
  most providers on most hosts. `degraded` names providers where a credential
  exists and something is wrong with it, the upstream refused it, or the
  response could not be read. A provider with one broken credential and one
  never set up is `degraded`.
- **The identity holds only after the first tick.** Before it no provider is in
  any bucket, so gate the assertion on `lastTickAgeSecs` being non-null.
- **`pending` is ordinary after a start.** The refresher admits a bounded
  number of fetches per turn, so providers wait several turns for their first
  fetch. For "is this provider usable now", read `fresh + stale`, not the
  absence of `pending`.
- The identity holds when every provider is degraded, so it is not a liveness
  signal.
- `handlesWithoutAccount` names providers holding a credential that reaches no
  account while their other accounts serve. It sits outside the identity: such
  a provider is still in exactly one bucket.

**Proven by:** `every_provider_lands_in_exactly_one_health_bucket`,
`conservation_identity_holds_with_stale_episodes_nonzero`,
`a_broken_account_beside_an_unconfigured_one_stays_actionable`,
`a_provider_in_the_fresh_bucket_can_still_publish_a_failed_account`,
`the_health_detail_does_not_conflate_its_three_counts`.

<a id="folding-several-accounts-into-one-answer"></a>

### 11.3 Folding several accounts into one answer

Aggregating across a provider's accounts is a consumer decision, and only two
fields are provider-scoped:

| Field | Scope | Why |
|---|---|---|
| `provider` | provider | the module's own name for the upstream |
| `apiProvider` | provider or lane | the provider's pricing slug, with regional MiMo slugs selected per key |
| `account` | account | the credential's account id |
| `accountInfo` | account | that account's email, org, plan, optional subscription dates |
| `source` | lane | set per credential lane, and the lane serving one account can change between polls |
| `credentialRef` | lane | the vault record of the lane that served this entry |
| `fetchedAt` | account | that slot's own last success |
| `savedResets` | account | reset credits are granted to **one** account |
| `usage` (incl. `rawUsedPercent`) | account | measured against that account's own limits |
| `spend` | account | credit is bought per account |
| `error` | account | that lane's failure, not the provider's |

So a merged view must **select a whole entry** and use its fields together.
"Can I use this provider now?" takes the account with the most headroom. "How
pressured is this account?" takes that account's entry and nothing else.

1. **Never average.** Two accounts at 50% are two accounts either of which can
   serve.
2. **Degraded is not zero and not full.** An entry with `error` and no `usage`
   folds as *unknown*.
3. **Never combine account-scoped fields** from different entries. Summing
   `spend` across siblings states a total no single credential can draw on.

This producer publishes no provider-level rollup entry: every field but two is
account-scoped, so a rollup would omit most of the record or state one
account's figures under a provider's name.

<a id="consumption-metrics"></a>

### 11.4 Health metrics

`health.check` publishes these metrics. Ages and counts are since the module
process started unless stated. A metric with value `null` is unknown or has
not happened, never zero.

| Metric | Type | Meaning |
|---|---|---|
| `buildCommit` | string | the commit the running binary was built from |
| `quotaConfig` | object or `null` | live settings from the daemon (`source: "daemon"`) or the older-daemon file fallback `cortexkit/<module_id>.jsonc` (`source: "file"`). The object has `codexAutoUseResetsSecs` (number), `codexRedeemOnAccountWallMinResetSecs` (effective threshold in seconds, `0` when off), `codexResetsArmed` (boolean), `claudeAutoUseResetsSecs` (number), `claudeResetsArmed` (boolean), `loadedAt` (RFC 3339 time of the last usable apply, including a missing fallback file, or `null` if never), and `lastError` (latest config error, or `null`). Managed settings serve defaults until a usable view applies. If a later delivery or fetch is refused or gets no answer, automatic resets are off until the next usable one, and the other settings keep their last good values. With managed settings insula also looks at the person's own file, every five seconds and just before each automatic use. While that file exists and the daemon couldn't use it, automatic resets are off: it isn't a readable, regular file, isn't valid JSONC, has a key twice in one place, or has a setting or a value that insula's schema doesn't allow. Then `lastError` names what is wrong, and so does the health `detail` if they would be on otherwise. The daemon still delivers the last approved settings. In file mode, a stat, read or parse failure disarms automatic resets and keeps other settings at their last good values; an invalid `codex.redeem_on_account_wall_min_reset_secs` disables only that setting. |
| `providersTotal` | number | providers registered |
| `fresh` | number | providers serving a reading inside the freshness horizon |
| `stale` | number | providers serving a reading preserved through transient failure |
| `pending` | number | providers whose first fetch has not completed |
| `degraded` | array | providers with a credential that is failing ([11.2](#health-is-a-separate-axis)) |
| `unconfigured` | array | providers with no credential on this host |
| `withoutHandles` | array | providers that resolved no credential handle |
| `handlesWithoutAccount` | array | providers with a credential that reaches no account while siblings serve |
| `lastTickAgeSecs` | number or null | seconds since the refresher's last turn; null before the first |
| `refresherStalled` | bool | the refresher's heartbeat is older than its stall horizon (300 s) |
| `lastFetchSuccessAgeSecs` | number or null | seconds since any slot last fetched successfully; null when nothing ever has |
| `fetchBlackout` | bool | `lastFetchSuccessAgeSecs` has passed the blackout horizon (1800 s) |
| `staleEpisodes` | number | times any slot entered stale-serving |
| `staleEpisodesByProvider` | object | `staleEpisodes` per provider |
| `fetchAttemptsByProvider` | object | upstream fetches dispatched per provider since process start, regardless of outcome; excludes `usage.observe` call readings |
| `lastStaleEpisode` | string or null | the most recent episode |
| `staleSlots` | array | up to 32 slots currently stale-serving or degraded after a transient failure |
| `staleSlotsTruncated` | bool | more transient-failing slots matched than fit in `staleSlots` |
| `quotaDropsByProvider` | object | drops recorded per provider |
| `quotaDropsObservedContinuously` | object | of those, the ones observed across a continuous interval |
| `quotaComparisonsNoDrop` | number | paired readings that were compared and showed no drop |
| `callObservationsApplied` | number | applied model-call observations since process start |
| `callObservationsIgnored` | object | ignored observations by reason; `forbidden` counts refused requests before decoding, other reasons count rows |
| `callObservationsByWriter` | object | decoded-batch rows attempted per attested writer, including ignored/invalid rows |
| `callObservationsVouchedPrincipals` | object | rows with matching Claustrum vouches by vouched principal, diagnostic only |
| `quotaNotComparable` | object | readings that could not be compared, by reason |
| `cookieCohortTotal` | number | providers whose credential is a web session cookie |
| `cookieLoginsStale` | array | cookie providers whose deposited login stopped working |
| `usageRequestsServed` | number | requests on this route answered |
| `connectionsInspected` | bool | a provider was reached only through the computer's own certificate list: a program on this computer or its network inspects encrypted connections |
| `usageRequestsRefused` | number | requests refused (undecodable body, unknown method) |
| `lastServedAgeSecs` | number or null | seconds since the last answered request |
| `lastRefusedAgeSecs` | number or null | seconds since the last refused request |
| `usageWatchers` | number | currently open `usage.watch` streams (at most 64); cancellation, route close and shutdown release them |
| `usageWatchNoticesDropped` | number | oldest notices evicted from full per-watch queues since process start; sequence gaps tell each reader to reload |
| `vaultHandleState` | string or null | `no_vault`, `awaiting`, `answered`, or null without a vault loader |
| `scopedCredentialIds` | array | vault credential ids in the installed listing |
| `vaultEnumerationFailure` | string or null | the latest vault listing failure; `the vault is locked` while the vault waits for its password |
| `retainedVaultSnapshotAgeSecs` | number or null | age of the retained listing; null when none was ever installed |
| `vaultMappingWarning` | string or null | a warning from mapping the listing to providers |
| `vaultConnectionsEstablished` | number | vault connections opened |
| `vaultAuthFailuresReported` | number | upstream `401`s on vault credentials reported back to the vault |
| `vaultRouteWarmingRetries` | number | vault route opens refused while the vault was starting, then retried |
| `vaultUnmatchedDrops` | number | vault replies discarded because their caller had gone |
| `vaultListWatch` | string | `watching` after an accepted inventory notice; `polling` while disconnected or re-subscribing; `refused` after a refused or invalid watch; `unsupported` after an older vault's `unknown_method`, asked again once after the vault's route reopens (a vault restart or upgrade) and otherwise every 30 minutes. Only `watching` suppresses routine list reads. |
| `vaultListReads` | number | cumulative `credential.list_scoped` calls, including connect, change/discontinuity, confirming-refusal and fallback reads; never reset on reconnect |
| `vaultStaleGenerationDrops` | number | vault replies discarded because they belonged to a previous connection |
| `busPublishState` | object | quota publisher state and short structural reason; see [13](#13-quota-sample-notices-on-ck-bus) |
| `quotaSamplesPublished` | number | acknowledged quota notices since process start |
| `quotaSamplesDropped` | number | quota samples dropped from the bounded queue or failed publish attempts |

**Event counters** (`staleEpisodes`, `staleEpisodesByProvider`,
`fetchAttemptsByProvider`, the
`quotaDrops*` and `quotaComparisonsNoDrop` / `quotaNotComparable` counts) are
not part of the conservation identity: they count events over time, not
members of the current population. They reset on restart.

`fetchAttemptsByProvider` increments once when the refresher dispatches an
upstream fetch attempt, before its outcome is known. It measures upstream polling
cadence by provider; `usage.observe` call readings do not increment it.

**Stale episodes.** `stale` is a gauge; `staleEpisodes` counts transitions into
stale-serving, so a slot stale across many turns counts once, and a transient
failure that resolved between two polls still leaves a trace. A non-transient
failure is not an episode. `lastStaleEpisode` reads
`<provider> <account> <class> [<message>] at <time>`, where the account is
`<unattributed>` when the credential resolves no identity, the class is
`<no class>` when unclassified, and the message is the first 160 characters of
the failure. Only the most recent episode is kept.
`staleEpisodesByProvider` separates one marginal upstream (episodes
concentrated on one provider) from an environmental problem (spread across
many). A provider with a graceful fallback accrues episodes faster than one
with a single lane: `antigravity`'s local editor probe is
`local_source_unavailable` (transient) whenever the editor is closed, while
its cloud lane keeps serving. Episodes beside a healthy served entry are a
fallback working; episodes beside a degraded entry are a lane in trouble.

**Current transient failures.** `staleSlots` reports slots individually, even
when a healthy sibling keeps the provider out of the `stale` or `degraded`
bucket. Each row has `provider`, `account` (the resolved account, otherwise
the vault credential id, otherwise `null`), `class` (the `errorClass`
vocabulary), `message` (the current bounded one-line failure text),
`retryCount`, `failingForSecs` (time since the first failure in the run), and
`nextAttemptInSecs` (time until the next scheduled poll is due, or zero if
already due). A slot drops out on recovery or a change to a non-transient
failure. Neither metric participates in the provider conservation identity.

Stderr reports the start of a slot's failure run, changes to its message or
class, and recovery with the time the run lasted. Identical retries do not
repeat the line. Cold non-transient failures are quiet unless a transient
failure has already brought the run into the log.

<a id="quotadropsbyprovider-and-quotadropsobservedcontinuously"></a>
<a id="quotacomparisonsnodrop-and-quotanotcomparable"></a>

**Drop counters.** `quotaDropsByProvider` and `quotaDropsObservedContinuously`
follow the rules in [10.1](#what-a-drop-is-and-is-not), including the 60-second
fold. `quotaComparisonsNoDrop` is the denominator: comparisons that ran and
found no drop. `quotaNotComparable` counts readings that could not be compared:

| reason | what it means |
| --- | --- |
| `account_changed` | the credential now serves a different account, so the two readings are not one series |
| `no_prior_reading` | a cold slot, or an entry carrying no usage |
| `prior_reading_was_an_error` | the previous reading was degraded |

A sustained run of `prior_reading_was_an_error` is a credential problem that
otherwise looks like a quiet account.

**Consumption metrics.** `usageRequestsServed`, `usageRequestsRefused`,
`lastServedAgeSecs` and `lastRefusedAgeSecs` answer whether anyone is reading
this module, which no production metric can. They are not alarmed, and
consumers should not alarm on them: a host with nobody polling is a legitimate
configuration. Read as a pair they separate quiet (neither advancing),
consuming (served advancing) and failing to consume (refused advancing while
served does not).

**Cookie logins.** Read `cookieLoginsStale` against `cookieCohortTotal` as "N of
C logins stale". It names providers whose deposited cookie was sent and
rejected, or whose page no longer parses; a cookie provider with no deposit is
unconfigured and is not counted. It is not the set of degraded cookie
providers.

**Vault client metrics.**

- `vaultHandleState`: `no_vault` means no credential vault serves this module
  (no vault module, or a vault that has granted it nothing since the start and
  for at least 20 seconds) and providers use their local lanes; `awaiting` means
  a vault is wired and has not answered a listing yet, or has refused it for
  less than 20 seconds. Each start on a new installation begins with such a
  refusal, until the daemon recognises the module. Vault-aware providers are held
  back ([9.2](#a-provider-can-leave-the-array-entirely-and-that-is-not-a-fault));
  `answered` means at least one listing was installed, and later failures keep
  it. A host that stays `awaiting` has a vault that keeps failing to list, and
  its bucket counts look like a host with no credentials.
- `scopedCredentialIds` is a readback of the listing the refresher used, not a
  fresh vault query, and carries no credential bytes. A standalone checker
  reads it here because its own daemon connection cannot list this module's
  grant. On a listing failure it keeps the last installed set, and
  `retainedVaultSnapshotAgeSecs` gives its age in whole seconds.
- `vaultMappingWarning` is null when every installed row mapped cleanly.
- `vaultConnectionsEstablished` is `1` while the first connection is in use;
  each increment is a reconnect. There is no idle timeout, so `1` for weeks is
  normal. Do not alert on it.
- `vaultAuthFailuresReported` counts reports that latch a credential as
  needing re-authentication, which only a human login clears. Only an upstream
  `401` on a bearer this module got from the vault is reported; a `403` is not,
  because suspensions, entitlement changes and network challenges all arrive as
  `403`. An ElevenLabs `401` naming `missing_permissions` or
  `insufficient_permissions` is also not reported: the key is live and only
  lacks `user_read`. A zero rules this module out when an account is found latched.
- `vaultRouteWarmingRetries` rising during a daemon restart is expected; rising
  while nothing restarts is worth asking about.
- `vaultUnmatchedDrops` and `vaultStaleGenerationDrops` in small numbers around
  a daemon restart are ordinary; a rising unmatched count while nothing is
  restarting is not.

**Proven by:** `every_published_health_metric_is_documented` (`main.rs`; every
published key against this document),
`a_slot_stale_across_three_turns_counts_one_episode`,
`a_transient_failure_entering_stale_serving_counts_one_episode`,
`a_non_transient_failure_does_not_count_an_episode`,
`a_stale_episode_records_the_account_and_the_class`,
`a_degraded_previous_reading_is_named_as_its_own_reason`,
`only_a_failed_cookie_counts_as_a_stale_login`,
`a_cookie_login_leaves_the_stale_list_once_it_works_again`,
`scoped_inventory_health_keeps_rows_failure_and_retained_age_distinct`.

<a id="depositing-a-session-cookie-which-url-to-capture-against"></a>

### 11.5 Depositing a session cookie: which URL to capture against

A cookie-backed provider reads its web session only from the vault. Cerebellum
captures a login in a throwaway browser and deposits it as
`cookie:<domain>:<account>` (or a bare `cookie:<domain>`). Without a deposit the
cookie lane is unconfigured. A cookie usage lane without in-band account identity
takes **one** deposit; with a second one for the same domain, neither is read
([9.2](#a-provider-can-leave-the-array-entirely-and-that-is-not-a-fault)). `claude-console` is the exception: each session resolves an
organization UUID, so several deposits can serve distinct organizations. Two
deposits resolving the same organization produce one row. Account-suffixed
deposits take precedence over a bare deposit.
Re-capturing replaces the same id (`ck auth put --replace`).

The captured value must be the **request** `Cookie:` header
(`name=value; ...`) for the exact URL insula fetches, so host and path scoping
match. Capture tools take the URL from this table:

| Deposit id | Provider(s) | Fetch URL |
|---|---|---|
| `cookie:claude.ai:<account>` | claude | `https://claude.ai/api/account` |
| `cookie:dev.meta.ai:<account>` | muse | `https://dev.meta.ai/api/auth/me` |
| `cookie:platform.claude.com:<account>` | claude-console | `https://platform.claude.com/api/organizations` |
| `cookie:ollama.com:<account>` | ollama | `https://ollama.com/settings` |
| `cookie:opencode.ai:<account>` | opencode, opencodego | `https://opencode.ai/console/api/go/status` |
| `cookie:ampcode.com:<account>` | amp | `https://ampcode.com/settings` |
| `cookie:qoder.com:<account>` | qoder | `https://qoder.com/api/v2/me/usages/big_model_credits` |
| `cookie:qwencloud.com:<account>` | qwen-cloud | `https://cs-data.qwencloud.com/data/api.json` |
| `cookie:mimo.mi.com:<account>` | mimo | `https://mimo.mi.com/api/v1/tokenPlan/usage` |
| `cookie:cursor.com:<account>` | cursor | `https://cursor.com/api/usage-summary` |
| `cookie:factory.ai:<account>` | factory | `https://api.factory.ai/api/billing/limits` |
| `cookie:langdock.com:<account>` | langdock | `https://app.langdock.com/api/trpc/usageSettings.getPersonalUsage` |
| `cookie:amr-api.open-design.ai:<account>` | opendesign | `https://amr-api.open-design.ai/api/v1/workspaces/current` |
| `cookie:console.typesafe.ai:<account>` | typesafe | `https://console.typesafe.ai/api/billing/overview` |
| `cookie:cloud.siliconflow.cn:<account>` | siliconflow-cn | `https://cloud.siliconflow.cn/me/expensebill` |
| `cookie:trae.cn:<account>` | traecn | `https://api.trae.cn/cloudide/api/v3/common/GetUserToken` |
| `cookie:kimi.com:<account>` | kimi-for-coding | `https://www.kimi.com/apiv2/kimi.gateway.membership.v2.MembershipService/GetSubscriptionStats` |

- **claude**: enrichment only, never a usage lane. Use the same account suffix
  as `oauth:anthropic:<account>`; a bare deposit is not used. Several suffixed
  deposits are allowed because each owner is verified against the OAuth bearer
  through `/api/oauth/profile` and `/api/account` before
  `/api/organizations/{org_id}/subscription_details` is read. Capture a
  `sessionKey` cookie scoped to `/api` so it covers both URLs.
- **kimi.com**: not a lane. `kimi-for-coding` reads usage with its API key and
  uses the session's `kimi-auth` cookie only for two optional subscription
  extras. It uses the only session stored, or, of several, the one with the
  key's own suffix (`cookie:kimi.com:work` for `apikey:kimi-for-coding:work`).
  Otherwise the extras are left out. Neither credential says whose membership it
  is, so a key and a single session of two different memberships can't be told
  apart: the extras are then those of the other membership.
- **muse**: enrichment only, never another handle or row. Deposit `llama_dev_sess`
  scoped to `/api` as `cookie:dev.meta.ai` or `cookie:dev.meta.ai:<account>`.
  Insula reads no browser. See the Muse idle-window rules below.
- **claude-console**: sign in at `https://platform.claude.com/login`, then
  capture the request header containing `sessionKey` against the organizations
  check URL above. The first API organization with readable billing is selected;
  `account` is its UUID and `accountInfo.orgName` its name. A billing 403 means
  this login lacks billing access, not that its session needs re-capturing.
- **mimo**: sign in at `https://mimo.mi.com/platform/console/balance`, then
  capture the request header containing `mimo-mi-st_serviceToken` (set on
  `mimo.mi.com`) and `userId` (set on `.mi.com`). Only these two and the optional
  `mimo-mi-st_ph` and `mimo-mi-st_slh` are sent. A `cookie:xiaomimimo.com`
  deposit from the old console has no row above because insula never sends it;
  see [section 6.8](#68-mimo-regional-token-plan-credits).
- **opendesign**: sign in at `https://open-design.ai/cloud/login`, then capture
  the request header for the API fetch URL above, including
  `__Secure-better-auth.session_token`. The whole header is sent to
  `amr-api.open-design.ai`; a deposit without the session cookie is a missing
  login (`credential_absent`), and HTTP 401 is an expired login
  (`credential_rejected`, sign in again). HTTP 403 means the login lacks billing
  access (`credential_unusable`), not that signing in again will help. HTTP 429,
  408 and 5xx are temporary (`upstream_failed`). The current workspace id must
  match the billing response. Eligible plans publish only the explicitly stated
  18,000-second (`five_hour`) and 604,800-second (`weekly`) used/limit credit
  windows, selected by duration, with positive limits and optional resets. Zero
  or missing resets stay absent. Ineligible plans and responses with no supported
  window are `no_quota_reported`. The row carries no `account`: a workspace
  name is a shared, renamable display string, not an account identity, and a
  vault suffix is never used as identity either. One
  deposit is supported, with no domain aliases. This port is fixture-verified
  against CodexBar v0.83.0 only; no live OpenDesign account is available.
- **OpenCode Zen (`opencode`)**: shares the `cookie:opencode.ai[:<account>]`
  deposit with Go, but publishes a different plan. Both cookie lanes take
  workspace IDs only from structured `id` fields and require one distinct
  workspace per list. Multiple distinct IDs produce `decode_failed` with the
  count rather than choosing an account. Healthy legacy workspaces keep their
  subscription windows and make no console calls. After a migrated workspace
  redirects, the sole workspace or organization from `/console/api/orgs`
  scopes `/console/api/billing/status` through `x-org-id`. Only
  `billingMode: "prepaid"` and `mode: "pay-as-you-go"` with a readable string
  `balanceMicroCents` serve a `prepaid_balance` pool: purchased USD,
  `basis: "reported"`, exact integer money at exponent 8 (100,000,000 units per
  USD), no total or reset, and no rate windows. This is remaining money, not a
  recurring quota or spend limit. Other billing modes and a missing balance
  keep the existing `decode_failed` moved-to-console diagnosis. A billing 401
  is `credential_rejected`; billing 5xx/transport failures are transient and
  malformed bodies or balances are `decode_failed`, never a reason to sign in
  again. The balance port is fixture-verified only, not live-verified.
- **siliconflow-cn**: sign in to the China console, then capture the request
  header for `/me/expensebill`. The console session cookie
  `__SF_auth.session-token` is scoped to `.siliconflow.cn`; the deposited
  header is sent only to the two console URLs documented in §7.19, never to
  the login host. The cookie serves only after removing any China API key.
- The login page can be any page where the user signs in; for factory it is
  `app.factory.ai` while the fetch is on `api.factory.ai`.
- **traecn**: sign in at `https://www.trae.cn/dashboard`, then capture the
  request header against the token-exchange URL above. The session cookies
  (`sessionid` in upstream's fixtures) are set on the parent domain `.trae.cn`,
  so a header captured for that URL carries them; a header copied by hand from
  a dashboard request to `api.trae.cn` works the same way. No cookie name is
  required: every cookie in the deposit is sent, to `api.trae.cn` only. The
  second call, `https://api.trae.cn/trae/api/v2/pay/user_current_entitlement_list`,
  sends the same header plus a token exchanged from it for that refresh only.
  A 401, 403 or redirect means re-capture the login. So does an HTTP 200 reply
  to either call with `code: 1001` or
  `ResponseMetadata.Error.Code: "Unauthorized"`. Any other failure says nothing
  about the login.
- **qoder**: an ended session can answer with a redirect to `/login` or
  `/signin` on qoder.com instead of a 401. Both are `credential_rejected`. No
  redirect is followed; any other one is `upstream_failed` with its HTTP status.
- Langdock, Trae CN and the claude.ai capture URL are fixture-verified only.

insula logs a deposit's first rejection after it has served, with its age
(`deposited cookie ... first rejected after working <h>h<mm>m`): the site's
session lifetime for that capture.

**Proven by:** `cookie_capture_urls_match_the_providers_fetch_urls` (every row
against the provider's source, and every cookie family against the table),
`langdock_replacement_changes_the_single_deposit_and_two_deposits_are_refused`.

<a id="measured-behaviour-is-recorded-here-not-stamped-on-the-wire"></a>

## 12. Observed provider behaviour

Some facts a consumer needs are not stated by any upstream, so they are recorded
here as observations rather than published as wire fields. A wire field would
assert an upstream claim indefinitely; an observation here carries its method.

### OpenCode Go: active CLI login

Without a vault `apikey:opencode-go` key, `OPENCODE_API_KEY`, or a deposited
`cookie:opencode.ai` session, `opencodego` can use the active OpenCode CLI login
as the bearer for `GET https://opencode.ai/zen/go/v1/usage`. A key suppresses
CLI discovery entirely, and a cookie handle never falls back to the CLI's
potentially different account. The CLI lane publishes `source: "cli"` and no
account identity; the same rolling 5-hour, weekly and monthly windows and HTTP
classification apply. A typed 403 `EntitlementError` is `no_quota_reported`.

The CLI's read-only SQLite `credential` table selects active `opencode-go`
before generic `opencode`, which may hold an API key or OAuth. Duplicate active rows, malformed values and
expired OAuth are `credential_unusable`, not missing credentials. An unreadable
database is `local_source_unavailable`. Only an absent database or absent
`credential` table permits an `opencode-go` API key from `auth.json`; no usable
row in an existing table does not resurrect the legacy login. With both stores
absent, the CLI lane is not enumerated. Path overrides and the `:memory:` opt-out
are documented in [credentials.md](credentials.md).

This is fixture-verified against CodexBar v0.82.0 with real SQLite databases and
loopback HTTP, not live-verified: the development Mac has a vault key, so the
CLI lane cannot serve there. Key precedence is defended by
`a_vault_key_suppresses_the_cli_lane` and a `scripts/probe.py` run removing the
vault-key guard that makes that test fail.

### Muse: idle subscription windows

Muse's `POST https://api.meta.ai/muse-code/key` omits `subs_usage` while the
5-hour window is idle, even when weekly usage is nonzero. A remembered full
reading for the mint response's `user_email` wins: 5h becomes 0% without a reset,
and the weekly figure stays unchanged until its reset passes (then 0% without
a known next reset). This memory is per process, not durable. It counts only
while polls follow each other: an idle answer says that the 5-hour window is idle
now, not that nothing was used since. After more than 10 minutes without an
answered poll, for example a sleep, the reading is no longer remembered. If the
next answer is idle and no web session supplies the quota, the figures from before
are withheld, as right after a start.

Without a remembered reading, a deposited dev.meta.ai session can supply the
quota of the team that holds the login's subscription. With no team configured,
insula reads each visible team's subscription quota and uses the team whose
`tier` matches the login's `subs_tier_name`, when exactly one does. The session
is already proven to belong to the login's account, so a single plan match is
that subscription. Two or more teams on the same plan are ambiguous: nothing is
served, and their IDs and names are logged once (and again only when that list
changes). Teams beyond the request budget are not guessed at. To choose
explicitly, set the optional string `muse.team_id` in the quota config, for
example `{"muse":{"team_id":"424242424242"}}`; it reloads live on the same
schedule as `codex.auto_use_resets`, and then only that team is read. A web
reading that serves is remembered like a full one, so later idle answers cost
no further requests. It is remembered for that choice of team: when
`muse.team_id` or the login's plan changes, the next idle answer reads the web
again. An answer that names no plan is no change. If the newly chosen team can't be
verified, the figures of the team before are withheld too.

The web lane follows CodexBar v0.79.0:

1. `GET https://dev.meta.ai/api/auth/me`, with only `llama_dev_sess` as the
   credential. Its email must match the mint email case-insensitively.
2. `GET /api/portal/teams`; a configured team's ID must be visible.
3. Only for a blank session email, use `userId` to find the member with the same
   `user_id` in `/api/portal/teams/{team_id}/members` and match that member's email
   to the mint email. When no selected team is visible, the first team may prove
   identity for listing purposes, but is never chosen for quota. A members 403
   ignores the session without expiring it.
4. `GET /api/portal/teams/{team_id}/subscription-quota` for the configured team,
   or for each visible team when none is configured; its `tier` must match
   `subs_tier_name` from the mint response.

Percentages are weighted used / limit, including decimal-string counts, capped
at 100%. A missing 5h reset with zero usage, or a valid reset already passed,
means 0% with no reset. As in the pinned source, zero usage with an explicitly
future reset retains that reset. Malformed resets, nonzero usage without a
reset, a weekly reset not in the future, zero/missing limits, or an invalid
window duration withhold the entire web reading.

The web lane is attempted at most once per Muse fetch, only when remembered
usage cannot serve. It makes at most five requests across deposits, with an
8-second timeout per request; it has no independent poll. Direct email matches
are tried before blank-email sessions. Device tokens go only to api.meta.ai;
cookies go only to dev.meta.ai, and redirects are not followed. A 401, a login
redirect, or a non-members 403 expires the session locally and is logged on
change (including the deposited-cookie lifetime after a successful reading).
Cookie failures are never reported to the vault.

If no lane can supply usage, the Muse row keeps the mint account identity and
reports transient `upstream_failed`, rather than inventing weekly usage. The
web lane also keeps the mint account identity; cookie deposits create no Muse
rows of their own.

**Proven by:** `web_email_team_and_tier_match_publish_windows_with_mint_identity`,
`blank_email_is_bound_by_the_session_users_membership`,
`email_mismatch_withholds_web_reading`, `tier_mismatch_withholds_web_reading`,
`remembered_reading_wins_without_any_web_requests`,
`web_never_receives_device_token`, `mint_never_receives_cookie`,
`team_selection_reloads_on_the_existing_provider`,
`another_team_is_read_anew_and_only_once`,
`an_unverified_team_shows_no_figures_of_the_team_before`,
`a_pause_between_polls_ends_the_remembered_week`,
`after_a_pause_the_figures_from_before_are_withheld` (`muse/web_tests.rs`).

**Anthropic five-hour windows reset at a boundary; they do not slide.** Polling
one account repeatedly within an active window shows its `resetsAt` constant
(sub-second jitter only), where a rolling window would move it forward. Two
accounts on one plan carry different reset instants, which is a per-account
anchor. An account nothing has used carries no `resetsAt`, consistent with a
window that starts at first use. Whether the next window anchors at the next
first use or on a fixed grid has not been observed. Reproduce by polling one
account and watching its own `resetsAt`; never compare `resetsAt` across
accounts, or across arrays from different hosts, as if it were one series.

The boundary reset is deliberately not published as a `regeneration`
mechanic: that object
means the upstream stated how quota returns, and Anthropic states only a reset
instant, which `resetsAt` already carries.

A measurement taken on a host that is itself using a provider is shaped by that
use. State what was driving the lane beside the method, and where nothing was
known to be, say what was checked.

## 13. Quota sample notices on ck-bus

The subject is `ck.{acct}.event.insula.quota_sampled.v1`, built by
`cortexkit-bus-naming`'s `AccountNames::event_subject("insula", "quota_sampled", 1)`.
`{acct}` is the bus account, **not** the quota account. After a complete refresher
turn, insula compares the serving entries by account (and `personId` for a Codex
seat) or, without an account, by `credentialRef` when present. It enqueues at
most one changed sample per key. Entries absent from `usage.get`, including vault lanes held
in `awaiting`, emit nothing. A changed `fetchedAt` counts as a new sample; an
identical turn does not. Notices are a history aid, not an account deletion feed.

### 13.1 Notice and body

The broker carries **no JSON body**. Insula uses `Stream::publish` and waits for
a JetStream `PublishReceipt` in its own drain task. A notice contains:

- message id: lowercase-hex SHA-256 of the canonical identity object
  `{provider, account, person, epoch, seq}`, omitting `account` and `person` when absent. Keys are
  sorted, strings use JSON escaping, and the unsigned integer sequence is exact
  (including values above 2^53);
- digest: SHA-256 of the exact compact JSON body bytes;
- small headers: `kind=quota_sampled`, `provider`, optional `account`, optional
  `person` (the row's `personId`), `epoch`,
  and decimal `seq`. The SDK supplies `Nats-Msg-Id` and `Ck-Content-Digest`.
  `account` is the same value as in the body. For Antigravity it is an email
  address, so hide it wherever you hide identifying details.

Entries without an `account` have the same headers and message id as ever, also when
a provider has several of them (one per stored key). They share one `seq`, so a
message id never repeats and one key's samples can skip numbers. Only the body says
which key it is, with `credentialRef`: a reader that keeps the newest sample per entry
uses `(provider, credentialRef)` as its key when `account` is absent.

Fetch the body on insula's management route:

```json
{"method":"events_get","params":{"event_key":"<64 lowercase hex characters>","event_name":"quota_sampled"}}
```

The response is `{"result":{"body":{...},"digest":"<sha256>",
"event_key":"<key>","event_name":"quota_sampled","published_at":1234567890000}}`.
`published_at` is the producer's Unix millisecond timestamp prepared before
publishing, so a consumer receiving a notice before the producer receives its
ack can already fetch the immutable body. Verify the notice digest against the
compact JSON serialization of `result.body` (the exact body substring in the
response); do not pretty-print or reorder its fields before hashing.

`body` is the same account entry `Registry::get_usage` serves, with the same
optional-field/absence semantics: `provider`, `apiProvider`, `account`, `personId`,
`credentialRef`, `label`, `sameKey`, `source`, `fetchedAt`, `stale`, `usage`, the `spend` pools,
`savedResets`, `errorClass`, and `error`, **minus `accountInfo`**, plus `epoch` and
`seq`. This keeps the existing `usage.get` wire spelling (`spend`, not a second
`pools` field).

The body can identify someone just as `usage.get` can: `account` can be an email
address, and `credentialRef` can end in a label that was chosen when the credential
was stored. It is there because an entry without `account` needs it to tell two keys
of one provider apart ([8.1](#81-fields-on-the-account-not-the-window)). Hide both
wherever you hide identifying details, and `label` with them. The body has no organization display name and no token.

Bodies live only in process memory: the newest 16 per entry key, with
a global cap of 1024 bodies. `event_not_found` means unknown, evicted, or from
an earlier process: take a fresh `usage.get` snapshot. A malformed key gets
`invalid_request`; another event name gets `event_name_mismatch`. This cache is
not a durable history or a replay API.

### 13.2 Sequences, outages, and backstop reads

`epoch` is the **same opaque process run id returned by `usage.drops`**. Compare
it for equality; do not parse or order it. `seq` is a u64, starting at 1 for each
account or seat per process. All accountless entries of a provider share one
sequence: a gap in one credential's sequence by itself does not mean loss.
Allocation happens at enqueue, so evicted or failed samples can also leave gaps;
recover a suspected loss with `usage.get`. A new epoch means a restart: discard
old sequence cursors and take a `usage.get` snapshot. Deduplicate repeated ids.

Publishing never gates serving, provider refresh, or credential lookup. The
bounded queue holds 256 samples; overflow evicts the oldest rather than waiting
for capacity. Withdrawn entries are removed from the queue. A missing ckbus
module, refused credential, or NATS outage is normal: insula reports the state,
retries with exponential backoff capped at 5 minutes, and keeps serving. After
reconnection it publishes the current entries again with the next sequences,
including entries unchanged during the outage. Credential renewal rebuilds the
authenticated connection before expiry. Consumers should keep a slow
`usage.get` backstop (10 minutes) as well as snapshots on gaps, restarts and
not-found bodies: the bus is not an exhaustive inventory.

Health metrics (all process-lifetime):

| Metric | Meaning |
|---|---|
| `busPublishState` | `{state, reason}`; `disabled` before startup/after shutdown, `connecting` on startup, `publishing` when connected, or `unavailable` with a short structural reason. State changes are logged once, without credential text. Bus unavailability does not degrade the provider health status. |
| `quotaSamplesPublished` | acknowledged publishes, including idempotent duplicate acknowledgements |
| `quotaSamplesDropped` | samples evicted by overflow, withdrawal, replacement with the current reconnect snapshot, or failed publish attempts (which can be ambiguous after a timeout) |
