# Architecture

insula is two crates. `quota-core` knows providers and nothing about subc;
`quota-module` knows subc and the credential vault and nothing about any
particular provider. Everything a consumer can rely on is stated in
[`consumer-contract.md`](consumer-contract.md); this page describes how the
code produces it.

## The two crates

### `quota-core`

The library. Its public entry point is `Registry` in
`crates/quota-core/src/lib.rs`.

| Module | Role |
|---|---|
| one file per provider (`codex.rs`, `anthropic.rs`, `antigravity.rs`, …) | an adapter implementing `UsageProvider`; the full list is in [`provider-matrix.md`](provider-matrix.md) |
| `provider.rs` | the `UsageProvider` trait, `CredentialHandle`, `FetchAttempt`, and `FetchError` with its published `error_class()` strings |
| `refresh.rs` | pure scheduling state: the per-slot state machine, failure classification (`classify`), backoff, and the timing constants |
| `store.rs` | `SlotStore`, the in-memory map of slots behind one mutex, plus the drop ring and the process-lifetime counters |
| `health.rs` | `HealthSnapshot`, the provider buckets behind the health metrics |
| `quota_drop.rs` | decides whether two consecutive readings show a decrease and whether it was observed continuously |
| `vault_handles.rs` | `CREDENTIAL_FAMILIES` (vault id prefix → provider) and `VaultHandleLoader`, which routes the vault's listing to providers |
| `credential_source.rs` | the `CredentialSource` trait providers call to read a vault credential |
| `cookie_vault.rs`, `cookie_jar.rs` | session-cookie lanes, read only from vault deposits |
| `codex_resets.rs` | the banked-reset policy and the redemption journal |
| `model.rs`, `money.rs` | wire types re-exported from `cortexkit-provider-usage`, and exact money amounts |
| `http.rs`, `env.rs`, `text.rs`, `json_scan.rs`, `subprocess.rs` | shared request, error-excerpt, environment, file and parsing helpers |
| `config.rs` | `QuotaConfig` (including each provider's saved-reset choice), the `LiveQuotaConfig` handle every consumer reads at the moment it decides, and the `ConfigReloader` that keeps it in step with the file |
| `saved_resets.rs`, `saved_resets/` | The one rule for using saved resets by itself, for ChatGPT and Claude: the settings, what insula's own poll of an account says, the pure decision, and the desk that polls, decides and sends. The provider's part is in `codex_automatic.rs` and `anthropic_automatic.rs`, the journal's in `codex_resets/automatic.rs` |
| `wire_sanity.rs`, `unread_keys.rs` | internal-consistency rules for published windows, and logging of response fields no adapter reads |

### `quota-module`

The `ck-insula` binary.

| File | Role |
|---|---|
| `src/main.rs` | startup, the module manifest, the subc frame loop, the `usage.get` / `usage.drops` / `events_get` handlers and the `health.check` report |
| `src/managed_settings.rs`, `src/settings_file.rs` | daemon settings declaration, review and delivery; one-time adoption of the old quota file |
| `src/bus.rs` | bounded quota sample queue and body cache, change detection, authenticated ck-bus connection, renewal and reconnect drain |
| `src/vault_client.rs` | the client for the credential vault module; implements `CredentialSource` |
| `src/registration.rs` | claim mint requests on the module connection and claim presentation on new consumer connections |
| `src/ids.rs` | the module ids this module answers as and dials |
| `src/lib.rs` | publishes `vault_client`, `bus` and `ids` so callers use the same transport and publisher as the module |

## From enumeration to serving

```
vault listing ─┐
local files ───┼─> handles() ─> SlotStore ─> due slots ─> fetch_handle() ─> slot publish
environment ───┘                    ^                                         │
                                    └──────────── usage.get / health.check <──┘
```

### 1. Start

Before spawning children, `main.rs` takes the daemon's private registration
stream (a Unix socketpair or a Windows named pipe), if present, and reads the
launch nonce. It uses the `--subc` connection file to authenticate the stream,
sends `HELLO` with its manifest but no launch nonce, and waits for `HELLO_ACK`.
If the daemon did not supply a stream, the module dials the connection file
and sends the nonce in `HELLO` as before.

The settings file is `$XDG_CONFIG_HOME/cortexkit/<module_id>.jsonc`, normally
`~/.config/cortexkit/insula.jsonc` (on Windows, `%APPDATA%\cortexkit\insula.jsonc`).
At startup, if only `ck-quota.jsonc` exists, insula copies its exact bytes to the
new file and renames the old file to `ck-quota.jsonc.migrated`. It preserves even
invalid old content for correction. If both files exist, it leaves both alone.

When `HELLO_ACK` advertises `config.gate`, the module declares its schema and
settings path on channel 0, then fetches the daemon's effective settings. It
prefers a pending view over the active one, and acknowledges or refuses a view
only when it carries an attempt. A `config.changed` hint triggers another fetch.
Reviews compare proposed settings with the last approved settings, both
supplied by the daemon. They never read the file on disk or the running
settings. The live handle serves defaults with automatic saved resets
off until a usable view applies, and returns to defaults on refusal. A refused
fetch never falls back to the file.

Without `config.gate`, insula loads the named file and checks it every five
seconds, parsing only changed bytes. A deleted file applies the defaults; a
file that cannot be read or parsed disarms automatic saved resets while keeping
other last good values. `Registry::with_defaults` shares the live settings
handle with the providers and uses the vault client as its credential source.
The module starts the refresh loop after registration. The manifest declares one management
surface with the queries `usage.get`, `usage.watch`, `usage.drops` and `events_get`
and the writer operation `usage.observe`, and declares that the module consumes
the credential vault, ckbus and the module that keeps notices.

When registered on the private stream, the vault and bus clients each mint a
fresh, single-use claim on the module connection for every new connection,
including reconnects. They present the claim immediately after authenticating
and before opening a route. A refused claim fails that connection attempt; it
never falls back to Direct. With a legacy daemon, `route.open` still carries
the supervisor-issued launch identity when available.

After each turn the observer enqueues changed serving entries without waiting
for the bus. A separate task obtains ck-bus credentials over its subc route
(which never falls back to Direct), signs nonce challenges through ckbus, and publishes
`ck.{acct}.event.insula.quota_sampled.v1` with the naming SDK. The bus carries
only an event id, digest and small hints; `events_get` serves the redacted JSON
body from a bounded in-memory cache. The queue drops its oldest sample on
overflow. Outages back off to five minutes, reconnects replay current entries,
and `usage.get` stays cache-only throughout. See the [consumer contract](consumer-contract.md#13-quota-sample-notices-on-ck-bus)
for retention, per-account sequences and the shared `usage.drops` epoch.

### 2. Enumerate

The vault client holds an `auth.watch_scoped` subscription on its existing
claustrum route (REQUEST with subscription bit 7). Its immediate seq-1 notice
and the connect read share one `credential.list_scoped` call. Notifications wake
the refresher; `cortexkit-claustrum-client`'s `WatchTracker` requests another read
when the installed `view` differs, or a sequence/epoch discontinuity could hide
a missed change. Key-only changes do not enumerate accounts: insula holds no
vault signing/KEM keys. Each read installs through the same `VaultHandleLoader`
path, preserving its `no_vault`, `awaiting`, and `answered` states.

If a list lacks declared access, the client ends the watch and replaces the vault
connection before the next list. Opening another route on the same connection
does not present a fresh claim. It retries every two seconds during the 20-second
grace, then after 10 seconds, 30 seconds, and every minute until the vault returns
a recognised list. The grace starts at the first list or access refusal on
startup or after a recognised connection is replaced, not at each probe. After
replacement, the last recognised list determines which categories are expected
during the grace. Once recognition returns, that connection gets a fresh watch.
A short list never replaces a recognised one; after the grace it can supply
readable rows if none has been recognised yet, without certifying completeness.

A read of a retained credential can race the first list on a new route. A
`not_found` from a route that has not returned a recognised list is transient
for such a credential. The reply is checked against recognition of the route
that returned it, not against a later route's access.

While watching, there is no per-minute list read. A disconnected, refused, or
unsupported watch falls back to 60 s enumeration. Unknown-method refusals disable
watch attempts until the connection changes. Other endings retry no sooner than
the next minute, then every five minutes after repeated refusals; an ending before
the first notice gets one confirming list read, never an immediate reopen loop.
An explicit refusal RESPONSE also stops the watch. A watch ending after notices
gets one resubscription attempt on the next eligible turn, not an unbounded loop.

Each refresher turn (`refresh_tick_with_deadline` in `lib.rs`) then calls every
provider's `handles()`. A provider builds its handles from
the installed vault rows for its id families, from local credential files, and
from environment variables. `handles()` never touches the network.

A provider that enumerates successfully returns its complete set. One that
fails may still name handles it knows exist; those get slots, but the provider
is not counted as complete that turn. `SlotStore::reconcile_batch` creates a
slot for each new `(provider, handle)` key and removes slots whose keys are no
longer enumerated.

Each vault deposit in a winning family has its own slot. The family table
distinguishes sign-ins, deposits that can resolve an account, and deposits that
never name one. Enrichment-only deposits are not usage slots, and superseded
families such as a browser session beside the preferred key remain suppressed.

### 3. Schedule

A slot is due at its provider's interval after its last completion: 180 s for
Claude, `BASE_INTERVAL` (60 s) otherwise. While call readings for an account
keep arriving, its next poll waits until one interval after the newest reading,
and never past fifteen minutes after its last poll. This is recomputed at
admission, so calls stopping restores the ordinary cadence within one interval,
and cold accounts remain due. A used saved reset makes the account's slots due
now, and call readings can't put that poll off. A failed slot
waits out a backoff instead: `NON_TRANSIENT_BACKOFF` (300 s) for a failure
retrying cannot fix (`BASE_INTERVAL` for a local sign-in that isn't there, except
JetBrains, where the look reads large logs), or an exponential backoff capped at
`MAX_TRANSIENT_BACKOFF` (300 s) for a transient one. After a fetch that couldn't
read the vault at all, the first retries come after 5, 10, 20, 40 and 60 s. A vault
row that comes back at a higher `record_version`, or is reactivated, makes its slot
due immediately. Restoration of declared access also makes vault reads that
couldn't reach their credentials due, without waiting for that backoff. A row in
`needs_reauth` is not fetched at all.

These times count on a clock that can stand still while the computer sleeps. So
each turn compares both clocks with the turn before. When the wall clock moved at
least 60 s further, every slot without a failure becomes due once, 10 s later at
the latest, because the network needs a moment after waking. That turn also asks the
vault for its list, which replaces a connection that died in the sleep. Slots that
wait after a failure and the 15-minute balances keep their times.

A vault-backed slot in non-transient backoff polls credential status once per
minute, even with an open watch and a reported 401. The vault may refresh a
reported credential instead of latching `needs_reauth`; refreshing or replacing
a still-active record need not change the inventory view watched by enumeration.
The checks run beside discovery turns and provider polls, two at a time and at
most one per slot. A repaired sign-in wakes the refresher instead of waiting
for the next discovery interval.

The normal round fills up to `CONCURRENCY_CAP` (8) places, selecting due slots
starting after the last provider admitted. A request keeps its place until its
result is processed, even if its handle is removed and added back in the
meantime. Each completion frees a place for the next due slot without waiting
for the other requests or listing the vault again. The loop still runs discovery
turns while requests are in flight, sleeping until the next admissible slot is
due or for at most `MAX_TICK_SLEEP` (5 s).

### 4. Fetch

Each admitted slot runs `fetch_handle()` in its own task under
`FETCH_DEADLINE` (35 s). A timeout becomes an upstream failure and a panic
becomes `internal_error`; neither affects any other slot. The adapter resolves
its credential (reading a vault credential through `CredentialSource`, which
returns it already refreshed), calls the provider, and normalizes the answer
into rate windows and `spend` pools, or returns a `FetchError`.

Tasks queue their results without touching the store. The refresher publishes
those results in completion order, fenced by the slot incarnation and attempt
sequence. If a slot was made due again during a request, that wish survives the
result, but it does not shorten a wait set by an HTTP 429 (Too Many Requests)
response. If the vault lists a newer version, the request can satisfy that wish
itself by reading that version or a later one; a token renewed by the read does
not need another poll.

The saved-reset desk uses the same running slots. It can start a request even
when all eight normal places are filled, but those requests count against
subsequent normal admissions. The desk waits for an existing request before
asking the same slot again. A decision's patience limits only its own wait;
the result still reaches the store for the next decision.

Broca and Claustrum forward credential-keyed model-response headers through
`usage.observe`.
The module remembers the daemon-attested `principal` on each `route.bind`, keyed
by channel and binding epoch, and permits only `reserved:broca` and
`reserved:claustrum` (with a vouch) to write. Neither the client-supplied bind
identity nor the scope owner's principal
identifies the calling module. The pure parser in `anthropic.rs` extracts the
five-hour and weekly fractions and their reset instants; unrelated headers do
not affect the inventory.

### 5. Store

`refresh.rs` turns the attempt into the slot's next state:

- success replaces the served entry and records `fetchedAt`;
- a transient failure keeps serving the last healthy entry and marks it
  `stale`, or degrades the slot if it never succeeded;
- a non-transient failure replaces the entry with a degraded one carrying its
  `errorClass`.

A forwarded reading can update only an already polled, verified Claude account.
It patches the two usable windows in the held inventory, preserving Fable,
tertiary, saved resets, overage, account metadata and source. A reading is
applied only if its own time (`observedAtMs`) is newer than the time of the
reading the slot holds, the same check polls go through. An applied reading
advances `fetchedAt` and clears stale-serving. Poll completions compare against the current slot under the store
lock, so a call arriving during a fetch cannot be rolled back by its completion.
Call freshness does not reset endpoint failure backoff or vault-repair state.

`quota_drop::detect` compares the new reading with the previous one in the
same slot, never with another key's reading, and
records drops and not-comparable reasons. The slot is then published with
`publish_if_current`, which discards the result if the slot was removed or
replaced while the fetch was running.
Both polled and forwarded readings use this same publication and drop-accounting
path. After an applied batch the module calls the existing serving-snapshot
observer, which fans changes out to quota samples and `usage.watch` notices.

### 6. Serve

`usage.get` calls `Registry::usage_snapshot`, which reads the store under its
mutex and never waits on a fetch. It selects a reading per verified account or
seat, emits separate credential lines for unnamed deposits, and preserves the
unnamed fallback for unresolved sign-ins and local lanes. It adds the vault
id's suffix and the listing's equality marker, computes
`completeProviders`, and returns the envelope. `usage.drops` pages the drop
ring. `health.check` combines `Registry::health()` with the vault client's and
the serving counters into the status, detail and metrics described in
[the consumer contract](consumer-contract.md#health-is-a-separate-axis).

## State

All serving state is in memory and is rebuilt after a restart: slots, the drop
ring (the newest 100 records, identified by an `epoch` that changes on
restart), and every counter. Apart from one-time config migration, insula writes the Codex
redemption journal, `$XDG_STATE_HOME/cortexkit/insula/redemptions.json`
(default `~/.local/state/cortexkit/insula/redemptions.json`, directory
overridable with `CK_QUOTA_STATE_DIR`). It is written to a temporary file in
the same directory and renamed into place.

## Rules that bite

- **Timing constants are linked.** `FRESH_HORIZON` (120 s) must exceed
  `BASE_INTERVAL + FETCH_DEADLINE`, or healthy providers read stale between
  their own fetches (`a_healthy_slot_stays_fresh_across_its_whole_refresh_cycle`).
  `STALL_HORIZON` (300 s) must exceed `FETCH_DEADLINE + MAX_TICK_SLEEP`
  (`a_healthy_refresher_is_not_reported_stalled_between_its_own_turns`).
  `FETCH_BLACKOUT_HORIZON` (1800 s) must exceed the longest gap one failing
  provider can legitimately produce
  (`the_blackout_horizon_exceeds_the_longest_legitimate_success_gap`).
- **`handles()` is local.** Enumeration runs for every provider on every turn,
  outside any fetch deadline; network I/O there would stall the whole loop.
- **Never clear the store's view on a failed enumeration.** A vault list that
  fails keeps the installed rows; a provider that fails to enumerate keeps its
  slots. Removing slots is how a consumer would be told an account is gone.
- **A failure's `FetchError` variant is its contract.** The variant decides the
  published `errorClass`, whether the failure is transient, and whether the
  slot keeps serving its last window. `classify` in `refresh.rs` is the one
  place that mapping lives.
- **Identity before labels.** An account id is published only when the fetch
  that produced the usage also verified it. Two lanes reading one account must
  publish the same `account`; `source` may differ.
- **Absent is not zero.** An adapter publishes only what the provider stated.
  A window with no reset, a pool with no remainder, or a count the provider did
  not report stays absent.
- **A redemption is journaled before it is sent.** Anything that spends Codex
  credit goes through `codex_resets.rs`, which reserves a request id and
  persists it before the request.
