# Making an account show up

insula never asks for a password and never issues a credential. An account
appears when insula can find a credential for it on the host, through one of
three lanes:

| Lane | Published `source` | Where the credential comes from |
|---|---|---|
| vault | `vault` | the CortexKit credential vault, via the daemon |
| local login | `oauth` | a token or session file a provider's own tool wrote on this machine |
| API key | `api` | an environment variable or a provider tool's config file |

Which lanes a provider supports is listed per provider in
[`provider-matrix.md`](provider-matrix.md). A provider with no credential in
any lane is reported as `unconfigured` in health and is either absent from
`usage.get` or present as a `credential_absent` entry; neither is a fault.

## Vault logins

The vault is the preferred lane: it refreshes OAuth tokens itself, holds one
record per account, and is the only lane that can serve several accounts of
one provider with their identities.

insula reads the vault records granted to it in three categories:

- `llm-provider`: OAuth logins and API keys;
- `browser-session`: web session cookies;
- `media-provider`: voice and media keys, which is where the vault files Soniox
  and ElevenLabs keys.

insula asks for all three in its manifest, so an installation by `ck setup` has them
without a command. `ck auth grants --declared` lists them.

### Log in with `ck auth`

```sh
ck auth login            # follow the prompts for the provider
ck quota                 # the account appears once insula has fetched it
```

insula lists the vault's grants at the start of every refresher turn, so a new
record gets a slot within a few seconds and is fetched on that turn or the
next. Records are matched to providers by their id prefix (the "family"):

| Vault id family | Provider |
|---|---|
| `chatgpt:openai` | `codex` |
| `oauth:anthropic` | `claude` |
| `cookie:claude.ai` | `claude` (subscription dates only, never a usage lane) |
| `cookie:platform.claude.com` | `claude-console` |
| `oauth:xai` | `grok` |
| `copilot:github` | `copilot` (the vault reads the limits; the GitHub token stays there) |
| `antigravity:google` | `antigravity` |
| `kimi-for-coding`, `apikey:kimi-for-coding`, `oauth:kimi`, `apikey:kimi-code-plan-cn` | `kimi-for-coding` (either older key family takes precedence over the Kimi Code sign-in, which takes precedence over `apikey:kimi-code-plan-cn`) |
| `cookie:kimi.com` | `kimi-for-coding` (subscription extras only) |
| `oauth:cursor`, `cookie:cursor.com` | `cursor` |
| `cookie:ampcode.com` | `amp` |
| `cookie:qwencloud.com` | `qwen-cloud` |
| `cookie:qoder.com` | `qoder` |
| `cookie:factory.ai` | `factory` |
| `cookie:langdock.com` | `langdock` |
| `cookie:amr-api.open-design.ai` | `opendesign` |
| `cookie:console.typesafe.ai` | `typesafe` |
| `cookie:trae.cn` | `traecn` |
| `cookie:mimo.mi.com` | `mimo` |
| `cookie:xiaomimimo.com` | `mimo` (old console, never sent: asks for a new sign-in at `mimo.mi.com`) |
| `apikey:xiaomi-token-plan-cn`, `apikey:xiaomi-token-plan-sgp` | `mimo` (China or Singapore Token Plan key) |
| `cookie:ollama.com`, `apikey:ollama-cloud` | `ollama` |
| `cookie:opencode.ai` | `opencode` and `opencodego` |
| `apikey:opencode-go` | `opencodego` |
| `apikey:deepseek` | `deepseek` |
| `apikey:siliconflow` | `siliconflow` (International API key, `.com`, USD) |
| `apikey:siliconflow-cn` | `siliconflow-cn` (China API key, `.cn`, CNY) |
| `cookie:cloud.siliconflow.cn` | `siliconflow-cn` (China console session, only when no China API key is present) |
| `apikey:synthetic` | `synthetic` |
| `apikey:neuralwatt` | `neuralwatt` (the NeuralWatt API key) |
| `apikey:zai`, `apikey:zhipu-coding-plan` | `zai` (international and mainland Coding Plan keys respectively; `apikey:zai` takes precedence, and `Z_AI_API_KEY` with a team or an address of its own comes before both) |
| `apikey:openrouter` | `openrouter` |
| `apikey:openai-session` | `openai-platform` (Platform browser session key, never Codex) |
| `apikey:minimax-coding-plan`, `apikey:minimax-code`, `apikey:minimax-code-cn` | `minimax` (in that order of precedence; `apikey:minimax-code` is for the International Token Plan and `apikey:minimax-code-cn` is for the mainland plan) |
| `apikey:muse` | `muse` |
| `cookie:dev.meta.ai` | `muse` (idle-window enrichment only; `llama_dev_sess`) |
| `apikey:vercel`, `apikey:vercel-ai-gateway` | `vercel` (the AI Gateway key; `apikey:vercel` takes precedence) |
| `apikey:vercel-budget` | `vercel-budget` (an access token and team id) |
| `apikey:soniox` | `soniox` (an organization API key) |
| `apikey:elevenlabs` | `elevenlabs` (an API key with the `user_read` permission) |
| `apikey:abliteration` | `abliteration` (an abliteration.ai API key) |
| `apikey:tripo` | `tripo` (a Tripo API key; vault-only) |
| `apikey:meshy` | `meshy` (a Meshy API key) |
| `apikey:trustedrouter` | `trustedrouter` (a TrustedRouter inference API key; vault-only) |
| `apikey:morse` | `morse` (a Morse inference API key; vault-only) |
| `apikey:venice` | `venice` (a Venice inference API key; vault-only) |
| `apikey:mistral` | `mistral` (a Mistral API key with `see_org_inference_usage`; vault-only) |
| `apikey:litellm` | `litellm` (a virtual key for the configured LiteLLM proxy) |
| `apikey:cline-pass` | `clinepass` (a Cline plan API key) |
| `apikey:chatbox` | `chatbox` (a Chatbox AI license key) |
| `apikey:sakana` | `sakana` (a Sakana AI API key; replaces `SAKANA_COOKIE`) |

The authoritative list is `CREDENTIAL_FAMILIES` in
`crates/quota-core/src/vault_handles.rs`. A record id may carry an account
suffix after the family (`oauth:anthropic:<account>`).

A sign-in with any other id isn't read, also when `ck auth login` offers it. For
example, insula doesn't read the Meta Muse sign-in (`oauth:meta`). `ck auth list`
shows the ids in your vault.

Most API keys and web sessions don't say whose they are, and the suffix is only a
label. Keep one deposit in such a family. With several, insula reads none of them
and no local or environment key instead, and the provider's entry asks you to keep
one. As soon as one is left, insula reads it again. See the
[consumer contract](consumer-contract.md#a-provider-can-leave-the-array-entirely-and-that-is-not-a-fault).

### Tripo API keys

Deposit the plain API key as `apikey:tripo` or `apikey:tripo:<account>`. It is
sent as a Bearer token only to `openapi.tripo3d.ai` for the read-only account
balance endpoint. No browser session is needed, and insula does not read
`TRIPO_API_KEY` from the environment. The suffix labels a credential, not an
account identity; deposit only one Tripo key, because multiple identity-less
deposits in this family are refused by the handle loader. Available credits and
frozen reservations are separate pools;
see the [consumer contract](consumer-contract.md#717-tripo-available-credits-and-frozen-reservations).

SiliconFlow's regional families use their models.dev names. An account suffix
does not select a region: `apikey:siliconflow:china` still goes only to the
International `.com` API. There is no origin override, region probing or local
credential fallback. Each region follows the API-key routing guard that refuses
multiple deposits in one family; a suffix labels a deposit, not a verified owner.

### Meshy API keys

Deposit the plain API key as `apikey:meshy` or `apikey:meshy:<account>`, or set
`MESHY_API_KEY`. A deposit replaces the environment key. The key is sent as a
Bearer token only to `api.meshy.ai` for the read-only balance endpoint. The
suffix labels the deposit, not an account identity, so deposit only one Meshy
key: several deposits in this family are refused. See the
[consumer contract](consumer-contract.md#724-meshy-api-credit-balance).

### TrustedRouter API keys

Deposit one plain inference API key per host as `apikey:trustedrouter` or
`apikey:trustedrouter:<account>`. The suffix labels the deposit, not an account
identity. There is no environment or local-file fallback. insula sends the key
as a bearer only to `api.trustedrouter.com` to read that key's budget. See the
[consumer contract](consumer-contract.md#720-trustedrouter-per-key-budget).

### Morse API keys

Deposit one plain inference API key per host as `apikey:morse` or
`apikey:morse:<account>`. The suffix labels the deposit, not an account
identity. insula sends the key as a bearer only to `inference.trymorse.ai` to
read the key budget or account balance. There is no `MORSE_API_KEY`
environment fallback. See the [consumer contract](consumer-contract.md#721-morse-key-budget-and-account-balance).
### Venice inference keys

Deposit one plain key per host as `apikey:venice` or `apikey:venice:<account>`.
An ordinary inference key can read the key-scoped balance; an Admin key is not
needed. The key is sent only to `api.venice.ai`. See the
[consumer contract](consumer-contract.md#722-venice-diem-and-usd-balances).

### Sakana AI API keys

Create a key at `https://console.sakana.ai/api-keys` and deposit it as
`apikey:sakana` or `apikey:sakana:<account>`, or set `CODEXBAR_SAKANA_API_KEY`,
the variable CodexBar reads. The vault deposit takes
precedence over the variable. The suffix labels the
deposit, not an account identity; deposit only one Sakana key per host. The key
is sent only to `api.sakana.ai`.

A key replaces the `SAKANA_COOKIE` billing-page session, even when the key is
refused. To go back to the cookie, remove the key. insula does not read
`SAKANA_API_KEY`: Sakana Code also uses that name for the keys of other
vendors' endpoints. See the
[consumer contract](consumer-contract.md#725-sakana-api-key-quota-and-pay-as-you-go-balance).

### ElevenLabs API keys

Deposit the plain API key as `apikey:elevenlabs` or `apikey:elevenlabs:<label>`,
or sign in with `ck auth login`. The vault stores it in `media-provider`, which
insula reads without an extra grant.

A deposit replaces `ELEVENLABS_API_KEY` and `XI_API_KEY`, and is sent as
`xi-api-key` only to `https://api.elevenlabs.io`. `ELEVENLABS_API_URL` never takes
a vault key anywhere. If `ELEVENLABS_API_URL` and an environment key are both set,
that environment pair is read instead: the address belongs to the environment key.

The key needs ElevenLabs' `user_read` permission to read the subscription. A key
restricted to other endpoints is still a live key: a refusal naming
`missing_permissions` or `insufficient_permissions` is `credential_rejected`, and
insula does not tell the vault the key died. Only other 401s on a vault key are
reported to the vault. Like other API-key families, several deposits of
`apikey:elevenlabs` are refused until one is left. See the
[consumer contract](consumer-contract.md#provider-specific-window-shapes).

### Xiaomi MiMo Token Plan keys

Deposit one plain Token Plan key under `apikey:xiaomi-token-plan-cn` or
`apikey:xiaomi-token-plan-sgp` to match the issuing region. An optional account
suffix labels the deposit; it never selects a region. Ordinary Xiaomi API keys
are not substitutes. A listed key replaces the web session for the quota row,
even if the key is unusable. If several keys are listed, remove all but one;
insula sends none of them. See [MiMo quota reporting](consumer-contract.md#68-mimo-regional-token-plan-credits).

### Xiaomi MiMo console session

Without a Token Plan key, insula reads quota with a console session deposited as
`cookie:mimo.mi.com` or `cookie:mimo.mi.com:<account>`. Sign in at
`https://mimo.mi.com/platform/console/balance` and capture the request header; it
must hold `mimo-mi-st_serviceToken` and `userId`. MiMo moved its console there from
`platform.xiaomimimo.com`, so a `cookie:xiaomimimo.com` deposit no longer works.
insula never sends it, and reports `credential_unusable` until you deposit a new
session or a Token Plan key. After that the old deposit is ignored and can be removed.

### OpenAI Platform browser session keys

OpenAI Platform billing is live-verified with a browser session key (`sess-…`),
sent as an Authorization Bearer token, not a Cookie header. Ordinary API keys
and organization Admin keys are refused by this endpoint; `apikey:openai` and
`apikey:openai-admin` are deliberately unrouted. The only family is
`apikey:openai-session` (bare or with an account suffix), with no environment or
local-file fallback.

To deposit a session key on any platform:

1. Sign in at `https://platform.openai.com`. In the browser's network developer
   tools, find the `/v1/dashboard/onboarding/login` response. Take the session
   key from `user.session.sensitive_id`, the OpenAI user id (`user-…`) from
   `user.id`, and the account email. Do not use an inference or Admin API key.
2. Save only the session key in a private, owner-readable file. Replace the
   placeholders below with your account label, file path, OpenAI user id and
   email, then run:

   ```sh
   ck auth put --id apikey:openai-session:<account> --payload-file <file>
   ck auth grant --principal reserved:insula --selector-kind exact --selector apikey:openai-session:<account> --operation read
   ck auth grant --principal reserved:insula --selector-kind exact --selector apikey:openai-session:<account> --operation list
   ck auth set-identity apikey:openai-session:<account> --account-id <openai-user-id> --email <email>
   ```

   `--payload-file` keeps the secret out of command-line arguments and strips
   trailing whitespace. Delete the file after depositing it. Each operation
   needs its own exact grant: `read` does not imply `list`. Never grant this key
   through a category: it can act on the whole organization, so access must be
   limited to the exact credential and `reserved:insula` principal.

Several session deposits may be polled independently. Rows split by the
vault-supplied account id, with email as a label, not by the deposit's suffix. Without
an account identity they still publish at most one unlabelled balance row,
since separate sessions may read the same organization. Do not sum them.
HTTP 401 publishes `credential_rejected` without reporting auth failure to the
vault, which cannot refresh a browser session; sign in again and replace the
deposit. HTTP 403 remains `credential_unusable`.

### Web sessions captured by Cerebellum

Some providers publish quota only on a logged-in web page. insula reads their
session cookie only from a vault deposit and never from a browser's cookie
store. Cerebellum, the CortexKit browser module, opens a throwaway browser,
lets the user sign in, and deposits the session as `cookie:<domain>:<account>`
(or `cookie:<domain>`) in the `browser-session` category.

The deposit must be the request `Cookie:` header for the URL insula fetches;
the capture URL for each domain is in the
[cookie-capture table](consumer-contract.md#depositing-a-session-cookie-which-url-to-capture-against).
Rules that follow from how those lanes read identity:

- a domain that supplies usage windows takes one deposit; with a second one for
  the same domain, neither is read. Re-capturing
  replaces the record (`ck auth put --replace`) rather than adding a suffix;
- a `cookie:claude.ai` deposit uses the same account suffix as its
  `oauth:anthropic:<account>` login, and is used only after its owner is
  verified against that login. A login without a suffix never gets the dates. The
  first Claude login has none, so sign in once more with one, for example
  `ck auth login --provider anthropic --id oauth:anthropic:private`, and store the
  session as `cookie:claude.ai:private`;
- a `cookie:kimi.com` deposit only adds subscription extras to
  `kimi-for-coding`; usage comes from the coding key or sign-in. The deposit can
  supply the monthly total that Kimi may leave out of the usage reply. Keep one,
  or give it the same suffix as the coding credential it belongs to.

When a captured session expires, the entry degrades with
`credential_rejected` and the provider is listed in the `cookieLoginsStale`
health metric. Capture the login again.

### Depositing a key by hand

A credential with no `ck auth login` flow can be stored with `ck auth put`
under the family the provider reads.

Most API keys need the group `llm-provider`, which most keys get by themselves.
ElevenLabs and Soniox keys belong in `media-provider`, which insula also reads;
leave them there rather than adding `llm-provider`, so programs that run models
don't take them for model keys. For a service that the vault doesn't know,
`ck auth put` asks for the groups: choose `llm-provider`. That's so for `chatbox`,
`litellm`, `meshy`, `minimax-coding-plan`, `morse`, `muse`, `tripo`, `vercel` and
`vercel-budget`. Without a terminal, for example in a script, it doesn't ask and
stores the key in no group, so name the group:

```sh
ck auth put --id apikey:meshy --payload-file <file> --category llm-provider
```

For a key that is already stored in no group, run `ck auth set-category <id> --add llm-provider`.
Don't do any of this for `apikey:openai-session`, which needs
[grants of its own](#openai-platform-browser-session-keys). A web session needs no
group: a `cookie:` id is always in `browser-session`.

`ck auth login` has a sign-in for Meta Muse, but insula doesn't read that one. It
needs the device token of the Muse CLI. The CLI may keep it in the operating
system's credential store (the Keychain on macOS, Credential Manager on
Windows, a secret service on Linux), which insula does not read. So `muse` is
served from a hand deposit under `apikey:muse`, or from the environment variable
or file below.

The Vercel personal budget needs an access token and the team whose budget it
reads, so its deposit under `apikey:vercel-budget` is a JSON object,
`{"token": "<access token>", "team_id": "<team id or slug>"}`. The AI Gateway
key for the team's credit balance is a separate deposit. `ck auth login` stores
it as `apikey:vercel-ai-gateway`. If the older `apikey:vercel` family is also
listed, that one is read instead, even if the vault can't serve it.
They are separate families, never one id with an account suffix: each
credential is sent only to its own host.

## Local logins and API keys

Without a vault record, most providers fall back to what is already on the
machine. How a provider with both lanes combines them (the vault record
replacing the local one, or both serving the same account) is
provider-specific; [`provider-matrix.md`](provider-matrix.md) and the
provider's source state it.

A Copilot sign-in (`copilot:github` or `copilot:github:<name>`) takes precedence
over the environment token. If the vault is too old to read Copilot limits,
the environment token still works.

Spaces around the value of a key or token variable below, and one pair of quotes
around it, are not part of it. A variable with nothing else in it counts as not set.

| Provider | Local file | Environment |
|---|---|---|
| `abliteration` | | `ABLITERATION_API_KEY` |
| `litellm` | | `LITELLM_API_KEY`; proxy URL from live config `litellm.base_url`, not the environment |
| `alibaba` | | `ALIBABA_CODING_PLAN_API_KEY`, `ALIBABA_QWEN_API_KEY`, `DASHSCOPE_API_KEY` |
| `antigravity` | the running editor or `agy` CLI (loopback); the antigravity-auth plugin's sidebar file under OpenCode 1 only (OpenCode 2 hosts use the vault lane) | `ANTIGRAVITY_AUTH_SIDEBAR_STATE_FILE` |
| `chatbox` | | `CHATBOX_LICENSE_KEY` |
| `claude` | OpenCode's `anthropic` OAuth entry | |
| `clinepass` | | `CLINE_API_KEY`, `CLINEPASS_API_KEY` |
| `codebuff` | `~/.config/manicode/credentials.json` | `CODEBUFF_API_KEY` |
| `codex` | `~/.codex/auth.json` | |
| `copilot` | | `COPILOT_API_TOKEN`, `GITHUB_TOKEN`, `GH_TOKEN` |
| `cursor` | Cursor's `state.vscdb` | |
| `deepseek` | OpenCode's `deepseek` entry | `DEEPSEEK_API_KEY`, `DEEPSEEK_TOKEN` |
| `doubao` | | Volcengine access key id and secret, both needed (half a pair without an Ark key is `credential_unusable`); `ARK_API_KEY`, `VOLCENGINE_API_KEY`, `DOUBAO_API_KEY` |
| `elevenlabs` | | `ELEVENLABS_API_KEY`, `XI_API_KEY` (when no vault key is listed, or with `ELEVENLABS_API_URL`); `ELEVENLABS_API_URL` never applies to a vault key |
| `grok` | OpenCode's `xai` OAuth entry | |
| `jetbrains` | the IDE's `AIAssistantQuotaManager2.xml` and `idea.log` | |
| `kilo` | `~/.local/share/kilo/auth.json` | `KILO_API_KEY` |
| `kimi` | | `KIMI_AUTH_TOKEN` |
| `kimi-for-coding` | | `KIMI_CODE_API_KEY` |
| `llmproxy` | | `LLM_PROXY_API_KEY`, `LLM_PROXY_BASE_URL` |
| `manus` | | `MANUS_SESSION_TOKEN`, `MANUS_SESSION_ID`, `MANUS_COOKIE` |
| `meshy` | | `MESHY_API_KEY` |
| `minimax` | | `MINIMAX_CODING_API_KEY`, `MINIMAX_API_KEY` |
| `muse` | `MUSE_AUTH_PATH` or `~/.config/muse/auth.json` | `MUSE_DEVICE_TOKEN` |
| `neuralwatt` | | `NEURALWATT_API_KEY` |
| `opencodego` | active OpenCode CLI Go key or OAuth login (fallback only) | `OPENCODE_API_KEY`; `OPENCODE_DB` overrides the CLI database |
| `openrouter` | OpenCode's `openrouter` entry | |
| `sakana` | | `CODEXBAR_SAKANA_API_KEY`; without any key, `SAKANA_COOKIE` |
| `soniox` | | `SONIOX_ORG_API_KEY` (an organization key; `SONIOX_API_KEY`, a project key, is not read) |
| `stepfun` | | `STEPFUN_TOKEN` |
| `sub2api` | | `SUB2API_API_KEY`, `SUB2API_BASE_URL` |
| `synthetic` | OpenCode's `synthetic` entry | `SYNTHETIC_API_KEY` |
| `vercel` | | `AI_GATEWAY_API_KEY` |
| `vercel-budget` | | `VERCEL_ACCESS_TOKEN` with `VERCEL_TEAM_ID`; the token alone is `credential_unusable` |
| `warp` | | `WARP_API_KEY`, `WARP_TOKEN` |
| `zai` | | `Z_AI_API_KEY` |
| `zenmux` | | `ZENMUX_MANAGEMENT_API_KEY` |

The Antigravity plugin sidebar is an OpenCode 1-only source. OpenCode 2 does
not write this file or provide equivalent sidebar state for other applications;
OpenCode 2 hosts read Antigravity through the vault lane (`antigravity:google`). A sidebar roster
whose newest quota `checkedAt` is over 24 hours old, or has no readable quota
timestamp, is ignored. The 24-hour age applies to the roster; an individual
cached quota observation is ignored once it is more than one hour old.

Except for OpenCode Go's active-login rule below, OpenCode entries are read from
the `credential` table in OpenCode 2's
`~/.local/share/opencode/opencode.db` and from OpenCode 1's `auth.json` beside it
(`$XDG_DATA_HOME/opencode/` when set). The database is opened read-only, in place;
it is never copied or written. Rows explicitly marked inactive (`active = 0`)
are excluded; NULL is live. For each provider's integration ID, the newest
`time_updated` row is considered. When both stores have OAuth credentials, the
later `expires` wins. If either expiry is missing, or for API keys, the database
row's `time_updated` is compared with `auth.json`'s modification time. An
unavailable database is reported as a local source problem, not an absent
credential; a valid `auth.json` entry can still be used, with a warning logged
once. Tokens are never refreshed, because refresh-token rotation would disrupt
OpenCode's session. An expired-looking access token is still tried: its recorded
expiry need not match the server's actual validity window.

**OpenCode Go's CLI fallback** follows CodexBar v0.82.0. A vault
`apikey:opencode-go` key, then `OPENCODE_API_KEY`, remains authoritative and
prevents CLI discovery. A deposited `cookie:opencode.ai` session also stays in
its own lane; it never borrows the ambient CLI account. With neither key nor
cookie deposit, insula reads the CLI's active login read-only, without refresh.
The database is `~/.local/share/opencode/opencode.db`; an absolute
`XDG_DATA_HOME` changes the data root (a relative value is ignored).
`OPENCODE_DB` overrides the database path, relative to that `opencode` directory
or absolute; `:memory:` disables the CLI lookup, including `auth.json`.

Only `credential` rows with `active = 1` qualify. `opencode-go` takes precedence
over `opencode`; duplicate active rows for the chosen integration are refused.
Either row can hold a `key` or an OAuth `access` token. OAuth requires a future
millisecond `expires`.
Only an absent database or absent `credential` table permits fallback to
`auth.json` in the data directory, and only its `opencode-go` entry with
`type: "api"` qualifies. An existing table with no usable row does not revive
the legacy login. Expired OAuth, ambiguous rows and malformed credentials are
`credential_unusable`; an unreadable database is `local_source_unavailable`.
With neither store present, no CLI lane is enumerated. This fallback is
fixture-verified, not live-verified: the development Mac has a vault key, which
suppresses the CLI lane.

The cookie providers `amp`, `claude-console`, `factory`, `langdock`, `mimo`, `opencode`,
`opendesign`, `qoder`, `qwen-cloud`, `traecn` and `typesafe` have no local lane: without
a vault deposit they are not configured. Endpoint and region overrides are listed in
[`provider-matrix.md`](provider-matrix.md).

`STEPFUN_TOKEN` takes a token from either StepFun service, with no region
setting. A token whose `app_id` claim is `20700` goes only to International
(`platform.stepfun.ai`); any other token goes only to mainland China
(`platform.stepfun.com`). A token pair whose halves name both regions is
`credential_unusable` and is not sent.

### Where an environment variable has to be set

insula gets the environment of the CortexKit service and what its own entry in
`subc.jsonc` adds. The system starts that service, not your shell: launchd on macOS,
systemd on Linux, the Task Scheduler on Windows. So a variable that you set in a
shell or in its profile doesn't reach insula, except on a Linux desktop that passes
your login environment on to systemd.

- **Better: store the key in the vault,** if the first table above has an id for it.
  It counts at once, without a restart.
- **A key that insula reads only from a variable** has to be in the environment that the
  service starts with. Don't write keys into a settings file.
  - macOS: `launchctl setenv <NAME> <value>`, until the next restart of the computer.
  - Linux: `systemctl --user set-environment <NAME>=<value>`, until you log out.
  - Windows: a variable of your account, which stays.

  Then run `ck stack restart`. On Windows, restart the computer instead.
- **A variable that isn't secret,** such as a region or an address, can stand in insula's
  entry in `~/.config/cortexkit/subc.jsonc` (on Windows,
  `%APPDATA%\cortexkit\subc.jsonc`), under `"env"`. Then apply it:

  ```sh
  ck module rescan
  ck module restart insula
  ```

  While settings protection is on, `ck module rescan` is refused, and the change
  waits for your approval instead. The restart of insula is needed either way.

To get rid of a variable, remove it where you set it (`launchctl unsetenv`,
`systemctl --user unset-environment`, your Windows account or the entry) and repeat the
same step. `ck module restart insula` alone keeps the service's old environment.

## Checking that an account is served

```sh
ck quota                      # what consumers see
ck health insula --verbose    # insula's own view, with the values below
```

- `scopedCredentialIds` lists the vault records insula installed on its last
  successful listing. A record missing here was not granted to insula.
- `vaultHandleState` is `answered` once a listing has succeeded. `awaiting`
  that persists means the vault keeps failing to list; read
  `vaultEnumerationFailure`.
- A provider listed under `degraded` in health has a credential that is
  failing; its entry's `errorClass` says why
  (see [the error classes](consumer-contract.md#not-every-degraded-entry-is-a-problem)).

From a checkout of this repository, `cargo run -p quota-module --example vault-lanes`
compares every vault credential with what is served.

## Removing an account

Delete the vault record, or remove the local file or environment variable. A ChatGPT
account can also come from the Codex CLI's own sign-in (`~/.codex/auth.json`): if you
no longer use it there, run `codex logout`.
On the next successful vault listing, insula removes the slots for records that
are no longer granted. A consumer that reconciles stored accounts on
`completeProviders` sees the account gone on the provider's next complete
answer.
