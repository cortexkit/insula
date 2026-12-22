# Provider matrix

57 providers registered.

This is the public inventory of `Registry::with_defaults` in
`crates/quota-core/src/lib.rs`, not a porting plan or a parity-review ledger.
Endpoints and signals below describe the current implementation; they do not
promise that every account has a quota product or that every lane is available
on every operating system. The public wire semantics are in
[`consumer-contract.md`](consumer-contract.md).

## Reading the inventory

- Vault families are the credential-id prefixes in
  `crates/quota-core/src/vault_handles.rs`; an account suffix may follow the prefix.
  Families marked enrichment do not enumerate an independent usage lane.
- A deposited cookie is a request `Cookie:` header captured by Cerebellum, not a
  browser store read by insula. The capture URL table is in
  [`consumer-contract.md`](consumer-contract.md#depositing-a-session-cookie-which-url-to-capture-against).
- Periods name supported windows, not guaranteed response fields. Provider-reported
  durations and resets can vary; absent metadata stays absent. Balances are separate
  `spend` pools, never invented rate windows.
- The implementation source is `crates/quota-core/src/<provider>.rs`, replacing
  hyphens with underscores. `claude` uses `anthropic.rs`; its cookie enrichment
  is in `claude_subscription.rs`. Code and public contract take precedence over
  this inventory if an endpoint changes.
- How to make an account appear through each lane is in
  [`credentials.md`](credentials.md); how the module reaches these endpoints is
  in [`architecture.md`](architecture.md).

## OAuth, local-session and vault-token providers

| Provider | Credential sources / vault families | Main endpoints or local source | Published windows / signals |
|---|---|---|---|
| `codex` | Codex CLI `~/.codex/auth.json`; vault `chatgpt:openai` | `GET https://chatgpt.com/backend-api/wham/usage` (base configurable for the local login only); `/wham/rate-limit-reset-credits` and optional consume | Provider-reported windows (including 5h / weekly), banked resets, credit balance |
| `claude` | OpenCode `anthropic` OAuth; vault `oauth:anthropic`; `cookie:claude.ai` enrichment | `GET https://api.anthropic.com/api/oauth/usage`; profile and optional web subscription enrichment | 5h / weekly, named model windows, optional extra usage and subscription dates |
| `antigravity` | Running editor/CLI, OpenCode 1-only plugin sidebar cache; OpenCode 2 hosts use vault `antigravity:google` | Loopback `LanguageServerService/RetrieveUserQuotaSummary`; `https://daily-cloudcode-pa.googleapis.com/v1internal:retrieveUserQuotaSummary` (the production host answers a different Gemini pool), refusal fallback `retrieveUserQuota` | Named Gemini and Claude/GPT pool windows (5h / weekly when stated); the vault login reads a paid account's own pool, so neither the editor nor the plugin needs to run |
| `grok` | OpenCode `xai` OAuth; vault `oauth:xai` | gRPC-web `POST https://grok.com/grok_api_v2.GrokBuildBilling/GetGrokCreditsConfig` | Billing-period utilization and reset |
| `cursor` | Cursor app `state.vscdb`; vault `oauth:cursor` or `cookie:cursor.com` | `https://cursor.com/api/usage-summary` | Plan and on-demand billing-cycle utilization; period/reset metadata from response |
| `jetbrains` | IDE quota XML and `idea.log` | Local `options/AIAssistantQuotaManager2.xml` or newer same-installation quota log record (legacy AI Assistant, 262.x `JbaiQuota`/`JbaiQuotaRefill`, Junie/Air `quota_update`); no network call | Tariff quota window, stated refill duration; purchased top-up pool |
| `kimi` | `KIMI_AUTH_TOKEN` / `kimi_auth_token`; JWT-derived headers and account identity when available | `POST https://www.kimi.com/apiv2/kimi.gateway.billing.v1.BillingService/GetUsages`; membership `GetSubscriptionStats` | Weekly / 5h plus optional monthly (with the Kimi Code share of what was used) and Code 7-day extras |
| `manus` | `MANUS_SESSION_TOKEN`, `MANUS_SESSION_ID`, `MANUS_COOKIE` | `POST https://api.manus.im/user.v1.UserService/GetAvailableCredits` | Refilling refresh allotment; resetless credit fields are not published as windows |
| `muse` | `MUSE_DEVICE_TOKEN`, JSON at `MUSE_AUTH_PATH` or `~/.config/muse/auth.json`; vault `apikey:muse`; optional `cookie:dev.meta.ai` enrichment and `muse.team_id` | `POST https://api.meta.ai/muse-code/key`; optional `GET https://dev.meta.ai/api/portal/teams/{team_id}/subscription-quota` | 5h / weekly; idle mint responses use remembered usage first, otherwise verified team quota from the deposited session (see consumer contract) |

## API-key and signed-request providers

| Provider | Credential sources / vault families | Main endpoints | Published windows / signals |
|---|---|---|---|
| `abliteration` | `ABLITERATION_API_KEY`; vault `apikey:abliteration` | `GET https://api.abliteration.ai/v1/credits` | Derived USD credit balance (`max(0, total − usage)`) beside the stated total; no rate window or reset. Tested against upstream fixtures only |
| `tripo` | Vault `apikey:tripo[:<account>]` only | `GET https://openapi.tripo3d.ai/v3/account/balance` | Exact available credit balance and separate frozen reservations (`spendable: false`); no windows, reset or inferred funding. CodexBar v0.84.0 fixtures only |
| `meshy` | Vault `apikey:meshy[:<account>]` first, otherwise `MESHY_API_KEY` | `GET https://api.meshy.ai/openapi/v2/balance` | Exact whole-number credit balance, including zero; no total, window or reset. [CodexBar v0.88.0](https://github.com/steipete/CodexBar/blob/v0.88.0/TestsPlugin/MeshyPluginTests.swift) fixtures only |
| `trustedrouter` | Vault `apikey:trustedrouter[:<account>]` only | `GET https://api.trustedrouter.com/v1/key` | Reported per-key remaining USD budget and cap in exact microdollars, or an unlimited pool with no amounts; no window or reset. Verified with [CodexBar v0.85.0](https://github.com/steipete/CodexBar/blob/v0.85.0/TestsPlugin/TrustedRouterPluginTests.swift) and insula fixtures, not a live account |
| `morse` | Vault `apikey:morse[:<account>]` only | `GET https://inference.trymorse.ai/v1/key` | Exact USD key budget and signed account balance as separate pools when reported; only a stated, readable budget reset, no rate windows. Verified with [CodexBar v0.86.0](https://github.com/steipete/CodexBar/blob/v0.86.0/TestsPlugin/MorsePluginTests.swift) and loopback fixtures, not a live account |
| `venice` | Vault `apikey:venice[:<account>]` only | `GET https://api.venice.ai/api/v1/billing/balance`, then `/api/v1/api_keys/rate_limits` on 401/403 | Separate exact DIEM and USD balances, including debt; denied API access marks pools unspendable. No rate window. CodexBar v0.86.0 fixtures only |
| `mistral` | Vault `apikey:mistral[:<account>]` only; key needs `see_org_inference_usage` | `GET https://api.mistral.ai/v1/billing/budget` | API and Vibe utilization windows with reported resets only; no stated cadence or spend pool. [CodexBar v0.87.0](https://github.com/steipete/CodexBar/blob/v0.87.0/TestsLinux/MistralBudgetAPITests.swift) and local mock fixtures only |
| `litellm` | `LITELLM_API_KEY`; vault `apikey:litellm[:<account>]`; live config `litellm.base_url` | Configured proxy: `GET /key/info`, `/user/info`, `/team/info` | Separate personal/member and team USD budget pools; scoped member spend only, optional membership failures preserve known budgets. No cap means no capacity. CodexBar v0.83.0 fixtures only |
| `alibaba` | `ALIBABA_CODING_PLAN_API_KEY`, `ALIBABA_QWEN_API_KEY`, `DASHSCOPE_API_KEY`; region/URL overrides | `POST https://modelstudio.console.alibabacloud.com/data/api.json` or `https://bailian.console.aliyun.com/data/api.json`, `queryCodingPlanInstanceInfoV2` | 5h / weekly / monthly |
| `chatbox` | `CHATBOX_LICENSE_KEY`; vault `apikey:chatbox` | `GET https://api.chatboxai.app/api/license/detail/realtime` (the bare license key as `Authorization`) | Usable plan's compute-point window with the stated next refresh as reset, no stated cadence; reward, top-up, image and legacy combined allowances as resetless pools; license end as `subscriptionEndsAt`. Tested against upstream fixtures only |
| `codebuff` | `CODEBUFF_API_KEY` or `~/.config/manicode/credentials.json` | `POST https://www.codebuff.com/api/v1/usage`; `GET /api/user/subscription` | Credit quota utilization and weekly subscription window |
| `copilot` | `COPILOT_API_TOKEN`, `GITHUB_TOKEN`, `GH_TOKEN` | `GET https://api.github.com/copilot_internal/user` | Monthly premium-request quota |
| `deepseek` | `DEEPSEEK_API_KEY`, `DEEPSEEK_TOKEN`, OpenCode `deepseek`; vault `apikey:deepseek` | `GET https://api.deepseek.com/user/balance` | Granted and purchased balances in reported currencies; no rate window |
| `doubao` | Volcengine access-key id / secret / region env settings; Ark fallback `ARK_API_KEY`, `VOLCENGINE_API_KEY`, `DOUBAO_API_KEY` | Signed `POST https://open.volcengineapi.com/?Action=GetCodingPlanUsage&Version=2024-01-01`; fallback `https://ark.cn-beijing.volces.com/api/coding/v3/chat/completions` | Coding Plan windows; fallback request-rate quota from headers with unknown duration, published without a reset when the reset header is missing or unreadable |
| `elevenlabs` | `ELEVENLABS_API_KEY`, `XI_API_KEY` | `GET https://api.elevenlabs.io/v1/user/subscription` | Character allowance and reported next reset |
| `kimi-for-coding` | `KIMI_CODE_API_KEY`; vault `kimi-for-coding` / `apikey:kimi-for-coding`; `cookie:kimi.com` enrichment | `GET https://api.kimi.com/coding/v1/usages`; optional membership `GetSubscriptionStats` | Weekly / 5h, optional monthly total (with the Kimi Code share of what was used) from the API key or web session, and web Code 7-day extra |
| `clinepass` | `CLINE_API_KEY`, `CLINEPASS_API_KEY`; vault `apikey:cline-pass` | `GET https://api.cline.bot/api/v1/users/me/plan/usage-limits` | 5h / weekly / monthly |
| `llmproxy` | `LLM_PROXY_API_KEY`, configured `LLM_PROXY_BASE_URL` | `GET {base}/v1/quota-stats` | Named quota groups with provider-reported reset metadata |
| `minimax` | `MINIMAX_CODING_API_KEY`, `MINIMAX_API_KEY`; vault `apikey:minimax-coding-plan`; `MINIMAX_API_REGION` | `GET https://api.minimax.io/v1/api/openplatform/coding_plan/remains` (China: `api.minimaxi.com`); optional `/account/query_balance` | General interval / weekly, non-text model window; wallet pools. A successful HTTP remains response with nonzero `base_resp.status_code` and exact `invalid api key` (ignoring case and surrounding whitespace) yields `credential_rejected` without a vault report. Tested with a local legacy-route fixture based on CodexBar v0.85.0, not a live key |
| `neuralwatt` | `NEURALWATT_API_KEY`; `NEURALWATT_API_URL` override | `GET https://api.neuralwatt.com/v1/quota` | Subscription kWh and key-allowance windows; separate reported prepaid USD balance pool, including zero, with exact decimal precision. CodexBar v0.84.0 fixtures only |
| `openrouter` | OpenCode `openrouter` API key; vault `apikey:openrouter` | `GET https://openrouter.ai/api/v1/credits`; `/api/v1/key` for owner | Derived USD balance; no rate window |
| `openai-platform` | Vault only: `apikey:openai-session[:<account>]` (browser session key) | `GET https://api.openai.com/v1/dashboard/billing/credit_grants` | Reported aggregate USD API credits, positive granted total and earliest future grant expiry; no rate windows. Live-verified via browser session key; ordinary and organization Admin API keys are refused |
| `soniox` | `SONIOX_ORG_API_KEY`; vault `apikey:soniox` | `GET https://api.soniox.com/v1/organization/balance`; `/v1/organization/usage/monthly` | Monthly budget window resetting on the 1st (UTC), only when a budget is set; reported USD prepaid balance unless invoice-billed. Tested against upstream fixtures only |
| `siliconflow` | Vault only: `apikey:siliconflow[:<account>]` | `GET https://api.siliconflow.com/v1/user/info` | International: reported aggregate USD balance, including debt; no rate windows. CodexBar v0.84.0 fixtures only |
| `siliconflow-cn` | Vault only: `apikey:siliconflow-cn[:<account>]` first, otherwise `cookie:cloud.siliconflow.cn[:<account>]` | `GET https://api.siliconflow.cn/v1/user/info` or console `GET /me/expensebill` + `GET /walletd-server/api/v1/subject/profile/peek` on `cloud.siliconflow.cn` | China: reported aggregate CNY balance, including debt; no rate windows. Console verified against CodexBar v0.85.0 and insula fixtures only; no live China account. |
| `stepfun` | `STEPFUN_TOKEN` | `POST https://platform.stepfun.com/api/step.openapi.devcenter.Dashboard/QueryStepPlanRateLimit` (International: `platform.stepfun.ai`, chosen by the token's `app_id` claim) | 5h / weekly quota, or one credit-pool window for credit plans. CodexBar v0.88.0 fixtures only |
| `sub2api` | `SUB2API_API_KEY`, configured `SUB2API_BASE_URL` | `GET {base}/v1/usage` | Named rate-limit windows (5h / 1d / 7d recognized); money fields omitted |
| `vercel` | `AI_GATEWAY_API_KEY`; vault `apikey:vercel` | `GET https://ai-gateway.vercel.sh/v1/credits` | Reported USD team credit balance. With a Token Pass, also its 5h window and its monthly credit pool with a reset. Tested against CodexBar v0.88.0 fixtures only |
| `vercel-budget` | `VERCEL_ACCESS_TOKEN` with `VERCEL_TEAM_ID`; vault `apikey:vercel-budget` (JSON `{"token", "team_id"}`) | `GET https://api.vercel.com/v2/user`; `/ai-gateway/budgets/list?teamId=…&scopeType=user`, up to 20 pages | Personal AI Gateway budget: daily / weekly / monthly window at UTC boundaries, or a cumulative window with no reset. Tested against upstream fixtures only |
| `warp` | `WARP_API_KEY`, `WARP_TOKEN` | `POST https://app.warp.dev/graphql/v2?op=GetRequestLimitInfo` | Request-limit utilization and next refresh |
| `synthetic` | `SYNTHETIC_API_KEY`; vault `apikey:synthetic`; `SYNTHETIC_API_URL` override | `GET https://api.synthetic.new/v2/quotas` | Weekly credit pool (`planWeeklyLimit`, or the older `weeklyTokenLimit`) and hourly search windows; a readable `planWeeklyLimit` suppresses the retired rolling 5-hour allowance, while legacy responses retain it. A regeneration step time is never published as `resetsAt` |
| `zai` | `Z_AI_API_KEY`; configurable base/region and optional organization/project scope | `GET https://api.z.ai/api/monitor/usage/quota/limit` (base configurable) | Token quota and named limits; durations from upstream units |
| `zenmux` | `ZENMUX_MANAGEMENT_API_KEY` | `GET https://zenmux.ai/api/v1/management/subscription/detail` | 5h / 7-day quota and request counts; PAYG balance not fetched |
| `kilo` | `KILO_API_KEY` or `~/.local/share/kilo/auth.json`; optional `KILO_ORGANIZATION_ID` | tRPC batch at `https://app.kilo.ai/api/trpc/`, including `user.getCreditBlocks` and `kiloPass.getState` | Kilo Pass subscription window only; resetless credits omitted |

## Deposited-cookie and environment-cookie providers

| Provider | Credential sources / vault families | Main endpoints | Published windows / signals |
|---|---|---|---|
| `amp` | Vault `cookie:ampcode.com` | `GET https://ampcode.com/settings` | Free-tier utilization with reported `windowHours`; full-recovery reset projected from continuous replenishment |
| `claude-console` | Vault `cookie:platform.claude.com` (several account-suffixed deposits supported) | `GET https://platform.claude.com/api/organizations`; `/api/organizations/{uuid}/prepaid/credits` | Organization API credit pools: subscription, purchased, promotional; no rate windows |
| `factory` | Vault `cookie:factory.ai` | `GET https://api.factory.ai/api/billing/limits` | 5h / weekly / monthly pools |
| `langdock` | Vault `cookie:langdock.com` | `GET https://app.langdock.com/api/trpc/usageSettings.getPersonalUsage` | Session (5h) / weekly |
| `mimo` | Vault `apikey:xiaomi-token-plan-cn` or `apikey:xiaomi-token-plan-sgp` (only one key, takes precedence); otherwise `cookie:mimo.mi.com`. An old `cookie:xiaomimimo.com` deposit is never sent; alone, it reports that a new sign-in is needed | Key: `GET /v1/platform/token_plan` on `https://token-plan-cn.xiaomimimo.com` or `https://token-plan-sgp.xiaomimimo.com`, as named by the family. Cookie: `GET https://mimo.mi.com/api/v1/tokenPlan/usage`; optional `GET https://mimo.mi.com/api/v1/tokenPlan/detail` for the reset | Token Plan billing-period window; exact credit counts and reported UTC boundaries on the key lane. Key lane verified with CodexBar v0.85.0 and cookie lane with v0.88.0 fixtures only; no MiMo account available for live verification |
| `ollama` | Vault `apikey:ollama-cloud` (takes precedence) or `cookie:ollama.com` | Key: `GET https://ollama.com/api/balance`; cookie: `GET https://ollama.com/settings` | Key balance, included-credit window and legacy session (5h) / weekly windows; page included-credit / session (5h) / weekly windows and wallet pools. Legacy percentage validation verified against CodexBar v0.85.0 and insula fixtures only; no live account |
| `opencode` | Vault `cookie:opencode.ai` (shared with Go) | Legacy workspace/subscription actions at `https://opencode.ai/_server`; migrated accounts: `/console/api/orgs`, `/console/api/billing/status` with `x-org-id` | Legacy rolling 5h / weekly windows; migrated prepaid PAYG: reported purchased USD balance pool, no total, reset or rate windows. Other modes or missing balance keep the moved-account diagnosis. Balance fixture-verified against CodexBar v0.82.0 only; no prepaid Zen account or opencode.ai deposit available for live verification |
| `opencodego` | Vault `apikey:opencode-go`, then `OPENCODE_API_KEY` (key is exclusive); otherwise `cookie:opencode.ai`; with neither, active OpenCode CLI login (fixture-verified only; `OPENCODE_DB` override) | Key or CLI bearer: `GET https://opencode.ai/zen/go/v1/usage`; cookie: `/console/api/orgs`, `/console/api/go/status`, legacy `/workspace/<id>/go` fallback | Rolling 5h / weekly / monthly |
| `opendesign` | Vault `cookie:amr-api.open-design.ai` | `GET https://amr-api.open-design.ai/api/v1/workspaces/current`, then `/api/v1/workspaces/{id}/billing/coding-plan-usage` with `X-Vela-Workspace-Id` | 5h / weekly used and limit credits, optional resets; workspace name as account label. Fixture-verified against CodexBar v0.83.0 only; no OpenDesign account available for live verification |
| `qoder` | Vault `cookie:qoder.com` | `GET https://qoder.com/api/v2/me/usages/big_model_credits`; optional `GET https://qoder.com/sash/api/v2/me/usage`, then for an enterprise dashboard `GET https://qoder.com/api/v1/me/organization-shared-usages/big_model_credits` and `GET https://qoder.com/api/v1/me/userplan` | Combined base/shared primary quota; duration unstated. A valid zero cap can add one Teams or enterprise organization credit pool, dated only for an enterprise dashboard, and a full zero-cap window is left out beside a pool with credits left. |
| `qwen-cloud` | Vault `cookie:qwencloud.com` | Personal plan gateway at `https://cs-data.qwencloud.com/data/api.json`; Team inventory/seat calls at `https://home.qwencloud.com` | Personal 5h / weekly / monthly; Team seat quota |
| `sakana` | `SAKANA_COOKIE` environment request header | `GET https://console.sakana.ai/billing` | 5h / weekly subscription cards |
| `traecn` | Vault `cookie:trae.cn` (parent-domain session or a header captured on `api.trae.cn`) | `POST https://api.trae.cn/cloudide/api/v3/common/GetUserToken`, then `/trae/api/v2/pay/user_current_entitlement_list` with the exchanged token | Derived credit pool (total and remaining across all packs); plan label; no rate window, reset or renewal. Tested against upstream fixtures only |
| `typesafe` | Vault `cookie:console.typesafe.ai` only; inference API keys cannot read billing | `GET https://console.typesafe.ai/api/billing/overview` with a browser-style user agent and same-origin context headers; no redirects | Reported USD balance pool; optional single-grant expiry and plan label, no rate windows. Fixture-verified against CodexBar v0.84.0 billing data and v0.85.0 request headers and refusal body, plus local tests in `crates/quota-core/src/typesafe.rs`; no deposited session available for live verification |
