# Usage Limits

Usage Limits shows how much of each AI plan you have used, when each limit resets, and how much prepaid credit is left, for every account you use with CortexKit. It asks the providers in the background, so the apps, the command line and the other modules get an answer at once. If Doubao is configured with only an Ark API key, Usage Limits reads the quota every 15 minutes, and sooner when a used-up limit has reset, from the headers of a tiny model request that asks for one output token. Doubao can count or charge that request like any other.

## What it does

- **Reads limits.** For plans such as Claude, ChatGPT, Antigravity, Cursor, GitHub Copilot (without taking the token from the vault), Grok, Kimi Code with an API key, the MiniMax International Token Plan or the Z.AI Coding Plan: how much of the 5-hour, weekly or monthly limit is used, and when it resets.
- **Reads balances.** For services such as OpenRouter, DeepSeek, NeuralWatt, Vercel AI Gateway or the Claude Console: how much credit is left, and when it expires if the provider says so.
- **Handles several accounts of one provider.** Each account has its own row.
- **Counts saved resets.** ChatGPT and Claude sometimes give an account resets to use later. Usage Limits shows how many there are. It uses one when you ask for it, or by itself if you allow that in the settings.

Modules and apps that use it:

- **AI Model Routing** picks an account that still has room.
- **Spending Tracker** compares what you use with what your plans cost.
- The desktop and phone apps show your limits.
- The CortexKit sign-in plugins for OpenCode and Pi read the limits from it, so that they don't each have to ask the providers.

It uses:

- **Credential Vault** for your sign-ins and API keys.
- **Model Runner** and the sign-in plugins pass on the quota figures that come with model answers, so it has to ask the providers less often.
- **Message Bus** tells the other modules when a figure changes.
- **Alfonso** shows you a notice each time a saved reset was used by itself.

## How to use it

There is nothing to set up. Sign in to a provider once, and its limits appear by themselves, usually within a minute:

```
ck auth login
ck quota
```

- `ck quota claude` shows one provider.
- `ck quota --verbose` also shows accounts that can't be read, with the reason. An account without a plan that has limits isn't listed; `ck --json quota` shows it.
- `ck quota --redact` hides emails and organization names, for example for a screenshot.

Not every sign-in in the vault is read. The [list of ids](https://github.com/cortexkit/insula/blob/master/docs/credentials.md#log-in-with-ck-auth) shows which ones are.

**API keys.** Store a key in the vault with `ck auth put`. Some keys are also read from an environment variable. The [credentials guide](https://github.com/cortexkit/insula/blob/master/docs/credentials.md) lists the name to use for each provider.

**Services that only show limits on their website.** Their limits are read with the browser session of a signed-in account, stored in the vault. The credentials guide lists these services too.

**Use a saved reset.** Open the account's limits in the phone app and choose to use a reset. The desktop app can do the same in its signed release. A saved reset can't be undone. After one, the same account can't use another for 30 minutes.

**Let saved resets be used by themselves.** Choose for ChatGPT and for Claude when that may happen. With **Before it expires**, a reset is used only when it would end unused. With **When work would stop, and before it expires**, one is also used when something wants to run and every account of the provider is at its limit for three hours or longer. While any account of the provider still has room, or can't be reached, nothing is used. An account that has to sign in again doesn't count. You get a notice about each one: which account, why, and how many are left.

## Features

- **Many providers.** The [provider list](https://github.com/cortexkit/insula/blob/master/docs/provider-matrix.md) names each one, what is read, and how.
- **Honest about what it doesn't know.** A limit that a provider doesn't report is missing, never shown as 0%. When a provider can't be reached, the last reading stays and is marked as old.
- **Careful with the providers.** Most accounts are read about once a minute, Claude every three minutes, and slow-moving balances every 15 minutes. It waits longer when a provider asks it to slow down.
- **Platforms.** It works on macOS, Linux and Windows. A few providers are read from their own app's files, and only where that app stores them.

## Security

- **What it can reach.** It connects to the providers you have an account with, and sends each sign-in or key only to the provider it belongs to. A LiteLLM or other proxy gets a key only at the address you set.
- **What it reads on your computer.** The sign-ins the vault allows it, some environment variables, and the sign-in or usage files of a few apps, such as Codex, OpenCode, Cursor and the JetBrains IDEs. It doesn't read your browser.
- **What it stores.** One file, which records saved resets so that none is used twice: `redemptions.json` in `~/.local/state/cortexkit/insula/` on macOS and Linux, and in `%LOCALAPPDATA%\cortexkit\insula\` on Windows. Limits are kept in memory only. It never writes a sign-in or key to disk.
- **What it changes.** It can use a saved reset, only when you ask for it or switch that on in the settings. AI Model Routing can ask for one when work would stop, but Usage Limits checks the rule itself. No other module, and no phone or app, can ask for that. When a provider rejects a sign-in, it tells the vault, which then asks you to sign in again.
- **What others can see.** Every module on your computer can read the limits, with the account's email and plan. Change notices on the message bus carry no email.
- **Known limits.**
  - When a provider refuses a request, up to 200 characters of its answer are shown as the reason. Known key formats are removed from it.
  - The record of saved resets belongs to one computer. Two computers with the same account don't know about each other's resets, so switch on automatic resets on one computer only.
  - Two computers that read the same Claude account can make Anthropic refuse some readings for a while.

## Settings

Change them on the **Usage Limits** page in Settings in Alfonso Desktop. The ones marked "only in the settings file" are in `~/.config/cortexkit/insula.jsonc` (on Windows, `%APPDATA%\cortexkit\insula.jsonc`). A change applies at once, without a restart. If the settings can't be read, or their file has a mistake, automatic resets are off.

### `/codex/saved_resets`

When Usage Limits uses a saved ChatGPT reset by itself:

- **Only by hand** (`by_hand`): never.
- **Before it expires** (`before_expiry`): when the account is at its limit for three more hours or longer and the reset ends within two days, or when the reset ends within two hours and part of the weekly limit is used.
- **When work would stop, and before it expires** (`when_work_stops`): also when every ChatGPT account is at its limit and the first of them comes back only in three hours or more. The account that would come back last gets the reset, and the reset that ends first is used.

At most one reset is used in 10 minutes, and one per account in 30 minutes. An account counts as at its limit only when OpenAI says so. An account that shows 100% while OpenAI still accepts requests doesn't count. Without AI Model Routing an account can stay like that until OpenAI refuses a request.

Once this is set, `/codex/auto_use_resets` and `/codex/redeem_on_account_wall_min_reset_secs` have no effect, and the page shows OpenAI's own percent. Default: not set, and those two settings work as before.

### `/claude/saved_resets`

The same choice for Claude, with the same rules. A Claude reset must also bring back the limit that is reached: a weekly or a full reset for the week, a full one for the week and the five hours together, and a session reset for the five hours alone. Claude must say that the reset can be used now, and 100% counts as the limit only when Claude states the exact figure.

Once this is set, `/claude/auto_use_resets` has no effect. Default: not set, and that setting works as before.

### `/saved_resets/before_expiry_secs`

Only in the settings file. A saved reset that ends within this many seconds is used if part of its limit is used. Default: `7200` (two hours).

### `/saved_resets/at_limit_before_expiry_secs`

Only in the settings file. A saved reset that ends within this many seconds is used as soon as the account is at its limit. Default: `172800` (two days).

### `/saved_resets/min_wait_secs`

Only in the settings file. No saved reset is used for a limit that comes back sooner than this many seconds. Default: `10800` (three hours).

### `/codex/auto_use_resets`

An older setting, only in the settings file. It has no effect once `/codex/saved_resets` is set. Lets Usage Limits use a saved ChatGPT reset by itself. The value is a number of seconds, from `0` to `2592000` (30 days). With a value above 0, a reset is used in two cases:

- It would expire within that time, and some of the limit is used.
- Every ChatGPT account has reached its limit. Then the account whose limit would come back last gets the reset.

At most one reset is used in 10 minutes. Default: `0`, which never uses one.

### `/codex/redeem_on_account_wall_min_reset_secs`

An older setting, only in the settings file. It has no effect once `/codex/saved_resets` is set. Lets an account that has reached its limit use a saved reset even though another account still has room, if its own limit comes back only after at least this many seconds. It works only when `/codex/auto_use_resets` is above 0. Default: `0`, which is off.

### `/claude/auto_use_resets`

An older setting, only in the settings file. It has no effect once `/claude/saved_resets` is set. Lets Usage Limits use a saved Claude reset by itself shortly before it ends. The value is a number of seconds, from `0` to `2592000` (30 days). A reset is used when it ends within that time, Claude says that it can be used now, and some of the limit it restores is used. The account doesn't have to be at its limit.

Claude is sometimes read only every 15 minutes, so set at least `3600` (one hour). `7200` is a good value. A larger one uses resets earlier, not better. Default: `0`, which never uses one.

### `/muse/team_id`

The Meta team whose limits to read. You only need it when more than one team fits your Muse plan. Default: not set, and the team is found automatically.

### `/litellm/base_url`

The address of your LiteLLM proxy. Its key comes from the vault, or from the environment variable `LITELLM_API_KEY`. Default: not set, and LiteLLM isn't read.

## Commands

Usage Limits is shown by `ck quota [<provider>]`, with `--verbose`, `--redact` and `--json`.

To look at the module itself, use `ck health insula` and `ck module logs insula`.

## Troubleshooting

`ck doctor` has three checks for Usage Limits:

- **It can't read its settings file.** Automatic resets stay off until the file is correct. Correct the file it names, or set the values again in Settings.
- **Its settings file has a value that isn't allowed, or an unknown setting.** The file isn't used, and automatic resets stay off until it's correct. The finding names the setting.
- **An old settings file, `ck-quota.jsonc`, is still there.** It isn't read any more. You can delete it once its values are in Settings.

Common problems:

- **An account is missing.** Run `ck quota --verbose`. If it isn't there either, check with `ck auth list` that the vault has the sign-in. If it has, is its id in the [list of ids that are read](https://github.com/cortexkit/insula/blob/master/docs/credentials.md#log-in-with-ck-auth)? If it's an API key, may `llm-provider` or `media-provider` modules read it? (ElevenLabs and Soniox keys are in `media-provider`.) The guide says [which group to choose](https://github.com/cortexkit/insula/blob/master/docs/credentials.md#depositing-a-key-by-hand).
- **All accounts are missing after a restart.** Run `ck health insula`. If it says that the Credential Vault is locked, run `ck auth unlock`.
- **An account shows "Sign in again" or a rejected sign-in.** The provider no longer accepts it. Run `ck auth login`, pick the provider, and use the same id with `--replace`. For a browser session, sign in to the website again and store the new session.
- **A ChatGPT account that you removed is still there.** It can come from the Codex CLI, which has its own sign-in on this computer. Run `codex logout` if you no longer use it.
- **A reading is marked as old.** The provider couldn't be reached or asked for a pause. It is tried again by itself, usually within five minutes. After Claude has asked for a pause, it can take 30 minutes or longer.
- **A limit is missing although the plan has one.** The provider didn't report it. For Kimi, for example, the monthly limit is sometimes left out. A missing limit means "unknown".
- **A ChatGPT account shows 0% although it has been used.** This is normal while `/codex/auto_use_resets` is above 0. As long as the account holds a saved reset, it counts as unused until it's almost at its limit, because the reset would fill it up again. Set `/codex/saved_resets`, or switch automatic resets off, to see the provider's own figure.
