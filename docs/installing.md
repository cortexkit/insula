# Installing the module

## Install and upgrade

On every platform, install and upgrade insula with the CortexKit CLI:

```sh
ck setup        # first install: places ck-insula and registers it with the daemon
ck upgrade      # replaces a running build safely
```

Both place the release binary (`ck-insula`, or `ck-insula.exe` on Windows),
register it in the daemon's config, and restart the module. Use them rather
than copying a binary by hand: a running executable cannot be replaced in
place on Windows, and the daemon's config folder differs per platform.

### Going back to a version before 0.8.0

From 0.8.0, a saved-reset record for one person of a shared ChatGPT
workspace carries that person. Versions before 0.8.0 don't know about
persons. They read such a record as belonging to the whole workspace, and
can continue one person's unfinished reset with another person's sign-in.
Before you go back to a version before 0.8.0:

1. Stop the module, and find the saved-reset journal. It is
   `redemptions.json` in the directory named by `CK_QUOTA_STATE_DIR` when
   that is set, and otherwise in the `cortexkit/insula` folder of your state
   directory (`$XDG_STATE_HOME`, by default `~/.local/state` on macOS and
   Linux and `%LOCALAPPDATA%` on Windows).
2. Check that no record has `"status": "pending"`. If one has, don't go
   back yet: start the module again and finish that reset first, by hand as
   the next section says.
3. Leave the journal exactly as it is. Don't edit, empty, move or delete it.

A finished record is safe for the older version. It only makes that version
wait longer before another reset, for the whole workspace instead of one
person, and it still answers a repeated request without a new reset. A missing
or empty journal is what's unsafe: insula then doesn't know what it has already
asked for, and can use a second reset for the same thing.

Before you go back to a version without `codex.saved_resets`,
`claude.saved_resets` and `saved_resets`, or without `claude.auto_use_resets`,
remove those settings from the managed settings. An older version refuses settings with a key
that it does not know, and then uses its defaults.

### Going back to 0.11.0 or older with an unfinished ChatGPT reset

If `codex.auto_use_resets` is above 0, `codex.saved_resets` isn't set and a ChatGPT
record in the journal is pending, set `codex.auto_use_resets` to 0 before you go
back and leave it there: those versions send such a request again at once, and can
use the reset although the account has room. Or finish the record first by using a
saved reset of that account by hand, at the earliest 30 minutes after the last
attempt: that takes up the pending request instead of starting a second one, and
OpenAI's answer closes the record.

## Verify

```sh
ck module status insula --json      # health.status and health.metrics.buildCommit
ck quota                            # the usage.get array, rendered
```

`buildCommit` is the commit the running process was built from. After an
upgrade it must name the release you installed; if it names the previous one,
the old process is still serving.

## Development install (macOS and Linux)

The subc daemon (`ck-subc`) spawns and supervises the modules listed in its
config, `$XDG_CONFIG_HOME/cortexkit/subc.jsonc` (default
`~/.config/cortexkit/subc.jsonc`). Add an entry whose `program` is the built
binary; [`examples/subc.jsonc`](../examples/subc.jsonc) is a complete file:

```jsonc
{
  "version": 1,
  "modules": {
    "insula": {
      "program": "/abs/path/to/target/release/ck-insula"
    }
  }
}
```

`args`, `env` and `enabled` are optional. The daemon appends
`--subc <connection-file>` and sets `SUBC_MODULE_ID` itself; do not put either
in the entry. On its next start the daemon spawns the module, which registers
its management surface; consumers reach it through `catalog.list`,
`route.open` and then `usage.get`.

On macOS, `scripts/deploy.sh` replaces the build at
`~/.local/share/cortexkit/bin/ck-insula`:

```sh
scripts/deploy.sh            # build, sign, place, restart, verify
scripts/deploy.sh --stage    # build and sign into ~/.local/share/cortexkit/staging only
scripts/deploy.sh --package ck-insula-darwin-arm64.zip   # place a program that CI built, compile nothing
```

It refuses a dirty tree, a branch other than `master`, and a `HEAD` that is not
`origin/master` (`CK_DEPLOY_ALLOW_DIRTY=1` overrides all three). It builds the
release binary, signs it with the hardened runtime, checks that it executes,
moves it into place by rename rather than overwriting the running executable,
runs `ck module restart insula`, and fails unless the new process reports
`HEAD` as its `buildCommit`.

Elsewhere, do the same by hand: rename the new binary over the path in
`subc.jsonc` and run `ck module restart insula`, so the daemon stops and
restarts the process itself.

After a deploy, run the checkers in
[`verifying.md`](verifying.md#checkers-after-deploying).

## Configuration

Use the **Usage Limits** page in CortexKit Settings on a daemon with managed
settings. The user file is `$XDG_CONFIG_HOME/cortexkit/<module_id>.jsonc`, normally
`~/.config/cortexkit/insula.jsonc` (on Windows, `%APPDATA%\cortexkit\insula.jsonc`).
On startup, if only `ck-quota.jsonc` exists, the module copies its exact contents
to the new file and renames the old file to `ck-quota.jsonc.migrated`. If both
files exist, it leaves them alone and uses only the new location going forward.

Settings apply without a restart. Automatic saved resets are off until a usable
config applies, and off again when managed settings are refused; the other settings
keep their last good values. They are also off while the user file itself can't be
read, isn't valid JSONC, has a key twice in one place, or has a setting or a value that
insula doesn't know: such an edit may have been meant to switch them off, and the
daemon refuses it. `ck doctor` says what is wrong.
On an older daemon, insula reads the user file every five seconds.
A missing file applies defaults, and a file that cannot be read or parsed
disarms automatic resets while keeping other last good values. `health.check`
reports the effective policy, source, last successful apply, and any current
settings error under `quotaConfig`.

When insula uses saved resets by itself is one choice per provider:

```jsonc
{
  // "by_hand", "before_expiry" or "when_work_stops" (which includes the second)
  "codex": { "saved_resets": "when_work_stops" },
  "claude": { "saved_resets": "before_expiry" },
  // Only in the file, in seconds, for both providers. These are the defaults.
  "saved_resets": {
    // Use a reset that ends within this time if part of its limit is used.
    "before_expiry_secs": 7200,
    // Use a reset that ends within this time if the account is at its limit.
    "at_limit_before_expiry_secs": 172800,
    // Don't use one for a limit that comes back sooner than this.
    "min_wait_secs": 10800
  }
}
```

The [consumer contract](consumer-contract.md#saved-resets-one-rule-for-chatgpt-and-claude)
has the whole rule. For ChatGPT, only OpenAI's own `limit_reached` puts an
account at its limit. A window at 100% without it doesn't count, and without AI
Model Routing such an account can stay like that until OpenAI refuses a request.

An unknown value, or a time that isn't a whole number of seconds, switches
automatic use off for that provider and is reported as a settings error. Once
`saved_resets` is set for a provider, whatever its value, the older settings
below have no effect for it, and the log says so once. While it is absent, they
work exactly as they always did.

The older Codex settings:

```jsonc
{
  "codex": {
    // Seconds before a banked Codex reset credit expires at which insula may
    // redeem it. 0 (the default) never redeems and never relaxes usedPercent.
    // Clamped to 30 days.
    "auto_use_resets": 86400,
    // Optional: let a walled account spend a saved reset rather than wait
    // at least one day for its own reset, even if another account has room.
    "redeem_on_account_wall_min_reset_secs": 86400
  }
}
```

`redeem_on_account_wall_min_reset_secs` is off when absent or set to `0`, and
does not arm redemption on its own: `auto_use_resets` must also be above `0`.
With `86400` as shown, an account with a saved reset can redeem when its wall
won't lift for at least one day. The wall lifts when the last window at its limit
resets. If any of those windows has no reset time, the exception does not apply.
Redemption restarts the window at the time you redeem, giving up the account's
original scheduled reset. An invalid value (anything other than a nonnegative
integer) disables the exception and is reported as a config error without
changing `auto_use_resets`.

The older Claude setting:

```jsonc
{
  "claude": {
    // Seconds before a Claude saved reset ends at which insula may use it.
    // 0 (the default) never uses one. Clamped to 30 days.
    "auto_use_resets": 7200
  }
}
```

It is off by default. When it is on, insula uses a saved reset that would
otherwise end unused. It does so only when Claude says that the reset can be
used now and the limit it restores is at least 1% used. The account does not
have to be at its limit. At most one reset is used per account in 30 minutes,
and a manual use counts too. `usedPercent` is never changed. insula checks after
each Claude poll. Two polls can be 15 minutes apart, so set at least an hour
(`3600`). A larger value uses resets earlier, not better. The value must be a
whole number of seconds. Managed settings refuse anything else, and in the file
of an older daemon anything else means `0`. When a reset that ends soon is not
used, the log
[says why](consumer-contract.md#usedpercent-can-be-lower-than-what-the-provider-reported).

Each use spends one of the account's Claude saved resets. Codex redemption
spends real Codex credit; see [`SECURITY.md`](../SECURITY.md) and
[`consumer-contract.md`](consumer-contract.md#usedpercent-can-be-lower-than-what-the-provider-reported).
Arm one host per account: the redemption journal is per host, so two hosts
armed for the same Codex or Claude account do not coordinate.

## Remove

Delete the `insula` entry from `subc.jsonc` (or set `"enabled": false`) and
restart the daemon. insula leaves these files behind:

- `redemptions.json`, the redemption journal, in `~/.local/state/cortexkit/insula/`
  (on Windows, `%LOCALAPPDATA%\cortexkit\insula\`). Where `XDG_STATE_HOME` is set,
  it's in `$XDG_STATE_HOME/cortexkit/insula/`. Keep it if the module may be
  reinstalled: a pending redemption in it is what stops a reinstalled module from
  spending the same credit twice.
- `insula.jsonc`, the settings, in `~/.config/cortexkit/` (on Windows,
  `%APPDATA%\cortexkit\`), if you had such a file.
- `ck-quota.jsonc.migrated` beside it, where an older settings file was taken over.
