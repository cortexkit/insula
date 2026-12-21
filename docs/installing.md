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
2. Check that it has no record with `"status": "pending"`.
3. Look for an older journal, `redemptions.json` in the `cortexkit/ck-quota`
   folder of the same state directory. If there is one, move it out of that
   folder. An older version reads it again when the current journal is missing
   or has no records left, and can then continue an old unfinished reset.
4. If any record in the current journal has a `person_id`, wait until every
   record, with or without a person, is more than 30 minutes old. Then remove
   only the records that carry `person_id` and keep the rest. Don't delete or
   move the whole file: the records without a person still guard the older
   version against a second reset. If no records are left, leave an empty list
   (`[]`).
5. Don't retry a reset that was requested for one person before the change,
   for example from a phone that never got its answer. The older version no
   longer has that answer, so it treats the retry as a new reset and can spend
   another one.

Automatic resets are off unless you turned them on, and a journal with no
`person_id` record is safe for any version.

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
config applies; a refused managed view returns the module to defaults with
resets off. On an older daemon, insula reads the user file every five seconds.
A missing file applies defaults, and a file that cannot be read or parsed
disarms automatic resets while keeping other last good values. `health.check`
reports the effective policy, source, last successful apply, and any current
settings error under `quotaConfig`.
Example Codex configuration:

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

Redemption spends real Codex credit; see [`SECURITY.md`](../SECURITY.md) and
[`consumer-contract.md`](consumer-contract.md#usedpercent-can-be-lower-than-what-the-provider-reported).
Arm one host per account: the redemption journal is per host, so two hosts
armed for the same Codex account do not coordinate.

## Remove

Delete the `insula` entry from `subc.jsonc` (or set `"enabled": false`) and
restart the daemon. insula leaves one file behind:
`$XDG_STATE_HOME/cortexkit/insula/redemptions.json`, the Codex redemption
journal. Keep it if the module may be reinstalled: a pending redemption in it
is what stops a reinstalled module from spending the same credit twice.
