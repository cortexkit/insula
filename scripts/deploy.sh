#!/usr/bin/env bash
# Build and place the supervised module, refusing when what is on disk is not
# what is on master.
#
# WHY THIS IS A SCRIPT AND NOT A RUNBOOK LINE. The deploy was a hand-typed
# sequence, and hand-typed sequences are narrated rather than checked. I stashed
# held work, landed an unrelated commit, restored the stash, then built and
# staged a binary while writing "built from HEAD, which excludes the held work".
# False: `cargo build` builds the WORKING TREE. The staged binary contained the
# exact change I had told a peer I was holding for their review.
#
# The sentence was wrong and nothing could contradict it, because nothing was
# looking. That is the whole argument for a guard over a note.
#
# TWO CHECKS, BECAUSE THEY CATCH DIFFERENT DIVERGENCES and one feels like both:
#
#   dirty tree      uncommitted work that the build would include
#   wrong branch    COMMITTED work that a clean tree cannot reveal
#
# The second is not hypothetical either: a peer spent hours running "master
# checks" on a feature branch with a spotless tree, and shipped a CLI built from
# it that had never been through CI. A porcelain check would have passed all day.
#
# Both refuse rather than warn. A warning at build time is read, and reading is
# exactly what failed in my case -- I read my own correct sentence about the
# wrong artefact.
#
# Override with CK_DEPLOY_ALLOW_DIRTY=1, loudly: deploying a work-in-progress to
# watch it run is legitimate, and a guard with no escape gets deleted rather than
# respected.
#
# `--stage` builds, signs and checks the same binary but places nothing and
# restarts nothing: it writes a card under the fleet staging directory for the
# daemon owner to place during a combined restart window, so insula restarts once
# with everyone else instead of on its own.
# `--dry-run` checks provenance and prints the plan, without building, signing,
# placing a binary or restarting the module. It still fetches origin/master.
# `--package ZIP` takes the program from a package that the release workflow
# built, instead of compiling here: a release build keeps this computer busy for
# minutes. The program has to state HEAD as its commit.
set -euo pipefail

cd "$(dirname "$0")/.."

BIN=ck-insula
DEST="$HOME/.local/share/cortexkit/bin/$BIN"
STAGING="$HOME/.local/share/cortexkit/staging"
ALLOW_DIRTY="${CK_DEPLOY_ALLOW_DIRTY:-0}"
MODE=deploy
DRY_RUN=0
PACKAGE=""
usage() { echo "usage: $0 [--stage] [--dry-run] [--package ZIP]" >&2; exit 2; }
while [ $# -gt 0 ]; do
  case "$1" in
    --stage) MODE=stage ;;
    --dry-run) DRY_RUN=1 ;;
    --package)
      [ $# -ge 2 ] || usage
      PACKAGE="$2"
      shift ;;
    *) usage ;;
  esac
  shift
done

# Sign with the hardened runtime, under a fixed identifier, and refuse if either
# did not take.
#
# HARDENED because this process holds secrets in memory: the launch token the
# supervisor hands it at start, and the provider credentials it fetches from
# the vault. macOS lets any process running as the same user attach a debugger
# and read another process's memory unless that binary is signed with the
# hardened runtime. The ad-hoc signature the linker applies does not set it.
#
# THE IDENTIFIER IS NAMED, NOT DEFAULTED, because `codesign` otherwise takes it
# from the FILE NAME, and this signs a scratch copy (`ck-insula.new` or a
# staging name). macOS keys privacy grants on the signing identifier, so a
# binary signed under a scratch name silently stops matching any grant the user
# gave to `ck-insula`; the fleet daemon lost its Full Disk Access grant exactly
# this way. insula itself reads no other application's data and needs no such
# grant, but the identifier stays stable so a future one keeps matching.
#
# Ad-hoc is enough: the protection is the runtime flag, not a team identity.
# insula needs no entitlements -- it links only system libraries and uses no JIT.
harden() {
  local file="$1" info
  codesign --force --sign - --options runtime --identifier "$BIN" "$file"
  info="$(codesign -dvv "$file" 2>&1)"
  if ! grep -q "^Identifier=$BIN\$" <<<"$info"; then
    echo "REFUSING: signed identifier is not $BIN:" >&2
    grep '^Identifier=' <<<"$info" | sed 's/^/  /' >&2
    exit 1
  fi
  if ! grep -qE '^CodeDirectory .*flags=0x[0-9a-f]+\([^)]*runtime' <<<"$info"; then
    echo "REFUSING: the hardened runtime flag did not take:" >&2
    grep '^CodeDirectory' <<<"$info" | sed 's/^/  /' >&2
    exit 1
  fi
  codesign --verify --strict "$file"
}

branch="$(git rev-parse --abbrev-ref HEAD)"
dirty="$(git status --porcelain)"

if [ "$ALLOW_DIRTY" = "1" ]; then
  echo "  !! CK_DEPLOY_ALLOW_DIRTY=1 -- deploying whatever is in the tree"
  echo "  !! branch: $branch"
  [ -n "$dirty" ] && echo "$dirty" | sed 's/^/  !! uncommitted: /'
else
  if [ -n "$dirty" ]; then
    echo "REFUSING: the working tree is dirty, so the build would not be HEAD." >&2
    echo "$dirty" | sed 's/^/  /' >&2
    echo >&2
    echo "cargo builds the TREE, not HEAD. Commit, stash, or set" >&2
    echo "CK_DEPLOY_ALLOW_DIRTY=1 if you mean to deploy work in progress." >&2
    exit 1
  fi
  if [ "$branch" != "master" ]; then
    echo "REFUSING: on branch '$branch', not master." >&2
    echo "A clean tree cannot reveal committed divergence: every check you run" >&2
    echo "here reads this branch, and the binary would too." >&2
    exit 1
  fi
fi

# Compare against a freshly fetched master: local commits may run before CI
# lands them, but deploying must never roll back or fork the landed history.
# Even the work-in-progress override cannot bypass this ancestry check.
if ! git fetch -q origin '+refs/heads/master:refs/remotes/origin/master'; then
  echo "REFUSING: cannot fetch origin/master; cannot rule out a rollback or divergence." >&2
  exit 1
fi
head_sha="$(git rev-parse --short=12 HEAD)"
origin_sha="$(git rev-parse refs/remotes/origin/master)"
if ! git merge-base --is-ancestor "$origin_sha" HEAD; then
  if git merge-base --is-ancestor HEAD "$origin_sha"; then
    echo "REFUSING: local master is behind origin/master; fast-forward before deploying." >&2
  else
    echo "REFUSING: HEAD has diverged from origin/master; reconcile the histories before deploying." >&2
  fi
  exit 1
fi

# CortexKit recognises a development build as its own only if GitHub has its
# commit. An unrecognised build loses the permissions of its manifest, so the
# vault then hides nearly every sign-in from it.
if [ -z "$(git for-each-ref --contains HEAD --format='%(refname)' refs/remotes/origin/)" ] \
  && ! git ls-remote --heads origin | grep "^$(git rev-parse HEAD)" >/dev/null; then
  echo "REFUSING: GitHub doesn't have this commit yet. Push it to a train branch first:" >&2
  echo "  git push origin HEAD:refs/heads/train/<name>" >&2
  exit 1
fi

if [ "$(git rev-parse HEAD)" != "$origin_sha" ]; then
  echo "  deploying commits not yet landed on origin/master (CI still required):"
  git --no-pager log --oneline --reverse "$origin_sha..HEAD"
fi
echo "  ${MODE}ing $head_sha (branch $branch)"

BUILT="target/release/$BIN"
if [ -n "$PACKAGE" ]; then
  # A fixed folder instead of a temporary one, so no EXIT trap has to remove it.
  unpacked="target/package"
  rm -rf "$unpacked"
  mkdir -p "$unpacked"
  if ! (cd "$(dirname "$PACKAGE")" && shasum -a 256 -c "$(basename "$PACKAGE").sha256") >/dev/null 2>&1; then
    echo "REFUSING: $PACKAGE doesn't match its .sha256 file, or one of the two is missing." >&2
    exit 1
  fi
  # A macOS package holds the program inside an app. It's placed here as a plain
  # program, signed anew below.
  unzip -q "$PACKAGE" -d "$unpacked"
  BUILT="$unpacked/$BIN"
  if [ ! -f "$BUILT" ]; then BUILT="$unpacked/Usage Limits.app/Contents/MacOS/$BIN"; fi
  if [ ! -f "$BUILT" ]; then
    echo "REFUSING: $PACKAGE has no $BIN." >&2
    exit 1
  fi
  packaged_sha="$("$BUILT" --manifest | sed -nE 's/.*"build_git_sha": *"([0-9a-f]{40})".*/\1/p' || true)"
  if [ "$packaged_sha" != "$(git rev-parse HEAD)" ]; then
    echo "REFUSING: the package was built from '${packaged_sha:-unknown}', not from HEAD." >&2
    exit 1
  fi
  echo "  using the program from $PACKAGE; nothing is compiled here"
fi
if [ "$DRY_RUN" -eq 1 ]; then
  echo "  dry-run: would build release, sign with hardened runtime as $BIN and verify execution"
  if [ "$MODE" = stage ]; then
    echo "  dry-run: would write a staging card under $STAGING; no restart"
  else
    echo "  dry-run: would atomically install $DEST, restart insula and verify buildCommit=$head_sha"
  fi
  echo "  dry-run: nothing built, signed, installed or restarted"
  exit 0
fi
if [ -z "$PACKAGE" ]; then cargo build --release -q; fi

if [ "$MODE" = "stage" ]; then
  full_sha="$(git rev-parse HEAD)"
  card="$STAGING/$BIN.${full_sha:0:8}"
  mkdir -p "$STAGING"
  cp "$BUILT" "$card.new"
  harden "$card.new"
  if ! "$card.new" --version >/dev/null 2>&1; then
    echo "REFUSING: the signed binary will not execute." >&2
    rm -f "$card.new"
    exit 1
  fi
  mv "$card.new" "$card"
  (cd "$STAGING" && shasum -a 256 "$(basename "$card")" >"$(basename "$card").sha256")
  # The placement gate looks for `<binary name without ck->.current`, so this
  # is `insula.current`, not `ck-insula.current`.
  current="$STAGING/${BIN#ck-}.current"
  {
    echo "stage=$card"
    echo "revision=$full_sha"
    echo "declared_at=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  } >"$current.new"
  mv "$current.new" "$current"
  echo "  staged: $card"
  echo "  sha256: $(cut -d' ' -f1 "$card.sha256")"
  codesign -dvv "$card" 2>&1 | grep -E '^(Identifier|CodeDirectory)' | sed 's/^/  /'
  echo "  card:   $current (nothing placed, nothing restarted)"
  exit 0
fi

# Copy to scratch and mv, never cp over the destination: macOS caches the code
# signature per VNODE, so writing new bytes into the existing inode gets the
# process SIGKILLed on exec while the supervisor keeps the old image running.
cp "$BUILT" "$DEST.new"
harden "$DEST.new"
if ! "$DEST.new" --version >/dev/null 2>&1; then
  echo "REFUSING: the freshly built binary will not execute." >&2
  rm -f "$DEST.new"
  exit 1
fi
mv "$DEST.new" "$DEST"

# The CortexKit service treats a development build as one of ours only if a
# record names its exact bytes when it starts. Signing changes the bytes, so the
# record is written from the placed file, before the restart.
origin_record="$(cd .. && pwd)/subconscious/scripts/fleet/write-dev-origin-record.sh"
if [ -f "$origin_record" ] \
  && bash "$origin_record" insula --repo "$PWD" --staged "$DEST" --write >/dev/null; then
  echo "  origin record written: CortexKit recognises this build as its own"
else
  echo "REFUSING to restart: no origin record, so CortexKit wouldn't recognise this build." >&2
  echo "  The new program is in place but not started. Repair the record, then restart insula." >&2
  exit 1
fi

ck module restart insula >/dev/null 2>&1
echo "  restarted; waiting out the health refresh"
# Past the first refresh: a module answers `unknown` for the first seconds after
# a restart, which is honest and NOT a verdict. Sampling inside that window and
# treating absence of `healthy` as a fault is a misread the vault owner measured
# at ~20s on this host.
sleep 50

# Read the stamp until it is the new build, for up to two more minutes. Until
# the supervisor's first health probe after the restart, the status carries no
# metrics, and a single read at a fixed time refused deploys that had worked
# (seen 2026-10-20). A stamp that stays old or unreadable still refuses below.
# `|| true`: under `set -euo pipefail` a read that prints no buildCommit would
# otherwise end the script here with exit 1 and no message.
stamped=""
for _ in $(seq 1 12); do
  stamped="$(python3 scripts/health.py 2>/dev/null | grep -oE 'buildCommit = [0-9a-f]+' | awk '{print $3}' || true)"
  [ "$stamped" = "$head_sha" ] && break
  sleep 10
done
echo "  buildCommit: ${stamped:-<unread>}"
if [ "$stamped" != "$head_sha" ]; then
  echo "REFUSING TO CLAIM SUCCESS: running $stamped, expected $head_sha." >&2
  exit 1
fi
echo "  deployed and verified: $head_sha"
