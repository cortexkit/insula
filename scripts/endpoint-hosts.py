#!/usr/bin/env python3
"""Check every provider endpoint against the host it is supposed to reach.

THE DEFECT THIS CATCHES is a request URL that changed host without anyone
noticing. Every one of these endpoints receives a credential -- a bearer token
in a header, or for the OAuth token endpoints a live REFRESH TOKEN in the
request body -- so a wrong host does not merely fail. It receives a working
credential, and the symptom afterwards is indistinguishable from an expired
login: the call fails, the account reads as dead, and an operator
re-authenticating does not fix it because the credential was never the problem.

WHY A SCRIPT RATHER THAN A TEST PER CONSTANT. There are 27 of these. Written as
27 unit tests each asserting one constant equals one literal, the population is
invisible: nothing says how many exist, nothing fails when a new provider adds
the 28th unchecked, and the obvious sweep -- "does a test mention this URL" --
is satisfied by a test that compares the constant to itself.

The manifest below is that population, enumerated. A new endpoint constant fails
this check until someone records its host, which is the point: the decision gets
made once, deliberately, instead of defaulting to whatever was typed.

WHAT IS AND IS NOT CHECKED. Only the HOST is pinned, not the path. A path is
routine to change with an upstream API and says nothing about where a credential
travels; the host is the thing that must not drift. Comparing full URLs would
make this fail on every ordinary path revision and it would be relaxed away.

Hosts were DERIVED from the source, not typed. That is not fastidiousness: the
first version of this manifest was written by hand and recorded
`mimo.xiaomi.com`, where the source said `platform.xiaomimimo.com`. The check
caught it on its first run -- but a pin written from recollection can encode the
very mistake it exists to prevent, and it presents as a correct test failing
against correct code, which is the most expensive way to be wrong here.

Regenerate after a deliberate endpoint change rather than editing by hand:
extract every `const *_URL/_BASE` from the production half of each provider
module and take `urlparse(...).hostname`. Then read the DIFF, which is the
review step -- a host that moved without a reason is the finding.

Exit codes: 0 clean, 1 findings, 2 refused to run (nothing examined).
"""

from __future__ import annotations

import re
import sys
from pathlib import Path
from urllib.parse import urlparse

REPO = Path(__file__).resolve().parent.parent
SRC = REPO / "crates/quota-core/src"

# provider module -> constant -> expected host.
EXPECTED: dict[str, dict[str, str]] = {
    "abliteration": {"API_BASE": "api.abliteration.ai"},
    "tripo": {"API_BASE": "openapi.tripo3d.ai"},
    "meshy": {"API_BASE": "api.meshy.ai"},
    "trustedrouter": {"KEY_URL": "api.trustedrouter.com"},
    "morse": {"KEY_URL": "inference.trymorse.ai"},
    "venice": {"BILLING_URL": "api.venice.ai", "RATE_LIMITS_URL": "api.venice.ai"},
    "mistral": {"BUDGET_URL": "api.mistral.ai"},
    "amp": {"SETTINGS_URL": "ampcode.com"},
    "anthropic": {
        "USAGE_URL": "api.anthropic.com",
        "RESET_ORGANIZATIONS_URL": "api.anthropic.com",
    },
    "claude_console": {"ORGANIZATIONS_URL": "platform.claude.com"},
    "claude_subscription": {
        "PROFILE_URL": "api.anthropic.com",
        "ACCOUNT_URL": "claude.ai",
        "ORGANIZATIONS_URL": "claude.ai",
    },
    "antigravity": {
        "REMOTE_QUOTA_SUMMARY_URL": "daily-cloudcode-pa.googleapis.com",
        "REMOTE_QUOTA_URL": "cloudcode-pa.googleapis.com",
        "LOAD_CODE_ASSIST_URL": "cloudcode-pa.googleapis.com",
    },
    "chatbox": {"API_BASE": "api.chatboxai.app"},
    "codebuff": {"BASE_URL": "www.codebuff.com"},
    "codex": {"DEFAULT_BASE": "chatgpt.com"},
    "openai_platform": {"CREDIT_GRANTS_URL": "api.openai.com"},
    "copilot": {"USAGE_URL": "api.github.com"},
    # The Sand (Grok Bot) usage-status endpoint is served from cursor.com, like
    # the other two; it carries an X Subscription account's shared weekly pool.
    "cursor": {
        "USAGE_URL": "cursor.com",
        "USAGE_STATUS_URL": "cursor.com",
        "SAND_USAGE_URL": "cursor.com",
    },
    "deepseek": {"BALANCE_URL": "api.deepseek.com"},
    "doubao": {
        "API_URL": "ark.cn-beijing.volces.com",
        "CODING_PLAN_API_URL": "open.volcengineapi.com",
        "AGENT_PLAN_API_URL": "open.volcengineapi.com",
    },
    "elevenlabs": {"DEFAULT_BASE": "api.elevenlabs.io"},
    "factory": {"BILLING_LIMITS_URL": "api.factory.ai"},
    "grok": {"USAGE_URL": "grok.com"},
    "kilo": {"DEFAULT_TRPC_BASE": "app.kilo.ai"},
    "kimi": {"USAGE_URL": "www.kimi.com", "SUBSCRIPTION_STATS_URL": "www.kimi.com"},
    "kimi_for_coding": {"USAGE_URL": "api.kimi.com", "SUBSCRIPTION_STATS_URL": "www.kimi.com"},
    "langdock": {"USAGE_URL": "app.langdock.com", "REFERER_URL": "app.langdock.com"},
    # LiteLLM is self-hosted: litellm.base_url is validated at each fetch, with
    # redirects disabled. No fixed origin is exempted: adding any URL constant
    # to this module still fails the normal unrecorded-constant check below.
    "litellm": {},
    "manus": {"CREDITS_URL": "api.manus.im"},
    "mimo": {
        "DETAIL_URL": "mimo.mi.com",
        "USAGE_URL": "mimo.mi.com",
        "REFERER_URL": "mimo.mi.com",
        "CHINA_TOKEN_PLAN_URL": "token-plan-cn.xiaomimimo.com",
        "SINGAPORE_TOKEN_PLAN_URL": "token-plan-sgp.xiaomimimo.com",
    },
    "minimax": {
        "CHINA_API_BASE": "api.minimaxi.com",
        "GLOBAL_API_BASE": "api.minimax.io",
        "MAINLAND_PLAN_BASE": "api.minimax.cn",
    },
    "muse": {"KEY_URL": "api.meta.ai", "WEB_URL": "dev.meta.ai"},
    "neuralwatt": {"DEFAULT_BASE": "api.neuralwatt.com"},
    # Balance-only lane: this provider publishes no rate window, just a prepaid
    # credit pool, so its single constant is the credits endpoint rather than a
    # usage one. Added after the checker caught it missing -- the provider shipped
    # and the manifest entry did not, which is exactly the drift this file exists
    # to name.
    "openrouter": {"CREDITS_URL": "openrouter.ai", "KEY_URL": "openrouter.ai"},
    "ollama": {"SETTINGS_URL": "ollama.com", "BALANCE_URL": "ollama.com"},
    "opencode": {"SERVER_BASE": "opencode.ai"},
    "opencodego": {"API_USAGE_URL": "opencode.ai"},
    "opendesign": {"CURRENT_URL": "amr-api.open-design.ai"},
    "typesafe": {"OVERVIEW_URL": "console.typesafe.ai"},
    "qoder": {
        "USAGE_URL": "qoder.com",
        "ORGANIZATION_USAGE_URL": "qoder.com",
        "SHARED_USAGE_URL": "qoder.com",
        "USER_PLAN_URL": "qoder.com",
    },
    "qwen_cloud": {
        "QUOTA_CONFIG_URL": "cs-data.qwencloud.com",
        "TOKEN_PLAN_URL": "home.qwencloud.com",
        "SUBSCRIPTION_URL": "cs-data.qwencloud.com",
        "USAGE_URL": "cs-data.qwencloud.com",
        # Team discovery uses /tool/user/info.json and /data/api.json for
        # LoadHumanInfo and GetSeatSubscriptionSummary on home.qwencloud.com,
        # rather than the personal usage gateway on cs-data.qwencloud.com.
        "TEAM_INFO_URL": "home.qwencloud.com",
        "TEAM_HUMAN_URL": "home.qwencloud.com",
        "TEAM_SUMMARY_URL": "home.qwencloud.com",
        "TEAM_REFERER_URL": "home.qwencloud.com",
    },
    "sakana": {"USAGE_URL": "api.sakana.ai", "BILLING_URL": "console.sakana.ai"},
    "siliconflow": {
        "INTERNATIONAL_URL": "api.siliconflow.com",
        "CHINA_URL": "api.siliconflow.cn",
        "BILLING_PAGE_URL": "cloud.siliconflow.cn",
        "WALLET_URL": "cloud.siliconflow.cn",
    },
    "soniox": {"API_BASE": "api.soniox.com"},
    # Two separate services. The token's own app_id claim picks one, so a token
    # is never sent to the other region's host.
    "stepfun": {
        "API_URL": "platform.stepfun.com",
        "INTERNATIONAL_API_URL": "platform.stepfun.ai",
    },
    "synthetic": {"DEFAULT_BASE": "api.synthetic.new"},
    # The session cookie and the exchanged token go only to the API host. The
    # dashboard origin is sent as the Origin and Referer header values, never
    # as a request target.
    "traecn": {
        "TOKEN_URL": "api.trae.cn",
        "ENTITLEMENT_URL": "api.trae.cn",
        "ORIGIN_URL": "www.trae.cn",
        "REFERER_URL": "www.trae.cn",
    },
    # Both Vercel origins live in vercel.rs. The gateway key goes only to the
    # first, read by `vercel`; the budget access token goes only to the second,
    # read by `vercel-budget` (vercel_budget.rs holds no origin of its own).
    "vercel": {"GATEWAY_BASE": "ai-gateway.vercel.sh", "API_BASE": "api.vercel.com"},
    "warp": {"API_URL": "app.warp.dev"},
    "zai": {
        "DEFAULT_BASE": "api.z.ai",
        "CHINA_QUOTA_BASE": "open.bigmodel.cn",
        "BALANCE_URL": "www.bigmodel.cn",
    },
    "zenmux": {"SUBSCRIPTION_DETAIL_URL": "zenmux.ai"},
}

# `\s*` after `=`: rustfmt moves a long value onto the next line, and a
# constant the pattern can't see is a constant this never checks.
CONST = re.compile(r'const ([A-Z_]*(?:URL|BASE)[A-Z_]*): &str =\s*"(https://[^"]+)"')

# Production only, cut by the shared rule in scripts/prod_body.py: every test
# module is removed, whatever it is named, and production code after a test
# module is kept. A fixture URL in a test module is not a request this ever
# makes, and reading less than the whole production body would leave an
# endpoint constant unchecked while the run still reported success. Importing
# the rule rather than copying it keeps the two from drifting apart.
sys.path.insert(0, str(Path(__file__).resolve().parent))
from prod_body import production_body as _production_body  # noqa: E402


def production_body(source: str) -> str:
    """Return the source with every test module removed."""
    body, _ = _production_body(source)
    return body


def main() -> int:
    if not SRC.is_dir():
        print(f"refusing: no source directory at {SRC}")
        return 2

    findings: list[str] = []
    checked = 0
    seen_modules = 0
    seen: set[tuple[str, str]] = set()

    for path in sorted(SRC.glob("*.rs")):
        source = path.read_text(encoding="utf-8", errors="replace")
        # Production only: a fixture URL in a test module is not a request this
        # ever makes, and pinning one would fail on every harness change.
        body = production_body(source)
        found = CONST.findall(body)
        if not found:
            continue
        seen_modules += 1
        expected = EXPECTED.get(path.stem)
        if expected is None:
            findings.append(
                f"{path.stem}: has endpoint constants and no entry in this manifest -- "
                f"record the host it should reach"
            )
            continue
        for name, url in found:
            seen.add((path.stem, name))
            host = urlparse(url).hostname or ""
            want = expected.get(name)
            if want is None:
                findings.append(
                    f"{path.stem}::{name} is not in the manifest (currently {host})"
                )
                continue
            checked += 1
            if host != want:
                findings.append(
                    f"{path.stem}::{name} points at {host}, manifest says {want}"
                )

    # A recorded constant that no longer appears was renamed, moved or reformatted
    # out of the pattern's reach. Silence there would read as "checked and fine".
    for module, names in sorted(EXPECTED.items()):
        for name in sorted(names):
            if (module, name) not in seen:
                findings.append(f"{module}::{name} is recorded here but was not found in the source")

    if checked == 0:
        print("refusing: examined no endpoint constant at all -- the extractor is")
        print("broken, not the codebase; a zero here reads exactly like a clean run")
        return 2

    print(f"  modules with endpoint constants: {seen_modules}")
    print(f"  constants checked against a recorded host: {checked}")
    if findings:
        print(f"\nfindings: {len(findings)}")
        for finding in findings:
            print(f"  {finding}")
        return 1
    print("\nfindings: none")
    return 0


if __name__ == "__main__":
    sys.exit(main())
