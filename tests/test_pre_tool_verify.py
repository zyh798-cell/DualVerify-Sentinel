"""V2V-E0 pre-tool-call verification tests (script style, no pytest).

Run:  python tests/test_pre_tool_verify.py

Covers T01-T12 of the V2V-E0 task book. Builds temp dirs/rules locally; never
requires nuclei/semgrep/gitleaks/bandit executables.
"""
import os
import sys
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from vuln_hunter.pre_tool_verify import (  # noqa: E402
    PreToolRefusal,
    verify_pre_call,
    MAX_TIMEOUT_SECONDS,
    DEFAULT_TIMEOUT_SECONDS,
    MAX_NUCLEI_ITEMS,
    MAX_NUCLEI_ITEM_LEN,
    MAX_TARGET_LEN,
    MAX_SEMGREP_RULES_LEN,
    MAX_ID_LEN,
    COMMON_STEP_KEYS,
    ADAPTER_OPTION_KEYS,
)
from vuln_hunter.adapters import AdapterResult, ToolAdapter  # noqa: E402
from vuln_hunter.policy import PolicyEngine  # noqa: E402

failures = 0
total = 0
skips = []
seen_codes = set()
unexpected_types = 0

ALLOWED_CODES = frozenset({
    "args_invalid",
    "fs_target_invalid",
    "fs_target_outside_allowed_roots",
    "fs_policy_invalid",
})


def check(case_id: str, cond: bool, note: str = ""):
    global failures, total
    total += 1
    if not cond:
        failures += 1
    print(f"[{'PASS' if cond else 'FAIL'}] {case_id} — {note}")


def skip(case_id: str, note: str = ""):
    skips.append(case_id)
    print(f"[SKIP] {case_id} — {note}")


class NullLog:
    def write(self, *_a, **_k):
        return None


def pol(scope=None):
    return SimpleNamespace(scope=scope if scope is not None else {})


def tick(kind="net"):
    return SimpleNamespace(target_kind=kind)


def adp(name):
    return SimpleNamespace(id=name)


def refusal(code, field, fn, case_id, note=""):
    """fn must raise EXACTLY PreToolRefusal with the given code/field."""
    try:
        fn()
    except PreToolRefusal as exc:
        seen_codes.add(exc.code)
        ok = type(exc) is PreToolRefusal and exc.code == code and exc.field == field
        check(case_id, ok, note or f"{code} [{field}]")
        return exc
    except Exception as exc:  # noqa: BLE001 - wrong exception type is a failure
        global unexpected_types
        unexpected_types += 1
        check(case_id, False, f"wrong exception type {type(exc).__name__}")
        return None
    else:
        check(case_id, False, f"no refusal (expected {code} [{field}])")
        return None


def allowed(fn, case_id, note=""):
    try:
        fn()
    except Exception as exc:  # noqa: BLE001
        check(case_id, False, f"unexpected {type(exc).__name__}: {exc}")
    else:
        check(case_id, True, note)


BASE_TMP = Path(tempfile.mkdtemp(prefix="v2ve0-"))
SUB = BASE_TMP / "src"
SUB.mkdir()
RULES = BASE_TMP / "rules.yml"
RULES.write_text("rules: []\n", encoding="utf-8")


def probe_step(**kw):
    s = {"id": "s1-probe", "adapter": "http_probe", "target": "127.0.0.1:8080", "timeout": 15}
    s.update(kw)
    return s


def nuclei_step(**kw):
    s = {"id": "s2-nuclei", "adapter": "nuclei", "target": "127.0.0.1:8080",
         "timeout": 240, "deps": ["s1-probe"], "nuclei_ids": [], "nuclei_tags": []}
    s.update(kw)
    return s


def bandit_step(**kw):
    s = {"id": "s3-bandit", "adapter": "bandit", "target": str(SUB),
         "timeout": 120, "target_kind": "fs_path"}
    s.update(kw)
    return s


def gitleaks_step(**kw):
    s = {"id": "s4-gitleaks", "adapter": "gitleaks", "target": str(SUB),
         "timeout": 120, "target_kind": "fs_path"}
    s.update(kw)
    return s


def semgrep_step(**kw):
    s = {"id": "s5-semgrep", "adapter": "semgrep", "target": str(SUB),
         "timeout": 120, "target_kind": "fs_path", "semgrep_rules": str(RULES)}
    s.update(kw)
    return s


# ==========================================================================
# T01 five legal planner-shaped steps pass
# ==========================================================================
allowed(lambda: verify_pre_call(step=probe_step(), adapter=adp("http_probe"),
                                policy=pol(), ticket=tick("net")),
        "T01-probe", "http_probe net step passes")
allowed(lambda: verify_pre_call(step=nuclei_step(), adapter=adp("nuclei"),
                                policy=pol(), ticket=tick("net")),
        "T01-nuclei", "nuclei net step passes")
allowed(lambda: verify_pre_call(step=bandit_step(), adapter=adp("bandit"),
                                policy=pol(), ticket=tick("fs_path")),
        "T01-bandit", "bandit fs_path step passes")
allowed(lambda: verify_pre_call(step=gitleaks_step(), adapter=adp("gitleaks"),
                                policy=pol(), ticket=tick("fs_path")),
        "T01-gitleaks", "gitleaks fs_path step passes")
allowed(lambda: verify_pre_call(step=semgrep_step(), adapter=adp("semgrep"),
                                policy=pol(), ticket=tick("fs_path")),
        "T01-semgrep", "semgrep fs_path step passes (rules file exists)")

# ==========================================================================
# T02 unknown step key -> args_invalid with field step.<key>
# ==========================================================================
step_t02 = probe_step()
step_t02["extra_key"] = "MARKER-UNKNOWN-1"
exc = refusal("args_invalid", "step.extra_key",
              lambda: verify_pre_call(step=step_t02, adapter=adp("http_probe"),
                                      policy=pol(), ticket=tick()),
              "T02-unknown-key", "unknown key rejected with field step.extra_key")
check("T02-marker", exc is not None and "MARKER-UNKNOWN-1" not in str(exc),
      "T02: unknown key value never echoed in detail")

# ==========================================================================
# T03 basic structural validation
# ==========================================================================
refusal("args_invalid", "step",
        lambda: verify_pre_call(step=["not", "dict"], adapter=adp("http_probe"),
                                policy=pol(), ticket=tick()),
        "T03-step-not-dict")
refusal("args_invalid", "adapter",
        lambda: verify_pre_call(step=probe_step(adapter="nuclei"), adapter=adp("http_probe"),
                                policy=pol(), ticket=tick()),
        "T03-adapter-mismatch")
refusal("args_invalid", "id",
        lambda: verify_pre_call(step=probe_step(id=""), adapter=adp("http_probe"),
                                policy=pol(), ticket=tick()),
        "T03-id-empty")
refusal("args_invalid", "id",
        lambda: verify_pre_call(step=probe_step(id="x" * (MAX_ID_LEN + 1)),
                                adapter=adp("http_probe"), policy=pol(), ticket=tick()),
        "T03-id-too-long")
refusal("args_invalid", "deps",
        lambda: verify_pre_call(step=nuclei_step(deps="s1-probe"), adapter=adp("nuclei"),
                                policy=pol(), ticket=tick()),
        "T03-deps-not-list")
refusal("args_invalid", "deps",
        lambda: verify_pre_call(step=nuclei_step(deps=[1]), adapter=adp("nuclei"),
                                policy=pol(), ticket=tick()),
        "T03-deps-non-str-item")
refusal("args_invalid", "target",
        lambda: verify_pre_call(step=probe_step(target="127.0.0.1:8080\n"),
                                adapter=adp("http_probe"), policy=pol(), ticket=tick()),
        "T03-target-newline")
refusal("args_invalid", "target",
        lambda: verify_pre_call(step=probe_step(target="x" * (MAX_TARGET_LEN + 1)),
                                adapter=adp("http_probe"), policy=pol(), ticket=tick()),
        "T03-target-too-long")
refusal("args_invalid", "target_kind",
        lambda: verify_pre_call(step=probe_step(target_kind="bogus"),
                                adapter=adp("http_probe"), policy=pol(), ticket=tick()),
        "T03-target-kind-bogus")

# ==========================================================================
# T04 timeout rules
# ==========================================================================
for bad in (True, False, 0, -1, MAX_TIMEOUT_SECONDS + 1, "30", 1.5):
    refusal("args_invalid", "timeout",
            lambda b=bad: verify_pre_call(step=probe_step(timeout=b),
                                          adapter=adp("http_probe"),
                                          policy=pol(), ticket=tick()),
            f"T04-bad-timeout-{type(bad).__name__}-{bad!r}",
            f"timeout {bad!r} rejected")
allowed(lambda: verify_pre_call(step=probe_step(timeout=1), adapter=adp("http_probe"),
                                policy=pol(), ticket=tick()),
        "T04-timeout-1", "timeout=1 accepted")
allowed(lambda: verify_pre_call(step=probe_step(timeout=MAX_TIMEOUT_SECONDS),
                                adapter=adp("http_probe"), policy=pol(), ticket=tick()),
        "T04-timeout-max", f"timeout={MAX_TIMEOUT_SECONDS} accepted")
step_no_timeout = probe_step()
del step_no_timeout["timeout"]
allowed(lambda: verify_pre_call(step=step_no_timeout, adapter=adp("http_probe"),
                                policy=pol(), ticket=tick()),
        "T04-timeout-default", f"absent timeout defaults to {DEFAULT_TIMEOUT_SECONDS}")

# ==========================================================================
# T05 nuclei option rules
# ==========================================================================
NUC_BAD = [
    ("str", "not-a-list"),
    ("comma", ["a,b"]),
    ("space", ["a b"]),
    ("leading-dash", ["-x"]),
    ("slash", ["a/b"]),
    ("empty-str", [""]),
    ("too-many", ["a"] * (MAX_NUCLEI_ITEMS + 1)),
    ("too-long", ["a" * (MAX_NUCLEI_ITEM_LEN + 1)]),
]
for tag, val in NUC_BAD:
    refusal("args_invalid", "nuclei_ids",
            lambda v=val: verify_pre_call(step=nuclei_step(nuclei_ids=v),
                                          adapter=adp("nuclei"), policy=pol(), ticket=tick()),
            f"T05-ids-bad-{tag}", f"nuclei_ids {tag} rejected")
allowed(lambda: verify_pre_call(step=nuclei_step(nuclei_ids=[]), adapter=adp("nuclei"),
                                policy=pol(), ticket=tick()),
        "T05-ids-empty-list", "nuclei_ids [] accepted")
allowed(lambda: verify_pre_call(
    step=nuclei_step(nuclei_ids=["CVE-2021-41773", "tech-detect"]),
    adapter=adp("nuclei"), policy=pol(), ticket=tick()),
    "T05-ids-valid", "nuclei_ids two valid ids accepted")
refusal("args_invalid", "nuclei_tags",
        lambda: verify_pre_call(step=nuclei_step(nuclei_tags=["tech detect"]),
                                adapter=adp("nuclei"), policy=pol(), ticket=tick()),
        "T05-tags-bad-space", "nuclei_tags with space rejected")
refusal("args_invalid", "nuclei_tags",
        lambda: verify_pre_call(step=nuclei_step(nuclei_tags=[""]),
                                adapter=adp("nuclei"), policy=pol(), ticket=tick()),
        "T05-tags-bad-empty", "nuclei_tags empty item rejected")
allowed(lambda: verify_pre_call(step=nuclei_step(nuclei_tags=["tech-detect"]),
                                adapter=adp("nuclei"), policy=pol(), ticket=tick()),
        "T05-tags-valid", "nuclei_tags valid item accepted")

# ==========================================================================
# T06 semgrep rules rules
# ==========================================================================
step_no_rules = semgrep_step()
del step_no_rules["semgrep_rules"]
refusal("args_invalid", "semgrep_rules",
        lambda: verify_pre_call(step=step_no_rules, adapter=adp("semgrep"),
                                policy=pol(), ticket=tick("fs_path")),
        "T06-missing", "missing semgrep_rules rejected")
refusal("args_invalid", "semgrep_rules",
        lambda: verify_pre_call(step=semgrep_step(semgrep_rules=""), adapter=adp("semgrep"),
                                policy=pol(), ticket=tick("fs_path")),
        "T06-empty", "empty semgrep_rules rejected")
refusal("args_invalid", "semgrep_rules",
        lambda: verify_pre_call(step=semgrep_step(semgrep_rules=123), adapter=adp("semgrep"),
                                policy=pol(), ticket=tick("fs_path")),
        "T06-non-str", "non-str semgrep_rules rejected")
refusal("args_invalid", "semgrep_rules",
        lambda: verify_pre_call(step=semgrep_step(semgrep_rules=str(RULES) + "\n"),
                                adapter=adp("semgrep"), policy=pol(), ticket=tick("fs_path")),
        "T06-newline", "semgrep_rules with newline rejected")
refusal("args_invalid", "semgrep_rules",
        lambda: verify_pre_call(step=semgrep_step(semgrep_rules=str(BASE_TMP / "nope.yml")),
                                adapter=adp("semgrep"), policy=pol(), ticket=tick("fs_path")),
        "T06-nonexistent", "nonexistent semgrep_rules rejected")
allowed(lambda: verify_pre_call(step=semgrep_step(semgrep_rules=str(RULES)),
                                adapter=adp("semgrep"), policy=pol(), ticket=tick("fs_path")),
        "T06-file", "existing rules file accepted")
allowed(lambda: verify_pre_call(step=semgrep_step(semgrep_rules=str(SUB)),
                                adapter=adp("semgrep"), policy=pol(), ticket=tick("fs_path")),
        "T06-dir", "existing rules directory accepted")

# ==========================================================================
# T07 fs_path target rules (old scope: no allowed_fs_roots)
# ==========================================================================
MISSING_DIR = str(BASE_TMP / "missing-dir")
refusal("fs_target_invalid", "target",
        lambda: verify_pre_call(step=bandit_step(target=MISSING_DIR), adapter=adp("bandit"),
                                policy=pol(), ticket=tick("fs_path")),
        "T07-missing-dir", "nonexistent dir rejected")
refusal("fs_target_invalid", "target",
        lambda: verify_pre_call(step=bandit_step(target=str(RULES)), adapter=adp("bandit"),
                                policy=pol(), ticket=tick("fs_path")),
        "T07-file", "file target rejected")
refusal("fs_target_invalid", "target",
        lambda: verify_pre_call(step=bandit_step(target="relative/path"), adapter=adp("bandit"),
                                policy=pol(), ticket=tick("fs_path")),
        "T07-relative", "relative path rejected")
refusal("fs_target_invalid", "target",
        lambda: verify_pre_call(step=bandit_step(target=str(Path(SUB.anchor))),
                                adapter=adp("bandit"), policy=pol(), ticket=tick("fs_path")),
        "T07-drive-root", "filesystem/drive root rejected")
refusal("fs_target_invalid", "target",
        lambda: verify_pre_call(step=bandit_step(target=str(Path.home())),
                                adapter=adp("bandit"), policy=pol(), ticket=tick("fs_path")),
        "T07-home", "user home rejected")
refusal("fs_target_invalid", "target",
        lambda: verify_pre_call(step=bandit_step(target=str(Path.home().parent)),
                                adapter=adp("bandit"), policy=pol(), ticket=tick("fs_path")),
        "T07-home-parent", "home parent (home.is_relative_to(rp)) rejected")
allowed(lambda: verify_pre_call(step=bandit_step(), adapter=adp("bandit"),
                                policy=pol(), ticket=tick("fs_path")),
        "T07-legal", "legal temp subdir accepted")
allowed(lambda: verify_pre_call(step=bandit_step(), adapter=adp("bandit"),
                                policy=pol(), ticket=tick("fs_path")),
        "T07-old-scope", "old scope without allowed_fs_roots accepted")

# ==========================================================================
# T08 allowed_fs_roots rules
# ==========================================================================
scope_in = {"allowed_fs_roots": [str(SUB)]}
allowed(lambda: verify_pre_call(step=bandit_step(), adapter=adp("bandit"),
                                policy=pol(scope_in), ticket=tick("fs_path")),
        "T08-inside", "target inside allowed root accepted")
refusal("fs_target_outside_allowed_roots", "target",
        lambda: verify_pre_call(step=bandit_step(target=str(BASE_TMP)), adapter=adp("bandit"),
                                policy=pol(scope_in), ticket=tick("fs_path")),
        "T08-outside", "target outside allowed root rejected")
for tag, bad in [
    ("empty-list", []),
    ("non-list-str", str(SUB)),
    ("non-list-tuple", (str(SUB),)),
    ("relative-item", ["relative/root"]),
    ("non-str-item", [123]),
    ("empty-str-item", [""]),
]:
    refusal("fs_policy_invalid", "scope.allowed_fs_roots",
            lambda b=bad: verify_pre_call(step=bandit_step(), adapter=adp("bandit"),
                                          policy=pol({"allowed_fs_roots": b}),
                                          ticket=tick("fs_path")),
            f"T08-policy-bad-{tag}", f"allowed_fs_roots {tag} rejected")
exc = refusal("fs_policy_invalid", "scope.allowed_fs_roots",
              lambda: verify_pre_call(step=probe_step(), adapter=adp("http_probe"),
                                      policy=pol({"allowed_fs_roots": []}),
                                      ticket=tick("net")),
              "T08-net-invalid-policy", "invalid allowed_fs_roots fails a NET step too ([0] first)")

RULES_OUT = BASE_TMP / "rules-out.yml"
RULES_OUT.write_text("rules: []\n", encoding="utf-8")
RULES_IN = SUB / "rules-in.yml"
RULES_IN.write_text("rules: []\n", encoding="utf-8")
refusal("args_invalid", "semgrep_rules",
        lambda: verify_pre_call(step=semgrep_step(semgrep_rules=str(RULES_OUT)),
                                adapter=adp("semgrep"), policy=pol(scope_in),
                                ticket=tick("fs_path")),
        "T08-semgrep-outside", "semgrep_rules outside allowed root rejected")
allowed(lambda: verify_pre_call(step=semgrep_step(semgrep_rules=str(RULES_IN)),
                                adapter=adp("semgrep"), policy=pol(scope_in),
                                ticket=tick("fs_path")),
        "T08-semgrep-inside", "semgrep_rules inside allowed root accepted")

# ==========================================================================
# T09 symlink escape (skip cleanly when os.symlink is not permitted)
# ==========================================================================
IN_DIR = BASE_TMP / "sym_in"
OUT_DIR = BASE_TMP / "sym_out"
IN_DIR.mkdir()
OUT_DIR.mkdir()
LINK = IN_DIR / "link"
symlink_made = False
try:
    os.symlink(OUT_DIR, LINK, target_is_directory=True)
    symlink_made = True
except (OSError, NotImplementedError) as exc:
    skip("T09-symlink-escape", f"os.symlink unavailable here: {type(exc).__name__}")
if symlink_made:
    refusal("fs_target_outside_allowed_roots", "target",
            lambda: verify_pre_call(step=bandit_step(target=str(LINK)), adapter=adp("bandit"),
                                    policy=pol({"allowed_fs_roots": [str(IN_DIR)]}),
                                    ticket=tick("fs_path")),
            "T09-symlink-escape", "symlink resolving outside allowed root rejected")

# ==========================================================================
# T10 detail never echoes caller values
# ==========================================================================
MARK = "MARKER-SECRET-2"
e1 = refusal("args_invalid", "timeout",
             lambda: verify_pre_call(step=probe_step(timeout=MARK), adapter=adp("http_probe"),
                                     policy=pol(), ticket=tick()),
             "T10-timeout-marker", "invalid timeout rejected")
check("T10-timeout-detail",
      e1 is not None and str(e1).startswith("pre-tool verification failed: ")
      and "args_invalid" in str(e1) and "[timeout]" in str(e1)
      and MARK not in str(e1),
      "T10: detail has code+field and no caller marker (timeout)")
e2 = refusal("args_invalid", "nuclei_ids",
             lambda: verify_pre_call(step=nuclei_step(nuclei_ids=["-" + MARK]),
                                     adapter=adp("nuclei"), policy=pol(), ticket=tick()),
             "T10-nuclei-marker", "invalid nuclei item rejected")
check("T10-nuclei-detail",
      e2 is not None and str(e2).startswith("pre-tool verification failed: ")
      and "args_invalid" in str(e2) and "[nuclei_ids]" in str(e2)
      and MARK not in str(e2),
      "T10: detail has code+field and no caller marker (nuclei_ids)")
e3 = refusal("args_invalid", "semgrep_rules",
             lambda: verify_pre_call(step=semgrep_step(semgrep_rules=str(BASE_TMP / (MARK + ".yml"))),
                                     adapter=adp("semgrep"), policy=pol(), ticket=tick("fs_path")),
             "T10-semgrep-marker", "nonexistent rules path rejected")
check("T10-semgrep-detail",
      e3 is not None and str(e3).startswith("pre-tool verification failed: ")
      and "args_invalid" in str(e3) and "[semgrep_rules]" in str(e3)
      and MARK not in str(e3),
      "T10: detail has code+field and no caller marker (semgrep_rules)")


# ==========================================================================
# T11 execute() integration with a real ToolAdapter subclass
# ==========================================================================
class CountingAdapter(ToolAdapter):
    id = "counting"
    risk = "R1"
    description = "test-only counting adapter"

    def __init__(self):
        self.calls = 0

    def _run(self, target, timeout, log, step=None):
        self.calls += 1
        return AdapterResult("COMPLETED", True, "ok", [])


def current_window() -> str:
    fmt = "%Y-%m-%dT%H:%MZ"
    now = datetime.now(timezone.utc)
    return (f"{(now - timedelta(minutes=5)).strftime(fmt)}/"
            f"{(now + timedelta(hours=2)).strftime(fmt)}")


def gate_scope() -> dict:
    return {
        "client": "v2v-e0",
        "in_scope": ["127.0.0.1"],
        "out_of_scope": ["none"],
        "window": current_window(),
        "confirmed_by": "v2v-e0",
    }


adapter11 = CountingAdapter()
policy11 = PolicyEngine(gate_scope(), "safe_scan")
ticket11 = policy11.issue_ticket("127.0.0.1:8080", "counting")

r_bad = adapter11.execute(
    ticket11, policy=policy11, timeout=5, log=NullLog(),
    step={"id": "t11a", "adapter": "counting", "target": "127.0.0.1:8080", "timeout": True},
)
check("T11-refused-invalid-timeout",
      r_bad.status == "REFUSED" and adapter11.calls == 0
      and "pre-tool verification failed: args_invalid" in r_bad.detail
      and "[timeout]" in r_bad.detail,
      f"invalid timeout -> REFUSED before _run (calls={adapter11.calls})")

r_ok = adapter11.execute(
    ticket11, policy=policy11, timeout=5, log=NullLog(),
    step={"id": "t11b", "adapter": "counting", "target": "127.0.0.1:8080", "timeout": 5},
)
check("T11-allowed-runs",
      r_ok.status == "COMPLETED" and adapter11.calls == 1,
      f"legal step passes verifier and runs (calls={adapter11.calls})")

r_old = adapter11.execute(
    ticket11, policy=policy11, timeout=5, log=NullLog(),
    step={"id": "t11c", "adapter": "counting", "target": "10.9.9.9:80", "timeout": 5},
)
check("T11-old-guard-wins",
      r_old.status == "REFUSED"
      and "does not match ticket target" in r_old.detail
      and "pre-tool verification failed" not in r_old.detail
      and adapter11.calls == 1,
      "pre-existing REFUSED path (step/ticket target mismatch) still wins first")

r_old2 = adapter11.execute(
    ticket11, policy=policy11, timeout=5, log=NullLog(),
    step={"id": "t11d", "adapter": "counting", "target": "127.0.0.1:8080",
          "timeout": 5, "target_kind": "fs_path"},
)
check("T11-old-guard-wins-kind",
      r_old2.status == "REFUSED"
      and "target_kind" in r_old2.detail
      and "pre-tool verification failed" not in r_old2.detail
      and adapter11.calls == 1,
      "pre-existing target_kind REFUSED path still wins first")

# ==========================================================================
# T12 only PreToolRefusal + only the 4 stable codes
# ==========================================================================
check("T12-exact-type", unexpected_types == 0,
      f"no non-PreToolRefusal exception seen (unexpected={unexpected_types})")
check("T12-code-set", seen_codes <= ALLOWED_CODES and len(seen_codes) >= 4,
      f"codes seen: {sorted(seen_codes)}")

print("-" * 78)
print(f"PRE-TOOL VERIFY TESTS: {total - failures}/{total} passed, "
      f"{len(skips)} skipped")
sys.exit(1 if failures else 0)
