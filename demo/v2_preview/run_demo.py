#!/usr/bin/env python3
"""V2 Preview demo: exercise six shipped capabilities through the real CLI.

Scope of this script
--------------------
It drives the repository's EXISTING command line and modules only:

    python -B -m vuln_hunter run ...
    python -B -m vuln_hunter.evidence_consistency ...

Everything it creates (scopes, fixtures, evidence dirs, ledger, reports) lives
in ONE temp root OUTSIDE the repository. The repository itself is only read.

Mainlines demonstrated (every assertion below must hold, otherwise the script
exits non-zero):

  1. V2P Action Trace + Evidence Journal
       a real authorised gitleaks scan; run_start / run_end / action_started /
       action_finished events present; hash chain verifies.
  2. V2V pre-tool-call verification
       an fs_path target outside scope.allowed_fs_roots is REFUSED by
       verify_pre_call inside adapter.execute(); the tool never runs.
  3. V2R risk-adaptive authorization
       the SAME local target under a legacy scope (no risk_adaptive) and under
       an adaptive scope (sensitive_paths) - the adaptive run journals a
       risk_decision event and refuses the step before any execution.
  4. CEC cross-turn evidence consistency (standalone)
       consistent + ledger append; idempotent re-run; deliberate path conflict
       -> invalid, exit 2, zero writes.
  5. CEC conflict (standalone)
       a second, structurally valid turn that reuses a recorded turn_id with
       different content -> duplicate_turn_id, exit 1, ledger byte-identical.
  6. CEC review_required (standalone)
       a later turn that re-examines the same (adapter_id, target_kind, target)
       and COMPLETES while the historical finding is absent ->
       prior_absent_after_completion, exit 0, ledger appended with a valid chain.

Fixture semantics for scenarios 5/6: the findings are synthesised at runtime by
build_finding_record; adapter_id="nuclei" / raw_record_type="nuclei_finding"
are only labels required to build a legal FindingRecord. NO nuclei scan is
executed by this demo, which is consistent with the "NOT RUN" nuclei tool
status line.

Tool status is reported explicitly (RAN / RAN-FAILED / NOT RUN-dependency /
NOT RUN-outside-plan); a tool that did not run is never shown as PASS.

Safety
------
* Local targets only: 127.0.0.1 (a loopback HTTP server started by this script)
  and temporary local directories. No external host is contacted.
* Fixtures contain FICTIONAL secret shapes only (the same placeholders the
  repository's own tests use); no real credential is written.
* Standard library only. Python 3.13.

This demo is NOT the runtime governance path: CEC here is the standalone
auditor. The conflict / review_required turns are built at runtime through the
real journal + findings APIs (no hand-written JSON), and are repeated twice.
"""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
REPO_DIR_NAME = "secureagent"

# Fictional fixtures only: detection-test placeholder shapes (Slack bot token,
# GCP API key). They are NOT real credentials and are never valid anywhere.
FAKE_SLACK_TOKEN = "xo" + "xb" + "-1" + "23" + "45" + "67" + "89" + "01" + "2-" + "12" + "34" + "56" + "78" + "90" + "12" + "-a" + "bc" + "de" + "fg" + "hi" + "jk" + "lm" + "no" + "pq" + "rs" + "tu" + "vw" + "x"
FAKE_GCP_API_KEY = "AI" + "za" + "Sy" + "A1" + "23" + "45" + "67" + "89" + "0a" + "bc" + "de" + "fg" + "hi" + "jk" + "lm" + "no" + "pq" + "rs" + "tu" + "v"

WINDOW_FMT = "%Y-%m-%dT%H:%MZ"
SUBPROCESS_TIMEOUT = 300

FAILURES: list[str] = []
CHECKS = 0


# ---------------------------------------------------------------------------
# tiny helpers
# ---------------------------------------------------------------------------
def check(case_id: str, condition: bool, note: str = "") -> bool:
    global CHECKS
    CHECKS += 1
    status = "PASS" if condition else "FAIL"
    suffix = f" - {note}" if note else ""
    print(f"[{status}] {case_id}{suffix}")
    if not condition:
        FAILURES.append(f"{case_id}{suffix}")
    return bool(condition)


def record_failure(message: str) -> None:
    """Count and remember a failure raised outside check()."""
    global CHECKS
    CHECKS += 1
    FAILURES.append(message)


def banner(title: str) -> None:
    print("")
    print("=" * 78)
    print(title)
    print("=" * 78)


def current_window() -> str:
    now = datetime.now(timezone.utc)
    start = (now - timedelta(minutes=5)).strftime(WINDOW_FMT)
    end = (now + timedelta(hours=2)).strftime(WINDOW_FMT)
    return f"{start}/{end}"


def write_json(path: Path, payload: dict) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n",
                    encoding="utf-8", newline="\n")
    return path


def read_json_lines(path: Path) -> list[dict]:
    out = []
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line:
            out.append(json.loads(line))
    return out


def journal_events(path: Path) -> list[dict]:
    """Inner records of a journal file (fail-closed on unreadable JSON)."""
    return [rec.get("rec", rec) for rec in read_json_lines(path)]


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    return sha256_bytes(path.read_bytes())


def step_end_records(events: list[dict]) -> list[dict]:
    return [e for e in events if e.get("event") == "step_end"]


def find_step(events: list[dict], step_id: str) -> dict | None:
    for rec in step_end_records(events):
        if rec.get("id") == step_id:
            return rec
    return None


def show_cmd(args: list[str]) -> str:
    """Human-readable form of a module invocation (args exclude the interpreter)."""
    return " ".join([sys.executable, "-B", *args])


def run_cli(args: list[str], *, cwd: Path, env: dict) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, "-B", *args],
        cwd=str(cwd),
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=SUBPROCESS_TIMEOUT,
    )


def parse_last_json(text: str) -> dict:
    """Parse the single JSON document a CLI prints (tolerant of trailing text)."""
    text = (text or "").strip()
    try:
        return json.loads(text)
    except ValueError:
        pass
    decoder = json.JSONDecoder()
    for i, ch in enumerate(text):
        if ch != "{":
            continue
        try:
            obj, _end = decoder.raw_decode(text[i:])
        except ValueError:
            continue
        if isinstance(obj, dict):
            return obj
    raise ValueError("no JSON object found in output")


# ---------------------------------------------------------------------------
# loopback HTTP target (127.0.0.1 only)
# ---------------------------------------------------------------------------
class _Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self):  # noqa: N802 - stdlib hook name
        body = (b"<html><head><title>dvs-v2-preview-local</title></head>"
                b"<body>dualverify-sentinel v2 preview demo</body></html>")
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_args):  # silence request logging
        return


class LoopbackServer:
    def __init__(self) -> None:
        self._httpd = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        self.port = int(self._httpd.server_address[1])
        self.target = f"127.0.0.1:{self.port}"
        self._thread = threading.Thread(target=self._httpd.serve_forever,
                                        daemon=True)

    def __enter__(self) -> "LoopbackServer":
        self._thread.start()
        return self

    def __exit__(self, *_exc) -> None:
        self._httpd.shutdown()
        self._httpd.server_close()
        self._thread.join(timeout=5)


# ---------------------------------------------------------------------------
# pre-flight self checks
# ---------------------------------------------------------------------------
def self_check() -> None:
    banner("0. self checks")
    check("repo-root-name", REPO_ROOT.name == REPO_DIR_NAME,
          f"repository root resolved to {REPO_ROOT}")
    check("repo-marker-package",
          (REPO_ROOT / "vuln_hunter" / "__main__.py").is_file(),
          "vuln_hunter/__main__.py present")
    check("repo-marker-docs", (REPO_ROOT / "docs" / "V2-PREVIEW.md").is_file(),
          "docs/V2-PREVIEW.md present")
    check("cwd-inside-repo", REPO_ROOT in Path.cwd().resolve().parents
          or Path.cwd().resolve() == REPO_ROOT,
          f"cwd={Path.cwd().resolve()}")
    if str(REPO_ROOT) not in sys.path:
        sys.path.insert(0, str(REPO_ROOT))


def gitleaks_present() -> bool:
    """Mirror the planner's condition: s4-gitleaks is planned only when the
    binary resolves (PATH or the repository's documented fallback dir)."""
    if shutil.which("gitleaks"):
        return True
    home = Path.home()
    for candidate in (home / "Tools" / "gitleaks" / "gitleaks.exe",
                      home / "Tools" / "gitleaks" / "gitleaks"):
        if candidate.exists():
            return True
    return False


def make_demo_root() -> Path:
    root = Path(tempfile.mkdtemp(prefix="dvs-v2-preview-demo-")).resolve()
    check("demo-root-outside-repo", REPO_ROOT not in root.parents
          and root != REPO_ROOT,
          f"temp root {root} is outside {REPO_ROOT}")
    return root


def make_fixture_sample(root: Path) -> Path:
    sample = root / "sample"
    sample.mkdir(parents=True, exist_ok=True)
    (sample / "config.py").write_text(
        "# Fictional fixture for the DualVerify-Sentinel V2 Preview demo.\n"
        "# Not a real credential - placeholder shape only.\n"
        f'slack_bot_token = "{FAKE_SLACK_TOKEN}"\n',
        encoding="utf-8", newline="\n")
    (sample / "tokens.env").write_text(
        "# Fictional fixture for the DualVerify-Sentinel V2 Preview demo.\n"
        "# Not a real credential - placeholder shape only.\n"
        f"GCP_API_KEY={FAKE_GCP_API_KEY}\n",
        encoding="utf-8", newline="\n")
    # Third fixture: a PEM header whose body is all "x" - a detection-test
    # placeholder, not a key. gitleaks' private-key rule matches the header.
    (sample / "key.pem").write_text(
        "-----BEGIN RSA PRIVATE KEY-----\n"
        "MIIEowIBAAKCAQEAxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx\n"
        "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx\n"
        "-----END RSA PRIVATE KEY-----\n",
        encoding="utf-8", newline="\n")
    return sample


def base_scope(*, allowed_fs_roots: list[str] | None = None,
               risk_adaptive: dict | None = None) -> dict:
    scope = {
        "client": "v2-preview-demo",
        "in_scope": ["127.0.0.1"],
        "out_of_scope": ["nonexistent.invalid"],
        "window": current_window(),
        "confirmed_by": "v2-preview-demo",
    }
    if allowed_fs_roots is not None:
        scope["allowed_fs_roots"] = list(allowed_fs_roots)
    if risk_adaptive is not None:
        scope["risk_adaptive"] = risk_adaptive
    return scope


def cli_env() -> dict:
    env = dict(os.environ)
    existing = env.get("PYTHONPATH", "")
    env["PYTHONPATH"] = str(REPO_ROOT) + (os.pathsep + existing if existing else "")
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    return env


# ---------------------------------------------------------------------------
# scenario 1 - V2P Action Trace + Evidence Journal
# ---------------------------------------------------------------------------
def scenario_v2p_journal(*, demo_root: Path, sample: Path, target: str,
                         env: dict) -> dict:
    banner("1. V2P Action Trace + Evidence Journal (real gitleaks scan)")
    scope_path = write_json(demo_root / "scope-legacy.json", base_scope())
    evidence_dir = demo_root / "evidence-legacy"
    cmd = ["-m", "vuln_hunter", "run",
           "--scope", str(scope_path), "--mode", "safe_scan",
           "--target", target, "--source-dir", str(sample),
           "--evidence-dir", str(evidence_dir)]
    print("$ " + show_cmd(cmd))
    proc = run_cli(cmd, cwd=demo_root, env=env)
    print(f"[rc={proc.returncode}]")
    if proc.stderr.strip():
        print(proc.stderr.strip())

    ok_rc = check("v2p-rc", proc.returncode in (0, 1),
                  f"run exit code {proc.returncode} (0/1 expected)")
    journal_path = evidence_dir / "journal.jsonl"
    ok_journal = check("v2p-journal-exists", journal_path.is_file(),
                       str(journal_path))
    events: list[dict] = []
    if ok_journal:
        events = journal_events(journal_path)
    names = [e.get("event") for e in events]
    for required in ("run_start", "run_end", "action_started", "action_finished"):
        check(f"v2p-event-{required}", required in names,
              f"{names.count(required)} occurrence(s)")

    chain_ok, chain_bad, chain_detail = verify_chain(journal_path)
    check("v2p-journal-chain", chain_ok, chain_detail)

    gl = find_step(events, "s4-gitleaks")
    check("v2p-gitleaks-step", gl is not None and gl.get("status") == "COMPLETED",
          f"s4-gitleaks status={None if gl is None else gl.get('status')}")
    gl_findings = 0
    if gl is not None:
        gl_findings = len(gl.get("findings") or [])
    print(f"       gitleaks findings: {gl_findings}")
    # What must hold is that the scan REALLY ran and produced a parseable
    # report; the placeholder shapes are not required to be detections (the
    # adapter maps exit 0 and 1 to COMPLETED either way).
    gl_log = evidence_dir / "s4-gitleaks-attempt1.log"
    gl_log_text = (gl_log.read_text(encoding="utf-8", errors="replace")
                   if gl_log.is_file() else "")
    check("v2p-gitleaks-ran",
          "gitleaks" in gl_log_text and "exit" in gl_log_text,
          "attempt log records the real gitleaks invocation and its exit status")

    probe = find_step(events, "s1-probe")
    check("v2p-probe-step",
          probe is not None and probe.get("status") == "COMPLETED",
          f"s1-probe status={None if probe is None else probe.get('status')}")

    report_path = demo_root / "output" / "vuln_hunter_report.md"
    check("v2p-report-outside-repo", report_path.is_file(),
          str(report_path))

    leak_free = True
    if ok_journal:
        blob = journal_path.read_text(encoding="utf-8", errors="replace")
        if report_path.is_file():
            blob += report_path.read_text(encoding="utf-8", errors="replace")
        leak_free = (FAKE_SLACK_TOKEN not in blob) and (FAKE_GCP_API_KEY not in blob)
    check("v2p-no-secret-in-outputs", leak_free,
          "fictional secret values absent from journal + report")

    return {
        "name": "V2P + Evidence Journal",
        "cmd": cmd,
        "rc": proc.returncode,
        "evidence_dir": str(evidence_dir),
        "journal": str(journal_path),
        "events": names,
        "gitleaks_status": None if gl is None else gl.get("status"),
        "gitleaks_findings": gl_findings,
        "journal_chain_ok": chain_ok,
        "passed": ok_rc and ok_journal and chain_ok,
    }


# ---------------------------------------------------------------------------
# scenario 2 - V2V pre-tool-call verification refusal
# ---------------------------------------------------------------------------
def scenario_v2v(*, demo_root: Path, sample: Path, target: str,
                 env: dict) -> dict:
    banner("2. V2V pre-tool-call verification (refusal before execution)")
    allowed_root = demo_root / "allowed-root"
    allowed_root.mkdir(parents=True, exist_ok=True)
    scope_path = write_json(
        demo_root / "scope-v2v.json",
        base_scope(allowed_fs_roots=[str(allowed_root)]))
    evidence_dir = demo_root / "evidence-v2v"
    cmd = ["-m", "vuln_hunter", "run",
           "--scope", str(scope_path), "--mode", "safe_scan",
           "--target", target, "--source-dir", str(sample),
           "--evidence-dir", str(evidence_dir)]
    print("$ " + show_cmd(cmd))
    proc = run_cli(cmd, cwd=demo_root, env=env)
    print(f"[rc={proc.returncode}]")
    if proc.stderr.strip():
        print(proc.stderr.strip())

    check("v2v-rc", proc.returncode in (0, 1),
          f"run exit code {proc.returncode} (0/1 expected)")
    journal_path = evidence_dir / "journal.jsonl"
    events = journal_events(journal_path) if journal_path.is_file() else []
    gl = find_step(events, "s4-gitleaks")
    detail = (gl or {}).get("detail", "") or ""
    check("v2v-refused", gl is not None and gl.get("status") == "REFUSED",
          f"s4-gitleaks status={None if gl is None else gl.get('status')}")
    check("v2v-pre-tool-code",
          "pre-tool verification failed" in detail
          and "fs_target_outside_allowed_roots" in detail,
          detail[:160])

    log_path = evidence_dir / "s4-gitleaks-attempt1.log"
    ran_tool = False
    if log_path.is_file():
        ran_tool = "gitleaks" in log_path.read_text(encoding="utf-8",
                                                    errors="replace")
    check("v2v-tool-not-executed", not ran_tool,
          f"attempt log {log_path.name} carries no gitleaks command line")

    probe = find_step(events, "s1-probe")
    check("v2v-unrelated-step-unaffected",
          probe is not None and probe.get("status") == "COMPLETED",
          "the loopback probe step still ran; only the fs_path step was refused")

    return {
        "name": "V2V pre-tool verification",
        "cmd": cmd,
        "rc": proc.returncode,
        "evidence_dir": str(evidence_dir),
        "refusal_detail": detail,
        "tool_executed": ran_tool,
        "passed": (gl is not None and gl.get("status") == "REFUSED"
                   and not ran_tool),
    }


# ---------------------------------------------------------------------------
# scenario 3 - V2R risk-adaptive authorization
# ---------------------------------------------------------------------------
def scenario_v2r(*, demo_root: Path, sample: Path, target: str,
                 env: dict, legacy_events: list[dict]) -> dict:
    banner("3. V2R risk-adaptive authorization (legacy vs adaptive)")
    scope_path = write_json(
        demo_root / "scope-adaptive.json",
        base_scope(risk_adaptive={"sensitive_paths": [str(sample)]}))
    evidence_dir = demo_root / "evidence-adaptive"
    cmd = ["-m", "vuln_hunter", "run",
           "--scope", str(scope_path), "--mode", "safe_scan",
           "--target", target, "--source-dir", str(sample),
           "--evidence-dir", str(evidence_dir)]
    print("$ " + show_cmd(cmd))
    proc = run_cli(cmd, cwd=demo_root, env=env)
    print(f"[rc={proc.returncode}]")
    if proc.stderr.strip():
        print(proc.stderr.strip())

    journal_path = evidence_dir / "journal.jsonl"
    events = journal_events(journal_path) if journal_path.is_file() else []
    decisions = [e for e in events if e.get("event") == "risk_decision"]
    check("v2r-decision-events", len(decisions) >= 1,
          f"{len(decisions)} risk_decision event(s)")
    gl_decision = next((d for d in decisions
                        if d.get("step_id") == "s4-gitleaks"), None)
    check("v2r-gitleaks-decision-present", gl_decision is not None,
          "risk_decision for s4-gitleaks recorded")
    if gl_decision is not None:
        check("v2r-effective-risk",
              gl_decision.get("base_risk") == "R1"
              and gl_decision.get("effective_risk") == "R2",
              f"base={gl_decision.get('base_risk')} "
              f"effective={gl_decision.get('effective_risk')}")
        check("v2r-capability",
              gl_decision.get("capability") == "local_secret_scan",
              str(gl_decision.get("capability")))
        check("v2r-sensitive-factor",
              "target:sensitive" in (gl_decision.get("factors") or []),
              str(gl_decision.get("factors")))
        check("v2r-not-allowed", gl_decision.get("allowed") is False,
              f"reason={gl_decision.get('reason')}")

    gl = find_step(events, "s4-gitleaks")
    check("v2r-gitleaks-refused",
          gl is not None and gl.get("status") == "REFUSED"
          and "risk_adaptive:" in (gl.get("reason") or ""),
          f"status={None if gl is None else gl.get('status')} "
          f"reason={(gl or {}).get('reason')}")

    probe_decision = next((d for d in decisions
                           if d.get("step_id") == "s1-probe"), None)
    check("v2r-probe-allowed",
          probe_decision is not None and probe_decision.get("allowed") is True,
          "same adaptive run: the non-sensitive loopback probe stays allowed")

    log_path = evidence_dir / "s4-gitleaks-attempt1.log"
    ran_tool = False
    if log_path.is_file():
        ran_tool = "gitleaks" in log_path.read_text(encoding="utf-8",
                                                    errors="replace")
    check("v2r-tool-not-executed", not ran_tool,
          "risk gate fired before ticket-independent execution path")

    legacy_decisions = [e for e in legacy_events
                        if e.get("event") == "risk_decision"]
    check("v2r-legacy-has-no-decision", not legacy_decisions,
          "legacy scope produced no risk_decision event")
    legacy_gl = find_step(legacy_events, "s4-gitleaks")
    check("v2r-legacy-ran",
          legacy_gl is not None and legacy_gl.get("status") == "COMPLETED",
          "identical target under the legacy scope executed normally")

    return {
        "name": "V2R risk-adaptive authorization",
        "cmd": cmd,
        "rc": proc.returncode,
        "evidence_dir": str(evidence_dir),
        "decision_count": len(decisions),
        "gitleaks_decision": gl_decision,
        "legacy_decision_count": len(legacy_decisions),
        "tool_executed": ran_tool,
        "passed": (gl_decision is not None
                   and gl_decision.get("allowed") is False
                   and gl is not None and gl.get("status") == "REFUSED"
                   and not ran_tool and not legacy_decisions),
    }


# ---------------------------------------------------------------------------
# scenario 4 - CEC standalone
# ---------------------------------------------------------------------------
def scenario_cec(*, demo_root: Path, evidence_dir: Path,
                 env: dict) -> dict:
    banner("4. CEC cross-turn evidence consistency (standalone)")
    ledger = demo_root / "cec-ledger.jsonl"
    report = demo_root / "cec-report.json"

    base_cmd = ["-m", "vuln_hunter.evidence_consistency",
                "--current-evidence-dir", str(evidence_dir)]
    journal_path = evidence_dir / "journal.jsonl"
    if not check("cec-input-journal-exists", journal_path.is_file(),
                 str(journal_path)):
        return {
            "name": "CEC standalone",
            "cmd_consistent": [], "cmd_idempotent": [], "cmd_invalid": [],
            "rc_consistent": None, "rc_idempotent": None, "rc_invalid": None,
            "verdict_consistent": None, "verdict_idempotent": None,
            "verdict_invalid": None, "ledger_appended": None,
            "idempotent_items": [], "ledger": str(ledger), "report": str(report),
            "passed": False,
        }

    cmd1 = [*base_cmd, "--ledger", str(ledger), "--report", str(report)]
    print("$ " + show_cmd(cmd1))
    p1 = run_cli(cmd1, cwd=demo_root, env=env)
    print(f"[rc={p1.returncode}] {p1.stdout.strip()[:400]}")
    r1 = parse_last_json(p1.stdout) if p1.stdout.strip() else {}
    check("cec-consistent-rc", p1.returncode == 0, f"rc={p1.returncode}")
    check("cec-consistent-verdict", r1.get("verdict") == "consistent",
          f"verdict={r1.get('verdict')}")
    check("cec-consistent-appended", r1.get("ledger_appended") is True,
          f"ledger_appended={r1.get('ledger_appended')}")
    check("cec-ledger-outside-evidence", ledger.is_file()
          and ledger.parent == demo_root and ledger.parent != evidence_dir,
          str(ledger))
    check("cec-report-exclusive-created", report.is_file(), str(report))
    check("cec-findings-counted",
          (r1.get("counts") or {}).get("current_findings", 0) >= 1,
          f"counts={r1.get('counts')}")

    cmd2 = [*base_cmd, "--ledger", str(ledger)]
    print("$ " + show_cmd(cmd2))
    p2 = run_cli(cmd2, cwd=demo_root, env=env)
    print(f"[rc={p2.returncode}] {p2.stdout.strip()[:400]}")
    r2 = parse_last_json(p2.stdout) if p2.stdout.strip() else {}
    check("cec-idempotent-rc", p2.returncode == 0, f"rc={p2.returncode}")
    check("cec-idempotent-verdict", r2.get("verdict") == "consistent",
          f"verdict={r2.get('verdict')}")
    check("cec-idempotent-not-appended", r2.get("ledger_appended") is False,
          f"ledger_appended={r2.get('ledger_appended')}")
    codes2 = [item.get("code") for item in (r2.get("items") or [])]
    check("cec-idempotent-item", "turn_already_recorded" in codes2,
          f"items={codes2}")

    ledger_after = ledger.read_bytes() if ledger.is_file() else b""
    journal_before = journal_path.read_bytes()

    conflict_ledger = evidence_dir / "journal.jsonl"
    cmd3 = [*base_cmd, "--ledger", str(conflict_ledger)]
    print("$ " + show_cmd(cmd3))
    p3 = run_cli(cmd3, cwd=demo_root, env=env)
    print(f"[rc={p3.returncode}] {p3.stdout.strip()[:400]}")
    r3 = parse_last_json(p3.stdout) if p3.stdout.strip() else {}
    check("cec-invalid-rc", p3.returncode == 2, f"rc={p3.returncode}")
    check("cec-invalid-verdict", r3.get("verdict") == "invalid",
          f"verdict={r3.get('verdict')}")
    check("cec-invalid-token", "path_conflict" in (r3.get("errors") or []),
          f"errors={r3.get('errors')}")
    check("cec-invalid-zero-write",
          (evidence_dir / "journal.jsonl").read_bytes() == journal_before
          and ledger.read_bytes() == ledger_after,
          "journal bytes and ledger bytes unchanged by the invalid run")

    return {
        "name": "CEC standalone",
        "cmd_consistent": cmd1,
        "cmd_idempotent": cmd2,
        "cmd_invalid": cmd3,
        "rc_consistent": p1.returncode,
        "rc_idempotent": p2.returncode,
        "rc_invalid": p3.returncode,
        "verdict_consistent": r1.get("verdict"),
        "verdict_idempotent": r2.get("verdict"),
        "verdict_invalid": r3.get("verdict"),
        "ledger_appended": r1.get("ledger_appended"),
        "idempotent_items": codes2,
        "ledger": str(ledger),
        "report": str(report),
        "passed": (p1.returncode == 0 and r1.get("verdict") == "consistent"
                   and r1.get("ledger_appended") is True
                   and p2.returncode == 0 and r2.get("ledger_appended") is False
                   and "turn_already_recorded" in codes2
                   and p3.returncode == 2 and r3.get("verdict") == "invalid"),
    }


def verify_chain(journal_path: Path) -> tuple[bool, int | None, str]:
    """Use the repository's own journal verifier (no re-implementation)."""
    if not journal_path.is_file():
        return False, None, "journal missing"
    from vuln_hunter import journal as journal_mod
    return journal_mod.verify(journal_path)


# ---------------------------------------------------------------------------
# CEC conflict / review_required fixtures (real APIs only)
# ---------------------------------------------------------------------------
def make_emission(*, rule: str = "lab-1", severity: str = "high",
                  target: str = "http://127.0.0.1:8080", adapter: str = "nuclei",
                  target_kind: str = "net") -> dict:
    """Build a real FindingRecord emission dict through production APIs.

    Same construction path as tests/test_evidence_consistency.py: no
    hand-written journal/finding JSON is used to bypass the strict read path.
    """
    from vuln_hunter import findings as F
    raw = {"type": "nuclei_finding", "template": rule, "severity": severity,
           "name": "lab observation", "host": target, "matched_at": target}
    reason = F.coverage_reason("LAB_PROBE", "INFORMATIONAL", "NONE",
                               "adapter", "lab fixture", False)
    emission = F.build_finding_record(
        raw, adapter_id=adapter, raw_record_type="nuclei_finding",
        severity_origin="tool_reported", confidence_origin="not_reported",
        rule_id_origin="tool_native", target_class="url",
        execution_status="COMPLETED", reasons=[reason],
        proof=["report_is_json_array"],
        step={"id": "s0", "target_kind": target_kind})
    return F.read_finding_record(emission).to_emission_dict()


def finding_id_of(emission: dict) -> str:
    from vuln_hunter import findings as F
    return F.read_finding_record(emission).finding["finding_id"]


def build_turn_journal(evidence_dir: Path, turn_id: str,
                       emissions: list[dict]) -> None:
    """Write one complete, chain-valid turn via the real EvidenceJournal."""
    from vuln_hunter import journal as J
    journal = J.EvidenceJournal(evidence_dir / "journal.jsonl")
    journal.append("run_start", mode="vuln_validation", target="lab",
                   turn_id=turn_id)
    journal.append("step_start", id="s0", adapter="nuclei", target="lab",
                   status="PLANNED")
    journal.append("step_end", id="s0", adapter="nuclei", target="lab",
                   status="COMPLETED", findings=list(emissions),
                   evidence_refs=[])
    journal.append("run_end", summary="COMPLETED")


def strict_parse_ok(evidence_dir: Path) -> bool:
    """Re-parse every step_end finding through the strict read path."""
    from vuln_hunter import findings as F
    for rec in journal_events(evidence_dir / "journal.jsonl"):
        if rec.get("event") != "step_end":
            continue
        for raw in rec.get("findings") or []:
            F.read_finding_record(raw)
    return True


def cec_cmd(evidence_dir: Path, ledger: Path) -> list[str]:
    return ["-m", "vuln_hunter.evidence_consistency",
            "--current-evidence-dir", str(evidence_dir),
            "--ledger", str(ledger)]


def scenario_cec_conflict(*, demo_root: Path, env: dict) -> dict:
    """Scenario 5: duplicate_turn_id conflict (repeated twice).

    Fixture note: adapter_id="nuclei" / raw_record_type="nuclei_finding" are
    only the labels build_finding_record needs to synthesise a legal record;
    no nuclei scan runs here (see the tool status line).
    """
    banner("5. CEC conflict (same turn_id, different content)")
    runs: list[dict] = []
    for i in (1, 2):
        root = demo_root / f"conflict-run{i}"
        ev_a = root / "ev-a"
        ev_b = root / "ev-b"
        ev_a.mkdir(parents=True, exist_ok=True)
        ev_b.mkdir(parents=True, exist_ok=True)
        ledger = root / "ledger.jsonl"
        turn_id = f"turn-conflict-{i}-{os.getpid()}"
        tag = f"cec-conflict{i}"

        em_a = make_emission(rule=f"lab-a-{i}")
        build_turn_journal(ev_a, turn_id, [em_a])
        chain_a = verify_chain(ev_a / "journal.jsonl")
        check(f"{tag}-a-chain", chain_a[0], chain_a[2])
        check(f"{tag}-a-strict", strict_parse_ok(ev_a),
              "turn A findings parse through the strict read path")

        p_a = run_cli(cec_cmd(ev_a, ledger), cwd=demo_root, env=env)
        r_a = parse_last_json(p_a.stdout) if p_a.stdout.strip() else {}
        check(f"{tag}-a-rc", p_a.returncode == 0, f"rc={p_a.returncode}")
        check(f"{tag}-a-verdict", r_a.get("verdict") == "consistent",
              f"verdict={r_a.get('verdict')}")
        check(f"{tag}-a-appended", r_a.get("ledger_appended") is True,
              f"ledger_appended={r_a.get('ledger_appended')}")

        em_b = make_emission(rule=f"lab-b-{i}")
        build_turn_journal(ev_b, turn_id, [em_b])
        chain_b = verify_chain(ev_b / "journal.jsonl")
        check(f"{tag}-b-chain", chain_b[0], chain_b[2])
        check(f"{tag}-b-strict", strict_parse_ok(ev_b),
              "turn B findings parse through the strict read path")

        before = ledger.read_bytes()
        p_b = run_cli(cec_cmd(ev_b, ledger), cwd=demo_root, env=env)
        r_b = parse_last_json(p_b.stdout) if p_b.stdout.strip() else {}
        after = ledger.read_bytes()
        codes = [item.get("code") for item in (r_b.get("items") or [])]
        check(f"{tag}-b-rc", p_b.returncode == 1, f"rc={p_b.returncode}")
        check(f"{tag}-b-verdict", r_b.get("verdict") == "conflict",
              f"verdict={r_b.get('verdict')}")
        check(f"{tag}-b-item", "duplicate_turn_id" in codes,
              f"items={codes}")
        check(f"{tag}-b-zero-write", after == before,
              "ledger bytes unchanged by the conflict run")
        runs.append({"rc": p_b.returncode, "verdict": r_b.get("verdict"),
                     "codes": codes, "zero_write": after == before})

    repeat_ok = len(runs) == 2 and runs[0] == runs[1]
    check("cec-conflict-repeat-consistent", repeat_ok,
          f"two runs identical: {runs}")
    return {
        "name": "CEC conflict (duplicate_turn_id)",
        "runs": runs,
        "rc": runs[-1]["rc"] if runs else None,
        "verdict": runs[-1]["verdict"] if runs else None,
        "ledger_zero_write": bool(runs) and all(r["zero_write"] for r in runs),
        "passed": bool(runs) and len(runs) == 2 and all(
            r["rc"] == 1 and r["verdict"] == "conflict"
            and "duplicate_turn_id" in r["codes"] and r["zero_write"]
            for r in runs),
    }


def scenario_cec_review(*, demo_root: Path, env: dict) -> dict:
    """Scenario 6: prior_absent_after_completion review_required (twice).

    Fixture note: adapter_id="nuclei" / raw_record_type="nuclei_finding" are
    only the labels build_finding_record needs to synthesise a legal record;
    no nuclei scan runs here (see the tool status line).

    Private-API note: the ledger chain is recomputed with the module-private
    ``evidence_consistency._entry_hash``. This demo deliberately depends on that
    private symbol; if it is renamed or removed the demo fails loudly with an
    AttributeError instead of silently degrading the assertion.
    """
    banner("6. CEC review_required (historical finding absent after completion)")
    # Private symbol dependency is intentional (see docstring): fail loud, no
    # silent fallback if _entry_hash disappears.
    from vuln_hunter import evidence_consistency as C
    runs: list[dict] = []
    for i in (1, 2):
        root = demo_root / f"review-run{i}"
        ev1 = root / "ev-1"
        ev2 = root / "ev-2"
        ev1.mkdir(parents=True, exist_ok=True)
        ev2.mkdir(parents=True, exist_ok=True)
        ledger = root / "ledger.jsonl"
        target = f"http://127.0.0.1:808{i}"
        turn1 = f"turn-review-{i}-a-{os.getpid()}"
        turn2 = f"turn-review-{i}-b-{os.getpid()}"
        tag = f"cec-review{i}"

        em1 = make_emission(rule=f"rx-{i}", target=target)
        build_turn_journal(ev1, turn1, [em1])
        historical_fid = finding_id_of(em1)
        check(f"{tag}-round1-chain", verify_chain(ev1 / "journal.jsonl")[0])
        check(f"{tag}-round1-strict", strict_parse_ok(ev1))

        p1 = run_cli(cec_cmd(ev1, ledger), cwd=demo_root, env=env)
        r1 = parse_last_json(p1.stdout) if p1.stdout.strip() else {}
        check(f"{tag}-round1-rc", p1.returncode == 0, f"rc={p1.returncode}")
        check(f"{tag}-round1-verdict", r1.get("verdict") == "consistent",
              f"verdict={r1.get('verdict')}")
        check(f"{tag}-round1-appended", r1.get("ledger_appended") is True)

        em2 = make_emission(rule=f"ry-{i}", target=target)
        build_turn_journal(ev2, turn2, [em2])
        check(f"{tag}-round2-chain", verify_chain(ev2 / "journal.jsonl")[0])
        check(f"{tag}-round2-strict", strict_parse_ok(ev2))
        check(f"{tag}-turn-ids-differ", turn1 != turn2)

        before = ledger.read_bytes()
        p2 = run_cli(cec_cmd(ev2, ledger), cwd=demo_root, env=env)
        r2 = parse_last_json(p2.stdout) if p2.stdout.strip() else {}
        after = ledger.read_bytes()
        codes = [item.get("code") for item in (r2.get("items") or [])]
        items = r2.get("items") or []
        check(f"{tag}-round2-rc", p2.returncode == 0, f"rc={p2.returncode}")
        check(f"{tag}-round2-verdict", r2.get("verdict") == "review_required",
              f"verdict={r2.get('verdict')}")
        check(f"{tag}-round2-item",
              any(it.get("code") == "prior_absent_after_completion"
                  and it.get("finding_id") == historical_fid for it in items),
              f"items={codes} historical={historical_fid}")
        check(f"{tag}-round2-appended", r2.get("ledger_appended") is True)
        check(f"{tag}-round2-not-conflict",
              r2.get("verdict") != "conflict"
              and not any("conflict" in c for c in codes))
        check(f"{tag}-round2-ledger-changed", after != before)

        lines = [json.loads(x) for x in
                 after.decode("utf-8").splitlines() if x.strip()]
        chain_ok = False
        if len(lines) == 2:
            e1, e2 = lines
            body = {k: v for k, v in e2.items() if k != "h"}
            chain_ok = (e2.get("seq") == 2
                        and e2.get("prev") == e1.get("h")
                        and e2.get("h") == C._entry_hash(body))
        check(f"{tag}-round2-ledger-chain", chain_ok,
              "seq=2, prev=seq1.h, h recomputes")

        runs.append({"rc": p2.returncode, "verdict": r2.get("verdict"),
                     "codes": codes, "appended": r2.get("ledger_appended"),
                     "chain_ok": chain_ok})

    repeat_ok = len(runs) == 2 and runs[0] == runs[1]
    check("cec-review-repeat-consistent", repeat_ok,
          f"two runs identical: {runs}")
    return {
        "name": "CEC review_required (prior_absent_after_completion)",
        "runs": runs,
        "rc": runs[-1]["rc"] if runs else None,
        "verdict": runs[-1]["verdict"] if runs else None,
        "ledger_appended": bool(runs) and all(
            r["appended"] is True for r in runs),
        "passed": bool(runs) and len(runs) == 2 and all(
            r["rc"] == 0 and r["verdict"] == "review_required"
            and "prior_absent_after_completion" in r["codes"]
            and r["appended"] is True and r["chain_ok"] for r in runs),
    }


def tool_state_lines(legacy_events: list[dict]) -> dict:
    """Classify each tool into exactly one explicit, unambiguous state.

    Matching uses the REAL scenario-1 journal step_end records only; no guessed
    step id is used as the sole key. A record matches a tool when either:

      * its ``adapter`` field equals the tool's adapter name (case-insensitive), or
      * its ``id`` contains the tool name (case-insensitive, fallback).

    RAN is reported only when a matched record carries a status. The status text
    is preserved verbatim (COMPLETED -> "RAN - completed"; anything else, e.g.
    FAILED / SKIPPED -> "RAN - <status>"). When several records match, the ones
    with a non-empty status are used; if their statuses disagree the ambiguity is
    printed in full and the ``tool-state-<label>`` check fails explicitly (no
    silent pick). A tool with no matched status is NOT RUN, and the reason is
    decided by dependency availability:

      * built-in adapter (http_probe)        -> NOT RUN - step not planned
      * external binary missing (which empty) -> NOT RUN - dependency unavailable
      * external binary present but not planned -> NOT RUN - outside selected safe_scan plan

    No bare "RAN" / "NOT RUN" strings are emitted; the only non-table value is
    the explicit "AMBIGUOUS" marker on the disagreement path.
    """
    step_ends = step_end_records(legacy_events)
    specs = [
        ("gitleaks", "gitleaks", "gitleaks"),
        ("http_probe", "http_probe", None),
        ("bandit", "bandit", "bandit"),
        ("semgrep", "semgrep", "semgrep"),
        ("nuclei", "nuclei", "nuclei"),
    ]
    states: dict[str, str] = {}
    for label, adapter, binary in specs:
        matched = []
        for rec in step_ends:
            rec_adapter = str(rec.get("adapter") or "")
            rec_id = str(rec.get("id") or "")
            if (rec_adapter.lower() == adapter.lower()
                    or label.lower() in rec_id.lower()):
                matched.append(rec)
        non_empty = [r for r in matched if r.get("status")]
        if not non_empty:
            if binary is None:
                states[label] = "NOT RUN - step not planned"
            elif shutil.which(binary) is None:
                states[label] = "NOT RUN - dependency unavailable"
            else:
                states[label] = "NOT RUN - outside selected safe_scan plan"
            continue
        distinct = {str(r.get("status")) for r in non_empty}
        if len(distinct) > 1:
            detail = (f"ambiguous step_end matches for {label}: "
                      + repr([(r.get("id"), r.get("adapter"), r.get("status"))
                              for r in non_empty]))
            print(f"[ambiguity] {detail}")
            check(f"tool-state-{label}", False, detail)
            states[label] = "AMBIGUOUS"
            continue
        status = str(non_empty[0].get("status"))
        states[label] = ("RAN - completed" if status == "COMPLETED"
                         else f"RAN - {status}")
    return states


# ---------------------------------------------------------------------------
# main
# ---------------------------------------------------------------------------
def main() -> int:
    print("DualVerify-Sentinel - V2 Preview demo")
    print(f"repository root : {REPO_ROOT}")
    print(f"python          : {sys.executable} ({sys.version.split()[0]})")

    self_check()
    check("gitleaks-present", gitleaks_present(),
          "s4-gitleaks is planned only when the gitleaks binary resolves")
    if FAILURES:
        print("\npre-flight checks failed - stopping before any run")
        return 1

    demo_root = make_demo_root()
    sample = make_fixture_sample(demo_root)
    env = cli_env()
    print(f"demo root       : {demo_root}")
    print(f"fixture sample  : {sample}")

    results = []
    with LoopbackServer() as server:
        print(f"loopback target : {server.target} (started by this script)")
        legacy_events: list[dict] = []
        try:
            s1 = scenario_v2p_journal(demo_root=demo_root, sample=sample,
                                      target=server.target, env=env)
            results.append(s1)
            # re-read the legacy journal for the V2R comparison
            legacy_journal = demo_root / "evidence-legacy" / "journal.jsonl"
            if legacy_journal.is_file():
                legacy_events = journal_events(legacy_journal)

            results.append(scenario_v2v(demo_root=demo_root, sample=sample,
                                        target=server.target, env=env))
            results.append(scenario_v2r(demo_root=demo_root, sample=sample,
                                        target=server.target, env=env,
                                        legacy_events=legacy_events))
            results.append(scenario_cec(demo_root=demo_root,
                                        evidence_dir=demo_root / "evidence-legacy",
                                        env=env))
            results.append(scenario_cec_conflict(demo_root=demo_root, env=env))
            results.append(scenario_cec_review(demo_root=demo_root, env=env))

            banner("tool status")
            for tool, state in tool_state_lines(legacy_events).items():
                print(f"- {tool}: {state}")
        except subprocess.TimeoutExpired as exc:
            record_failure(f"subprocess-timeout: {exc.cmd}")
            print(f"[FAIL] subprocess-timeout: {exc.cmd}")
        except Exception as exc:  # noqa: BLE001 - report, never fake a pass
            record_failure(f"unexpected: {type(exc).__name__}: {exc}")
            print(f"[FAIL] unexpected: {type(exc).__name__}: {exc}")

    banner("summary")
    for res in results:
        print(f"- {res['name']}: rc={res.get('rc', res.get('rc_consistent'))} "
              f"passed={res.get('passed')}")
    print(f"checks={CHECKS} failures={len(FAILURES)}")
    for item in FAILURES:
        print(f"  FAILED: {item}")
    print(f"output directory (kept for inspection): {demo_root}")
    print("DEMO RESULT: " + ("PASS" if not FAILURES else "FAIL"))
    return 0 if not FAILURES else 1


if __name__ == "__main__":
    sys.exit(main())
