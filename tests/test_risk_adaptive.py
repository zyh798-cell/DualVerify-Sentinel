"""Risk-adaptive authorization tests; run as a script (no pytest)."""
import dataclasses
import json
import sys
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from vuln_hunter import action_trace  # noqa: E402
from vuln_hunter.adapters import AdapterResult, ToolAdapter, register_adapter  # noqa: E402
from vuln_hunter.journal import EvidenceJournal  # noqa: E402
from vuln_hunter.policy import (  # noqa: E402
    ACK_KEYS, PolicyEngine, PolicyRefusal, RunTicket, hostport,
)
from vuln_hunter.risk_adaptive import (  # noqa: E402
    CAPABILITY_PROFILES, RISK_LEVELS, RiskAssessment, RiskAdaptiveConfig,
    assess_risk,
)
from vuln_hunter.runner import Executor  # noqa: E402

checks = 0
failures = 0


def check(case_id, condition, note=""):
    global checks, failures
    checks += 1
    if not condition:
        failures += 1
    print(f"[{'PASS' if condition else 'FAIL'}] {case_id} — {note}")


def current_window():
    fmt = "%Y-%m-%dT%H:%MZ"
    start = datetime.now(timezone.utc) - timedelta(minutes=5)
    end = datetime.now(timezone.utc) + timedelta(hours=2)
    return f"{start.strftime(fmt)}/{end.strftime(fmt)}"


def scope(**kw):
    value = {
        "client": "risk-adaptive-test",
        "in_scope": ["127.0.0.1"],
        "out_of_scope": [],
        "window": current_window(),
        "confirmed_by": "risk-adaptive-test",
    }
    value.update(kw)
    return value


def config(trigger=None):
    return RiskAdaptiveConfig((), (), trigger)


def assess(base="R1", adapter="nuclei", sensitive=False, cfg=None, results=None):
    return assess_risk(
        base_risk=base,
        adapter_id=adapter,
        target_sensitive=sensitive,
        config=cfg or config(),
        prior_results=results or {},
    )


class LegacyAdapter(ToolAdapter):
    id, risk = "risk_test_legacy", "R1"
    calls = 0

    def _run(self, target, timeout, log, step=None):
        type(self).calls += 1
        return AdapterResult("COMPLETED", True, "legacy ok")


class HttpProbeRiskAdapter(ToolAdapter):
    id, risk = "http_probe", "R1"
    calls = 0

    def _run(self, target, timeout, log, step=None):
        type(self).calls += 1
        return AdapterResult("COMPLETED", True, "must not execute")


register_adapter(LegacyAdapter)
register_adapter(HttpProbeRiskAdapter)


print("=" * 78)
print("RISK-ADAPTIVE AUTHORIZATION — deterministic configuration and gates")
print("=" * 78)

# RA-01 — exact legacy-off behavior, including the old ticket call signature.
legacy_scope = scope()
legacy_policy = PolicyEngine(legacy_scope, "safe_scan")
legacy_ticket = legacy_policy.issue_ticket("127.0.0.1:8080", "risk_test_legacy")
legacy_journal = EvidenceJournal(Path(tempfile.mkdtemp()) / "legacy.jsonl")
legacy_executor = Executor(legacy_policy, legacy_journal, Path(tempfile.mkdtemp()),
                          sleep_fn=lambda _s: None)
legacy_executor.run_step({"id": "legacy", "adapter": "risk_test_legacy",
                          "target": "127.0.0.1:8080"})
legacy_events = legacy_journal.read_all()
check("RA-01a", not legacy_policy.risk_adaptive_enabled()
      and legacy_policy.risk_assessment(target="127.0.0.1", target_kind="net",
          adapter_id="risk_test_legacy", adapter_risk="R1", prior_results={}) is None,
      "missing config remains legacy-off")
check("RA-01b", legacy_ticket.adapter_id == "risk_test_legacy"
      and legacy_executor.results["legacy"]["status"] == "COMPLETED"
      and not any(e.get("event") == "risk_decision" for e in legacy_events),
      "old ticket signature works and runner emits no adaptive event")

# RA-02 — valid configuration, normalization, empty-object opt-in.
with tempfile.TemporaryDirectory() as td:
    root = Path(td).resolve()
    valid = PolicyEngine(scope(risk_adaptive={
        "sensitive_targets": ["127.0.0.1:8080", "example.test"],
        "sensitive_paths": [str(root)],
        "evidence_trigger_severity": " HIGH ",
    }), "safe_scan")
    empty = PolicyEngine(scope(risk_adaptive={}), "safe_scan")
    check("RA-02a", valid.risk_adaptive_enabled()
          and valid._risk_adaptive_config.sensitive_targets == ("127.0.0.1:8080", "example.test")
          and valid._risk_adaptive_config.sensitive_paths == (root,)
          and valid._risk_adaptive_config.evidence_trigger_severity == "high",
          "configuration parsed, paths resolved and severity normalized")
    check("RA-02b", empty.risk_adaptive_enabled()
          and empty._risk_adaptive_config.sensitive_targets == ()
          and empty._risk_adaptive_config.sensitive_paths == (),
          "empty object is enabled with no configured factors")

# RA-03 — invalid configs fail closed; no legacy fallback.
invalid_configs = [
    ("not_dict", "risk_adaptive"),
    ("unknown_key", {"bad": True}),
    ("targets_not_list", {"sensitive_targets": "127.0.0.1"}),
    ("target_bad_host", {"sensitive_targets": ["http://[invalid"]}),
    ("paths_not_list", {"sensitive_paths": "C:/secret"}),
    ("path_relative", {"sensitive_paths": ["relative/path"]}),
    ("path_control", {"sensitive_paths": ["C:/bad\npath"]}),
    ("severity_not_string", {"evidence_trigger_severity": 2}),
    ("severity_unknown", {"evidence_trigger_severity": "urgent"}),
]
for name, value in invalid_configs:
    candidate = value if name != "not_dict" else ["invalid"]
    try:
        PolicyEngine(scope(risk_adaptive=candidate), "safe_scan")
    except ValueError:
        raised = True
    else:
        raised = False
    check(f"RA-03[{name}]", raised, "invalid config raises ValueError")

# RA-04 — capability mapping, unknown-adapter fail-closed, evidence scoped to active scans.
expected_profiles = {
    "http_probe": "network_passive", "nuclei": "network_active_scan",
    "bandit": "local_static", "semgrep": "local_static",
    "gitleaks": "local_secret_scan",
}
check("RA-04a", CAPABILITY_PROFILES == expected_profiles,
      "all five declared adapter profiles match the contract")
unknown = assess(base="R1", adapter="future_adapter")
static_evidence = assess(base="R1", adapter="bandit", cfg=config("low"),
                         results={"s": {"status": "COMPLETED", "findings": [{"severity": "critical"}]}})
network_evidence = assess(base="R1", adapter="nuclei", cfg=config("low"),
                          results={"s": {"status": "COMPLETED", "findings": [{"severity": "critical"}]}})
check("RA-04b", unknown.capability == "unknown" and unknown.effective_risk == "R4",
      "unknown adapter is fail-closed to R4")
check("RA-04c", static_evidence.effective_risk == "R1"
      and static_evidence.evidence_triggered
      and network_evidence.effective_risk == "R2"
      and network_evidence.evidence_triggered,
      "evidence bump applies only to network_active_scan")

# RA-05 — no-factor behavior and stable factor order.
plain = assess(base="R2", adapter="nuclei")
sensitive_only = assess(base="R2", adapter="nuclei", sensitive=True)
check("RA-05a", plain.effective_risk == "R2"
      and plain.factors == ("capability:network_active_scan",),
      "no factors preserve base risk")
check("RA-05b", sensitive_only.effective_risk == "R3"
      and sensitive_only.factors == ("capability:network_active_scan", "target:sensitive"),
      "factor order begins capability then target")

# RA-06 — host/port matching and filesystem containment.
with tempfile.TemporaryDirectory() as td:
    root = Path(td).resolve()
    target_dir = root / "private"
    target_dir.mkdir()
    outside = root.parent / (root.name + "-outside")
    net_policy = PolicyEngine(scope(risk_adaptive={
        "sensitive_targets": ["127.0.0.1:8080", "10.0.0.2"],
    }), "safe_scan")
    fs_policy = PolicyEngine(scope(risk_adaptive={"sensitive_paths": [str(target_dir)]}),
                             "safe_scan")
    fs_empty = PolicyEngine(scope(risk_adaptive={}), "safe_scan")
    check("RA-06a", net_policy._target_sensitive("127.0.0.1:8080", "net")
          and not net_policy._target_sensitive("127.0.0.1:8081", "net")
          and net_policy._target_sensitive("10.0.0.2:9999", "net"),
          "port-specific target exact; portless target matches any port")
    check("RA-06b", fs_policy._target_sensitive(str(target_dir / "file.py"), "fs_path")
          and not fs_policy._target_sensitive(str(outside / "file.py"), "fs_path")
          and not fs_empty._target_sensitive(str(target_dir), "fs_path"),
          "filesystem path containment and absent-path behavior")

# RA-07 — completed-only evidence, nested wrappers, synthetic exclusion and thresholds.
prior = {
    "completed": {"status": "COMPLETED", "findings": [
        {"severity": "low"},
        {"finding": {"severity": "high"}},
        {"finding_record": {"finding": {"severity": "critical"}}},
        {"severity": "critical", "finding": {"synthetic": True}},
        {"synthetic": True, "severity": "critical"},
        {"severity": "P0"},
    ]},
    "failed": {"status": "FAILED", "findings": [{"severity": "critical"}]},
    "refused": {"status": "REFUSED", "findings": [{"severity": "critical"}]},
    "pending": {"status": "PENDING", "findings": [{"severity": "critical"}]},
}
aggregate = assess(base="R1", adapter="nuclei", cfg=config("critical"), results=prior)
check("RA-07a", aggregate.max_evidence_severity == "critical"
      and aggregate.evidence_triggered,
      "completed nested severity is retained; non-completed, synthetic and invalid severities excluded")
for severity in ("info", "low", "medium", "high", "critical"):
    boundary = assess(base="R1", adapter="nuclei", cfg=config(severity),
                      results={"s": {"status": "COMPLETED",
                                     "findings": [{"severity": severity.upper()}]}})
    check(f"RA-07[{severity}]", boundary.evidence_triggered,
          "severity at threshold triggers")
below = assess(base="R1", adapter="nuclei", cfg=config("high"),
               results={"s": {"status": "COMPLETED", "findings": [{"severity": "medium"}]}})
no_trigger = assess(base="R1", adapter="nuclei", cfg=config(),
                    results={"s": {"status": "COMPLETED", "findings": [{"severity": "critical"}]}})
check("RA-07b", not below.evidence_triggered and not no_trigger.evidence_triggered,
      "below threshold and unset trigger do not elevate")

# RA-08 — additive-only risk bumps, combined cap and no downgrades.
evidence = {"s": {"status": "COMPLETED", "findings": [{"severity": "high"}]}}
ra08_1 = assess(base="R1", adapter="nuclei", sensitive=True)
ra08_2 = assess(base="R2", adapter="nuclei", sensitive=True)
ra08_3 = assess(base="R2", adapter="nuclei", cfg=config("high"), results=evidence)
ra08_4 = assess(base="R2", adapter="nuclei", sensitive=True,
                cfg=config("high"), results=evidence)
ra08_5 = assess(base="R4", adapter="bandit", sensitive=True)
check("RA-08a", ra08_1.effective_risk == "R2" and ra08_2.effective_risk == "R3",
      "sensitivity raises one level")
check("RA-08b", ra08_3.effective_risk == "R3"
      and ra08_4.effective_risk == "R4"
      and ra08_4.factors == ("capability:network_active_scan", "target:sensitive", "evidence:high"),
      "evidence adds one level after target and caps at R4")
check("RA-08c", ra08_5.effective_risk == "R4",
      "risk never decreases and R4 remains capped")

# RA-09 — ceiling and R3+ acknowledgement requirement preserve legacy semantics.
low_policy = PolicyEngine(scope(), "safe_scan")
attack_policy = PolicyEngine(scope(), "attack_simulation")
ack = {key: f"approved {key}" for key in ACK_KEYS}
ack_policy = PolicyEngine(scope(risk_acknowledgement=ack), "attack_simulation")
assessment_r2 = RiskAssessment("R1", "R2", "network_active_scan", False, False, None,
                               ("capability:network_active_scan",))
assessment_r3 = dataclasses.replace(assessment_r2, effective_risk="R3")
check("RA-09a", "exceeds mode ceiling" in low_policy.risk_requirement_error(assessment_r2),
      "effective risk above mode ceiling returns error")
check("RA-09b", "risk_acknowledgement" in attack_policy.risk_requirement_error(assessment_r3),
      "R3 assessment requires existing acknowledgement")
check("RA-09c", ack_policy.risk_requirement_error(assessment_r3) is None
      and low_policy.ack_error() is None
      and attack_policy.ack_error() is not None,
      "complete R3 ack accepted; legacy ack semantics unchanged")

# RA-10 — issue_ticket context fail-closed and RunTicket schema unchanged.
adaptive_ticket_policy = PolicyEngine(scope(risk_adaptive={}), "safe_scan")
expected_ticket_fields = {"target", "adapter_id", "mode", "scope_sha256", "issued_at",
                          "window_end", "target_kind", "_token"}
check("RA-10a", {f.name for f in dataclasses.fields(RunTicket)} == expected_ticket_fields,
      "RunTicket fields unchanged")
missing_context = []
for kwargs in (
    {"adapter_risk": "R1", "prior_results": {}},
    {"step": {"target": "127.0.0.1", "adapter": "http_probe"}, "prior_results": {}},
    {"step": {"target": "127.0.0.1", "adapter": "http_probe"}, "adapter_risk": "R1"},
):
    try:
        adaptive_ticket_policy.issue_ticket("127.0.0.1", "http_probe", **kwargs)
    except PolicyRefusal as exc:
        missing_context.append(exc.reason_code == "risk_ceiling")
    else:
        missing_context.append(False)
check("RA-10b", all(missing_context), "each missing context element refuses with risk_ceiling")
for mismatch in (
    {"target": "127.0.0.2", "adapter": "http_probe"},
    {"target": "127.0.0.1", "adapter": "nuclei"},
):
    try:
        adaptive_ticket_policy.issue_ticket("127.0.0.1", "http_probe", step=mismatch,
                                            adapter_risk="R1", prior_results={})
    except PolicyRefusal as exc:
        mismatch_ok = exc.reason_code == "risk_ceiling"
    else:
        mismatch_ok = False
    check(f"RA-10[{mismatch['adapter']}:{mismatch['target']}]", mismatch_ok,
          "step context mismatch refuses with risk_ceiling")
valid_step = {"target": "127.0.0.1", "adapter": "http_probe"}
valid_ticket = adaptive_ticket_policy.issue_ticket(
    "127.0.0.1", "http_probe", step=valid_step, adapter_risk="R1", prior_results={})
check("RA-10c", valid_ticket.target == "127.0.0.1" and valid_ticket.mode == "safe_scan",
      "complete context signs a normal RunTicket")

# RA-11 — adaptive configuration participates in scope hash.
plain_hash = PolicyEngine(scope(), "safe_scan").scope_sha256()
adaptive_hash = PolicyEngine(scope(risk_adaptive={}), "safe_scan").scope_sha256()
check("RA-11", plain_hash != adaptive_hash,
      "adding risk_adaptive changes the scope digest")

# RA-12 — runner gate 6b refusal occurs before preflight, ticket and execution.
with tempfile.TemporaryDirectory() as td:
    adaptive_scope = scope(risk_adaptive={"sensitive_targets": ["127.0.0.1"]})
    adaptive_policy = PolicyEngine(adaptive_scope, "safe_scan")
    journal_path = Path(td) / "risk.jsonl"
    risk_journal = EvidenceJournal(journal_path)
    executor = Executor(adaptive_policy, risk_journal, Path(td) / "ev",
                        sleep_fn=lambda _s: None)
    ticket_calls = []
    original_issue = adaptive_policy.issue_ticket
    def counted_issue(*args, **kwargs):
        ticket_calls.append((args, kwargs))
        return original_issue(*args, **kwargs)
    adaptive_policy.issue_ticket = counted_issue
    HttpProbeRiskAdapter.calls = 0
    rec = executor.run_step({"id": "s-risk", "adapter": "http_probe",
                             "target": "127.0.0.1:8080"})
    events = risk_journal.read_all()
    risk_event = next((e for e in events if e.get("event") == "risk_decision"), None)
    names = [e.get("event") for e in events]
    check("RA-12a", rec["status"] == "REFUSED" and "risk_adaptive:" in rec.get("reason", ""),
          "effective R2 refused under safe_scan R1 mode")
    check("RA-12b", HttpProbeRiskAdapter.calls == 0 and not ticket_calls
          and "attempt_start" not in names,
          "no adapter execution, ticket issuance or attempt")
    check("RA-12c", risk_event is not None and risk_event["allowed"] is False
          and risk_event["effective_risk"] == "R2"
          and "target:sensitive" in risk_event["factors"],
          "risk_decision records refusal and safe factors")
    check("RA-12d", "127.0.0.1:8080" not in json.dumps(risk_event)
          and names.index("risk_decision") < names.index("step_end"),
          "event excludes raw target and precedes step_end")
    check("RA-12e", risk_journal.verify()[0],
          "journal chain verifies with risk_decision")

# RA-13 — Action Trace accepts the new stable reason but remains strict.
started = {
    "event": action_trace.ACTION_STARTED,
    "action_id": "act_" + "0" * 32,
    "turn_id": "turn_" + "0" * 16,
    "parent_action_id": None,
    "agent_id": action_trace.AGENT_ID,
    "intent": "s1",
    "target": "127.0.0.1",
    "args_digest": "a" * 64,
    "args_redacted": {"adapter": "http_probe"},
    "redaction_policy_version": action_trace.REDACTION_POLICY_VERSION,
    "authz_decision": {"decision": "not_evaluated", "reason_code": "risk_ceiling",
                        "policy_id": None, "decided_at": "2026-12-19T00:00:00+00:00"},
    "timestamp": "2026-12-19T00:00:00+00:00",
}
try:
    action_trace._validate_started(started)
    accepts_risk = True
except action_trace.ActionTraceError:
    accepts_risk = False
check("RA-13a", accepts_risk and "risk_ceiling" in action_trace._REASON_CODES,
      "risk_ceiling is accepted by the stable enum")
bad_reason = dict(started)
bad_reason["authz_decision"] = dict(started["authz_decision"], reason_code="unknown_reason")
try:
    action_trace._validate_started(bad_reason)
    rejects_unknown = False
except action_trace.ActionTraceError:
    rejects_unknown = True
check("RA-13b", rejects_unknown and len(action_trace._STARTED_KEYS) == 12
      and len(action_trace._FINISHED_KEYS) == 7 and len(action_trace._AUTHZ_KEYS) == 4,
      "unknown reason rejected; event key sets unchanged")

# RA-14 — hashed journal chain remains verifiable after the new event.
check("RA-14", risk_journal.verify()[0],
      "existing journal verifier accepts risk_decision chain")

print(f"CHECKS={checks} FAILURES={failures}")
print("PASS" if failures == 0 else "FAIL")
raise SystemExit(0 if failures == 0 else 1)
