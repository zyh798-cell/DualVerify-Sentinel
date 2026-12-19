"""Action Trace contract tests (V2P-E0, stage D).

Covers the six task-book categories:
  1. strict key validation - the six rejection classes (design §5.1), each >=1 case
  2. recursive redaction - four placeholder families + depth limit (§6.2-6.4)
  3. args_digest / output_digest format (64 lowercase hex, re.fullmatch) and
     recomputability from args_redacted (A2)
  4. no str()/repr() pass-through for unsupported objects (§6.4)
  5. lifecycle violations - finished without started, duplicate finished,
     finished.timestamp < started.timestamp (§8.1)
  6. trailing-newline rejection for digest fields (re.fullmatch regression)

Run:  python tests/test_action_trace.py
"""
import hashlib
import json
import re
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from vuln_hunter import action_trace as at  # noqa: E402
from vuln_hunter.adapters import AdapterResult  # noqa: E402
from vuln_hunter.findings import canonical_id  # noqa: E402
from vuln_hunter.journal import EvidenceJournal  # noqa: E402

failures = 0
checks = 0


def check(case_id: str, cond: bool, note: str = ""):
    global failures, checks
    checks += 1
    if not cond:
        failures += 1
    print(f"[{'PASS' if cond else 'FAIL'}] {case_id} — {note}")


def tmpfile(name="j.jsonl") -> Path:
    return Path(tempfile.mkdtemp()) / name


def fresh_journal() -> tuple[EvidenceJournal, Path]:
    p = tmpfile()
    return EvidenceJournal(p), p


def started_payload(**over) -> dict:
    p = {
        "event": at.ACTION_STARTED,
        "action_id": "act_" + "0" * 32,
        "turn_id": "turn_" + "0" * 16,
        "parent_action_id": None,
        "agent_id": at.AGENT_ID,
        "intent": "s1",
        "target": "127.0.0.1:8080",
        "args_digest": "a" * 64,
        "args_redacted": {"adapter": "nuclei"},
        "redaction_policy_version": at.REDACTION_POLICY_VERSION,
        "authz_decision": {
            "decision": "not_evaluated",
            "reason_code": None,
            "policy_id": None,
            "decided_at": "2026-12-18T00:00:00+00:00",
        },
        "timestamp": "2026-12-18T00:00:00+00:00",
    }
    p.update(over)
    return p


def finished_payload(**over) -> dict:
    p = {
        "event": at.ACTION_FINISHED,
        "action_id": "act_" + "0" * 32,
        "turn_id": "turn_" + "0" * 16,
        "result": "success",
        "output_digest": "b" * 64,
        "error_type": None,
        "timestamp": "2026-12-18T00:00:10+00:00",
    }
    p.update(over)
    return p


def expect_error(case_id: str, fn, note: str = "") -> None:
    try:
        fn()
    except at.ActionTraceError:
        check(case_id, True, note or "rejected with ActionTraceError")
        return
    except Exception as exc:  # noqa: BLE001
        check(case_id, False, f"wrong exception {type(exc).__name__}: {exc}")
        return
    check(case_id, False, "no exception raised (expected rejection)")


# ===========================================================================
print("=" * 78)
print("ACTION TRACE (V2P-E0) — strict validation / redaction / digest / lifecycle")
print("=" * 78)

# ---- 1. six rejection classes (design §5.1) -------------------------------
at.reset_state()
p = started_payload()
del p["intent"]
expect_error("AT-1.1", lambda: at._validate_started(p),
             "class 1: missing required field rejected")

p = started_payload()
p["surprise"] = 1
expect_error("AT-1.2", lambda: at._validate_started(p),
             "class 2: unknown extra field rejected")

p = started_payload(intent=123)
expect_error("AT-1.3", lambda: at._validate_started(p),
             "class 3: wrong field type rejected")
expect_error("AT-1.3b",
             lambda: at._require_type({"k": True}, "k", int, False, "t"),
             "class 3: bool is explicitly excluded where an int is expected")

p = started_payload(authz_decision={"decision": "maybe", "reason_code": None,
                                    "policy_id": None,
                                    "decided_at": "2026-12-18T00:00:00+00:00"})
expect_error("AT-1.4", lambda: at._validate_started(p),
             "class 4: decision outside the whitelist rejected")
p = finished_payload(result="exploded")
expect_error("AT-1.4b", lambda: at._validate_finished(p),
             "class 4: result outside the five-value enum rejected")
p = finished_payload(error_type="weird")
expect_error("AT-1.4c", lambda: at._validate_finished(p),
             "class 4: error_type outside the stable enum rejected")

p = started_payload(args_redacted=[1, 2])
expect_error("AT-1.5", lambda: at._validate_started(p),
             "class 5: args_redacted must be a dict (list rejected)")
p = started_payload(args_redacted={"password": "hunter2"})
expect_error("AT-1.5b", lambda: at._validate_started(p),
             "class 5: args_redacted not redacted to a fixed point rejected")

at.reset_state()
j, _ = fresh_journal()
st = at.start_action(j, turn_id="turn_x", intent="s1", target="t",
                     args_payload={"adapter": "nuclei"},
                     decision="not_evaluated", reason_code=None,
                     decided_at="2026-12-18T00:00:00+00:00")
expect_error("AT-1.6", lambda: at.finish_action(
    j, action_id="act_" + "f" * 32, result="success",
    output_digest="c" * 64, error_type=None),
    "class 6: finished without a matching started rejected")
at.finish_action(j, action_id=st["action_id"], result="success",
                 output_digest="c" * 64, error_type=None)
expect_error("AT-1.6b", lambda: at.finish_action(
    j, action_id=st["action_id"], result="success",
    output_digest="c" * 64, error_type=None),
    "class 6: a second finished for the same action_id rejected")

# ---- 2. redaction placeholders + depth limit (§6.2-6.4) -------------------
safe, _ = at.redact_args({
    "password": "hunter2",
    "api-key": "ABCDEF",
    "my_token": "zzz",
    "nested": {"SECRET": "v"},
})
check("AT-2.1a", safe["password"] == "[REDACTED:password]",
      "sensitive key name -> [REDACTED:<original key>]")
check("AT-2.1b", safe["api-key"] == "[REDACTED:api-key]",
      "dash-form key normalises and still redacts")
check("AT-2.1c", safe["my_token"] == "[REDACTED:my_token]",
      "_token suffix matches")
check("AT-2.1d", safe["nested"]["SECRET"] == "[REDACTED:SECRET]",
      "nested sensitive key keeps original casing in the placeholder")

safe, n = at.redact_args({
    "bearer": "Bearer abcdefghijklmnopqrstuvwxyz123456",
    "api": "sk-abcdefghijklmnopqrstuvwxyz1234567890",
    "pk": "-----BEGIN RSA PRIVATE KEY-----\nMIIE\n-----END RSA PRIVATE KEY-----",
})
check("AT-2.2a", "[REDACTED:bearer]" in safe["bearer"],
      "value pattern: bearer redacted")
check("AT-2.2b", safe["api"] == "[REDACTED:api-key]",
      "value pattern: sk- api key redacted")
check("AT-2.2c", "[REDACTED:private-key-block]" in safe["pk"],
      "value pattern: private key block redacted")
check("AT-2.2d", n >= 3, f"value-pattern redaction counted (n={n})")


class Widget:
    """Unsupported object; __str__ must never be consulted."""

    def __str__(self):  # pragma: no cover - must not run
        raise AssertionError("str() must not be called on unsupported objects")

    def __repr__(self):  # pragma: no cover - must not run
        return "<Widget sensitive=SECRET>"


safe, _ = at.redact_args({"obj": Widget(), "b": b"\x00\x01"})
check("AT-2.3a", safe["obj"] == {"__unserializable__": "Widget"},
      "unsupported object -> __unserializable__ marker, no str()/repr()")
check("AT-2.3b", "<Widget" not in json.dumps(safe),
      "repr() text never reaches the payload")
check("AT-2.3c", safe["b"] == {"__unserializable__": "bytes"},
      "bytes -> __unserializable__: bytes")

d = {}
d["self"] = d
safe, _ = at.redact_value(d)
check("AT-2.4", safe["self"] == {"__circular__": True},
      "circular reference -> __circular__ marker")

deep = {"v": "x"}
for _ in range(8):
    deep = {"n": deep}
safe, _ = at.redact_value(deep)
node = safe
depth = 0
while isinstance(node, dict) and "n" in node and depth < 10:
    node = node["n"]
    depth += 1
check("AT-2.5", node == "[DEPTH_LIMIT]",
      f"depth > _MAX_DEPTH (6) collapses to [DEPTH_LIMIT] (depth reached={depth})")

# ---- 3. digest format and recomputability (A2) ----------------------------
at.reset_state()
j, _ = fresh_journal()
args = {"adapter": "nuclei", "target": "127.0.0.1:8080",
        "token": "abcdefghijklmnopqrstuvwxyz1234567890"}
st = at.start_action(j, turn_id="turn_d", intent="s1", target="127.0.0.1:8080",
                     args_payload=args, decision="not_evaluated",
                     reason_code=None, decided_at="2026-12-18T00:00:00+00:00")
rec = at.redact_args(args)
recomputed = hashlib.sha256(canonical_id(rec[0])).hexdigest()
check("AT-3.1", re.fullmatch(r"[0-9a-f]{64}", st["args_digest"]) is not None,
      "args_digest is 64 lowercase hex (re.fullmatch)")
check("AT-3.2", st["args_digest"] == recomputed,
      "args_digest recomputes from args_redacted")
check("AT-3.3", st["args_redacted"] == rec[0],
      "returned args_redacted is the redacted object that was hashed")
rec2, residual = at.redact_args(st["args_redacted"])
check("AT-3.4", residual == 0 and rec2 == st["args_redacted"],
      "args_redacted is a fixed point of the redaction function")

records = j.read_all()
started_rec = [r for r in records if r.get("event") == at.ACTION_STARTED][0]
check("AT-3.5", started_rec["args_digest"] == recomputed
      and set(started_rec) - {"ts"} == at._STARTED_KEYS,
      "journalled action_started carries the recomputable digest and the "
      "exact 12-field contract")

res_a = AdapterResult("COMPLETED", True, "ok")
res_b = AdapterResult("FAILED", False, "boom")
da, db = at.output_digest(res_a), at.output_digest(res_b)
check("AT-3.6", re.fullmatch(r"[0-9a-f]{64}", da) is not None,
      "output_digest is 64 lowercase hex (re.fullmatch)")
check("AT-3.7", da == at.output_digest(AdapterResult("COMPLETED", True, "ok")),
      "output_digest is deterministic for an identical result")
check("AT-3.8", da != db, "different results produce different digests")

# ---- 4. no str()/repr() pass-through (explicit) ---------------------------
leak = {"obj": Widget()}
try:
    out, _ = at.redact_args(leak)
    ok = out["obj"] == {"__unserializable__": "Widget"}
    check("AT-4.1", ok, "custom object with hostile repr never leaks its text")
except AssertionError as exc:
    check("AT-4.1", False, f"str()/repr() was consulted: {exc}")

# ---- 5. lifecycle violations (§8.1) ---------------------------------------
# Journal A: allow without finished (real incomplete) and deny without
# finished (normal termination, never alarmed).
at.reset_state()
jA, pathA = fresh_journal()
jA.append("action_started", action_id="act_allow", turn_id="turn_l",
          timestamp="2026-12-18T00:00:00+00:00",
          authz_decision={"decision": "allow", "reason_code": None,
                          "policy_id": None,
                          "decided_at": "2026-12-18T00:00:00+00:00"})
jA.append("action_started", action_id="act_deny", turn_id="turn_l",
          timestamp="2026-12-18T00:00:00+00:00",
          authz_decision={"decision": "deny", "reason_code": "ack_error",
                          "policy_id": None,
                          "decided_at": "2026-12-18T00:00:00+00:00"})
auditA = at.audit_incomplete(pathA)
check("AT-5.1", auditA["incomplete"] == ["act_allow"],
      f"allow without finished is flagged incomplete: {auditA['incomplete']}")
check("AT-5.2", auditA["normal_terminated"] == ["act_deny"],
      f"deny without finished is a normal termination: "
      f"{auditA['normal_terminated']}")

# Journal B: finished without started + duplicate finished for one action_id.
jB, pathB = fresh_journal()
jB.append("action_started", action_id="act_dup", turn_id="turn_l",
          timestamp="2026-12-18T00:00:00+00:00",
          authz_decision={"decision": "allow", "reason_code": None,
                          "policy_id": None,
                          "decided_at": "2026-12-18T00:00:00+00:00"})
jB.append("action_finished", action_id="act_orphan", turn_id="turn_l",
          timestamp="2026-12-18T00:00:05+00:00", result="success",
          output_digest="d" * 64, error_type=None)
jB.append("action_finished", action_id="act_dup", turn_id="turn_l",
          timestamp="2026-12-18T00:00:06+00:00", result="failure",
          output_digest="d" * 64, error_type="unknown_status")
jB.append("action_finished", action_id="act_dup", turn_id="turn_l",
          timestamp="2026-12-18T00:00:07+00:00", result="failure",
          output_digest="d" * 64, error_type="unknown_status")
auditB = at.audit_incomplete(pathB)
check("AT-5.3", any("act_orphan" in v and "without started" in v
                    for v in auditB["violations"]),
      "finished without started reported as a violation")
check("AT-5.4", any("act_dup" in v and "multiple finished" in v
                    for v in auditB["violations"]),
      "multiple finished events for one action_id reported")

j2, path2 = fresh_journal()
j2.append("action_started", action_id="act_time", turn_id="turn_l",
          timestamp="2026-12-18T00:00:10+00:00",
          authz_decision={"decision": "allow", "reason_code": None,
                          "policy_id": None,
                          "decided_at": "2026-12-18T00:00:10+00:00"})
j2.append("action_finished", action_id="act_time", turn_id="turn_l",
          timestamp="2026-12-18T00:00:05+00:00", result="success",
          output_digest="e" * 64, error_type=None)
audit2 = at.audit_incomplete(path2)
check("AT-5.5", any("act_time" in v for v in audit2["violations"]),
      "finished.timestamp < started.timestamp reported as a violation")

# a clean started+finished pair raises no violation
at.reset_state()
j3, path3 = fresh_journal()
st = at.start_action(j3, turn_id="turn_c", intent="s1", target="t",
                     args_payload={"adapter": "nuclei"},
                     decision="allow", reason_code=None,
                     decided_at="2026-12-18T00:00:00+00:00")
fin = at.finish_action(j3, action_id=st["action_id"], result="success",
                       output_digest=at.output_digest(res_a), error_type=None)
audit3 = at.audit_incomplete(path3)
check("AT-5.6", audit3["violations"] == [] and audit3["incomplete"] == []
      and audit3["normal_terminated"] == [],
      f"clean pair has no violations: {audit3}")
check("AT-5.7", fin["timestamp"] == [r for r in j3.read_all()
                                     if r.get("event") == "action_finished"][0]["timestamp"],
      "finished timestamp matches the journalled record")
ok, bad, detail = j3.verify()
check("AT-5.8", ok, f"action events join the same hash chain ({detail})")

# ---- 6. trailing-newline regression (re.fullmatch vs re.match) ------------
expect_error("AT-6.1",
             lambda: at._validate_digest("a" * 64 + "\n", "args_digest", "t"),
             "digest with a trailing newline is rejected (re.fullmatch)")
check("AT-6.2",
      re.match(r"[0-9a-f]{64}", "a" * 64 + "\n") is not None
      and re.fullmatch(r"[0-9a-f]{64}", "a" * 64 + "\n") is None,
      "regression guard: re.match WOULD accept the newline; fullmatch does not")

# ===========================================================================
print("-" * 78)
print(f"ACTION TRACE TESTS: {checks - failures}/{checks} checks passed")
sys.exit(1 if failures else 0)
