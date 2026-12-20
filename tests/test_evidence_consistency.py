"""CEC-E0 acceptance tests (Cross-turn Evidence Consistency).

Run:  python tests/test_evidence_consistency.py
Exits 0 only when every check passes.

Fixtures are built exclusively through the real production APIs:
- ``journal.EvidenceJournal`` for the hash-chained journal;
- ``findings.build_finding_record`` / ``findings.read_finding_record`` for
  every FindingRecord (then ``dataclasses.replace`` for the state dimensions
  the production assembler fixes at UNKNOWN, and ``to_emission_dict`` to get
  the exact shape the runner journals).

No hand-written journal/finding JSON is used to bypass the strict read path.
TEMP directories are created with ``tempfile.mkdtemp`` and removed at exit.
"""
import atexit
import contextlib
import hashlib
import io
import json
import shutil
import subprocess
import sys
import tempfile
from dataclasses import replace
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from vuln_hunter import evidence_consistency as C  # noqa: E402
from vuln_hunter import findings as F  # noqa: E402
from vuln_hunter import journal as J  # noqa: E402

failures = 0
checks_run = 0
_tmpdirs: list[Path] = []


def check(case_id: str, cond: bool, note: str = "") -> None:
    global failures, checks_run
    checks_run += 1
    if not cond:
        failures += 1
    print(f"[{'PASS' if cond else 'FAIL'}] {case_id} — {note}")


def tmpdir(prefix: str = "cec-test-") -> Path:
    d = Path(tempfile.mkdtemp(prefix=prefix))
    _tmpdirs.append(d)
    return d


def _cleanup() -> None:
    for d in _tmpdirs:
        shutil.rmtree(d, ignore_errors=True)


atexit.register(_cleanup)


# ---------------------------------------------------------------------------
# fixture helpers
# ---------------------------------------------------------------------------

def make_emission(*, rule: str = "lab-1", severity: str = "high",
                  target: str = "http://127.0.0.1:8080",
                  matched: str | None = None, adapter: str = "nuclei",
                  target_kind: str = "net", verification: str | None = None,
                  conclusion: str | None = None, links=None) -> dict:
    """Build a real v2 FindingRecord emission dict through production APIs."""
    matched = target if matched is None else matched
    raw = {"type": "nuclei_finding", "template": rule, "severity": severity,
           "name": "lab observation", "host": target, "matched_at": matched}
    reason = F.coverage_reason("LAB_PROBE", "INFORMATIONAL", "NONE",
                               "adapter", "lab fixture", False)
    emission = F.build_finding_record(
        raw, adapter_id=adapter, raw_record_type="nuclei_finding",
        severity_origin="tool_reported", confidence_origin="not_reported",
        rule_id_origin="tool_native", target_class="url",
        execution_status="COMPLETED", reasons=[reason],
        proof=["report_is_json_array"], step={"id": "s0",
                                              "target_kind": target_kind})
    record = F.read_finding_record(emission)
    overrides = {}
    if verification is not None:
        overrides["verification"] = F.Verification(state=verification)
    if conclusion is not None:
        overrides["conclusion"] = F.Conclusion(state=conclusion)
    if links is not None:
        overrides["evidence_refs"] = tuple(
            F.EvidenceRef(state="LINKED", record_digest=digest, link_key=key)
            for key, digest in links)
    if overrides:
        record = replace(record, **overrides)
    return record.to_emission_dict()


def build_journal(ev: Path, turn_id: str, steps, *, status: str = "COMPLETED",
                  run_start: bool = True, run_end: bool = True,
                  start_id: str = "s0") -> J.EvidenceJournal:
    """steps: list of (step_id, [emission dicts])."""
    journal = J.EvidenceJournal(ev / "journal.jsonl")
    if run_start:
        journal.append("run_start", mode="vuln_validation", target="lab",
                       turn_id=turn_id)
    for sid, findings in steps:
        journal.append("step_start", id=sid, adapter="nuclei", target="lab",
                       status="PLANNED")
        journal.append("step_end", id=sid, adapter="nuclei", target="lab",
                       status=status, findings=list(findings),
                       evidence_refs=[])
    if run_end:
        journal.append("run_end", summary="COMPLETED")
    return journal


def snapshot_tree(root: Path) -> dict:
    out = {}
    for path in sorted(Path(root).rglob("*")):
        if path.is_file():
            out[str(path.relative_to(root))] = hashlib.sha256(
                path.read_bytes()).hexdigest()
    return out


def ledger_bytes(path: Path):
    return path.read_bytes() if path.exists() else None


def write_ledger(path: Path, entries: list[dict]) -> None:
    lines = []
    for entry in entries:
        body = {k: v for k, v in entry.items() if k != "h"}
        body["h"] = C._entry_hash(body)
        lines.append(json.dumps(body, ensure_ascii=False, sort_keys=True))
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def base_entry(seq: int, prev: str, turn_id: str, findings=None, *,
               head: str = "a" * 64, count: int = 3,
               sha: str = "b" * 64) -> dict:
    return {"schema": C.LEDGER_SCHEMA, "seq": seq, "prev": prev,
            "recorded_at": "2026-12-20T00:00:00+00:00", "turn_id": turn_id,
            "journal_head": head, "journal_event_count": count,
            "journal_file_sha256": sha, "findings": findings or []}


def lf(finding_id: str, identity: str, verification: str = "UNKNOWN",
       conclusion: str = "UNKNOWN", links=None, adapter: str = "nuclei",
       target_kind: str = "net", target: str = "http://127.0.0.1:8080",
       severity: str = "high") -> dict:
    return {"finding_id": finding_id, "adapter_id": adapter,
            "target_kind": target_kind, "target": target,
            "severity": severity, "identity_digest": identity,
            "verification_state": verification,
            "conclusion_state": conclusion, "evidence_links": links or []}


def finding_id_of(emission: dict) -> str:
    return F.read_finding_record(emission).finding["finding_id"]


# ---------------------------------------------------------------------------
# T1 — first turn, ledger absent, evidence tree untouched
# ---------------------------------------------------------------------------

def t1():
    d = tmpdir()
    ev = d / "ev"
    ev.mkdir()
    emission = make_emission()
    build_journal(ev, "turn_t1", [("s0", [emission])])
    before = snapshot_tree(ev)
    ledger = d / "ledger.jsonl"
    report = d / "report.json"

    out, rc = C.run(str(ev), str(ledger), str(report))
    check("T1-1 rc", rc == 0, f"rc={rc}")
    check("T1-2 verdict", out["verdict"] == "consistent", out["verdict"])
    check("T1-3 seq", out["ledger_entry_seq"] == 1, str(out["ledger_entry_seq"]))
    check("T1-4 appended", out["ledger_appended"] is True)
    lines = ledger.read_text(encoding="utf-8").splitlines()
    check("T1-5 one line", len(lines) == 1, str(len(lines)))
    entry = json.loads(lines[0])
    check("T1-6 prev genesis", entry["prev"] == "0" * 64)
    check("T1-7 h recomputes", entry["h"] == C._entry_hash(entry))
    check("T1-8 schema", entry["schema"] == C.LEDGER_SCHEMA)
    check("T1-9 findings sorted",
          entry["findings"] == sorted(entry["findings"],
                                      key=lambda x: (x["finding_id"],
                                                     x["identity_digest"])))
    check("T1-10 evidence tree unchanged", snapshot_tree(ev) == before)
    check("T1-11 journal bytes unchanged",
          snapshot_tree(ev).get("journal.jsonl") == before.get("journal.jsonl"))


# ---------------------------------------------------------------------------
# T2 — second consistent turn
# ---------------------------------------------------------------------------

def t2():
    d = tmpdir()
    ev1 = d / "ev1"
    ev1.mkdir()
    emission = make_emission()
    build_journal(ev1, "turn_t2a", [("s0", [emission])])
    ledger = d / "ledger.jsonl"
    first, rc1 = C.run(str(ev1), str(ledger))
    first_entry = json.loads(ledger.read_text(encoding="utf-8").splitlines()[0])

    ev2 = d / "ev2"
    ev2.mkdir()
    build_journal(ev2, "turn_t2b", [("s0", [emission])])
    second, rc2 = C.run(str(ev2), str(ledger))
    check("T2-1 rc", rc2 == 0, f"rc={rc2}")
    check("T2-2 verdict", second["verdict"] == "consistent", second["verdict"])
    check("T2-3 seq", second["ledger_entry_seq"] == 2, str(second["ledger_entry_seq"]))
    second_entry = json.loads(ledger.read_text(encoding="utf-8").splitlines()[1])
    check("T2-4 prev links", second_entry["prev"] == first_entry["h"])
    check("T2-5 old bytes preserved",
          ledger.read_text(encoding="utf-8").splitlines()[0]
          == json.dumps(first_entry, ensure_ascii=False, sort_keys=True))


# ---------------------------------------------------------------------------
# T3 — idempotency + duplicate turn_id
# ---------------------------------------------------------------------------

def t3():
    d = tmpdir()
    ev = d / "ev"
    ev.mkdir()
    emission = make_emission()
    build_journal(ev, "turn_t3", [("s0", [emission])])
    ledger = d / "ledger.jsonl"
    C.run(str(ev), str(ledger))
    before = ledger.read_bytes()

    again, rc = C.run(str(ev), str(ledger))
    check("T3-1 rc", rc == 0, f"rc={rc}")
    check("T3-2 verdict", again["verdict"] == "consistent", again["verdict"])
    check("T3-3 not appended", again["ledger_appended"] is False)
    check("T3-4 ledger unchanged", ledger.read_bytes() == before)
    check("T3-5 item", any(i["code"] == "turn_already_recorded"
                           for i in again["items"]))

    # same turn_id, different journal head -> conflict
    ev2 = d / "ev2"
    ev2.mkdir()
    other = make_emission(rule="lab-2")
    build_journal(ev2, "turn_t3", [("s0", [other])])
    before2 = ledger.read_bytes()
    dup, rc2 = C.run(str(ev2), str(ledger))
    check("T3-6 rc", rc2 == 1, f"rc={rc2}")
    check("T3-7 verdict", dup["verdict"] == "conflict", dup["verdict"])
    check("T3-8 ledger unchanged", ledger.read_bytes() == before2)
    check("T3-9 item", any(i["code"] == "duplicate_turn_id"
                           for i in dup["items"]))


# ---------------------------------------------------------------------------
# T4 — identity mismatch
# ---------------------------------------------------------------------------

def t4():
    d = tmpdir()
    ev1 = d / "ev1"
    ev1.mkdir()
    build_journal(ev1, "turn_t4a", [("s0", [make_emission(severity="high")])])
    ledger = d / "ledger.jsonl"
    C.run(str(ev1), str(ledger))
    fid = finding_id_of(make_emission(severity="high"))

    # severity is part of the identity but NOT of the finding_id 5-tuple.
    ev2 = d / "ev2"
    ev2.mkdir()
    build_journal(ev2, "turn_t4b", [("s0", [make_emission(severity="low")])])
    before = ledger.read_bytes()
    out, rc = C.run(str(ev2), str(ledger))
    check("T4-1 rc", rc == 1, f"rc={rc}")
    check("T4-2 verdict", out["verdict"] == "conflict", out["verdict"])
    check("T4-3 item", any(i["code"] == "finding_identity_mismatch"
                           and i["finding_id"] == fid for i in out["items"]))
    check("T4-4 ledger unchanged", ledger.read_bytes() == before)

    # changing rule_id changes the finding_id -> NOT an identity mismatch
    ev3 = d / "ev3"
    ev3.mkdir()
    build_journal(ev3, "turn_t4c", [("s0", [make_emission(rule="lab-9")])])
    out3, rc3 = C.run(str(ev3), str(ledger))
    check("T4-5 rule change is not an identity mismatch",
          rc3 == 0
          and not any(i["code"] == "finding_identity_mismatch"
                      for i in out3["items"])
          and any(i["code"] == "new_finding" for i in out3["items"]),
          f"rc={rc3} verdict={out3['verdict']}")


# ---------------------------------------------------------------------------
# T5 — state transitions
# ---------------------------------------------------------------------------

def t5():
    d = tmpdir()

    # --- terminal -> different terminal = conflict -----------------------
    ledger = d / "ledger.jsonl"
    ev_a = d / "ev_a"
    ev_a.mkdir()
    build_journal(ev_a, "turn_t5a", [("s0", [make_emission(
        verification="VERIFIED", conclusion="CONFIRMED")])])
    C.run(str(ev_a), str(ledger))

    ev_b = d / "ev_b"
    ev_b.mkdir()
    build_journal(ev_b, "turn_t5b", [("s0", [make_emission(
        verification="REFUTED", conclusion="DISMISSED")])])
    before = ledger.read_bytes()
    out, rc = C.run(str(ev_b), str(ledger))
    codes = {i["code"] for i in out["items"]}
    check("T5-1 rc", rc == 1, f"rc={rc}")
    check("T5-2 verification conflict", "verification_state_conflict" in codes)
    check("T5-3 conclusion conflict", "conclusion_state_conflict" in codes)
    check("T5-4 ledger unchanged", ledger.read_bytes() == before)

    # current UNKNOWN does not conflict and does NOT erase terminal memory
    ev_u = d / "ev_u"
    ev_u.mkdir()
    build_journal(ev_u, "turn_t5u", [("s0", [make_emission()])])
    out_u, rc_u = C.run(str(ev_u), str(ledger))
    check("T5-5 current UNKNOWN allowed", rc_u == 0, f"rc={rc_u}")

    ev_r = d / "ev_r"
    ev_r.mkdir()
    build_journal(ev_r, "turn_t5r", [("s0", [make_emission(
        verification="REFUTED")])])
    out_r, rc_r = C.run(str(ev_r), str(ledger))
    check("T5-6 terminal memory preserved",
          rc_r == 1 and any(i["code"] == "verification_state_conflict"
                            for i in out_r["items"]),
          f"rc={rc_r} {out_r['verdict']}")

    # --- allowed evolutions on a ledger with NO terminal history ----------
    evolutions = [
        ("pending_to_refuted", {"verification": "PENDING"},
         {"verification": "REFUTED"}),
        ("unknown_to_verified", {}, {"verification": "VERIFIED"}),
        ("no_conclusion_to_confirmed", {"conclusion": "NO_CONCLUSION"},
         {"conclusion": "CONFIRMED"}),
        ("candidate_to_dismissed", {"conclusion": "CANDIDATE"},
         {"conclusion": "DISMISSED"}),
        ("pending_to_not_verifiable", {"verification": "PENDING"},
         {"verification": "NOT_VERIFIABLE"}),
    ]
    for index, (label, first, second) in enumerate(evolutions, start=7):
        led = d / ("ledger_" + label + ".jsonl")
        ev1 = d / ("ev_" + label + "_1")
        ev1.mkdir()
        build_journal(ev1, "turn_" + label + "_1",
                      [("s0", [make_emission(**first)])])
        C.run(str(ev1), str(led))
        ev2 = d / ("ev_" + label + "_2")
        ev2.mkdir()
        build_journal(ev2, "turn_" + label + "_2",
                      [("s0", [make_emission(**second)])])
        out2, rc2 = C.run(str(ev2), str(led))
        check(f"T5-{index} {label} allowed",
              rc2 == 0 and out2["verdict"] in ("consistent", "review_required"),
              f"rc={rc2} {out2['verdict']}")


# ---------------------------------------------------------------------------
# T6 — evidence link mismatch
# ---------------------------------------------------------------------------

def t6():
    d = tmpdir()
    ledger = d / "ledger.jsonl"
    digest_a = "a" * 64
    digest_b = "b" * 64

    ev_a = d / "ev_a"
    ev_a.mkdir()
    build_journal(ev_a, "turn_t6a", [("s0", [make_emission(
        links=[("lk1", digest_a)])])])
    C.run(str(ev_a), str(ledger))

    ev_b = d / "ev_b"
    ev_b.mkdir()
    build_journal(ev_b, "turn_t6b", [("s0", [make_emission(
        links=[("lk1", digest_b)])])])
    before = ledger.read_bytes()
    out, rc = C.run(str(ev_b), str(ledger))
    check("T6-1 same link_key different digest -> conflict",
          rc == 1 and any(i["code"] == "evidence_link_mismatch"
                          for i in out["items"]), f"rc={rc}")
    check("T6-2 ledger unchanged", ledger.read_bytes() == before)

    ev_c = d / "ev_c"
    ev_c.mkdir()
    build_journal(ev_c, "turn_t6c", [("s0", [make_emission(
        links=[("lk2", digest_b)])])])
    out_c, rc_c = C.run(str(ev_c), str(ledger))
    check("T6-3 different link_key allowed", rc_c == 0, f"rc={rc_c}")

    ev_d = d / "ev_d"
    ev_d.mkdir()
    build_journal(ev_d, "turn_t6d", [("s0", [make_emission(links=None)])])
    out_d, rc_d = C.run(str(ev_d), str(ledger))
    check("T6-4 missing digest allowed", rc_d == 0, f"rc={rc_d}")


# ---------------------------------------------------------------------------
# T7 — review_required / informational items
# ---------------------------------------------------------------------------

def t7():
    d = tmpdir()
    ledger = d / "ledger.jsonl"
    target = "http://127.0.0.1:8080"

    ev_a = d / "ev_a"
    ev_a.mkdir()
    build_journal(ev_a, "turn_t7a", [("s0", [make_emission(
        rule="rx", target=target)])])
    C.run(str(ev_a), str(ledger))
    historical_fid = finding_id_of(make_emission(rule="rx", target=target))

    # same (adapter, target_kind, target) re-examined, historical fid absent
    ev_b = d / "ev_b"
    ev_b.mkdir()
    build_journal(ev_b, "turn_t7b", [("s0", [make_emission(
        rule="ry", target=target)])])
    before = ledger.read_bytes()
    out, rc = C.run(str(ev_b), str(ledger))
    check("T7-1 review_required rc", rc == 0, f"rc={rc}")
    check("T7-2 verdict", out["verdict"] == "review_required", out["verdict"])
    check("T7-3 item", any(i["code"] == "prior_absent_after_completion"
                           and i["finding_id"] == historical_fid
                           for i in out["items"]))
    check("T7-4 appended", out["ledger_appended"] is True)
    check("T7-5 ledger changed", ledger.read_bytes() != before)

    # no matching COMPLETED target -> informational prior_not_reexamined
    ledger2 = d / "ledger2.jsonl"
    ev_c = d / "ev_c"
    ev_c.mkdir()
    build_journal(ev_c, "turn_t7c", [("s0", [make_emission(
        rule="rx", target=target)])])
    C.run(str(ev_c), str(ledger2))
    ev_d = d / "ev_d"
    ev_d.mkdir()
    build_journal(ev_d, "turn_t7d", [("s0", [make_emission(
        rule="rz", target="http://127.0.0.1:9090")])])
    out_d, rc_d = C.run(str(ev_d), str(ledger2))
    check("T7-6 prior_not_reexamined",
          rc_d == 0 and out_d["verdict"] == "consistent"
          and any(i["code"] == "prior_not_reexamined" for i in out_d["items"]),
          f"rc={rc_d} {out_d['verdict']}")

    # brand-new finding -> new_finding informational
    ev_e = d / "ev_e"
    ev_e.mkdir()
    build_journal(ev_e, "turn_t7e", [("s0", [make_emission(rule="brand")])])
    out_e, rc_e = C.run(str(ev_e), str(ledger2))
    check("T7-7 new_finding",
          rc_e == 0 and any(i["code"] == "new_finding" for i in out_e["items"]),
          f"rc={rc_e}")


# ---------------------------------------------------------------------------
# T8 — invalid inputs
# ---------------------------------------------------------------------------

def t8():
    d = tmpdir()
    ledger = d / "ledger.jsonl"
    report = d / "report.json"

    def fresh_ev(name, **kwargs):
        ev = d / name
        ev.mkdir()
        emission = make_emission()
        build_journal(ev, "turn_" + name, [("s0", [emission])], **kwargs)
        return ev, emission

    # 1. tampered chain
    ev, _ = fresh_ev("tamper")
    lines = (ev / "journal.jsonl").read_text(encoding="utf-8").splitlines()
    tampered = json.loads(lines[-1])
    tampered["rec"]["summary"] = "HACKED"
    lines[-1] = json.dumps(tampered, ensure_ascii=False)
    (ev / "journal.jsonl").write_text("\n".join(lines) + "\n",
                                      encoding="utf-8")
    before = ledger_bytes(ledger)
    out, rc = C.run(str(ev), str(ledger), str(report))
    check("T8-1 tampered chain -> invalid",
          rc == 2 and out["verdict"] == "invalid", f"rc={rc}")
    check("T8-2 zero write", ledger_bytes(ledger) == before
          and not report.exists())

    # 2. truncated tail
    ev, _ = fresh_ev("trunc")
    lines = (ev / "journal.jsonl").read_text(encoding="utf-8").splitlines()
    (ev / "journal.jsonl").write_text("\n".join(lines[:-1]) + "\n",
                                      encoding="utf-8")
    out, rc = C.run(str(ev), str(ledger), str(report))
    check("T8-3 truncated journal -> invalid", rc == 2, f"rc={rc}")

    # 3. missing run_start
    ev, _ = fresh_ev("nostart", run_start=False)
    out, rc = C.run(str(ev), str(ledger))
    check("T8-4 missing run_start -> invalid",
          rc == 2 and out["errors"] == ["run_start_missing"], f"rc={rc}")

    # 4. missing run_end
    ev, _ = fresh_ev("noend", run_end=False)
    out, rc = C.run(str(ev), str(ledger))
    check("T8-5 missing run_end -> invalid",
          rc == 2 and out["errors"] == ["run_end_missing"], f"rc={rc}")

    # 5. non-strict finding record
    ev = d / "badrec"
    ev.mkdir()
    build_journal(ev, "turn_badrec", [("s0", [{"foo": "bar"}])])
    out, rc = C.run(str(ev), str(ledger))
    check("T8-6 non-strict record -> invalid",
          rc == 2 and out["errors"] == ["finding_record_invalid"], f"rc={rc}")

    # 6. missing finding_id (v1 projection key removed)
    ev = d / "nofid"
    ev.mkdir()
    broken = dict(make_emission())
    broken.pop("finding_id", None)
    build_journal(ev, "turn_nofid", [("s0", [broken])])
    out, rc = C.run(str(ev), str(ledger))
    check("T8-7 missing finding_id -> invalid",
          rc == 2 and out["errors"] == ["finding_record_invalid"], f"rc={rc}")

    # 7. duplicate finding_id inside one turn
    ev = d / "dup"
    ev.mkdir()
    dup_emission = make_emission()
    build_journal(ev, "turn_dup", [("s0", [dup_emission]),
                                   ("s1", [dup_emission])])
    out, rc = C.run(str(ev), str(ledger))
    check("T8-8 duplicate finding_id -> invalid",
          rc == 2 and out["errors"] == ["finding_id_duplicate"], f"rc={rc}")

    # 8. ledger missing a field
    ledger_missing = d / "ledger_missing.jsonl"
    entry = base_entry(1, "0" * 64, "turn_x")
    entry.pop("seq")
    write_ledger(ledger_missing, [entry])
    before = ledger_missing.read_bytes()
    ev, _ = fresh_ev("ok_for_ledger")
    out, rc = C.run(str(ev), str(ledger_missing), str(report))
    check("T8-9 ledger missing field -> invalid",
          rc == 2 and ledger_missing.read_bytes() == before, f"rc={rc}")

    # 9. ledger seq gap
    ledger_gap = d / "ledger_gap.jsonl"
    write_ledger(ledger_gap, [base_entry(2, "0" * 64, "turn_x")])
    out, rc = C.run(str(ev), str(ledger_gap))
    check("T8-10 ledger seq gap -> invalid", rc == 2, f"rc={rc}")

    # 10. ledger prev mismatch
    ledger_prev = d / "ledger_prev.jsonl"
    write_ledger(ledger_prev, [base_entry(1, "0" * 64, "turn_x"),
                               base_entry(2, "f" * 64, "turn_y")])
    out, rc = C.run(str(ev), str(ledger_prev))
    check("T8-11 ledger prev mismatch -> invalid", rc == 2, f"rc={rc}")

    # 11. ledger h mismatch
    ledger_h = d / "ledger_h.jsonl"
    bad = base_entry(1, "0" * 64, "turn_x")
    bad["h"] = "0" * 64
    ledger_h.write_text(json.dumps(bad, ensure_ascii=False, sort_keys=True)
                        + "\n", encoding="utf-8")
    out, rc = C.run(str(ev), str(ledger_h))
    check("T8-12 ledger h mismatch -> invalid", rc == 2, f"rc={rc}")

    # 12. unknown ledger schema
    ledger_schema = d / "ledger_schema.jsonl"
    weird = base_entry(1, "0" * 64, "turn_x")
    weird["schema"] = "something-else"
    write_ledger(ledger_schema, [weird])
    out, rc = C.run(str(ev), str(ledger_schema))
    check("T8-13 unknown ledger schema -> invalid",
          rc == 2 and out["errors"] == ["ledger_schema_unknown"], f"rc={rc}")

    # 13. ledger-internal history contradiction
    ledger_contra = d / "ledger_contra.jsonl"
    write_ledger(ledger_contra, [
        base_entry(1, "0" * 64, "turn_a",
                   findings=[lf("fnd_x", "i1")]),
        base_entry(2, "p", "turn_b", findings=[lf("fnd_x", "i2")]),
    ])
    # fix the prev link so only the history contradiction remains
    entries = [json.loads(x) for x in
               ledger_contra.read_text(encoding="utf-8").splitlines()]
    entries[1]["prev"] = C._entry_hash(entries[0])
    write_ledger(ledger_contra, entries)
    out, rc = C.run(str(ev), str(ledger_contra))
    check("T8-14 ledger history contradiction -> invalid",
          rc == 2 and out["errors"] == ["ledger_history_inconsistent"],
          f"rc={rc} {out['errors']}")


# ---------------------------------------------------------------------------
# T9 — path safety
# ---------------------------------------------------------------------------

def t9():
    d = tmpdir()
    ev = d / "ev"
    ev.mkdir()
    build_journal(ev, "turn_t9", [("s0", [make_emission()])])
    journal = ev / "journal.jsonl"
    outside = d / "out"
    outside.mkdir()
    report = outside / "report.json"

    cases = []

    # ledger == journal
    out, rc = C.run(str(ev), str(journal), str(report))
    cases.append(("ledger==journal", rc, out["errors"], journal, report))

    # report == journal
    ledger_ok = outside / "ledger_ok.jsonl"
    out, rc = C.run(str(ev), str(ledger_ok), str(journal))
    cases.append(("report==journal", rc, out["errors"], ledger_ok, journal))

    # ledger inside evidence dir
    out, rc = C.run(str(ev), str(ev / "ledger_in.jsonl"), str(report))
    cases.append(("ledger inside ev", rc, out["errors"], None, report))

    # report inside evidence dir
    out, rc = C.run(str(ev), str(ledger_ok), str(ev / "report_in.json"))
    cases.append(("report inside ev", rc, out["errors"], ledger_ok, None))

    # ledger == report
    same = outside / "same.jsonl"
    out, rc = C.run(str(ev), str(same), str(same))
    cases.append(("ledger==report", rc, out["errors"], same, same))

    # report already exists
    existing = outside / "exists.json"
    existing.write_text('{"sentinel": true}\n', encoding="utf-8")
    out, rc = C.run(str(ev), str(outside / "ledger_new.jsonl"), str(existing))
    cases.append(("report exists", rc, out["errors"],
                  outside / "ledger_new.jsonl", existing))

    # ledger parent missing
    out, rc = C.run(str(ev), str(outside / "no_such_dir" / "l.jsonl"),
                    str(report))
    cases.append(("ledger parent missing", rc, out["errors"], None, report))

    for label, rc, errors, ledger_path, report_path in cases:
        check(f"T9-{label} rc=2", rc == 2, f"rc={rc}")
        check(f"T9-{label} invalid token",
              errors == ["path_conflict"] or errors == ["ledger_parent_missing"]
              or errors == ["report_exists"], str(errors))

    # zero-write evidence for the first case
    check("T9 ledger==journal zero write", not (ev / "ledger_in.jsonl").exists())
    check("T9 report untouched",
          existing.read_text(encoding="utf-8") == '{"sentinel": true}\n')
    check("T9 new ledger not created",
          not (outside / "ledger_new.jsonl").exists())


# ---------------------------------------------------------------------------
# T10 — report contract
# ---------------------------------------------------------------------------

def t10():
    d = tmpdir()
    ev = d / "ev"
    ev.mkdir()
    emission = make_emission()
    build_journal(ev, "turn_t10", [("s0", [emission])])
    ledger = d / "ledger.jsonl"
    report = d / "report.json"

    buffer = io.StringIO()
    with contextlib.redirect_stdout(buffer):
        rc = C.main(["--current-evidence-dir", str(ev), "--ledger",
                     str(ledger), "--report", str(report)])
    stdout_text = buffer.getvalue()
    check("T10-1 rc", rc == 0, f"rc={rc}")
    try:
        parsed = json.loads(stdout_text)
        check("T10-2 stdout is one JSON object", True)
    except ValueError as exc:
        parsed = None
        check("T10-2 stdout is one JSON object", False, str(exc))
    if parsed is not None:
        check("T10-3 exact key set", set(parsed) == C.REPORT_KEYS,
              str(sorted(set(parsed) ^ C.REPORT_KEYS)))
        check("T10-4 verdict<->exit_code",
              (parsed["verdict"], parsed["exit_code"])
              in (("consistent", 0), ("review_required", 0),
                  ("conflict", 1), ("invalid", 2)))
        check("T10-5 counts key set",
              set(parsed["counts"]) == C.COUNT_KEYS)
        items = parsed["items"]
        check("T10-6 items sorted",
              items == sorted(items, key=lambda x: (x["code"],
                                                    x["finding_id"],
                                                    x["detail"])))
        check("T10-7 no finding prose",
              "lab observation" not in stdout_text
              and "description" not in stdout_text
              and "evidence" not in stdout_text)
    on_disk = json.loads(report.read_text(encoding="utf-8"))
    check("T10-8 report file == stdout", on_disk == parsed)

    # subprocess: stdout is exactly one JSON object
    ev2 = d / "ev2"
    ev2.mkdir()
    build_journal(ev2, "turn_t10b", [("s0", [make_emission(rule="lab-2")])])
    ledger2 = d / "ledger2.jsonl"
    proc = subprocess.run(
        [sys.executable, "-m", "vuln_hunter.evidence_consistency",
         "--current-evidence-dir", str(ev2), "--ledger", str(ledger2)],
        cwd=str(ROOT), capture_output=True, text=True)
    check("T10-9 subprocess rc", proc.returncode == 0, str(proc.returncode))
    try:
        subprocess_report = json.loads(proc.stdout)
        check("T10-10 subprocess stdout one JSON", True)
    except ValueError:
        check("T10-10 subprocess stdout one JSON", False, proc.stdout[:200])
    else:
        check("T10-11 subprocess report schema",
              subprocess_report["schema"] == C.REPORT_SCHEMA)


# ---------------------------------------------------------------------------
# T11 — invariants
# ---------------------------------------------------------------------------

def t11():
    d = tmpdir()
    ev = d / "ev"
    ev.mkdir()
    emission = make_emission()
    build_journal(ev, "turn_t11", [("s0", [emission])])
    journal_path = ev / "journal.jsonl"
    before_bytes = journal_path.read_bytes()
    before_events = len(J.EvidenceJournal(journal_path).read_all())
    before_tree = snapshot_tree(ev)
    before_emission = json.dumps(emission, ensure_ascii=False, sort_keys=True)
    ledger = d / "ledger.jsonl"

    with mock.patch("vuln_hunter.adapters.AdapterResult") as adapter_mock, \
            mock.patch("vuln_hunter.policy.PolicyEngine") as policy_mock:
        out, rc = C.run(str(ev), str(ledger))
    check("T11-1 rc", rc == 0, f"rc={rc}")
    check("T11-2 journal bytes unchanged",
          journal_path.read_bytes() == before_bytes)
    check("T11-3 journal event count unchanged",
          len(J.EvidenceJournal(journal_path).read_all()) == before_events)
    check("T11-4 evidence tree unchanged", snapshot_tree(ev) == before_tree)
    check("T11-5 emission not rewritten",
          json.dumps(emission, ensure_ascii=False, sort_keys=True)
          == before_emission)
    check("T11-6 adapters not called", not adapter_mock.called)
    check("T11-7 policy not called", not policy_mock.called)


def main() -> int:
    print("=" * 78)
    print("CEC-E0 CROSS-TURN EVIDENCE CONSISTENCY — ACCEPTANCE TESTS")
    print("=" * 78)
    for fn in (t1, t2, t3, t4, t5, t6, t7, t8, t9, t10, t11):
        print(f"\n--- {fn.__name__.upper()} ---")
        fn()
    print("\n" + "=" * 78)
    print(f"CEC-E0 checks: {checks_run}  failures: {failures}")
    print("=" * 78)
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
