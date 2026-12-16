"""S2-b wiring acceptance (2B-2B): step_end -> finding_index.

Validates the PRODUCTION wiring added by 2B-2B:
  * journal.EvidenceJournal.append_finding_index builds the 8-key payload,
    validates it, reuses append() and returns the NEW event's own (seq, h);
  * runner.Executor._append_step_end binds every finding of a step_end to
    that exact event, in 0-based ordinal order, with an explicit linked_at;
  * steps without findings append nothing extra (no fabricated index);
  * the four step_end exits (malformed / GateRequired / unknown adapter /
    main path) are all covered;
  * legacy (pre-S2) events coexist with the new events on one chain;
  * fail-closed behaviour (integrity, validation) is NOT weakened.

Run:  python tests/test_s2b_wiring.py
"""
import json
import sys
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from vuln_hunter import adapters as A  # noqa: E402
from vuln_hunter.evidence_link import make_link_key  # noqa: E402
from vuln_hunter.journal import (  # noqa: E402
    EvidenceJournal, JournalIntegrityError, _record_hash, verify)

from vuln_hunter.policy import PolicyEngine  # noqa: E402
from vuln_hunter.runner import Executor  # noqa: E402

failures = 0
checks_run = 0


def check(case_id, cond, note=""):
    global failures, checks_run
    checks_run += 1
    if not cond:
        failures += 1
    print(f"[{'PASS' if cond else 'FAIL'}] {case_id} — {note}")


def current_window():
    fmt = "%Y-%m-%dT%H:%MZ"
    now = datetime.now(timezone.utc)
    return (f"{(now - timedelta(minutes=5)).strftime(fmt)}"
            f"/{(now + timedelta(hours=2)).strftime(fmt)}")


def base_scope(**kw):
    d = {"client": "s2b-wiring", "in_scope": ["127.0.0.1"],
         "out_of_scope": ["none"], "window": current_window(),
         "confirmed_by": "s2b-wiring"}
    d.update(kw)
    return d


def raw(i):
    return {"type": "nuclei_finding", "template": f"tpl-{i}",
            "severity": "high", "name": f"match-{i}",
            "host": "http://127.0.0.1:8080",
            "matched_at": "http://127.0.0.1:8080/"}


def lines(jpath):
    p = Path(jpath)
    if not p.exists():
        return []
    return [json.loads(l) for l in
            p.read_text(encoding="utf-8").splitlines() if l.strip()]


def events_of(jpath, name):
    return [e for e in lines(jpath) if e["rec"].get("event") == name]


def make_exec(tmp, n_findings=0, tag=""):
    """A real NucleiAdapter instance with only _run() stubbed, so the S1
    finding contract binding still runs exactly as in production."""
    inst = A.NucleiAdapter()
    inst._run = lambda t, timeout, log, step=None: A.AdapterResult(
        "COMPLETED", True, "stub observation",
        [raw(i) for i in range(n_findings)],
        meta={"output_valid": True})
    A._REGISTRY["nuclei"] = inst
    j = EvidenceJournal(Path(tmp) / f"j{tag}.jsonl")
    ex = Executor(PolicyEngine(base_scope(), "vuln_validation"), j,
                  Path(tmp) / "ev", sleep_fn=lambda s: None)
    return ex, j


NET_STEP = {"id": "s1", "adapter": "nuclei", "target": "127.0.0.1:8080",
            "timeout": 5, "target_kind": "net"}

# ---------------------------------------------------------------------------
# W-01: three findings -> one step_end + three finding_index events
# ---------------------------------------------------------------------------
with tempfile.TemporaryDirectory() as td:
    ex, j = make_exec(td, 3)
    rec = ex.run_step(dict(NET_STEP))
    evs = lines(j.path)
    se = [e for e in evs if e["rec"].get("event") == "step_end"]
    fi = [e for e in evs if e["rec"].get("event") == "finding_index"]
    check("W-01a", rec["status"] == "COMPLETED" and len(se) == 1
          and len(fi) == 3,
          "3 findings -> exactly 1 step_end + 3 finding_index events")
    seq, h = se[-1]["seq"], se[-1]["h"]
    check("W-01b", [e["rec"]["journal_seq"] for e in fi] == [seq] * 3
          and [e["rec"]["journal_h"] for e in fi] == [h] * 3,
          "every finding_index points at the step_end's REAL seq/h")
    check("W-01c", [e["rec"]["finding_ordinal"] for e in fi] == [0, 1, 2],
          "ordinals are 0-based (first finding = 0) and in finding order")
    check("W-01d", all(e["rec"]["link_key"] == make_link_key(
        seq, h, e["rec"]["finding_ordinal"]) for e in fi),
        "link_key independently recomputed from (seq, h, ordinal) matches")
    check("W-01e", len({e["rec"]["linked_at"] for e in fi}) == 1
          and all(datetime.fromisoformat(e["rec"]["linked_at"]).tzinfo
                  is not None for e in fi),
          "linked_at explicit, timezone-aware and identical for the batch")
    check("W-01f", all(e["rec"]["state"] == "PENDING"
                       and e["rec"]["failure_reason"] is None for e in fi),
          "state/failure_reason keep the fixed schema placeholders")
    check("W-01g", all(e["rec"]["journal_h"] != e["h"] for e in fi),
          "journal_h is the step_end hash, NOT the finding_index's own hash")
    check("W-01h", se[-1]["h"] == _record_hash(se[-1]["seq"],
                                                se[-1]["prev"], se[-1]["rec"]),
          "step_end hash still recomputes from its own record (unchanged)")
    ok, bad, detail = verify(j.path)
    check("W-01i", ok and bad is None, f"whole chain verifies: {detail}")

# ---------------------------------------------------------------------------
# W-02: single finding
# ---------------------------------------------------------------------------
with tempfile.TemporaryDirectory() as td:
    ex, j = make_exec(td, 1)
    rec = ex.run_step(dict(NET_STEP))
    fi = events_of(j.path, "finding_index")
    check("W-02", rec["status"] == "COMPLETED" and len(fi) == 1
          and fi[0]["rec"]["finding_ordinal"] == 0,
          "1 finding -> 1 finding_index with ordinal 0")

# ---------------------------------------------------------------------------
# W-03: no finding -> no finding_index (never a fabricated event)
# ---------------------------------------------------------------------------
with tempfile.TemporaryDirectory() as td:
    ex, j = make_exec(td, 0)
    rec = ex.run_step(dict(NET_STEP))
    se = events_of(j.path, "step_end")
    fi = events_of(j.path, "finding_index")
    check("W-03", rec["status"] == "COMPLETED" and len(se) == 1
          and len(fi) == 0,
          "0 findings -> step_end journalled, zero finding_index events")

# ---------------------------------------------------------------------------
# W-04: the three early-exit step_end paths also append no finding_index
# ---------------------------------------------------------------------------
with tempfile.TemporaryDirectory() as td:
    ex, j = make_exec(td, 0, tag="-mal")
    r_mal = ex.run_step({"adapter": "nuclei", "target": "127.0.0.1:8080"})
    check("W-04a", r_mal["status"] == "FAILED"
          and len(events_of(j.path, "step_end")) == 1
          and len(events_of(j.path, "finding_index")) == 0,
          "malformed step -> step_end journalled, no finding_index")

    ex2, j2 = make_exec(td, 0, tag="-unk")
    r_unk = ex2.run_step({"id": "u", "adapter": "does_not_exist",
                          "target": "127.0.0.1:8080"})
    check("W-04b", r_unk["status"] == "FAILED"
          and len(events_of(j2.path, "step_end")) == 1
          and len(events_of(j2.path, "finding_index")) == 0,
          "unknown adapter -> step_end journalled, no finding_index")

    ex3, j3 = make_exec(td, 0, tag="-gate")
    ex3.policy = None  # forces GateRequired at get_adapter()
    r_gate = ex3.run_step({"id": "g", "adapter": "nuclei",
                           "target": "127.0.0.1:8080"})
    check("W-04c", r_gate["status"] == "REFUSED"
          and len(events_of(j3.path, "step_end")) == 1
          and len(events_of(j3.path, "finding_index")) == 0,
          "GateRequired -> step_end journalled, no finding_index")

# ---------------------------------------------------------------------------
# W-05: legacy (pre-S2) event coexists; the index binds to the NEW step_end
# ---------------------------------------------------------------------------
with tempfile.TemporaryDirectory() as td:
    j = EvidenceJournal(Path(td) / "j.jsonl")
    j.append("step_end", id="legacy")
    inst = A.NucleiAdapter()
    inst._run = lambda t, timeout, log, step=None: A.AdapterResult(
        "COMPLETED", True, "stub observation", [raw(0)],
        meta={"output_valid": True})
    A._REGISTRY["nuclei"] = inst
    ex = Executor(PolicyEngine(base_scope(), "vuln_validation"), j,
                  Path(td) / "ev", sleep_fn=lambda s: None)
    ex.run_step(dict(NET_STEP))
    se = events_of(j.path, "step_end")
    fi = events_of(j.path, "finding_index")
    check("W-05a", len(se) == 2 and len(fi) == 1,
          "legacy step_end + new step_end + 1 finding_index")
    check("W-05b", "evidence_refs" not in se[0]["rec"],
          "legacy event keeps its pre-S2 shape (no evidence_refs key)")
    check("W-05c", fi[0]["rec"]["journal_seq"] == se[-1]["seq"]
          and fi[0]["rec"]["journal_h"] == se[-1]["h"],
          "finding_index binds to the NEW step_end, not the legacy one")
    ok, bad, detail = verify(j.path)
    check("W-05d", ok and bad is None, f"chain with legacy event verifies: {detail}")

# ---------------------------------------------------------------------------
# W-06: append_finding_index contract (identity + fail-closed, no write)
# ---------------------------------------------------------------------------
with tempfile.TemporaryDirectory() as td:
    j = EvidenceJournal(Path(td) / "j.jsonl")
    seq, h = j.append_finding_index(
        make_link_key(0, "a" * 64, 1), 0, "a" * 64, 1,
        "2026-12-16T00:00:00+00:00")
    evs = lines(j.path)
    check("W-06a", seq == 0 and h == evs[0]["h"] and evs[0]["seq"] == 0
          and evs[0]["rec"]["event"] == "finding_index",
          "append_finding_index returns the NEW event's real (seq, h)")
    before = len(lines(j.path))
    raised = False
    try:
        j.append_finding_index("g" * 64, 0, "a" * 64, 1,
                                "2026-12-16T00:00:00+00:00")
    except TypeError:
        raised = True
    check("W-06b", raised and len(lines(j.path)) == before,
          "invalid link_key raises TypeError and writes nothing")
    raised2 = False
    try:
        j.append_finding_index(make_link_key(0, "a" * 64, 1), 0, "a" * 64, 1,
                                "not-a-time")
    except TypeError:
        raised2 = True
    check("W-06c", raised2 and len(lines(j.path)) == before,
          "timezone-less linked_at raises TypeError and writes nothing")

# ---------------------------------------------------------------------------
# W-07: last_identity + append() contract unchanged
# ---------------------------------------------------------------------------
with tempfile.TemporaryDirectory() as td:
    j = EvidenceJournal(Path(td) / "j.jsonl")
    check("W-07a", j.last_identity() == (-1, "0" * 64),
          "empty journal identity is (-1, GENESIS_PREV)")
    inner = j.append("step_end", id="x")
    check("W-07b", set(inner) == {"ts", "event", "id"}
          and not ({"seq", "prev", "h"} & set(inner)),
          "append() still returns the inner record only (no seq/prev/h)")
    seq, h = j.last_identity()
    evs = lines(j.path)
    check("W-07c", seq == evs[-1]["seq"] and h == evs[-1]["h"],
          "last_identity() reflects the just-appended event")

# ---------------------------------------------------------------------------
# W-08: fail-closed constructor unchanged (tampered journal refused)
# ---------------------------------------------------------------------------
with tempfile.TemporaryDirectory() as td:
    p = Path(td) / "j.jsonl"
    p.write_text(json.dumps({"seq": 0, "prev": "0" * 64,
                             "rec": {"ts": "x", "event": "step_end"},
                             "h": "deadbeef"}) + "\n", encoding="utf-8")
    raised = False
    try:
        EvidenceJournal(p)
    except JournalIntegrityError:
        raised = True
    check("W-08", raised,
          "tampered journal still refused by the EvidenceJournal constructor")

# ---------------------------------------------------------------------------
# W-09: findings type tightening (S2B-2C)
#   None / empty list / empty tuple -> no finding_index;
#   dict / str / int -> TypeError with NO write at all (not even step_end).
# ---------------------------------------------------------------------------
with tempfile.TemporaryDirectory() as td:
    def fresh(tag):
        j = EvidenceJournal(Path(td) / f"jt{tag}.jsonl")
        ex = Executor(PolicyEngine(base_scope(), "vuln_validation"), j,
                      Path(td) / "ev", sleep_fn=lambda s: None)
        return ex, j

    ex, j = fresh("none")
    ex._append_step_end({"id": "s-none", "findings": None})
    check("W-09a", len(events_of(j.path, "step_end")) == 1
          and len(events_of(j.path, "finding_index")) == 0,
          "findings=None -> step_end only, zero finding_index")

    ex, j = fresh("elist")
    ex._append_step_end({"id": "s-elist", "findings": []})
    check("W-09b", len(events_of(j.path, "step_end")) == 1
          and len(events_of(j.path, "finding_index")) == 0,
          "findings=[] -> step_end only, zero finding_index")

    ex, j = fresh("etuple")
    ex._append_step_end({"id": "s-etuple", "findings": ()})
    check("W-09c", len(events_of(j.path, "step_end")) == 1
          and len(events_of(j.path, "finding_index")) == 0,
          "findings=() -> step_end only, zero finding_index")

    for cid, tag, val in (("d", "dict", {"a": 1}),
                          ("e", "str", "abc"),
                          ("f", "int", 5)):
        ex, j = fresh(tag)
        before = len(lines(j.path))
        raised = False
        try:
            ex._append_step_end({"id": f"s-{tag}", "findings": val})
        except TypeError:
            raised = True
        check(f"W-09{cid}", raised and len(lines(j.path)) == before == 0,
              f"findings={val!r} -> TypeError, no partial write, no fake success")

print(f"\n{checks_run - failures}/{checks_run} passed")
sys.exit(1 if failures else 0)
