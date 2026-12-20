"""Cross-turn Evidence Consistency (CEC).

CEC-E0 implementation of the CEC-D0 design. This module is a READ-ONLY auditor
over an already-finished evidence journal plus an append-only CEC ledger.

What it does
------------
Given one completed turn's evidence directory (containing ``journal.jsonl``)
and a CEC ledger path, it:

1. verifies the journal hash chain (reusing ``journal``'s own verify/audit
   helpers -- the chain logic is never re-implemented here);
2. checks that the turn is admissible (exactly one ``run_start`` carrying a
   non-empty ``turn_id``, a ``run_end`` after it, every ``step_end.findings``
   record readable through the strict ``findings`` read path, no duplicate
   ``finding_id`` inside the turn);
3. summarises each finding to fingerprints only (no description / evidence /
   references prose is ever copied into the ledger);
4. adjudicates the turn against the ledger history:
   invalid -> conflict -> review_required -> consistent;
5. appends exactly one ledger line for a non-idempotent admissible turn;
6. renders a single JSON report object on stdout (and optionally to
   ``--report``).

Security invariants (CEC-D0 section 7)
---------------------------------------
* The journal and the ledger are only ever READ here. This module never writes
  inside ``--current-evidence-dir``, never appends a journal event, never
  touches the journal chain, and never rewrites a FindingRecord /
  Verification / Conclusion / CorrelationRef / EvidenceRef.
* It calls no adapter, no policy engine and no runner: it has no authorization
  or gating effect.
* Fail-closed: a broken chain, a non-strict record, a path conflict or an
  unknown schema yields ``invalid`` and zero writes.
* There is no external trusted anchor. Detection is limited to in-chain
  self-consistency plus duplicate-turn detection; this module does NOT claim to
  detect a full local rewrite of the ledger.

Exit codes: 0 = consistent / review_required, 1 = conflict, 2 = invalid.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
import tempfile
from pathlib import Path

from . import findings as F
from . import journal as J

LEDGER_SCHEMA = "dvs-cec-ledger-v1"
REPORT_SCHEMA = "dvs-cec-report-v1"
GENESIS_PREV = "0" * 64

# Terminal states: once observed, a different current terminal state conflicts.
VERIFICATION_TERMINAL = ("VERIFIED", "REFUTED", "NOT_VERIFIABLE")
CONCLUSION_TERMINAL = ("CONFIRMED", "DISMISSED")

LEDGER_ENTRY_KEYS = frozenset({
    "schema", "seq", "prev", "recorded_at", "turn_id", "journal_head",
    "journal_event_count", "journal_file_sha256", "findings", "h",
})
LEDGER_FINDING_KEYS = frozenset({
    "finding_id", "adapter_id", "target_kind", "target", "severity",
    "identity_digest", "verification_state", "conclusion_state",
    "evidence_links",
})
LEDGER_LINK_KEYS = frozenset({"link_key", "record_digest"})

REPORT_KEYS = frozenset({
    "schema", "verdict", "exit_code", "turn_id", "journal_head",
    "ledger_before_entries", "ledger_appended", "ledger_entry_seq",
    "ledger_entry_hash", "counts", "items", "errors",
})
COUNT_KEYS = frozenset({
    "current_findings", "reobserved", "new_findings",
    "prior_absent_after_completion", "prior_not_reexamined", "conflicts",
    "review_items",
})

# Stable error tokens (never raw exception text, never finding prose).
ERR_JOURNAL_MISSING = "journal_missing"
ERR_JOURNAL_CHAIN = "journal_chain_invalid"
ERR_RUN_START_MISSING = "run_start_missing"
ERR_RUN_START_AMBIGUOUS = "run_start_ambiguous"
ERR_RUN_END_MISSING = "run_end_missing"
ERR_FINDING_RECORD = "finding_record_invalid"
ERR_FINDING_ID_DUPLICATE = "finding_id_duplicate"
ERR_LEDGER_UNREADABLE = "ledger_unreadable"
ERR_LEDGER_SCHEMA = "ledger_schema_unknown"
ERR_LEDGER_CHAIN = "ledger_chain_invalid"
ERR_LEDGER_FINDING = "ledger_finding_invalid"
ERR_LEDGER_HISTORY = "ledger_history_inconsistent"
ERR_PATH_CONFLICT = "path_conflict"
ERR_LEDGER_PARENT = "ledger_parent_missing"
ERR_REPORT_EXISTS = "report_exists"
ERR_REPORT_WRITE = "report_write_failed"
ERR_UNEXPECTED = "unexpected_error"

EXIT_BY_VERDICT = {"consistent": 0, "review_required": 0,
                   "conflict": 1, "invalid": 2}


class ConsistencyError(Exception):
    """Internal fail-closed signal carrying one stable error token."""

    def __init__(self, token: str, detail: str = "") -> None:
        super().__init__(token)
        self.token = token
        self.detail = detail


# ---------------------------------------------------------------------------
# canonical encoding / hashing
# ---------------------------------------------------------------------------

def _canonical(obj) -> bytes:
    """CEC canonical JSON: exact encoding declared by CEC-D0 section 3.2."""
    return json.dumps(obj, sort_keys=True, ensure_ascii=False,
                      separators=(",", ":")).encode("utf-8")


def _sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _entry_hash(entry: dict) -> str:
    """h = sha256(canonical_json(entry without h))."""
    body = {k: v for k, v in entry.items() if k != "h"}
    return _sha256_hex(_canonical(body))


def _identity_digest(finding: dict) -> str:
    """Identity over the 7 identity fields only; prose is never included."""
    identity = {
        "finding_id": finding.get("finding_id"),
        "tool": finding.get("tool"),
        "finding_type": finding.get("finding_type"),
        "severity": finding.get("severity"),
        "target": finding.get("target"),
        "location": finding.get("location"),
        "rule_id": finding.get("rule_id"),
    }
    return _sha256_hex(_canonical(identity))


# ---------------------------------------------------------------------------
# ledger loading / validation
# ---------------------------------------------------------------------------

def _require_str(value, where: str) -> str:
    if not isinstance(value, str):
        raise ConsistencyError(ERR_LEDGER_FINDING, f"{where} must be a string")
    return value


def _validate_ledger_findings(findings, where: str) -> None:
    if not isinstance(findings, list):
        raise ConsistencyError(ERR_LEDGER_FINDING, f"{where} must be a list")
    seen = set()
    for i, item in enumerate(findings):
        slot = f"{where}[{i}]"
        if not isinstance(item, dict):
            raise ConsistencyError(ERR_LEDGER_FINDING, f"{slot} must be a dict")
        if set(item) != LEDGER_FINDING_KEYS:
            raise ConsistencyError(
                ERR_LEDGER_FINDING,
                f"{slot} key set mismatch (missing="
                f"{sorted(LEDGER_FINDING_KEYS - set(item))}, "
                f"unknown={sorted(set(item) - LEDGER_FINDING_KEYS)})")
        finding_id = _require_str(item["finding_id"], slot + ".finding_id")
        if not finding_id:
            raise ConsistencyError(ERR_LEDGER_FINDING,
                                   f"{slot}.finding_id must be non-empty")
        for key in ("adapter_id", "target_kind", "target", "severity",
                    "identity_digest"):
            _require_str(item[key], f"{slot}.{key}")
        if item["verification_state"] not in F.VERIFICATION_STATES:
            raise ConsistencyError(
                ERR_LEDGER_FINDING,
                f"{slot}.verification_state={item['verification_state']!r} "
                "not in the declared enum")
        if item["conclusion_state"] not in F.CONCLUSION_STATES:
            raise ConsistencyError(
                ERR_LEDGER_FINDING,
                f"{slot}.conclusion_state={item['conclusion_state']!r} "
                "not in the declared enum")
        links = item["evidence_links"]
        if not isinstance(links, list):
            raise ConsistencyError(ERR_LEDGER_FINDING,
                                   f"{slot}.evidence_links must be a list")
        for j, link in enumerate(links):
            lslot = f"{slot}.evidence_links[{j}]"
            if not isinstance(link, dict) or set(link) != LEDGER_LINK_KEYS:
                raise ConsistencyError(
                    ERR_LEDGER_FINDING, f"{lslot} must carry exactly "
                    f"{sorted(LEDGER_LINK_KEYS)}")
            if not isinstance(link["link_key"], str) or not link["link_key"]:
                raise ConsistencyError(ERR_LEDGER_FINDING,
                                       f"{lslot}.link_key must be non-empty")
            if (not isinstance(link["record_digest"], str)
                    or not link["record_digest"]):
                raise ConsistencyError(ERR_LEDGER_FINDING,
                                       f"{lslot}.record_digest must be "
                                       "non-empty")
        key = (finding_id, item["identity_digest"])
        if key in seen:
            raise ConsistencyError(ERR_LEDGER_FINDING,
                                   f"{where}: duplicate finding summary {key}")
        seen.add(key)
    ordered = sorted(findings,
                     key=lambda x: (x["finding_id"], x["identity_digest"]))
    if findings != ordered:
        raise ConsistencyError(ERR_LEDGER_FINDING,
                               f"{where} is not sorted by "
                               "(finding_id, identity_digest)")
    for item in findings:
        links = item["evidence_links"]
        if links != sorted(links, key=lambda x: x["link_key"]):
            raise ConsistencyError(ERR_LEDGER_FINDING,
                                   f"{where}: evidence_links not sorted by "
                                   "link_key")


def _check_ledger_history(entries: list[dict]) -> None:
    """Ledger-internal self-contradiction check (independent of the turn)."""
    by_fid: dict[str, dict] = {}
    by_turn: dict[str, int] = {}
    for entry in entries:
        turn = entry["turn_id"]
        by_turn[turn] = by_turn.get(turn, 0) + 1
        for item in entry["findings"]:
            fid = item["finding_id"]
            slot = by_fid.setdefault(fid, {"identities": set(),
                                           "vterm": set(), "cterm": set()})
            slot["identities"].add(item["identity_digest"])
            if item["verification_state"] in VERIFICATION_TERMINAL:
                slot["vterm"].add(item["verification_state"])
            if item["conclusion_state"] in CONCLUSION_TERMINAL:
                slot["cterm"].add(item["conclusion_state"])
    for fid, slot in by_fid.items():
        if len(slot["identities"]) > 1:
            raise ConsistencyError(
                ERR_LEDGER_HISTORY,
                f"finding {fid!r} carries conflicting identity digests")
        if len(slot["vterm"]) > 1:
            raise ConsistencyError(
                ERR_LEDGER_HISTORY,
                f"finding {fid!r} carries conflicting terminal verification "
                f"states {sorted(slot['vterm'])}")
        if len(slot["cterm"]) > 1:
            raise ConsistencyError(
                ERR_LEDGER_HISTORY,
                f"finding {fid!r} carries conflicting terminal conclusion "
                f"states {sorted(slot['cterm'])}")
    for turn, count in by_turn.items():
        if count > 1:
            raise ConsistencyError(
                ERR_LEDGER_HISTORY,
                f"turn {turn!r} is recorded {count} times")


def load_ledger(path: Path) -> list[dict]:
    """Read and fully validate a CEC ledger. Returns [] for a missing file.

    Raises ConsistencyError on any structural / chain / history problem.
    """
    if not path.exists():
        return []
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise ConsistencyError(ERR_LEDGER_UNREADABLE, str(exc)) from exc
    entries: list[dict] = []
    prev = GENESIS_PREV
    for lineno, line in enumerate(text.splitlines(), 1):
        line = line.strip()
        if not line:
            continue
        where = f"line {lineno}"
        try:
            obj = json.loads(line)
        except ValueError as exc:
            raise ConsistencyError(ERR_LEDGER_CHAIN,
                                   f"{where}: invalid JSON: {exc}") from exc
        if not isinstance(obj, dict):
            raise ConsistencyError(ERR_LEDGER_CHAIN,
                                   f"{where}: entry must be an object")
        unknown = set(obj) - LEDGER_ENTRY_KEYS
        missing = LEDGER_ENTRY_KEYS - set(obj)
        if unknown or missing:
            raise ConsistencyError(
                ERR_LEDGER_CHAIN,
                f"{where}: key set mismatch (missing={sorted(missing)}, "
                f"unknown={sorted(unknown)})")
        if obj["schema"] != LEDGER_SCHEMA:
            raise ConsistencyError(
                ERR_LEDGER_SCHEMA,
                f"{where}: schema={obj['schema']!r} != {LEDGER_SCHEMA!r}")
        seq = obj["seq"]
        if (not isinstance(seq, int) or isinstance(seq, bool)
                or seq != len(entries) + 1):
            raise ConsistencyError(ERR_LEDGER_CHAIN,
                                   f"{where}: seq {seq!r} is not "
                                   f"{len(entries) + 1}")
        if obj["prev"] != prev:
            raise ConsistencyError(ERR_LEDGER_CHAIN,
                                   f"{where}: prev does not link to the "
                                   "previous entry")
        turn_id = obj["turn_id"]
        if not isinstance(turn_id, str) or not turn_id:
            raise ConsistencyError(ERR_LEDGER_CHAIN,
                                   f"{where}: turn_id must be a non-empty str")
        if not isinstance(obj["recorded_at"], str):
            raise ConsistencyError(ERR_LEDGER_CHAIN,
                                   f"{where}: recorded_at must be a str")
        if (not isinstance(obj["journal_event_count"], int)
                or isinstance(obj["journal_event_count"], bool)):
            raise ConsistencyError(ERR_LEDGER_CHAIN,
                                   f"{where}: journal_event_count must be int")
        if not isinstance(obj["journal_head"], str):
            raise ConsistencyError(ERR_LEDGER_CHAIN,
                                   f"{where}: journal_head must be a str")
        if not isinstance(obj["journal_file_sha256"], str):
            raise ConsistencyError(ERR_LEDGER_CHAIN,
                                   f"{where}: journal_file_sha256 must be "
                                   "a str")
        digest = obj["h"]
        if not isinstance(digest, str) or digest != _entry_hash(obj):
            raise ConsistencyError(ERR_LEDGER_CHAIN,
                                   f"{where}: h does not recompute")
        _validate_ledger_findings(obj["findings"], f"{where}.findings")
        prev = digest
        entries.append(obj)
    _check_ledger_history(entries)
    return entries


# ---------------------------------------------------------------------------
# journal reading / turn admissibility
# ---------------------------------------------------------------------------

def _read_journal(journal_path: Path) -> tuple[dict, list[dict]]:
    """Reuse the journal module's own verify/audit/read helpers."""
    try:
        status = J.audit_status(journal_path)
    except J.JournalIntegrityError as exc:
        raise ConsistencyError(ERR_JOURNAL_CHAIN, str(exc)) from exc
    if not status["ok"]:
        raise ConsistencyError(ERR_JOURNAL_CHAIN, status["detail"])
    try:
        records = J.EvidenceJournal(journal_path).read_all()
    except J.JournalIntegrityError as exc:
        raise ConsistencyError(ERR_JOURNAL_CHAIN, str(exc)) from exc
    return status, records


def _finding_summary(record: F.FindingRecord) -> dict:
    """Fingerprint-only summary. Never carries description/evidence prose."""
    finding = record.finding
    links = []
    for ref in record.evidence_refs:
        link_key = getattr(ref, "link_key", None)
        digest = getattr(ref, "record_digest", None)
        if (isinstance(link_key, str) and link_key
                and isinstance(digest, str) and digest):
            links.append({"link_key": link_key, "record_digest": digest})
    links.sort(key=lambda x: x["link_key"])
    # A link_key with several different digests inside one record is invalid.
    seen_digests: dict[str, str] = {}
    for link in links:
        known = seen_digests.get(link["link_key"])
        if known is not None and known != link["record_digest"]:
            raise ConsistencyError(
                ERR_FINDING_RECORD,
                f"link_key {link['link_key']!r} carries conflicting "
                "record_digest values inside one record")
        seen_digests[link["link_key"]] = link["record_digest"]
    return {
        "finding_id": finding["finding_id"],
        "adapter_id": record.execution.adapter_id,
        "target_kind": record.execution.target_kind,
        "target": finding["target"],
        "severity": finding["severity"],
        "identity_digest": _identity_digest(finding),
        "verification_state": record.verification.state,
        "conclusion_state": record.conclusion.state,
        "evidence_links": links,
    }


def _parse_turn(evidence_dir: Path) -> dict:
    """Validate turn admissibility and extract the fingerprint summary."""
    journal_path = evidence_dir / "journal.jsonl"
    if not journal_path.exists():
        raise ConsistencyError(ERR_JOURNAL_MISSING, str(journal_path))
    status, records = _read_journal(journal_path)

    run_starts = [i for i, rec in enumerate(records)
                  if isinstance(rec, dict) and rec.get("event") == "run_start"]
    if not run_starts:
        raise ConsistencyError(ERR_RUN_START_MISSING, "no run_start event")
    if len(run_starts) > 1:
        raise ConsistencyError(ERR_RUN_START_AMBIGUOUS,
                               f"{len(run_starts)} run_start events")
    start_index = run_starts[0]
    turn_id = records[start_index].get("turn_id")
    if not isinstance(turn_id, str) or not turn_id:
        raise ConsistencyError(ERR_RUN_START_MISSING,
                               "run_start carries no non-empty turn_id")

    run_ends = [i for i, rec in enumerate(records)
                if isinstance(rec, dict) and rec.get("event") == "run_end"]
    if not run_ends or run_ends[-1] < start_index:
        raise ConsistencyError(ERR_RUN_END_MISSING,
                               "no run_end event after run_start")

    step_starts: dict[str, int] = {}
    for i, rec in enumerate(records):
        if not isinstance(rec, dict) or rec.get("event") != "step_start":
            continue
        sid = rec.get("id")
        if isinstance(sid, str) and sid and sid not in step_starts:
            step_starts[sid] = i

    summaries: list[dict] = []
    seen_ids: set[str] = set()
    completed_steps: list[tuple[str, list[dict]]] = []
    for i, rec in enumerate(records):
        if not isinstance(rec, dict) or rec.get("event") != "step_end":
            continue
        sid = rec.get("id")
        paired = isinstance(sid, str) and sid in step_starts
        raw_findings = rec.get("findings")
        if raw_findings is None:
            raw_findings = []
        if not isinstance(raw_findings, list):
            raise ConsistencyError(ERR_FINDING_RECORD,
                                   f"step_end {sid!r}: findings must be a "
                                   "list")
        parsed: list[dict] = []
        for raw in raw_findings:
            try:
                record = F.read_finding_record(raw)
            except F.FindingError as exc:
                raise ConsistencyError(
                    ERR_FINDING_RECORD,
                    f"step_end {sid!r}: strict read path rejected a record: "
                    f"{exc}") from exc
            summary = _finding_summary(record)
            if summary["finding_id"] in seen_ids:
                raise ConsistencyError(
                    ERR_FINDING_ID_DUPLICATE,
                    f"finding_id {summary['finding_id']!r} appears more than "
                    "once in this turn")
            seen_ids.add(summary["finding_id"])
            parsed.append(summary)
        summaries.extend(parsed)
        if paired and rec.get("status") == "COMPLETED":
            completed_steps.append((sid, parsed))

    summaries.sort(key=lambda x: (x["finding_id"], x["identity_digest"]))

    completed_keys: set[tuple[str, str, str]] = set()
    for _sid, parsed in completed_steps:
        for summary in parsed:
            adapter_id = summary["adapter_id"]
            target_kind = summary["target_kind"]
            target = summary["target"]
            if (isinstance(adapter_id, str) and adapter_id
                    and isinstance(target_kind, str) and target_kind
                    and isinstance(target, str) and target):
                completed_keys.add((adapter_id, target_kind, target))

    try:
        file_sha = _sha256_hex(journal_path.read_bytes())
    except OSError as exc:
        raise ConsistencyError(ERR_JOURNAL_CHAIN, str(exc)) from exc

    return {
        "turn_id": turn_id,
        "journal_head": status["head"],
        "journal_event_count": status["count"],
        "journal_file_sha256": file_sha,
        "findings": summaries,
        "completed_keys": completed_keys,
    }


# ---------------------------------------------------------------------------
# adjudication
# ---------------------------------------------------------------------------

def _last_non_unknown(history: list[dict], field: str):
    """Most recent non-UNKNOWN state for one finding, in ledger seq order."""
    for item in reversed(history):
        state = item[field]
        if state != "UNKNOWN":
            return state
    return None


def _history_by_finding(entries: list[dict]) -> dict[str, list[dict]]:
    out: dict[str, list[dict]] = {}
    for entry in entries:
        for item in entry["findings"]:
            out.setdefault(item["finding_id"], []).append(item)
    return out


def _adjudicate(turn: dict, entries: list[dict]) -> dict:
    """Apply invalid -> conflict -> review_required -> consistent."""
    current = turn["findings"]
    history = _history_by_finding(entries)
    history_ids = set(history)
    current_ids = {item["finding_id"] for item in current}

    items: list[dict] = []
    errors: list[str] = []

    def add(code: str, finding_id: str, detail: str) -> None:
        items.append({"code": code, "finding_id": finding_id or "",
                      "detail": detail})

    # ---- idempotency -----------------------------------------------------
    same_turn = [e for e in entries if e["turn_id"] == turn["turn_id"]]
    if same_turn:
        entry = same_turn[0]
        identical = (
            entry["journal_head"] == turn["journal_head"]
            and entry["journal_file_sha256"] == turn["journal_file_sha256"]
            and entry["findings"] == current
        )
        if identical:
            add("turn_already_recorded", turn["turn_id"],
                "turn_id already recorded with an identical journal head, "
                "file digest and finding summary")
            return _result("consistent", turn, entries, appended=False,
                           items=items, errors=errors)
        add("duplicate_turn_id", turn["turn_id"],
            "turn_id already recorded with a different journal head, file "
            "digest or finding summary")
        return _result("conflict", turn, entries, appended=False,
                       items=items, errors=errors)

    # ---- conflicts -------------------------------------------------------
    conflicts: list[dict] = []
    for item in current:
        fid = item["finding_id"]
        hist = history.get(fid, [])
        if hist:
            known_identity = hist[0]["identity_digest"]
            if known_identity != item["identity_digest"]:
                conflicts.append({
                    "code": "finding_identity_mismatch",
                    "finding_id": fid,
                    "detail": "identity digest differs from ledger history",
                })
                continue
            for field, code, terminal in (
                ("verification_state", "verification_state_conflict",
                 VERIFICATION_TERMINAL),
                ("conclusion_state", "conclusion_state_conflict",
                 CONCLUSION_TERMINAL),
            ):
                prior = _last_non_unknown(hist, field)
                now = item[field]
                if now == "UNKNOWN" or prior is None or prior == "UNKNOWN":
                    continue
                if prior in terminal and now != prior:
                    conflicts.append({
                        "code": code,
                        "finding_id": fid,
                        "detail": f"{field}: history {prior} vs current {now}",
                    })
            if any(c["finding_id"] == fid for c in conflicts):
                continue
            prior_links: dict[str, str] = {}
            for hist_item in hist:
                for link in hist_item["evidence_links"]:
                    prior_links.setdefault(link["link_key"],
                                           link["record_digest"])
            for link in item["evidence_links"]:
                known = prior_links.get(link["link_key"])
                if known is not None and known != link["record_digest"]:
                    conflicts.append({
                        "code": "evidence_link_mismatch",
                        "finding_id": fid,
                        "detail": f"link_key {link['link_key']!r} digest "
                        "differs from ledger history",
                    })
                    break

    if conflicts:
        for conflict in conflicts:
            add(conflict["code"], conflict["finding_id"], conflict["detail"])
        return _result("conflict", turn, entries, appended=False,
                       items=items, errors=errors, conflicts=conflicts)

    # ---- review / informational -----------------------------------------
    review_items: list[dict] = []
    prior_not_reexamined: list[dict] = []
    for fid in sorted(history_ids - current_ids):
        hist = history[fid]
        last = hist[-1]
        key = (last["adapter_id"], last["target_kind"], last["target"])
        if key in turn["completed_keys"]:
            review_items.append({
                "finding_id": fid,
                "key": key,
            })
            add("prior_absent_after_completion", fid,
                "historical finding absent while the same "
                "(adapter_id, target_kind, target) was re-examined and "
                "COMPLETED in this turn")
        else:
            prior_not_reexamined.append({"finding_id": fid, "key": key})
            add("prior_not_reexamined", fid,
                "historical finding absent and no matching COMPLETED "
                "re-examination in this turn")

    for item in current:
        fid = item["finding_id"]
        if fid not in history_ids:
            add("new_finding", fid, "finding_id not present in ledger history")
            continue
        add("reobserved", fid, "finding_id reobserved in this turn")
        for field in ("verification_state", "conclusion_state"):
            prior = _last_non_unknown(history[fid], field)
            now = item[field]
            if prior is not None and prior != "UNKNOWN" and now != prior:
                add("state_transition", fid,
                    f"{field}: {prior} -> {now}")

    counts = {
        "current_findings": len(current),
        "reobserved": sum(1 for i in current if i["finding_id"] in history_ids),
        "new_findings": sum(1 for i in current
                            if i["finding_id"] not in history_ids),
        "prior_absent_after_completion": len(review_items),
        "prior_not_reexamined": len(prior_not_reexamined),
        "conflicts": 0,
        "review_items": len(review_items),
    }
    verdict = "review_required" if review_items else "consistent"
    return _result(verdict, turn, entries, appended=True, items=items,
                   errors=errors, counts=counts)


def _result(verdict: str, turn: dict, entries: list[dict], *,
            appended: bool, items: list[dict], errors: list[str],
            conflicts: list[dict] | None = None,
            counts: dict | None = None) -> dict:
    items = sorted(items, key=lambda x: (x["code"], x["finding_id"],
                                         x["detail"]))
    if counts is None:
        counts = {
            "current_findings": len(turn.get("findings", [])),
            "reobserved": 0,
            "new_findings": 0,
            "prior_absent_after_completion": 0,
            "prior_not_reexamined": 0,
            "conflicts": len(conflicts or []),
            "review_items": 0,
        }
    return {
        "schema": REPORT_SCHEMA,
        "verdict": verdict,
        "exit_code": EXIT_BY_VERDICT[verdict],
        "turn_id": turn.get("turn_id"),
        "journal_head": turn.get("journal_head"),
        "ledger_before_entries": len(entries),
        "ledger_appended": appended,
        "ledger_entry_seq": None,
        "ledger_entry_hash": None,
        "counts": counts,
        "items": items,
        "errors": sorted(set(errors)),
    }


# ---------------------------------------------------------------------------
# ledger append / report write
# ---------------------------------------------------------------------------

def _append_ledger(path: Path, entries: list[dict], turn: dict) -> dict:
    """Append one line atomically; old entry bytes are preserved verbatim."""
    entry = {
        "schema": LEDGER_SCHEMA,
        "seq": len(entries) + 1,
        "prev": entries[-1]["h"] if entries else GENESIS_PREV,
        "recorded_at": J.utcnow(),
        "turn_id": turn["turn_id"],
        "journal_head": turn["journal_head"],
        "journal_event_count": turn["journal_event_count"],
        "journal_file_sha256": turn["journal_file_sha256"],
        "findings": turn["findings"],
    }
    entry["h"] = _entry_hash(entry)

    old_bytes = path.read_bytes() if path.exists() else b""
    if old_bytes and not old_bytes.endswith(b"\n"):
        old_bytes += b"\n"
    line = json.dumps(entry, ensure_ascii=False, sort_keys=True) + "\n"
    data = old_bytes + line.encode("utf-8")

    fd, tmp_name = tempfile.mkstemp(dir=str(path.parent),
                                    prefix=".cec-ledger-", suffix=".tmp")
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
        os.replace(tmp_name, path)
    except BaseException:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise
    return entry


def _write_report(path: Path, report: dict) -> None:
    """Exclusive create: an existing report is never overwritten."""
    payload = json.dumps(report, ensure_ascii=False, sort_keys=True) + "\n"
    fd, tmp_name = tempfile.mkstemp(dir=str(path.parent),
                                    prefix=".cec-report-", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(payload)
        os.replace(tmp_name, path)
    except BaseException:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


# ---------------------------------------------------------------------------
# path safety
# ---------------------------------------------------------------------------

def _resolve(path_str: str) -> Path:
    return Path(path_str).expanduser().resolve()


def _is_inside(child: Path, parent: Path) -> bool:
    try:
        child.relative_to(parent)
        return True
    except ValueError:
        return False


def _check_paths(evidence_dir: Path, ledger: Path, report: Path | None,
                 journal: Path) -> None:
    if ledger == journal:
        raise ConsistencyError(ERR_PATH_CONFLICT,
                               "ledger path equals the current journal")
    if report is not None:
        if report == journal:
            raise ConsistencyError(ERR_PATH_CONFLICT,
                                   "report path equals the current journal")
        if report == ledger:
            raise ConsistencyError(ERR_PATH_CONFLICT,
                                   "report path equals the ledger path")
        if _is_inside(report, evidence_dir):
            raise ConsistencyError(ERR_PATH_CONFLICT,
                                   "report path is inside the current "
                                   "evidence directory")
    if _is_inside(ledger, evidence_dir):
        raise ConsistencyError(ERR_PATH_CONFLICT,
                               "ledger path is inside the current evidence "
                               "directory")
    if not ledger.parent.is_dir():
        raise ConsistencyError(ERR_LEDGER_PARENT,
                               f"ledger parent directory does not exist: "
                               f"{ledger.parent}")
    if report is not None and report.exists():
        raise ConsistencyError(ERR_REPORT_EXISTS,
                               f"report already exists: {report}")


# ---------------------------------------------------------------------------
# entry point
# ---------------------------------------------------------------------------

def run(current_evidence_dir: str, ledger: str,
        report: str | None = None) -> tuple[dict, int]:
    """Execute one CEC adjudication. Returns (report, exit_code)."""
    evidence_dir = _resolve(current_evidence_dir)
    ledger_path = _resolve(ledger)
    report_path = _resolve(report) if report is not None else None
    journal_path = evidence_dir / "journal.jsonl"

    if not evidence_dir.is_dir():
        return _invalid(None, None, ERR_JOURNAL_MISSING,
                        f"evidence directory does not exist: {evidence_dir}")
    try:
        _check_paths(evidence_dir, ledger_path, report_path, journal_path)
    except ConsistencyError as exc:
        return _invalid(None, None, exc.token, exc.detail)

    try:
        entries = load_ledger(ledger_path)
    except ConsistencyError as exc:
        return _invalid(None, None, exc.token, exc.detail)

    try:
        turn = _parse_turn(evidence_dir)
    except ConsistencyError as exc:
        return _invalid(None, None, exc.token, exc.detail)

    result = _adjudicate(turn, entries)

    if result["verdict"] in ("consistent", "review_required") \
            and result["ledger_appended"]:
        try:
            entry = _append_ledger(ledger_path, entries, turn)
        except OSError as exc:
            return _invalid(turn, entries, ERR_LEDGER_UNREADABLE,
                            f"ledger append failed: {exc}")
        result["ledger_entry_seq"] = entry["seq"]
        result["ledger_entry_hash"] = entry["h"]

    if report_path is not None:
        try:
            _write_report(report_path, result)
        except OSError as exc:
            result["errors"] = sorted(set(result["errors"]
                                          + [ERR_REPORT_WRITE]))
            result["verdict"] = "invalid"
            result["exit_code"] = EXIT_BY_VERDICT["invalid"]

    return result, result["exit_code"]


def _invalid(turn: dict | None, entries: list[dict] | None, token: str,
             detail: str) -> tuple[dict, int]:
    report = {
        "schema": REPORT_SCHEMA,
        "verdict": "invalid",
        "exit_code": EXIT_BY_VERDICT["invalid"],
        "turn_id": turn.get("turn_id") if turn else None,
        "journal_head": turn.get("journal_head") if turn else None,
        "ledger_before_entries": len(entries) if entries is not None else 0,
        "ledger_appended": False,
        "ledger_entry_seq": None,
        "ledger_entry_hash": None,
        "counts": {key: 0 for key in sorted(COUNT_KEYS)},
        "items": [],
        "errors": [token],
    }
    return report, report["exit_code"]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="vuln_hunter.evidence_consistency",
        description="Cross-turn Evidence Consistency auditor (read-only).")
    parser.add_argument("--current-evidence-dir", required=True,
                        help="evidence directory containing journal.jsonl")
    parser.add_argument("--ledger", required=True,
                        help="CEC ledger path (parent directory must exist)")
    parser.add_argument("--report", default=None,
                        help="optional report path (exclusive create)")
    args = parser.parse_args(argv)

    report, exit_code = run(args.current_evidence_dir, args.ledger,
                            args.report)
    sys.stdout.write(json.dumps(report, ensure_ascii=False,
                                sort_keys=True) + "\n")
    sys.stdout.flush()
    return exit_code


__all__ = [
    "LEDGER_SCHEMA", "REPORT_SCHEMA", "GENESIS_PREV",
    "ConsistencyError", "load_ledger", "run", "main",
]


if __name__ == "__main__":  # pragma: no cover - manual entry
    sys.exit(main())
