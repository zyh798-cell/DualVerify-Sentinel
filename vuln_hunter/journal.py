"""Evidence journal: append-only, hash-chained JSONL (one line per event).

Integrity model (S1):
- Every record carries `seq` (0-based), `prev` (chain hash of the previous
  record; "0"*64 for the genesis record) and `h` (sha256 over the canonical
  JSON of {"seq", "prev", "rec"}).
- `verify(path)` recomputes the whole chain and reports the first bad seq.
- `head(path)` returns the chain anchor (last record's `h`) so an operator can
  store it externally; with an external anchor, tail truncation IS detectable
  (a truncated file has a different head). Without an external anchor,
  truncation of the tail is NOT detectable — this is documented honestly.

Fail-closed behaviour:
- Appending to a journal whose last line is corrupt/tampered raises
  JournalIntegrityError instead of continuing the chain from bad state.
- Write errors (OSError) propagate to the caller: a step that cannot be
  journaled fails loudly — journal failures are never swallowed.

Legacy records (no seq/prev/h, e.g. written before S1) make verify() report
`UNVERIFIED` for that seq; they do not break the chain after them because
their stored `h` is absent — verify treats a legacy record as a break point
and reports it (fail-closed reporting, never silent success).

Single-process only: no file locking. Concurrent writers corrupt the chain.
"""
import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path

from .evidence_link import (
    build_finding_index_record,
    validate_finding_index_record,
)

GENESIS_PREV = "0" * 64


def utcnow() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


class JournalIntegrityError(Exception):
    """The on-disk journal failed integrity validation (corrupt/tampered)."""


_EVIDENCE_REF_KEYS = frozenset({
    "state", "record_digest", "evidence_kind", "evidence_path",
    "journal_seq", "journal_h", "index_seq", "index_h",
    "link_key", "linked_at", "failure_reason",
})
_EVIDENCE_REF_STR_OR_NULL = ("state", "record_digest", "evidence_kind",
                             "evidence_path", "journal_h", "index_h",
                             "link_key", "linked_at", "failure_reason")
_EVIDENCE_REF_INT_OR_NULL = ("journal_seq", "index_seq")


def _validate_evidence_ref_dict(d: dict) -> None:
    """Structural contract check for a serialised evidence reference.

    Enforced on EVERY input (EvidenceRef instances pass through to_dict()
    first, so they are validated by the same rules). Fail-closed: missing
    fields, wrong types or non-JSON values raise TypeError and can never
    enter the chain silently. The key set is exactly EvidenceRef.to_dict()'s,
    so legal references keep their existing serialisation semantics.
    """
    if not isinstance(d, dict):
        raise TypeError(
            f"evidence ref must be a dict, got {type(d).__name__}")
    keys = set(d)
    missing = _EVIDENCE_REF_KEYS - keys
    unknown = keys - _EVIDENCE_REF_KEYS
    if missing or unknown:
        raise TypeError(
            "evidence ref field mismatch "
            f"(missing={sorted(missing)}, unknown={sorted(unknown)}); "
            f"expected exactly {sorted(_EVIDENCE_REF_KEYS)}")
    for k in _EVIDENCE_REF_STR_OR_NULL:
        v = d[k]
        if v is not None and not isinstance(v, str):
            raise TypeError(f"evidence ref {k!r} must be str or null, "
                            f"got {type(v).__name__}")
    for k in _EVIDENCE_REF_INT_OR_NULL:
        v = d[k]
        if v is not None and (isinstance(v, bool) or not isinstance(v, int)):
            raise TypeError(f"evidence ref {k!r} must be int or null, "
                            f"got {type(v).__name__}")


def normalize_evidence_ref(ref) -> dict:
    """Normalise one evidence reference into the exact dict shape produced by
    findings.EvidenceRef.to_dict().

    Accepts an EvidenceRef instance (or any object exposing to_dict()) or an
    already-serialised dict; BOTH go through the same structural validation,
    so a hand-written dict can never bypass what a real EvidenceRef satisfies.
    Fail-closed: anything that is not an evidence reference raises TypeError,
    so a malformed reference can never enter the chain silently.

    S2-a wiring only: this does NOT backfill journal_seq/journal_h/index_*.
    The two-phase Journal association belongs to S2-b and stays out of scope.
    """
    if isinstance(ref, dict):
        d = dict(ref)
    else:
        to_dict = getattr(ref, "to_dict", None)
        if not callable(to_dict):
            raise TypeError(
                "evidence ref must be an EvidenceRef or a dict, got "
                f"{type(ref).__name__}")
        d = to_dict()
    _validate_evidence_ref_dict(d)
    try:
        json.dumps(d, sort_keys=True, ensure_ascii=False)
    except (TypeError, ValueError) as exc:
        raise TypeError(f"evidence ref is not JSON-serialisable: {exc}") from exc
    return d


def _canonical(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, ensure_ascii=False).encode("utf-8")


def _record_hash(seq: int, prev: str, rec: dict) -> str:
    return hashlib.sha256(
        _canonical({"seq": seq, "prev": prev, "rec": rec})
    ).hexdigest()


def _parse(path: Path) -> list[dict]:
    """Read all records. Raises JournalIntegrityError on unreadable JSON."""
    if not path.exists():
        return []
    out = []
    text = path.read_text(encoding="utf-8")
    for lineno, line in enumerate(text.splitlines(), 1):
        line = line.strip()
        if not line:
            continue
        try:
            out.append(json.loads(line))
        except ValueError as exc:
            raise JournalIntegrityError(
                f"{path}: line {lineno} is not valid JSON: {exc}"
            ) from exc
    return out


def verify(path) -> tuple[bool, int | None, str]:
    """Verify the hash chain of a journal file.

    Returns (ok, first_bad_seq, detail). ok=True means every record's chain
    hash recomputes correctly. Legacy records (missing seq/prev/h) are
    reported as UNVERIFIED at their position — never silently accepted.
    """
    path = Path(path)
    recs = _parse(path)
    prev = GENESIS_PREV
    for i, rec in enumerate(recs):
        seq = rec.get("seq")
        if not isinstance(seq, int) or seq != i:
            return False, i, f"seq missing/out of order at line {i + 1}"
        if rec.get("prev") != prev:
            return False, i, f"prev-hash mismatch at seq {i} (chain broken)"
        if "h" not in rec or "rec" not in rec:
            return False, i, f"legacy/unhashed record at seq {i} (UNVERIFIED)"
        expect = _record_hash(seq, prev, rec["rec"])
        if rec["h"] != expect:
            return False, i, f"hash mismatch at seq {i} (record tampered)"
        prev = rec["h"]
    return True, None, f"chain OK ({len(recs)} record(s))"


def head(path) -> str | None:
    """Chain anchor: the `h` of the last record, or None for an empty journal.

    Store this value externally (e.g. in the run report) to make tail
    truncation detectable later."""
    recs = _parse(Path(path))
    return recs[-1].get("h") if recs else None


def audit_status(path) -> dict:
    """One-call audit snapshot: chain verification, head anchor and count.

    Returns {"ok": bool, "detail": str, "head": str|None, "count": int}.
    Raises JournalIntegrityError only for unreadable JSON (verify() itself
    reports structural/tamper problems via ok=False without raising)."""
    path = Path(path)
    recs = _parse(path)  # may raise JournalIntegrityError (corrupt JSON)
    ok, bad, detail = verify(path)
    return {
        "ok": ok,
        "detail": detail,
        "head": recs[-1].get("h") if recs else None,
        "count": len(recs),
    }


class EvidenceJournal:
    def __init__(self, jsonl_path):
        self.path = Path(jsonl_path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._seq = -1
        self._prev = GENESIS_PREV
        if self.path.exists():
            recs = _parse(self.path)
            if recs:
                ok, bad, detail = verify(self.path)
                if not ok:
                    raise JournalIntegrityError(
                        f"refusing to append to journal that fails integrity: {detail}"
                    )
                self._seq = recs[-1]["seq"]
                self._prev = recs[-1]["h"]

    def append(self, event: str, **fields) -> dict:
        """Append one event as a chained record. Write errors propagate to
        the caller (fail-closed: an unwritable journal aborts the run)."""
        seq = self._seq + 1
        inner = {"ts": utcnow(), "event": event, **fields}
        line = {
            "seq": seq,
            "prev": self._prev,
            "rec": inner,
            "h": _record_hash(seq, self._prev, inner),
        }
        with open(self.path, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(line, ensure_ascii=False) + "\n")
        self._seq = seq
        self._prev = line["h"]
        return inner

    def append_evidence(self, event: str, refs=None, **fields) -> dict:
        """Append one event carrying a normalised `evidence_refs` list.

        S2-a wiring: `refs` is an iterable of findings.EvidenceRef instances
        (or already-serialised dicts); every entry is passed through
        normalize_evidence_ref(), so the journalled payload carries exactly
        EvidenceRef.to_dict(). The key is ALWAYS present — an empty list when
        refs is None/empty — so consumers never have to guess whether the
        event carries evidence. Two-phase association fields (journal_seq,
        journal_h, index_*) are NOT backfilled here; that belongs to S2-b.
        Write/integrity behaviour is identical to append().
        """
        if refs is None:
            refs = []
        if isinstance(refs, (str, bytes)) or isinstance(refs, dict):
            raise TypeError(
                "refs must be an iterable of evidence references, got "
                f"{type(refs).__name__}")
        normalized = [normalize_evidence_ref(r) for r in refs]
        return self.append(event, evidence_refs=normalized, **fields)

    def last_identity(self) -> tuple[int, str]:
        """Return the chain identity (seq, h) of the most recently appended
        event, or (-1, GENESIS_PREV) for an empty journal.

        S2-b wiring: lets the runner learn the REAL seq/h of the step_end it
        just appended (read from the in-memory chain cursor, never fabricated
        and never re-read from disk) so it can bind finding_index events to
        that exact event."""
        return self._seq, self._prev

    def append_finding_index(self, link_key, journal_seq, journal_h,
                             finding_ordinal, linked_at) -> tuple[int, str]:
        """Append one S2-b ``finding_index`` event; return its own (seq, h).

        The 8-key payload is built and strictly validated by evidence_link
        BEFORE anything is written, so a non-conforming input raises
        TypeError and leaves the chain untouched. The write itself reuses the
        generic append(), so write/integrity behaviour is identical. The
        returned identity is the NEW event's own seq/h, taken from the chain
        cursor after the append (never a guessed or caller-supplied value)."""
        payload = build_finding_index_record(
            link_key, journal_seq, journal_h, finding_ordinal, linked_at)
        validate_finding_index_record(payload)
        fields = {k: v for k, v in payload.items() if k != "event"}
        self.append(payload["event"], **fields)
        return self._seq, self._prev

    def read_all(self) -> list[dict]:
        """Return the inner records (ts/event/fields) in file order.
        Raises JournalIntegrityError on corrupt JSON (fail-closed)."""
        return [line["rec"] if "rec" in line else line for line in _parse(self.path)]

    def head(self) -> str | None:
        return head(self.path)

    def verify(self) -> tuple[bool, int | None, str]:
        return verify(self.path)

    def audit_status(self) -> dict:
        return audit_status(self.path)
