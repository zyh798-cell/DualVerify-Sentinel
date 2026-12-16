"""S2-b evidence-link primitives -- 8-key schema (preparation slice).

This module defines the S2-b association identifier (``link_key``) and the
``finding_index`` event schema. It is deliberately wiring-free and
state-machine-free:

* APPEND-ONLY: nothing here rewrites or backfills an already-written
  ``step_end`` event. A ``finding_index`` record is a NEW event; the
  ``step_end`` payload is never touched (rewriting it would change its hash
  and break the chain).
* PURE: no file I/O, no network, no clock reads. ``linked_at`` is always an
  explicit caller-supplied argument, so results are deterministic.
* FAIL-CLOSED: any non-conforming input raises ``TypeError``. This module
  never silently downgrades, never fills in defaults, and never fabricates a
  value.
* NAMESPACE: ``journal_h`` is a Journal EVENT hash. It is NOT the same
  namespace as ``record_digest`` (the sha256 of the ORIGINAL OBSERVATION
  record). This module only handles ``journal_h``; ``record_digest`` is a
  findings-side handle and must never be passed off as a ``journal_h``.

SCHEMA (exactly 8 keys)
    {"event": "finding_index",
     "link_key": str,
     "journal_seq": int,
     "journal_h": str,
     "finding_ordinal": int,
     "linked_at": str,
     "state": "PENDING",
     "failure_reason": None}

    ``index_seq`` / ``index_h`` are intentionally ABSENT. An event hash
    depends on the event content; embedding the event's own seq/h inside its
    payload would create a circular dependency with no self-consistent hash.
    The ``finding_index`` event's own journal seq/h IS its event identity;
    the forward association is established via ``link_key`` -> event identity.

CANONICAL JSON (normative definition)
    1. Encoding is UTF-8.
    2. ``ensure_ascii=False``.
    3. Key order is fixed to: ``v``, ``journal_seq``, ``journal_h``,
       ``finding_ordinal``.
    4. ``separators=(",", ":")`` -- no extra whitespace is permitted.
    5. ``v`` is the integer 1, taken from ``LINK_KEY_VERSION``.
    6. SHA-256 output is 64 lowercase hex characters.
    7. No third-party JSON canonicalization library is used.

STATUS
    ``PENDING`` is a FIXED PLACEHOLDER of the current schema. It does NOT
    mean a business state machine exists. No state transition, no
    association confirmation, and no failure transition is implemented in
    this slice. Do not claim otherwise.

S2-b WIRING (implemented)
    The ``finding_index`` event is wired in production:
      * Journal side: ``journal.EvidenceJournal.append_finding_index(...)``
        builds and strictly validates the 8-key payload, appends it through
        the generic ``append()`` path, and returns the new event's own
        ``(seq, h)``.
      * Runner side: ``runner.Executor._append_step_end(...)`` appends the
        ``step_end`` event, reads its real ``(seq, h)`` from the journal's
        chain cursor, and appends one ``finding_index`` per finding, in list
        order, with an explicit caller-supplied ``linked_at``.
      * Consumer side: recompute ``link_key`` from
        ``(journal_seq, journal_h, finding_ordinal)`` using the SAME canonical
        JSON rule defined above to locate the ``finding_index`` event identity
        and establish the ``step_end`` -> ``finding_index`` forward
        association.

    ``finding_ordinal`` is the 0-based position of a finding in the source
    ``findings`` list: the first finding has ordinal 0, the second 1, and so
    on. It is a non-negative integer; a value below 0 is rejected. It is NOT a
    1-based sequence number.

    ``link_key`` is derived from exactly ``(journal_seq, journal_h,
    finding_ordinal)``. A consumer MUST recompute it with the same canonical
    rule; any other rule yields a different key and breaks the association.

    Concurrency scope: ``EvidenceJournal`` is a single-instance,
    single-writer model. It does NOT promise safe concurrent append to the
    same journal file from multiple instances or multiple processes.

    ``state`` stays the fixed placeholder ``"PENDING"``. It does NOT mean the
    association has been confirmed, and it MUST NOT be treated as a
    verification-success flag.
"""
from __future__ import annotations

import hashlib
import json
import re
from datetime import datetime

LINK_KEY_VERSION = 1

# Exact key set of the finding_index record schema (no more, no fewer).
_FINDING_INDEX_KEYS = (
    "event", "link_key", "journal_seq", "journal_h", "finding_ordinal",
    "linked_at", "state", "failure_reason",
)

# fullmatch() is used instead of '$' so a trailing newline cannot sneak in.
_HEX64_RE = re.compile(r"[0-9a-f]{64}")


def _require_int(name: str, value, *, minimum: int = 0) -> int:
    """Require a real int (bool is explicitly rejected) with a lower bound."""
    if isinstance(value, bool) or not isinstance(value, int):
        raise TypeError(f"{name} must be an int, got {type(value).__name__}")
    if value < minimum:
        raise TypeError(f"{name} must be >= {minimum}, got {value}")
    return value


def _require_hex64(name: str, value) -> str:
    """Require exactly 64 lowercase hex characters (no spaces, no uppercase)."""
    if not isinstance(value, str):
        raise TypeError(f"{name} must be a str, got {type(value).__name__}")
    if _HEX64_RE.fullmatch(value) is None:
        raise TypeError(
            f"{name} must be 64 lowercase hex characters, got {value!r}")
    return value


def _require_linked_at(value) -> str:
    """Require an ISO8601 string that carries an explicit timezone offset."""
    if not isinstance(value, str):
        raise TypeError(f"linked_at must be a str, got {type(value).__name__}")
    text = value
    # datetime.fromisoformat() only accepts 'Z' from Python 3.11; normalise it
    # so the same rule holds on 3.10 (this project requires >=3.10).
    if text.endswith(("Z", "z")):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError as exc:
        raise TypeError(
            f"linked_at must be an ISO8601 string, got {value!r}") from exc
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise TypeError(
            f"linked_at must include a timezone offset, got {value!r}")
    return value


def make_link_key(journal_seq, journal_h, finding_ordinal) -> str:
    """Return the deterministic S2-b link key (sha256, 64 lowercase hex).

    Canonical JSON follows the normative definition in the module docstring:
    UTF-8, ``ensure_ascii=False``, fixed key order v / journal_seq /
    journal_h / finding_ordinal, compact separators. ``journal_seq`` and
    ``finding_ordinal`` must be ints (bools rejected) >= 0; ``journal_h``
    must be a 64-character lowercase hex Journal event hash. Any violation
    raises ``TypeError``.
    """
    _require_int("journal_seq", journal_seq)
    _require_hex64("journal_h", journal_h)
    _require_int("finding_ordinal", finding_ordinal)
    payload = {
        "v": LINK_KEY_VERSION,
        "journal_seq": journal_seq,
        "journal_h": journal_h,
        "finding_ordinal": finding_ordinal,
    }
    blob = json.dumps(payload, ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256(blob.encode("utf-8")).hexdigest()


def build_finding_index_record(link_key, journal_seq, journal_h,
                               finding_ordinal, linked_at) -> dict:
    """Build a ``finding_index`` record with the fixed 8-key schema.

    ``state`` is the fixed placeholder ``"PENDING"`` and ``failure_reason``
    is ``None`` (no state machine exists in this slice). ``linked_at`` must
    be an ISO8601 string with an explicit timezone offset. All invalid inputs
    raise ``TypeError``; nothing is defaulted.
    """
    _require_hex64("link_key", link_key)
    _require_int("journal_seq", journal_seq)
    _require_hex64("journal_h", journal_h)
    _require_int("finding_ordinal", finding_ordinal)
    _require_linked_at(linked_at)
    return {
        "event": "finding_index",
        "link_key": link_key,
        "journal_seq": journal_seq,
        "journal_h": journal_h,
        "finding_ordinal": finding_ordinal,
        "linked_at": linked_at,
        "state": "PENDING",
        "failure_reason": None,
    }


def validate_finding_index_record(rec) -> None:
    """Strictly validate a ``finding_index`` record; raise ``TypeError``.

    The key set must match exactly 8 keys (no missing keys, no extra keys --
    ``index_seq`` / ``index_h`` are therefore rejected as extras). Every
    field must have the correct type: ``event`` == ``"finding_index"``,
    ``link_key`` and ``journal_h`` match ``^[0-9a-f]{64}$``, ``journal_seq``
    and ``finding_ordinal`` are ints (bools rejected) >= 0, ``linked_at``
    carries a timezone offset, ``state`` == ``"PENDING"``, and
    ``failure_reason`` is ``None``. Returns ``None`` on success.
    """
    if not isinstance(rec, dict):
        raise TypeError(f"record must be a dict, got {type(rec).__name__}")
    keys = set(rec)
    expected = set(_FINDING_INDEX_KEYS)
    missing = expected - keys
    unknown = keys - expected
    if missing or unknown:
        raise TypeError(
            "finding_index record field mismatch "
            f"(missing={sorted(missing)}, unknown={sorted(unknown)}); "
            f"expected exactly {sorted(expected)}")
    if rec["event"] != "finding_index":
        raise TypeError(
            f"event must be 'finding_index', got {rec['event']!r}")
    _require_hex64("link_key", rec["link_key"])
    _require_int("journal_seq", rec["journal_seq"])
    _require_hex64("journal_h", rec["journal_h"])
    _require_int("finding_ordinal", rec["finding_ordinal"])
    _require_linked_at(rec["linked_at"])
    if rec["state"] != "PENDING":
        raise TypeError(f"state must be 'PENDING', got {rec['state']!r}")
    if rec["failure_reason"] is not None:
        raise TypeError(
            f"failure_reason must be None, got {rec['failure_reason']!r}")
    return None