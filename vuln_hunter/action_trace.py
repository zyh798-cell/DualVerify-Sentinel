"""Action Trace: immutable, redacted, per-attempt execution events.

Implements the V2P-D0 contract:

* ``action_started`` (12 fields) and ``action_finished`` (7 fields), written
  through ``journal.append()`` so they join the same hash chain as every other
  event (no parallel event store, no journal-schema change).
* Strict key validation (six rejection classes) BEFORE anything is written;
  any failure raises ``ActionTraceError`` and leaves the chain untouched.
* Recursive argument redaction with a stable placeholder vocabulary and an
  idempotence self-check (``args_redacted`` must be a fixed point).
* Process-local lifecycle state (``_pending`` / ``_finished`` / ``_issued``).

Deliberately NOT done here (see design §3.2): no other event names, no reading
or rewriting of existing events, no finding-index generation, no second ID
system, no change to the journal's chain structure.
"""
from __future__ import annotations

import hashlib
import json
import re
import secrets
from typing import Any

from .findings import canonical_id, redact_evidence
from .journal import utcnow as _journal_utcnow

ACTION_STARTED = "action_started"
ACTION_FINISHED = "action_finished"

AGENT_ID = "dvs-vuln-hunter-agent-v1"
REDACTION_POLICY_VERSION = "dvs-action-redaction-v1"

_MAX_DEPTH = 6
_CAP_ARGS = 256
_CAP_DETAIL = 200
_MAX_ID_RETRIES = 3
_HEX64 = re.compile(r"[0-9a-f]{64}")

# ``action_started`` field set (12).  ``timestamp`` is a contract field; the
# chain-level ``ts`` added by journal.append() is forced to the same value
# (see _append_action) so the two can never diverge.
_STARTED_KEYS = frozenset({
    "event", "action_id", "turn_id", "parent_action_id", "agent_id",
    "intent", "target", "args_digest", "args_redacted",
    "redaction_policy_version", "authz_decision", "timestamp",
})
_FINISHED_KEYS = frozenset({
    "event", "action_id", "turn_id", "result", "output_digest",
    "error_type", "timestamp",
})
_AUTHZ_KEYS = frozenset({
    "decision", "reason_code", "policy_id", "decided_at",
})

_DECISIONS = frozenset({"allow", "deny", "require_approval", "not_evaluated"})
_RESULTS = frozenset({"success", "failure", "timeout", "cancelled", "unknown"})
_ERROR_TYPES = frozenset({
    None, "adapter_failed", "timeout_initializing", "timeout_scanning",
    "timeout_unclassified", "authorization_window_expired", "adapter_refused",
    "cancelled", "unknown_status",
})
_REASON_CODES = frozenset({
    None, "adapter_empty", "target_not_allowed", "window_expired",
    "ack_error", "ticket_error", "risk_ceiling",
})

# Key-name sensitivity table (design §6.2).  Compared after normalisation
# (lower-case, "-" -> "_"); a key also matches when it ends with one of the
# suffixes below.
_SENSITIVE_KEYS = frozenset({
    "password", "passwd", "pwd", "secret", "token", "api_key", "apikey",
    "authorization", "auth", "cookie", "set_cookie", "credential",
    "credentials", "private_key", "access_key", "secret_key", "session",
    "session_id", "bearer",
})
_SENSITIVE_SUFFIXES = ("_token", "_key", "_secret", "_password")

_PLACEHOLDER_PREFIX = "[REDACTED:"
_TRUNCATION_MARK = "...[TRUNCATED]"
_DEPTH_MARK = "[DEPTH_LIMIT]"


class ActionTraceError(Exception):
    """Event construction/validation failed. Nothing is written (fail-closed)."""


# ---------------------------------------------------------------------------
# process-local lifecycle state (never persisted; design §7.1 / §10.2)
# ---------------------------------------------------------------------------
_pending: dict[str, dict] = {}      # action_id -> {turn_id, started_ts, emit_seq}
_finished: set[str] = set()         # action_ids that already have a finished
_issued: set[str] = set()           # action_ids generated in this process
_emit_seq = 0                       # monotonic emission counter (design §7.2)


def reset_state() -> None:
    """Clear all process-local state. Test/maintenance helper."""
    global _emit_seq
    _pending.clear()
    _finished.clear()
    _issued.clear()
    _emit_seq = 0


def _next_emit_seq() -> int:
    global _emit_seq
    _emit_seq += 1
    return _emit_seq


def _new_action_id() -> str:
    for _ in range(_MAX_ID_RETRIES):
        candidate = "act_" + secrets.token_hex(16)
        if candidate not in _issued:
            _issued.add(candidate)
            return candidate
    raise ActionTraceError(
        f"action_id collision after {_MAX_ID_RETRIES} retries")


def new_turn_id() -> str:
    """Generate the stable identifier of one top-level execution request.

    Deliberately independent of the CLI's second-resolution ``stamp``
    (design §4.1 field 3): two requests inside the same second must not share
    an id, so this is a CSPRNG token rather than a timestamp.
    """
    return "turn_" + secrets.token_hex(8)


# ---------------------------------------------------------------------------
# recursive redaction (design §6)
# ---------------------------------------------------------------------------
def _normalise_key(key) -> str:
    return str(key).lower().replace("-", "_")


def _is_sensitive_key(key) -> bool:
    normalised = _normalise_key(key)
    return (
        normalised in _SENSITIVE_KEYS
        or normalised.endswith(_SENSITIVE_SUFFIXES)
    )


def _redact_string(value: str) -> tuple[str, int]:
    safe, count = redact_evidence(value)
    if len(safe) > _CAP_ARGS and not safe.endswith(_TRUNCATION_MARK):
        safe = safe[:_CAP_ARGS] + _TRUNCATION_MARK
        count += 1
    return safe, count


def _redact_scalar(value) -> Any:
    if value is None or isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return value
    if isinstance(value, str):
        safe, _count = _redact_string(value)
        return safe
    if isinstance(value, (bytes, bytearray)):
        return {"__unserializable__": "bytes"}
    return {"__unserializable__": type(value).__name__}


def redact_value(value, key=None, depth: int = 0, seen=None):
    """Recursively redact ``value``. Returns ``(safe, redaction_count)``.

    ``redaction_count`` only counts changes actually made, so an already
    redacted structure is a fixed point (count 0) as required by §5.2.
    """
    if seen is None:
        seen = set()
    if depth > _MAX_DEPTH:
        return _DEPTH_MARK, 0
    if isinstance(value, dict):
        marker = id(value)
        if marker in seen:
            return {"__circular__": True}, 0
        seen = seen | {marker}
        out: dict = {}
        count = 0
        for k, v in value.items():
            if _is_sensitive_key(k):
                placeholder = f"[REDACTED:{k}]"
                if isinstance(v, str) and v.startswith(_PLACEHOLDER_PREFIX):
                    out[k] = v  # already redacted for this key
                else:
                    out[k] = placeholder
                    count += 1
            else:
                child, child_count = redact_value(v, k, depth + 1, seen)
                out[k] = child
                count += child_count
        return out, count
    if isinstance(value, (list, tuple)):
        marker = id(value)
        if marker in seen:
            return {"__circular__": True}, 0
        seen = seen | {marker}
        out_list = []
        count = 0
        for item in value:
            child, child_count = redact_value(item, None, depth + 1, seen)
            out_list.append(child)
            count += child_count
        return out_list, count
    if isinstance(value, str):
        return _redact_string(value)
    return _redact_scalar(value), 0


def redact_args(payload) -> tuple[dict, int]:
    """Redact a tool-argument object. Top level must be a dict (§5.2)."""
    if not isinstance(payload, dict):
        raise ActionTraceError(
            "args payload must be a dict, got " f"{type(payload).__name__}")
    safe, count = redact_value(payload)
    return safe, count


# ---------------------------------------------------------------------------
# output projection (design §4.6)
# ---------------------------------------------------------------------------
def _as_getter(result):
    if isinstance(result, dict):
        return result.get
    return lambda key, default=None: getattr(result, key, default)


def _json_safe(value, depth: int = 0, seen=None):
    """Type-normalise without key-name redaction (meta is diagnostics)."""
    if seen is None:
        seen = set()
    if depth > _MAX_DEPTH:
        return _DEPTH_MARK
    if value is None or isinstance(value, bool):
        return value
    if isinstance(value, (int, float, str)):
        return value
    if isinstance(value, dict):
        marker = id(value)
        if marker in seen:
            return {"__circular__": True}
        seen = seen | {marker}
        return {k: _json_safe(v, depth + 1, seen) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        marker = id(value)
        if marker in seen:
            return {"__circular__": True}
        seen = seen | {marker}
        return [_json_safe(v, depth + 1, seen) for v in value]
    if isinstance(value, (bytes, bytearray)):
        return {"__unserializable__": "bytes"}
    return {"__unserializable__": type(value).__name__}


def project_output(result) -> dict:
    """Normalised AdapterResult projection hashed into ``output_digest``."""
    get = _as_getter(result)
    raw_findings = get("findings") or []
    projected_findings = []
    for finding in raw_findings:
        if isinstance(finding, dict):
            projected_findings.append({
                "finding_id": finding.get("finding_id"),
                "severity": finding.get("severity"),
                "target": finding.get("target"),
                "location": finding.get("location"),
            })
        else:
            projected_findings.append({
                "finding_id": None, "severity": None,
                "target": None, "location": None,
            })
    raw_detail = get("detail") or ""
    safe_detail, _ = redact_evidence(str(raw_detail))
    if len(safe_detail) > _CAP_DETAIL:
        safe_detail = safe_detail[:_CAP_DETAIL]
    return {
        "status": get("status"),
        "ok": bool(get("ok")),
        "detail": safe_detail,
        "no_retry": bool(get("no_retry")),
        "quarantine": bool(get("quarantine")),
        "findings": projected_findings,
        "meta": _json_safe(get("meta") or {}),
    }


def output_digest(result) -> str:
    return hashlib.sha256(canonical_id(project_output(result))).hexdigest()


_STATUS_MAP = {
    "COMPLETED": ("success", None),
    "FAILED": ("failure", "adapter_failed"),
    "TIMEOUT_INITIALIZING": ("timeout", "timeout_initializing"),
    "TIMEOUT_SCANNING": ("timeout", "timeout_scanning"),
    "TIMEOUT_UNCLASSIFIED": ("timeout", "timeout_unclassified"),
    "ABORTED": ("cancelled", "authorization_window_expired"),
    "REFUSED": ("cancelled", "adapter_refused"),
    "CANCELLED": ("cancelled", "cancelled"),
}


def classify_status(status: str) -> tuple[str, str | None]:
    """Map AdapterResult.status onto (result, error_type) — design §4.7."""
    if status in _STATUS_MAP:
        return _STATUS_MAP[status]
    if isinstance(status, str) and status.startswith("TIMEOUT"):
        return ("timeout", "timeout_unclassified")
    return ("unknown", "unknown_status")


# ---------------------------------------------------------------------------
# strict validation (design §5)
# ---------------------------------------------------------------------------
def _validate_key_set(payload: dict, required: frozenset, event: str) -> None:
    missing = required - set(payload)
    unknown = set(payload) - required
    if missing:
        raise ActionTraceError(
            f"{event}: missing required field(s): {sorted(missing)}")
    if unknown:
        raise ActionTraceError(
            f"{event}: unknown field(s): {sorted(unknown)}")


def _require_type(payload: dict, key: str, kinds, allow_none: bool,
                   event: str) -> None:
    value = payload[key]
    if value is None:
        if allow_none:
            return
        raise ActionTraceError(f"{event}: {key} must not be null")
    if isinstance(kinds, tuple):
        ok = any(isinstance(value, k) for k in kinds)
    else:
        ok = isinstance(value, kinds)
    # bool is an int subclass; reject it where an int is expected.
    if ok and kinds is int and isinstance(value, bool):
        ok = False
    if not ok:
        expected = getattr(kinds, "__name__", repr(kinds))
        raise ActionTraceError(
            f"{event}: {key} has wrong type "
            f"{type(value).__name__} (expected {expected})")


def _validate_digest(value, field: str, event: str) -> None:
    if not isinstance(value, str) or _HEX64.fullmatch(value) is None:
        raise ActionTraceError(
            f"{event}: {field} must be 64 lowercase hex characters")


def _validate_enum(value, allowed: frozenset, field: str, event: str) -> None:
    if value not in allowed:
        raise ActionTraceError(
            f"{event}: {field} has illegal value {value!r}")


def _validate_authz(authz: dict, event: str) -> None:
    if not isinstance(authz, dict):
        raise ActionTraceError(f"{event}: authz_decision must be a dict")
    _validate_key_set(authz, _AUTHZ_KEYS, f"{event}.authz_decision")
    _validate_enum(authz["decision"], _DECISIONS, "decision",
                   f"{event}.authz_decision")
    _validate_enum(authz["reason_code"], _REASON_CODES, "reason_code",
                   f"{event}.authz_decision")
    _require_type(authz, "policy_id", str, True, f"{event}.authz_decision")
    if authz["policy_id"] is not None:
        raise ActionTraceError(
            f"{event}: policy_id must be null (design §4.3.2)")
    _require_type(authz, "decided_at", str, False, f"{event}.authz_decision")


def _validate_args_redacted(obj) -> None:
    if not isinstance(obj, dict):
        raise ActionTraceError("args_redacted must be a dict")
    try:
        json.dumps(obj, sort_keys=True, ensure_ascii=False)
    except (TypeError, ValueError) as exc:
        raise ActionTraceError(
            f"args_redacted is not JSON-serialisable: {exc}") from exc

    def walk(node) -> None:
        if isinstance(node, dict):
            for value in node.values():
                walk(value)
        elif isinstance(node, list):
            for value in node:
                walk(value)
        elif node is None or isinstance(node, (str, int, float, bool)):
            return
        else:
            raise ActionTraceError(
                "args_redacted contains unsupported leaf type "
                f"{type(node).__name__}")

    walk(obj)
    _again, residual = redact_args(obj)
    if residual > 0:
        raise ActionTraceError(
            "args_redacted is not redacted to a fixed point "
            f"({residual} residual redaction(s))")


def _validate_started(payload: dict) -> None:
    event = ACTION_STARTED
    _validate_key_set(payload, _STARTED_KEYS, event)
    _require_type(payload, "event", str, False, event)
    _require_type(payload, "action_id", str, False, event)
    _require_type(payload, "turn_id", str, False, event)
    _require_type(payload, "parent_action_id", type(None), True, event)
    _require_type(payload, "agent_id", str, False, event)
    _require_type(payload, "intent", str, False, event)
    _require_type(payload, "target", str, False, event)
    _require_type(payload, "args_digest", str, False, event)
    _require_type(payload, "args_redacted", dict, False, event)
    _require_type(payload, "redaction_policy_version", str, False, event)
    _require_type(payload, "authz_decision", dict, False, event)
    _require_type(payload, "timestamp", str, False, event)
    if payload["event"] != ACTION_STARTED:
        raise ActionTraceError(f"{event}: event constant mismatch")
    if payload["agent_id"] != AGENT_ID:
        raise ActionTraceError(f"{event}: agent_id constant mismatch")
    if payload["redaction_policy_version"] != REDACTION_POLICY_VERSION:
        raise ActionTraceError(
            f"{event}: redaction_policy_version constant mismatch")
    if not isinstance(payload["parent_action_id"], type(None)):
        raise ActionTraceError(f"{event}: parent_action_id must be null")
    _validate_digest(payload["args_digest"], "args_digest", event)
    _validate_args_redacted(payload["args_redacted"])
    _validate_authz(payload["authz_decision"], event)


def _validate_finished(payload: dict) -> None:
    event = ACTION_FINISHED
    _validate_key_set(payload, _FINISHED_KEYS, event)
    _require_type(payload, "event", str, False, event)
    _require_type(payload, "action_id", str, False, event)
    _require_type(payload, "turn_id", str, False, event)
    _require_type(payload, "result", str, False, event)
    _require_type(payload, "output_digest", str, False, event)
    _require_type(payload, "error_type", str, True, event)
    _require_type(payload, "timestamp", str, False, event)
    if payload["event"] != ACTION_FINISHED:
        raise ActionTraceError(f"{event}: event constant mismatch")
    _validate_enum(payload["result"], _RESULTS, "result", event)
    _validate_enum(payload["error_type"], _ERROR_TYPES, "error_type", event)
    _validate_digest(payload["output_digest"], "output_digest", event)


# ---------------------------------------------------------------------------
# write layer
# ---------------------------------------------------------------------------
def _append_action(journal, event: str, payload: dict) -> dict:
    """Write one action event, forcing the chain ``ts`` to equal the contract
    ``timestamp`` (constraint X2).

    ``journal.append`` builds ``inner = {"ts": utcnow(), "event": ..., **fields}``
    so passing ``ts`` as a field makes the on-chain timestamp identical to the
    payload timestamp, byte for byte, with journal.py untouched.  The value is
    taken once, immediately before the call, from the same ``journal.utcnow``
    used by every other event.

    ``event`` is passed positionally and stripped from ``payload`` before the
    call: ``append`` takes ``event`` as its own parameter, so forwarding it
    again via ``**payload`` would be a duplicate keyword (TypeError).  The
    payload's own ``event`` value is checked against the positional one first,
    so a mismatch still fails closed instead of silently writing two values.
    """
    if payload.get("event") != event:
        raise ActionTraceError(
            f"{event}: payload event value {payload.get('event')!r} does not "
            f"match the requested event")
    timestamp = payload["timestamp"]
    fields = {k: v for k, v in payload.items() if k != "event"}
    inner = journal.append(event, ts=timestamp, **fields)
    if inner.get("ts") != timestamp:
        raise ActionTraceError(
            f"{event}: chain timestamp {inner.get('ts')!r} diverged from "
            f"contract timestamp {timestamp!r}")
    return inner


def start_action(journal, *, turn_id: str, intent: str, target: str,
                 args_payload: dict, decision: str, reason_code=None,
                 decided_at: str, parent_action_id=None) -> dict:
    """Construct and write one ``action_started``. Returns its identity."""
    action_id = _new_action_id()
    args_redacted, _count = redact_args(args_payload)
    args_digest = hashlib.sha256(canonical_id(args_redacted)).hexdigest()
    payload = {
        "event": ACTION_STARTED,
        "action_id": action_id,
        "turn_id": turn_id,
        "parent_action_id": None,
        "agent_id": AGENT_ID,
        "intent": intent,
        "target": target,
        "args_digest": args_digest,
        "args_redacted": args_redacted,
        "redaction_policy_version": REDACTION_POLICY_VERSION,
        "authz_decision": {
            "decision": decision,
            "reason_code": reason_code,
            "policy_id": None,
            "decided_at": decided_at,
        },
        "timestamp": _journal_utcnow(),
    }
    _validate_started(payload)
    inner = _append_action(journal, ACTION_STARTED, payload)
    _pending[action_id] = {
        "turn_id": turn_id,
        "started_ts": inner["ts"],
        "emit_seq": _next_emit_seq(),
    }
    return {
        "action_id": action_id,
        "timestamp": inner["ts"],
        "args_redacted": args_redacted,
        "args_digest": args_digest,
    }


def finish_action(journal, *, action_id: str, result: str,
                  output_digest: str, error_type) -> dict:
    """Construct and write one ``action_finished`` for a pending action."""
    if action_id not in _pending:
        raise ActionTraceError(
            f"{ACTION_FINISHED}: no matching started for {action_id!r}")
    if action_id in _finished:
        raise ActionTraceError(
            f"{ACTION_FINISHED}: duplicate finished for {action_id!r}")
    started = _pending[action_id]
    emit_seq = _next_emit_seq()
    if emit_seq <= started["emit_seq"]:
        raise ActionTraceError(
            f"{ACTION_FINISHED}: emit order violation for {action_id!r}")
    payload = {
        "event": ACTION_FINISHED,
        "action_id": action_id,
        "turn_id": started["turn_id"],
        "result": result,
        "output_digest": output_digest,
        "error_type": error_type,
        "timestamp": _journal_utcnow(),
    }
    _validate_finished(payload)
    inner = _append_action(journal, ACTION_FINISHED, payload)
    _finished.add(action_id)
    del _pending[action_id]
    return {"action_id": action_id, "timestamp": inner["ts"]}


def pending_ids() -> tuple[str, ...]:
    """Read-only view of started-but-not-finished action ids."""
    return tuple(sorted(_pending))


# ---------------------------------------------------------------------------
# read-only incomplete-action audit (design §8)
# ---------------------------------------------------------------------------
def audit_incomplete(journal_path) -> dict:
    """Classify action events in a journal WITHOUT writing anything."""
    from .journal import EvidenceJournal

    journal = EvidenceJournal(journal_path)  # verifies the chain on construction
    records = journal.read_all()

    started: dict[str, dict] = {}
    finished: dict[str, list[dict]] = {}
    for record in records:
        if not isinstance(record, dict):
            continue
        event = record.get("event")
        action_id = record.get("action_id")
        if event == ACTION_STARTED and isinstance(action_id, str):
            started.setdefault(action_id, record)
        elif event == ACTION_FINISHED and isinstance(action_id, str):
            finished.setdefault(action_id, []).append(record)

    normal_terminated = []
    incomplete = []
    violations = []

    for action_id, record in started.items():
        decision = (record.get("authz_decision") or {}).get("decision")
        has_finished = action_id in finished
        if not has_finished and decision in ("deny", "not_evaluated"):
            normal_terminated.append(action_id)
        elif not has_finished:
            incomplete.append(action_id)
        if action_id in finished:
            stamps = [r.get("timestamp", "") for r in finished[action_id]]
            if stamps and record.get("timestamp", "") > min(stamps):
                violations.append(
                    f"{action_id}: finished.timestamp < started.timestamp")

    for action_id, records in finished.items():
        if action_id not in started:
            violations.append(f"{action_id}: finished without started")
        if len(records) > 1:
            violations.append(f"{action_id}: multiple finished events")

    return {
        "total_started": len(started),
        "total_finished": sum(len(v) for v in finished.values()),
        "normal_terminated": sorted(normal_terminated),
        "incomplete": sorted(incomplete),
        "violations": sorted(violations),
    }
