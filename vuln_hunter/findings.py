"""Unified Finding data structure (EXT-0).

This module is PURE ADDITION. It does not touch the execution chain:
existing Nuclei / Bandit / HTTP-probe adapters keep emitting their current
dict shapes unchanged, and nothing in the engine consumes Finding yet.
New tool adapters (gitleaks, semgrep, ...) can convert their raw records
into a Finding here, and future dedup / correlation / report layers get a
single canonical shape.

Schema (v1)
-----------
Required (non-empty str, validated & normalized at creation):
  tool          emitting tool id, e.g. "nuclei", "bandit", "http-probe"
  finding_type  raw-record type tag, e.g. "nuclei_finding", "http_service"
  title         human-readable headline (capped, deterministic truncation)
  severity      one of info|low|medium|high|critical (case-insensitive in,
                stored lowercase)
  target        what was scanned (URL, host, file, ...)
  location      precise match point (file:line, matched-at URL, ...)
  rule_id       tool rule / template / test id
  description   what the finding means (capped)

Optional:
  evidence            redacted, length-capped evidence string or None.
                      NEVER stored raw: secret-shaped content is replaced
                      by [REDACTED:<kind>] markers before storage.
  evidence_redacted   True when at least one redaction/truncation fired.
  references          tuple of non-empty reference strings, default ()

Computed (never accepted from callers — a supplied finding_id is an error):
  finding_id    "fnd_" + first 16 hex chars of
                sha256(canonical JSON of [tool, finding_type, target,
                location, rule_id]). Stable across runs/processes;
                two records with identical locator quintuples ARE the same
                finding for dedup purposes by design.

Normalizers convert the REAL raw dict shapes emitted by today's adapters
(see vuln_hunter/adapters.py):
  http_service   {type,url,status,server[,title]}
  nuclei_finding {type,template,severity,name,host,matched_at}
  bandit_finding {type,test_id,severity,filename,line,issue}
Unknown or malformed records raise FindingError — fail-closed, nothing
invalid ever silently enters the unified structure.

register_normalizer() is the documented extension point for future tools;
no future tool is wired here in EXT-0.

Security notes (honest limits):
- Evidence redaction is regex-based defense in depth, not a guarantee.
  It targets the common secret shapes (cloud keys, bearer/Basic/Digest
  auth credentials, JWT, key=value assignments, private key blocks).
  Callers must still avoid feeding full raw responses into evidence.
- Known unmodeled gaps (recorded, never claimed safe): credentials
  shorter than a pattern's minimum, pure-letter standalone Basic values,
  custom auth protocols, and bare opaque secrets without key context.
- All test fixtures in tests/test_findings_schema.py are fictional.
"""
from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass

SCHEMA_VERSION = 1

ALLOWED_SEVERITY = ("info", "low", "medium", "high", "critical")

# Deterministic length caps. Truncation appends a visible marker — it is a
# length bound, not a security mechanism.
_CAP_TITLE = 300
_CAP_TEXT = 2000
_CAP_LOCATION = 1000
_CAP_REFERENCE = 500
_CAP_EVIDENCE = 512
_TRUNCATION_MARKER = "…[truncated]"

_MISSING = object()


class FindingError(ValueError):
    """A record failed schema validation. Fail-closed: callers must not
    fall back to storing unvalidated data."""


def _cap(value: str, limit: int) -> str:
    if len(value) <= limit:
        return value
    keep = limit - len(_TRUNCATION_MARKER)
    return value[:keep] + _TRUNCATION_MARKER


def _require_str(name: str, value, cap: int) -> str:
    if not isinstance(value, str):
        raise FindingError(f"{name} must be str, got {type(value).__name__}")
    if not value.strip():
        raise FindingError(f"{name} must be a non-empty string")
    return _cap(value, cap)


# --------------------------------------------------------------------------
# Evidence redaction — pattern-based, defense in depth. NOT a guarantee.
# Order matters (EXT-0.6 G1 regression): the Bearer scheme pattern MUST run
# BEFORE the generic key=value assignment pattern. Otherwise the assignment
# regex consumes the 'Bearer' keyword itself as the assignment value, and
# the token that follows survives redaction.
# EXT-0.7 hardening:
#   * The assignment pattern additionally recognizes "<scheme> <credential>"
#     values (bearer/basic/digest/token, ANY credential length) so that
#     header-context credentials cannot escape via the keyword — the scheme
#     and its credential are replaced together.
#   * Standalone Bearer accepts short credentials (>= 4 chars; shorter is
#     treated as prose, e.g. "bearer of bad news").
#   * Standalone Basic requires a base64-shaped credential (>= 8 chars of
#     [A-Za-z0-9+/=] containing a digit or +/=) so ordinary English prose
#     ("Basic authentication") is never damaged; non-conforming values are
#     left untouched (documented limitation, NOT silently "safe").
# --------------------------------------------------------------------------
_PRIVATE_KEY_RE = re.compile(
    r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----",
    re.DOTALL,
)

_SECRET_ASSIGN_RE = re.compile(
    r"(?i)\b(api[_-]?key|api[_-]?secret|secret|token|password|passwd|pwd"
    r"|authorization|auth|credential[s]?|access[_-]?key)\b"
    r"(\s*[:=]\s*)(\"|')?"
    r"(?:(bearer|basic|digest|token)\s+([^\s\"',;&]{1,})|([^\s\"',;&\[\]]{6,}))"
)

_BEARER_RE = re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._~+/=-]{4,}")
_BASIC_RE = re.compile(r"(?i)\bbasic\s+([A-Za-z0-9+/=]{8,})")
_AWS_KEY_RE = re.compile(r"\bAKIA[0-9A-Z]{16}\b")
_GH_TOKEN_RE = re.compile(r"\bgh[pousr]_[A-Za-z0-9_-]{36}\b")
_SK_RE = re.compile(r"\bsk-[A-Za-z0-9_-]{20,}\b")
_JWT_RE = re.compile(
    r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{5,}\b"
)


def _assign_repl(m) -> str:
    """Assignment replacement. When the value is "<scheme> <credential>"
    the whole scheme+credential pair is replaced (any credential length);
    otherwise the plain value is replaced (min length 6, unchanged)."""
    if m.group(4):
        scheme = m.group(4).lower()
        return f"{m.group(1)}{m.group(2)}{m.group(3) or ''}[REDACTED:{scheme}-credentials]"
    return f"{m.group(1)}{m.group(2)}{m.group(3) or ''}[REDACTED:secret]"


def redact_evidence(text: str) -> tuple[str, int]:
    """Redact secret-shaped content and cap length.

    Returns (safe_text, redaction_count). Deterministic: identical input
    always yields identical output. Test fixtures are fictional; real
    secrets must never be pasted into evidence by adapter authors.

    Known limits (recorded, not "safe"): standalone credentials shorter
    than the per-pattern minimums, pure-letter standalone Basic values,
    and shapes no pattern models (custom auth protocols) are NOT redacted
    — this is defense in depth, never a guarantee.
    """
    count = 0
    out = text

    def _sub(pattern, repl):
        nonlocal out, count
        out, n = pattern.subn(repl, out)
        count += n

    _sub(_PRIVATE_KEY_RE, "[REDACTED:private-key-block]")
    # G1 fix: Bearer scheme BEFORE generic assignment (see comment above).
    _sub(_BEARER_RE, lambda m: f"{m.group(0).split()[0]} [REDACTED:bearer]")
    _sub(_SECRET_ASSIGN_RE, _assign_repl)
    # Standalone Basic: count only ACTUAL redactions — returning the match
    # unchanged (prose) must not inflate the count or set the flag.
    redacted_basic = 0

    def _basic_local(m):
        nonlocal redacted_basic
        cred = m.group(1)
        if any(c.isdigit() or c in "+/=" for c in cred):
            redacted_basic += 1
            return "[REDACTED:basic-credentials]"
        return m.group(0)

    out, _ = _BASIC_RE.subn(_basic_local, out)
    count += redacted_basic
    _sub(_AWS_KEY_RE, "[REDACTED:aws-access-key]")
    _sub(_GH_TOKEN_RE, "[REDACTED:github-token]")
    _sub(_SK_RE, "[REDACTED:api-key]")
    _sub(_JWT_RE, "[REDACTED:jwt]")

    before = len(out)
    out = _cap(out, _CAP_EVIDENCE)
    if len(out) != before:
        count += 1
    return out, count


# --------------------------------------------------------------------------
# Finding
# --------------------------------------------------------------------------
def _norm_severity_strict(value) -> str:
    if not isinstance(value, str):
        raise FindingError(f"severity must be str, got {type(value).__name__}")
    sev = value.strip().lower()
    if sev not in ALLOWED_SEVERITY:
        raise FindingError(
            f"severity must be one of {ALLOWED_SEVERITY}, got {value!r}"
        )
    return sev


def _norm_severity_lenient(value) -> str:
    """For normalizers: missing/None/'unknown' degrade to 'info'; anything
    else illegal is rejected."""
    if value is None:
        return "info"
    if not isinstance(value, str):
        raise FindingError(f"severity must be str or None, got {type(value).__name__}")
    sev = value.strip().lower()
    if sev in ALLOWED_SEVERITY:
        return sev
    if sev in ("unknown", "none", "none ", ""):
        return "info"
    raise FindingError(f"illegal severity {value!r} in raw record")


def _norm_references(value) -> tuple[str, ...]:
    if value is None:
        return ()
    if isinstance(value, str) or not isinstance(value, (list, tuple)):
        raise FindingError("references must be a list/tuple of strings")
    refs = []
    for i, r in enumerate(value):
        if not isinstance(r, str) or not r.strip():
            raise FindingError(f"references[{i}] must be a non-empty string")
        refs.append(_cap(r, _CAP_REFERENCE))
    return tuple(refs)


def _compute_finding_id(tool: str, finding_type: str, target: str,
                        location: str, rule_id: str) -> str:
    payload = json.dumps(
        [tool, finding_type, target, location, rule_id],
        ensure_ascii=False,
        separators=(",", ":"),
    )
    digest = hashlib.sha256(payload.encode("utf-8")).hexdigest()
    return f"fnd_{digest[:16]}"


@dataclass(frozen=True)
class Finding:
    """Immutable, validated, unified finding record. See module docstring
    for the field contract. Create via the keyword constructor; finding_id
    is always computed here, never supplied.

    The 8 required fields carry a None default only so that OMITTING one
    raises FindingError (uniform fail-closed exception type) instead of a
    raw TypeError from the dataclass constructor — None never passes
    validation.
    """

    tool: str | None = None
    finding_type: str | None = None
    title: str | None = None
    severity: str | None = None
    target: str | None = None
    location: str | None = None
    rule_id: str | None = None
    description: str | None = None
    evidence: str | None = None
    evidence_redacted: bool = False
    references: tuple[str, ...] = ()
    finding_id: str = ""
    schema_version: int = SCHEMA_VERSION

    def __post_init__(self):
        if self.finding_id:
            raise FindingError(
                "finding_id is computed internally; supplying it is not allowed"
            )
        tool = _require_str("tool", self.tool, 100)
        ftype = _require_str("finding_type", self.finding_type, 100)
        title = _cap(self._checked_str("title", self.title), _CAP_TITLE)
        severity = _norm_severity_strict(self.severity)
        target = _cap(self._checked_str("target", self.target), _CAP_TEXT)
        location = _cap(self._checked_str("location", self.location), _CAP_LOCATION)
        rule_id = _require_str("rule_id", self.rule_id, 200)
        description = _cap(self._checked_str("description", self.description), _CAP_TEXT)

        if self.evidence is None:
            evidence, redacted = None, False
        elif isinstance(self.evidence, str):
            evidence, n = redact_evidence(self.evidence)
            redacted = n > 0
        else:
            raise FindingError(
                f"evidence must be str or None, got {type(self.evidence).__name__}"
            )

        refs = _norm_references(self.references)

        if not isinstance(self.evidence_redacted, bool):
            raise FindingError("evidence_redacted must be bool")
        if not isinstance(self.schema_version, int) or isinstance(self.schema_version, bool):
            raise FindingError("schema_version must be int")

        fid = _compute_finding_id(tool, ftype, target, location, rule_id)
        for attr, val in (
            ("tool", tool), ("finding_type", ftype), ("title", title),
            ("severity", severity), ("target", target), ("location", location),
            ("rule_id", rule_id), ("description", description),
            ("evidence", evidence), ("evidence_redacted", redacted),
            ("references", refs), ("finding_id", fid),
        ):
            object.__setattr__(self, attr, val)

    @staticmethod
    def _checked_str(name: str, value) -> str:
        if not isinstance(value, str):
            raise FindingError(f"{name} must be str, got {type(value).__name__}")
        if not value.strip():
            raise FindingError(f"{name} must be a non-empty string")
        return value

    # -- serialization ----------------------------------------------------
    def to_dict(self) -> dict:
        return {
            "schema_version": self.schema_version,
            "finding_id": self.finding_id,
            "tool": self.tool,
            "finding_type": self.finding_type,
            "title": self.title,
            "severity": self.severity,
            "target": self.target,
            "location": self.location,
            "rule_id": self.rule_id,
            "description": self.description,
            "evidence": self.evidence,
            "evidence_redacted": self.evidence_redacted,
            "references": list(self.references),
        }

    @classmethod
    def from_dict(cls, d) -> "Finding":
        """Rebuild from to_dict() output and VERIFY the finding_id against a
        fresh recomputation (integrity check — a tampered id is rejected)."""
        if not isinstance(d, dict):
            raise FindingError(f"from_dict expects dict, got {type(d).__name__}")
        required = (
            "tool", "finding_type", "title", "severity", "target",
            "location", "rule_id", "description",
        )
        missing = [k for k in required if k not in d]
        if missing:
            raise FindingError(f"missing required key(s): {', '.join(missing)}")
        f = cls(
            tool=d["tool"],
            finding_type=d["finding_type"],
            title=d["title"],
            severity=d["severity"],
            target=d["target"],
            location=d["location"],
            rule_id=d["rule_id"],
            description=d["description"],
            evidence=d.get("evidence"),
            references=d.get("references") or (),
        )
        supplied = d.get("finding_id")
        if supplied != f.finding_id:
            raise FindingError(
                f"finding_id mismatch: supplied {supplied!r}, recomputed {f.finding_id!r}"
            )
        return f


# --------------------------------------------------------------------------
# Normalizers — exact conversions from the REAL raw dict shapes in
# vuln_hunter/adapters.py. Nothing in the engine calls these in EXT-0;
# they exist so future adapters/layers have one obvious entry point.
# --------------------------------------------------------------------------
def normalize_http_service(raw: dict) -> Finding:
    """HTTPProbeAdapter finding shape:
    {"type": "http_service", "url": str, "status": int, "server": str
     [, "title": str]}  (adapters.py L260-265)"""
    status = raw.get("status")
    if not isinstance(status, int) or isinstance(status, bool):
        raise FindingError(f"http_service: status must be int, got {status!r}")
    url = raw.get("url")
    if not isinstance(url, str) or not url.strip():
        raise FindingError("http_service: url must be a non-empty string")
    server = raw.get("server") or ""
    if not isinstance(server, str):
        raise FindingError("http_service: server must be str or missing")
    page_title = raw.get("title") or ""
    if not isinstance(page_title, str):
        raise FindingError("http_service: title must be str or missing")
    desc = f"HTTP service responded {status}"
    if server:
        desc += f" (Server: {server})"
    return Finding(
        tool="http-probe",
        finding_type="http_service",
        title=page_title.strip() or f"HTTP {status}",
        severity="info",  # shape carries no severity; deterministic default
        target=url,
        location=url,
        rule_id="http-probe",  # synthetic, documented
        description=desc,
    )


def normalize_nuclei_finding(raw: dict) -> Finding:
    """NucleiAdapter finding shape:
    {"type": "nuclei_finding", "template": str|None, "severity": str|None,
     "name": str|None, "host": str|None, "matched_at": str|None}
    (adapters.py L494-503). host/matched_at must resolve; template-less
    records get rule_id "unknown"; missing severity degrades to info."""
    host = raw.get("host")
    matched_at = raw.get("matched_at")
    if not isinstance(host, str) or not host.strip():
        raise FindingError("nuclei_finding: host missing or not a string")
    location = matched_at if isinstance(matched_at, str) and matched_at.strip() else host
    template = raw.get("template")
    rule_id = template.strip() if isinstance(template, str) and template.strip() else "unknown"
    name = raw.get("name")
    name = name.strip() if isinstance(name, str) else ""
    title = name or (f"nuclei template {rule_id}")
    return Finding(
        tool="nuclei",
        finding_type="nuclei_finding",
        title=title,
        severity=_norm_severity_lenient(raw.get("severity")),
        target=host,
        location=location,
        rule_id=rule_id,
        description=f"nuclei template match: {name} (template {rule_id})",
    )


def normalize_bandit_finding(raw: dict) -> Finding:
    """BanditAdapter finding shape:
    {"type": "bandit_finding", "test_id": str, "severity": str,
     "filename": str, "line": int, "issue": str} (adapters.py L542-551)."""
    test_id = raw.get("test_id")
    if not isinstance(test_id, str) or not test_id.strip():
        raise FindingError("bandit_finding: test_id missing or not a string")
    filename = raw.get("filename")
    if not isinstance(filename, str) or not filename.strip():
        raise FindingError("bandit_finding: filename missing or not a string")
    line = raw.get("line")
    if line is not None and (not isinstance(line, int) or isinstance(line, bool)):
        raise FindingError(f"bandit_finding: line must be int or None, got {line!r}")
    issue = raw.get("issue") or ""
    if not isinstance(issue, str):
        raise FindingError("bandit_finding: issue must be str or missing")
    location = f"{filename}:{line}" if line is not None else filename
    fallback = f"bandit rule {test_id}"
    return Finding(
        tool="bandit",
        finding_type="bandit_finding",
        title=issue.strip() or fallback,
        severity=_norm_severity_lenient(raw.get("severity")),
        target=filename,
        location=location,
        rule_id=test_id,
        description=issue.strip() or fallback,
    )


NORMALIZERS: dict[str, callable] = {
    "http_service": normalize_http_service,
    "nuclei_finding": normalize_nuclei_finding,
    "bandit_finding": normalize_bandit_finding,
}


def register_normalizer(type_name: str, fn) -> None:
    """Documented extension point for FUTURE tool adapters (EXT-1+).
    Registers fn(raw_dict) -> Finding under raw["type"] == type_name.
    Duplicate registration is rejected to prevent accidental shadowing.
    Registration alone grants no execution rights — it is pure data
    conversion, mirroring the register_adapter() philosophy."""
    if not isinstance(type_name, str) or not type_name.strip():
        raise FindingError("register_normalizer: type_name must be a non-empty string")
    if not callable(fn):
        raise FindingError("register_normalizer: fn must be callable")
    if type_name in NORMALIZERS:
        raise FindingError(f"register_normalizer: {type_name!r} is already registered")
    NORMALIZERS[type_name] = fn


def normalize(raw) -> Finding:
    """Convert any registered raw finding record into a Finding.
    Fail-closed: non-dict input, missing/unknown type tag, or a normalizer
    rejection all raise FindingError."""
    if not isinstance(raw, dict):
        raise FindingError(
            f"normalize expects dict, got {type(raw).__name__}"
        )
    type_name = raw.get("type")
    if not isinstance(type_name, str) or not type_name.strip():
        raise FindingError("normalize: raw record has no 'type' tag")
    fn = NORMALIZERS.get(type_name)
    if fn is None:
        raise FindingError(
            f"normalize: unknown finding type {type_name!r}; "
            f"known types: {sorted(NORMALIZERS)}"
        )
    return fn(raw)


# ===========================================================================
# S1 / D-11 phase 3.3 — v2 unified finding contract
# ===========================================================================
# DESIGN CONTRACT (authoritative; every field below is part of the schema)
#
# GRANULARITY — SINGLE EXECUTION RECORD MODEL (S1):
#   A FindingRecord represents ONE observation produced by ONE adapter
#   execution. It therefore carries exactly ONE ExecutionContext and ONE
#   Coverage, and `occurrences` has length exactly 1. Because both fields
#   describe that same single execution, they DO represent every Occurrence
#   in the record. Cross-run / cross-tool aggregation is NOT modelled here:
#   `granularity` is pinned to "SINGLE_EXECUTION", `correlation.status` stays
#   "NONE", and no group id is issued. Aggregation belongs to S4 / later
#   phases and MUST NOT be mixed into this record shape.
#
# IDENTITY:
#   finding_id is STILL produced by _compute_finding_id() over the same
#   five-tuple [tool, finding_type, target, location, rule_id]. S1 keeps the
#   existing http-probe rule_id ("http-probe") and every other tool's rule
#   id unchanged, so NO identity migration exists in S1: id_alias_applied is
#   always False and legacy_finding_id is always None. If a future phase
#   changes a rule_id, it MUST register an explicit old->new id map here and
#   set both fields; silently claiming "identity unchanged" is forbidden.
#
# SECURITY FINDING vs EXECUTION DIAGNOSTIC:
#   Only a genuinely observed tool record becomes an Observation / Occurrence
#   / FindingRecord. HTTP 429, transport failures, timeouts and malformed
#   tool output are EXECUTION DIAGNOSTICS: they are preserved as structured
#   adapter meta, NEVER emitted into `findings`, NEVER given a finding_id.
#
# TWO-LAYER VERSIONING (emission dict):
#   Top level = the v1 compatibility projection (schema_version = 1) with
#   the 13 Finding base fields + an explicit, closed set of legacy aliases.
#   The authoritative v2 record lives under the declared key "finding_record"
#   (schema_version = 2). This lets the unmodified S2/S3 consumers
#   (runner.py / report.py / p9.py / decision.py) keep working while the
#   unified contract is really persisted through step_end into the Journal.
#
# READ PATHS (strict, fail-closed):
#   read_finding_record(d)        -> emission dict (v2 payload) OR strict v1
#   FindingRecord.from_dict(d)    -> strict v2 only
#   Unknown schema_version / missing required key / wrong type / unknown bare
#   key all raise FindingError. No silent downgrade, no invented defaults.
# ===========================================================================

SCHEMA_VERSION_V2 = 2
CONTRACT_VERSION = "dvs-finding-contract-v1"
EMISSION_PROFILE = "dvs-emission-v2"
ID_ALGORITHM = "sha256-5tuple-v1"
CORRELATION_ALGORITHM = "dvs-correlation-v1"
OCCURRENCE_ID_ALGORITHM = "sha256-occurrence-v1"
GRANULARITY = "SINGLE_EXECUTION"
FINDING_RECORD_KEY = "finding_record"

COVERAGE_LEVELS = ("COMPLETE", "PARTIAL", "INCOMPLETE", "UNKNOWN")
COVERAGE_CATEGORIES = (
    "TOOL_CANNOT_PROVE_COVERAGE",
    "EXECUTION_FAILURE",
    "PARTIAL_RESULT",
    "RECORD_SKIPPED",
    "SCOPE_INCOMPLETE",
    "EVIDENCE_UNVERIFIABLE",
    "INFORMATIONAL",
)
COVERAGE_IMPACTS = ("NONE", "DEGRADES", "INVALIDATES", "UNPROVABLE")
REASON_SOURCES = ("adapter", "runner", "journal", "policy", "operator")
SEVERITY_ORIGINS = ("tool_reported", "system_mapped", "system_default", "unknown")
CONFIDENCE_LEVELS = ("UNKNOWN", "low", "medium", "high")
CONFIDENCE_ORIGINS = ("tool_reported", "system_mapped", "system_default",
                      "not_reported", "unknown")
RULE_ID_ORIGINS = ("tool_native", "system_defined", "unknown")
VERIFICATION_STATES = ("UNKNOWN", "PENDING", "VERIFIED", "REFUTED",
                      "NOT_VERIFIABLE")
CONCLUSION_STATES = ("UNKNOWN", "NO_CONCLUSION", "CANDIDATE", "CONFIRMED",
                    "DISMISSED")
CORRELATION_STATUSES = ("NONE", "CANDIDATE", "CONFIRMED", "REJECTED")
EVIDENCE_REF_STATES = ("PENDING", "LINKED", "UNVERIFIABLE")
EVIDENCE_KINDS = ("observation", "step_end", "attempt_end", "attempt_log",
                  "external")
BINDING_STATES = ("ADAPTER_PARTIAL", "RUNNER_BOUND", "UNKNOWN")
STATUS_ORIGINS = ("adapter", "runner", "journal", "unknown")
TARGET_CLASSES = ("url", "fs_path", "host", "other")
EXTENSION_NAMESPACES = ("legacy", "tool", "runner", "correlation")

# Closed set of legacy aliases allowed at the top level of an emission dict.
# Every entry has a declared meaning; unknown bare keys are rejected.
LEGACY_ALIAS_KEYS = (
    "type",            # legacy raw record type tag (p9.py depends on it)
    "name",            # legacy render alias consumed by report.py
    "template",        # nuclei template id (p9.py / report.py)
    "issue",           # bandit issue text (report.py)
    "url",             # HTTPProbe request URL (report.py)
    "status",          # HTTP PROTOCOL status code, NOT execution status
    "server",          # HTTP Server header
    "matched_at",      # nuclei match URL (report.py)
    "host",            # nuclei host
    "test_id",         # bandit test id
    "filename",        # bandit / gitleaks file
    "line",            # bandit line number
    "synthetic",       # runner-wide lab marker (runner.py setdefault)
    "step",            # step id injected by runner.findings()
    "finding_record",  # authoritative v2 payload
)
CORRELATION_KEY_PREFIX = "cor_"
OCCURRENCE_ID_PREFIX = "occ_"

# Positive, fixed-vocabulary proof tokens. Without at least one, COMPLETE is
# forbidden. These are tokens, never raw tool values.
COVERAGE_PROOF_TOKENS = (
    "exit_0",
    "results_array_present",
    "errors_field_present_and_empty",
    "paths_object_present",
    "paths_skipped_present_and_empty",
    "all_records_harvested",
    "no_unexplained_skips",
    "report_is_json_object",
    "report_is_json_array",
)


# ---- canonical encodings (deliberately distinct; never mix them) ----------
def canonical_id(obj) -> bytes:
    """Compact canonical JSON for identity digests. Byte-identical to the
    encoding used by _compute_finding_id() (sort_keys, ensure_ascii=False,
    separators=(",", ":"))."""
    return json.dumps(obj, sort_keys=True, ensure_ascii=False,
                      separators=(",", ":")).encode("utf-8")


def canonical_journal(obj) -> bytes:
    """Canonical JSON for Journal-chain-correlated digests. Byte-identical
    to journal._canonical() (sort_keys, ensure_ascii=False, DEFAULT
    separators). Using canonical_id() here would silently break chain checks."""
    return json.dumps(obj, sort_keys=True, ensure_ascii=False).encode("utf-8")


def digest_id(obj) -> str:
    return "sha256:" + hashlib.sha256(canonical_id(obj)).hexdigest()


def digest_journal(obj) -> str:
    return "sha256:" + hashlib.sha256(canonical_journal(obj)).hexdigest()


# ---- strict field validation helpers --------------------------------------
def _field(d: dict, key: str, types, where: str, *, allow_none=False,
           enum=None, default=_MISSING):
    if not isinstance(d, dict):
        raise FindingError(f"{where}: expected dict, got {type(d).__name__}")
    if key not in d:
        if default is _MISSING:
            raise FindingError(f"{where}: missing required key {key!r}")
        return default
    v = d[key]
    if v is None:
        if allow_none:
            return None
        raise FindingError(f"{where}: {key!r} must not be null")
    if isinstance(v, bool) and bool not in (types if isinstance(types, tuple) else (types,)):
        raise FindingError(f"{where}: {key!r} has wrong type bool")
    if not isinstance(v, types):
        raise FindingError(
            f"{where}: {key!r} expected {types}, got {type(v).__name__}")
    if enum is not None and v not in enum:
        raise FindingError(f"{where}: {key!r}={v!r} not in {tuple(enum)}")
    return v


def _json_safe(value, where: str):
    """Only JSON scalars/containers may enter extensions; fail closed."""
    if value is None or isinstance(value, (str, bool, int, float)):
        return value
    if isinstance(value, (list, tuple)):
        return [_json_safe(x, where) for x in value]
    if isinstance(value, dict):
        if not all(isinstance(k, str) for k in value):
            raise FindingError(f"{where}: non-string key in extensions")
        return {k: _json_safe(v, where) for k, v in value.items()}
    raise FindingError(f"{where}: non-JSON value {type(value).__name__}")


# ---- correlation normalisation (versioned, deterministic) ----------------
def _normalise_correlation_value(value: str, target_class: str) -> str:
    """dvs-correlation-v1 rules. Deterministic, no fuzzy matching.

    url     : scheme+host lowercased, default port dropped, query keys sorted,
              fragment dropped, trailing slash removed.
    fs_path : backslashes -> '/', trailing slash removed (NO case folding:
              case-sensitive filesystems must not be silently merged).
    other   : whitespace collapsed, lowercased, trailing slash removed.
    """
    if not isinstance(value, str) or not value.strip():
        raise FindingError("correlation: value must be a non-empty string")
    s = value.strip()
    if target_class == "url":
        from urllib.parse import urlsplit, urlunsplit, parse_qsl, urlencode
        p = urlsplit(s)
        scheme = p.scheme.lower()
        host = (p.hostname or "").lower()
        port = p.port
        if port and not ((scheme == "http" and port == 80)
                        or (scheme == "https" and port == 443)):
            host = f"{host}:{port}"
        path = p.path.rstrip("/") or "/"
        query = urlencode(sorted(parse_qsl(p.query, keep_blank_values=True)))
        return urlunsplit((scheme, host, path, query, ""))
    if target_class == "fs_path":
        return s.replace("\\", "/").rstrip("/") or "/"
    return " ".join(s.split()).lower().rstrip("/")


def compute_correlation_key(target: str, location: str,
                             target_class: str) -> str:
    """Candidate-only key. Deliberately EXCLUDES tool and rule_id so two tools
    observing the same asset can be proposed as candidates. It is NEVER a
    merge decision and NEVER evidence that two findings are one vulnerability."""
    if target_class not in TARGET_CLASSES:
        raise FindingError(f"unknown target_class {target_class!r}")
    payload = [CORRELATION_ALGORITHM, target_class,
               _normalise_correlation_value(target, target_class),
               _normalise_correlation_value(location, target_class)]
    return CORRELATION_KEY_PREFIX + hashlib.sha256(
        canonical_id(payload)).hexdigest()[:16]


# ---- Coverage ---------------------------------------------------------------
@dataclass(frozen=True)
class CoverageReason:
    reason_code: str
    category: str
    impact: str
    source: str
    detail: str
    review_required: bool

    def to_dict(self) -> dict:
        return {"reason_code": self.reason_code, "category": self.category,
                "impact": self.impact, "source": self.source,
                "detail": self.detail,
                "review_required": self.review_required}


def coverage_reason(reason_code: str, category: str, impact: str,
                    source: str, detail: str,
                    review_required: bool = False) -> CoverageReason:
    """Fail-closed constructor: the category/impact/source triple must be in
    the declared enums, and `detail` is value-free (fixed string + counters)."""
    if category not in COVERAGE_CATEGORIES:
        raise FindingError(f"unknown coverage category {category!r}")
    if impact not in COVERAGE_IMPACTS:
        raise FindingError(f"unknown coverage impact {impact!r}")
    if source not in REASON_SOURCES:
        raise FindingError(f"unknown coverage reason source {source!r}")
    if not isinstance(reason_code, str) or not reason_code.strip():
        raise FindingError("reason_code must be a non-empty string")
    if not isinstance(detail, str):
        raise FindingError("coverage reason detail must be a string")
    return CoverageReason(reason_code=reason_code, category=category,
                          impact=impact, source=source, detail=detail,
                          review_required=bool(review_required))


_PENDING_COVERAGE = "TOOL_NO_COVERAGE_PROOF"


def resolve_coverage(reasons, proof, execution_status: str) -> str:
    """Single, authoritative precedence (worst first):
    INCOMPLETE > UNKNOWN > PARTIAL > COMPLETE.

    1. any INVALIDATES                       -> INCOMPLETE
    2. any UNPROVABLE, or no positive proof  -> UNKNOWN
    3. any DEGRADES                          -> PARTIAL
    4. otherwise (proof present)             -> COMPLETE
    Execution status is stored SEPARATELY in ExecutionContext; it is never
    used to claim coverage. A non-COMPLETED execution that would otherwise
    resolve to COMPLETE is conservatively pinned to UNKNOWN (fail-closed),
    and that fact is visible via the execution status field.
    """
    reasons = list(reasons or [])
    proof = list(proof or [])
    for r in reasons:
        if not isinstance(r, CoverageReason):
            raise FindingError("resolve_coverage: reasons must be CoverageReason")
    for t in proof:
        if t not in COVERAGE_PROOF_TOKENS:
            raise FindingError(f"unknown coverage proof token {t!r}")
    if any(r.impact == "INVALIDATES" for r in reasons):
        return "INCOMPLETE"
    if not proof or any(r.impact == "UNPROVABLE" for r in reasons):
        return "UNKNOWN"
    if any(r.impact == "DEGRADES" for r in reasons):
        return "PARTIAL"
    if execution_status != "COMPLETED":
        return "UNKNOWN"
    return "COMPLETE"


@dataclass(frozen=True)
class Coverage:
    level: str
    reasons: tuple[CoverageReason, ...]
    proof: tuple[str, ...]
    scope_complete: bool | None = None
    records_seen: int = 0
    records_used: int = 0
    records_skipped: int = 0
    paths_skipped: int = 0
    errors_seen: int = 0

    def to_dict(self) -> dict:
        return {
            "level": self.level,
            "reasons": [r.to_dict() for r in self.reasons],
            "proof": list(self.proof),
            "scope_complete": self.scope_complete,
            "records_seen": self.records_seen,
            "records_used": self.records_used,
            "records_skipped": self.records_skipped,
            "paths_skipped": self.paths_skipped,
            "errors_seen": self.errors_seen,
        }


def build_coverage(reasons, proof, execution_status: str,
                   **counts) -> Coverage:
    for k, v in counts.items():
        if k not in ("scope_complete", "records_seen", "records_used",
                     "records_skipped", "paths_skipped", "errors_seen"):
            raise FindingError(f"build_coverage: unknown count key {k!r}")
        if k != "scope_complete" and (not isinstance(v, int) or isinstance(v, bool)):
            raise FindingError(f"build_coverage: {k!r} must be int")
    return Coverage(level=resolve_coverage(reasons, proof, execution_status),
                    reasons=tuple(reasons), proof=tuple(proof), **counts)


# ---- contexts / references -------------------------------------------------
@dataclass(frozen=True)
class SourceContext:
    tool: str
    adapter_id: str
    raw_record_type: str
    raw_record: dict
    raw_record_digest: str
    redaction_applied: bool
    severity_origin: str
    rule_id_raw: str | None = None
    rule_version: str | None = None
    adapter_version: str | None = None
    confidence_origin: str = "not_reported"

    def to_dict(self) -> dict:
        return {"tool": self.tool, "adapter_id": self.adapter_id,
                "raw_record_type": self.raw_record_type,
                "raw_record": self.raw_record,
                "raw_record_digest": self.raw_record_digest,
                "redaction_applied": self.redaction_applied,
                "severity_origin": self.severity_origin,
                "confidence_origin": self.confidence_origin,
                "rule_id_raw": self.rule_id_raw,
                "rule_version": self.rule_version,
                "adapter_version": self.adapter_version}


@dataclass(frozen=True)
class ExecutionContext:
    adapter_id: str
    status: str
    status_origin: str
    binding_state: str
    target_kind: str
    run_id: str | None = None
    step_id: str | None = None
    attempt: int | None = None
    started_at: str | None = None
    finished_at: str | None = None
    log_ref: str | None = None
    synthetic: bool = False

    def to_dict(self) -> dict:
        return {"run_id": self.run_id, "step_id": self.step_id,
                "attempt": self.attempt, "adapter_id": self.adapter_id,
                "status": self.status, "status_origin": self.status_origin,
                "binding_state": self.binding_state,
                "target_kind": self.target_kind,
                "started_at": self.started_at, "finished_at": self.finished_at,
                "log_ref": self.log_ref, "synthetic": self.synthetic}


@dataclass(frozen=True)
class EvidenceRef:
    """S1: `state` is ALWAYS "PENDING". Two-phase Journal association
    (step_end -> finding_index) belongs to S2; journal_seq/journal_h/index_*
    and link_key stay null until then. `record_digest` is defined as the
    sha256 of canonical_journal() over the ORIGINAL OBSERVATION record
    (raw_record), NOT a Journal event hash. It is an integrity handle for the
    preserved observation, never a claim that a Journal event exists."""
    state: str = "PENDING"
    record_digest: str | None = None
    evidence_kind: str = "observation"
    evidence_path: str | None = None
    journal_seq: int | None = None
    journal_h: str | None = None
    index_seq: int | None = None
    index_h: str | None = None
    link_key: str | None = None
    linked_at: str | None = None
    failure_reason: str | None = None

    def to_dict(self) -> dict:
        return {"state": self.state, "record_digest": self.record_digest,
                "evidence_kind": self.evidence_kind,
                "evidence_path": self.evidence_path,
                "journal_seq": self.journal_seq, "journal_h": self.journal_h,
                "index_seq": self.index_seq, "index_h": self.index_h,
                "link_key": self.link_key, "linked_at": self.linked_at,
                "failure_reason": self.failure_reason}


@dataclass(frozen=True)
class Verification:
    state: str = "UNKNOWN"
    verifier: str | None = None
    evidence_refs: tuple[str, ...] = ()
    verified_at: str | None = None
    note: str | None = None

    def to_dict(self) -> dict:
        return {"state": self.state, "verifier": self.verifier,
                "evidence_refs": list(self.evidence_refs),
                "verified_at": self.verified_at, "note": self.note}


@dataclass(frozen=True)
class Conclusion:
    state: str = "UNKNOWN"
    basis: str | None = None
    decided_by: str | None = None
    decided_at: str | None = None
    severity_assessed: str | None = None

    def to_dict(self) -> dict:
        return {"state": self.state, "basis": self.basis,
                "decided_by": self.decided_by, "decided_at": self.decided_at,
                "severity_assessed": self.severity_assessed}


@dataclass(frozen=True)
class CorrelationRef:
    correlation_key: str
    algorithm: str = CORRELATION_ALGORITHM
    status: str = "NONE"
    candidate_group_id: str | None = None
    confirmed_group_id: str | None = None
    confidence: str = "UNKNOWN"

    def __post_init__(self):
        if self.status != "NONE" and self.status in ("CONFIRMED", "CANDIDATE") \
                and not self.candidate_group_id and not self.confirmed_group_id:
            raise FindingError("correlation: a group status requires a group id")
        if self.status == "CONFIRMED" and not self.confirmed_group_id:
            raise FindingError("correlation: CONFIRMED requires confirmed_group_id")

    def to_dict(self) -> dict:
        return {"correlation_key": self.correlation_key,
                "algorithm": self.algorithm, "status": self.status,
                "candidate_group_id": self.candidate_group_id,
                "confirmed_group_id": self.confirmed_group_id,
                "confidence": self.confidence}


@dataclass(frozen=True)
class Observation:
    """Adapter-produced, tool-native observation. Contains NO run context."""
    tool: str
    adapter_id: str
    raw_record_type: str
    raw_record: dict
    raw_severity: str | None
    severity_origin: str
    confidence_origin: str
    rule_id_origin: str
    target_class: str
    observed_at: str | None = None
    synthetic: bool = False
    adapter_version: str | None = None

    def to_dict(self) -> dict:
        return {"tool": self.tool, "adapter_id": self.adapter_id,
                "raw_record_type": self.raw_record_type,
                "raw_record": self.raw_record,
                "raw_severity": self.raw_severity,
                "severity_origin": self.severity_origin,
                "confidence_origin": self.confidence_origin,
                "rule_id_origin": self.rule_id_origin,
                "target_class": self.target_class,
                "observed_at": self.observed_at,
                "synthetic": self.synthetic,
                "adapter_version": self.adapter_version}


@dataclass(frozen=True)
class Occurrence:
    """One concrete appearance of a Finding identity inside ONE execution.
    Coverage is deliberately NOT duplicated here: the record-level Coverage
    describes this very execution and applies to this Occurrence."""
    occurrence_id: str
    ordinal: int
    observed_at: str | None
    source: SourceContext
    raw_severity: str | None
    severity_mapped: bool
    evidence_ref: EvidenceRef
    synthetic: bool = False

    def to_dict(self) -> dict:
        return {"occurrence_id": self.occurrence_id, "ordinal": self.ordinal,
                "observed_at": self.observed_at,
                "source": self.source.to_dict(),
                "raw_severity": self.raw_severity,
                "severity_mapped": self.severity_mapped,
                "evidence_ref": self.evidence_ref.to_dict(),
                "synthetic": self.synthetic}


@dataclass(frozen=True)
class FindingRecord:
    """SINGLE-EXECUTION authoritative v2 record. See module-level contract."""
    finding: dict                       # the 13 v1 base fields (stable identity)
    occurrences: tuple[Occurrence, ...]  # length == 1 in S1
    execution: ExecutionContext
    coverage: Coverage
    verification: Verification
    conclusion: Conclusion
    correlation: CorrelationRef
    evidence_refs: tuple[EvidenceRef, ...]
    review_required: bool
    extensions: dict
    schema_version: int = SCHEMA_VERSION_V2
    record_type: str = "finding_record"
    granularity: str = GRANULARITY
    contract_version: str = CONTRACT_VERSION
    id_algorithm: str = ID_ALGORITHM
    id_alias_applied: bool = False
    legacy_finding_id: str | None = None
    severity_origin: str = "unknown"
    confidence: str = "UNKNOWN"
    confidence_origin: str = "not_reported"
    rule_id_origin: str = "unknown"

    def __post_init__(self):
        if self.granularity != GRANULARITY:
            raise FindingError(
                f"S1 supports only {GRANULARITY} records; got {self.granularity!r}")
        if len(self.occurrences) != 1:
            raise FindingError(
                "S1 single-execution record requires exactly 1 occurrence; "
                "cross-run aggregation is not implemented")
        if self.schema_version != SCHEMA_VERSION_V2:
            raise FindingError(f"unsupported schema_version {self.schema_version!r}")

    def to_dict(self) -> dict:
        return {
            "schema_version": self.schema_version,
            "record_type": self.record_type,
            "contract_version": self.contract_version,
            "granularity": self.granularity,
            "id_algorithm": self.id_algorithm,
            "id_alias_applied": self.id_alias_applied,
            "legacy_finding_id": self.legacy_finding_id,
            "severity_origin": self.severity_origin,
            "confidence": self.confidence,
            "confidence_origin": self.confidence_origin,
            "rule_id_origin": self.rule_id_origin,
            "finding": dict(self.finding),
            "occurrences": [o.to_dict() for o in self.occurrences],
            "execution": self.execution.to_dict(),
            "coverage": self.coverage.to_dict(),
            "evidence_refs": [e.to_dict() for e in self.evidence_refs],
            "verification": self.verification.to_dict(),
            "conclusion": self.conclusion.to_dict(),
            "correlation": self.correlation.to_dict(),
            "review_required": self.review_required,
            "extensions": self.extensions,
        }

    def to_emission_dict(self, legacy_aliases: dict | None = None) -> dict:
        """v1 compatibility projection + authoritative v2 payload. Unknown
        alias keys are rejected; every emitted top-level field is declared."""
        out = dict(self.finding)
        out["schema_version"] = 1  # top level IS the v1 compatibility view
        for k, v in (legacy_aliases or {}).items():
            if k not in LEGACY_ALIAS_KEYS:
                raise FindingError(f"undeclared legacy alias {k!r}")
            out[k] = v
        out[FINDING_RECORD_KEY] = self.to_dict()
        return out


_FINDING_BASE_KEYS = (
    "schema_version", "finding_id", "tool", "finding_type", "title",
    "severity", "target", "location", "rule_id", "description",
    "evidence", "evidence_redacted", "references",
)


def _parse_coverage_reason(d, where):
    return coverage_reason(
        reason_code=_field(d, "reason_code", str, where),
        category=_field(d, "category", str, where, enum=COVERAGE_CATEGORIES),
        impact=_field(d, "impact", str, where, enum=COVERAGE_IMPACTS),
        source=_field(d, "source", str, where, enum=REASON_SOURCES),
        detail=_field(d, "detail", str, where),
        review_required=_field(d, "review_required", bool, where),
    )


def _parse_coverage(d, where):
    if not isinstance(d, dict):
        raise FindingError(f"{where}.coverage: expected dict")
    allowed = {"level", "reasons", "proof", "scope_complete", "records_seen",
               "records_used", "records_skipped", "paths_skipped", "errors_seen"}
    unknown = set(d) - allowed
    if unknown:
        raise FindingError(f"{where}.coverage: unknown key(s) {sorted(unknown)}")
    rs = _field(d, "reasons", list, where + ".coverage")
    pf = _field(d, "proof", list, where + ".coverage")
    for t in pf:
        if t not in COVERAGE_PROOF_TOKENS:
            raise FindingError(f"{where}.coverage: unknown proof token {t!r}")
    reasons = tuple(_parse_coverage_reason(x, where + ".reason")
                    for x in rs)
    return Coverage(
        level=_field(d, "level", str, where + ".coverage", enum=COVERAGE_LEVELS),
        reasons=reasons, proof=tuple(pf),
        scope_complete=_field(d, "scope_complete", bool, where + ".coverage",
                              allow_none=True, default=None),
        records_seen=_field(d, "records_seen", int, where + ".coverage", default=0),
        records_used=_field(d, "records_used", int, where + ".coverage", default=0),
        records_skipped=_field(d, "records_skipped", int, where + ".coverage", default=0),
        paths_skipped=_field(d, "paths_skipped", int, where + ".coverage", default=0),
        errors_seen=_field(d, "errors_seen", int, where + ".coverage", default=0),
    )


def _parse_source(d, where):
    if not isinstance(d, dict):
        raise FindingError(f"{where}.source: expected dict")
    allowed = {"tool", "adapter_id", "raw_record_type", "raw_record",
               "raw_record_digest", "redaction_applied", "severity_origin",
               "confidence_origin", "rule_id_raw", "rule_version",
               "adapter_version"}
    unknown = set(d) - allowed
    if unknown:
        raise FindingError(f"{where}.source: unknown key(s) {sorted(unknown)}")
    return SourceContext(
        tool=_field(d, "tool", str, where + ".source"),
        adapter_id=_field(d, "adapter_id", str, where + ".source"),
        raw_record_type=_field(d, "raw_record_type", str, where + ".source"),
        raw_record=_field(d, "raw_record", dict, where + ".source"),
        raw_record_digest=_field(d, "raw_record_digest", str, where + ".source"),
        redaction_applied=_field(d, "redaction_applied", bool, where + ".source"),
        severity_origin=_field(d, "severity_origin", str, where + ".source",
                              enum=SEVERITY_ORIGINS),
        confidence_origin=_field(d, "confidence_origin", str, where + ".source",
                                 enum=CONFIDENCE_ORIGINS, default="not_reported"),
        rule_id_raw=_field(d, "rule_id_raw", str, where + ".source",
                           allow_none=True, default=None),
        rule_version=_field(d, "rule_version", str, where + ".source",
                            allow_none=True, default=None),
        adapter_version=_field(d, "adapter_version", str, where + ".source",
                               allow_none=True, default=None),
    )


def _parse_execution(d, where):
    if not isinstance(d, dict):
        raise FindingError(f"{where}.execution: expected dict")
    allowed = {"run_id", "step_id", "attempt", "adapter_id", "status",
               "status_origin", "binding_state", "target_kind", "started_at",
               "finished_at", "log_ref", "synthetic"}
    unknown = set(d) - allowed
    if unknown:
        raise FindingError(f"{where}.execution: unknown key(s) {sorted(unknown)}")
    return ExecutionContext(
        adapter_id=_field(d, "adapter_id", str, where + ".execution"),
        status=_field(d, "status", str, where + ".execution"),
        status_origin=_field(d, "status_origin", str, where + ".execution",
                             enum=STATUS_ORIGINS),
        binding_state=_field(d, "binding_state", str, where + ".execution",
                             enum=BINDING_STATES),
        target_kind=_field(d, "target_kind", str, where + ".execution"),
        run_id=_field(d, "run_id", str, where + ".execution", allow_none=True, default=None),
        step_id=_field(d, "step_id", str, where + ".execution", allow_none=True, default=None),
        attempt=_field(d, "attempt", int, where + ".execution", allow_none=True, default=None),
        started_at=_field(d, "started_at", str, where + ".execution", allow_none=True, default=None),
        finished_at=_field(d, "finished_at", str, where + ".execution", allow_none=True, default=None),
        log_ref=_field(d, "log_ref", str, where + ".execution", allow_none=True, default=None),
        synthetic=_field(d, "synthetic", bool, where + ".execution", default=False),
    )


def _parse_evidence_ref(d, where):
    if not isinstance(d, dict):
        raise FindingError(f"{where}: expected dict")
    allowed = {"state", "record_digest", "evidence_kind", "evidence_path",
              "journal_seq", "journal_h", "index_seq", "index_h", "link_key",
              "linked_at", "failure_reason"}
    unknown = set(d) - allowed
    if unknown:
        raise FindingError(f"{where}: unknown key(s) {sorted(unknown)}")
    return EvidenceRef(
        state=_field(d, "state", str, where, enum=EVIDENCE_REF_STATES),
        record_digest=_field(d, "record_digest", str, where, allow_none=True, default=None),
        evidence_kind=_field(d, "evidence_kind", str, where, enum=EVIDENCE_KINDS,
                            default="observation"),
        evidence_path=_field(d, "evidence_path", str, where, allow_none=True, default=None),
        journal_seq=_field(d, "journal_seq", int, where, allow_none=True, default=None),
        journal_h=_field(d, "journal_h", str, where, allow_none=True, default=None),
        index_seq=_field(d, "index_seq", int, where, allow_none=True, default=None),
        index_h=_field(d, "index_h", str, where, allow_none=True, default=None),
        link_key=_field(d, "link_key", str, where, allow_none=True, default=None),
        linked_at=_field(d, "linked_at", str, where, allow_none=True, default=None),
        failure_reason=_field(d, "failure_reason", str, where, allow_none=True, default=None),
    )


def _parse_verification(d, where):
    if not isinstance(d, dict):
        raise FindingError(f"{where}: expected dict")
    return Verification(
        state=_field(d, "state", str, where, enum=VERIFICATION_STATES, default="UNKNOWN"),
        verifier=_field(d, "verifier", str, where, allow_none=True, default=None),
        evidence_refs=tuple(_field(d, "evidence_refs", list, where, default=[])),
        verified_at=_field(d, "verified_at", str, where, allow_none=True, default=None),
        note=_field(d, "note", str, where, allow_none=True, default=None),
    )


def _parse_conclusion(d, where):
    if not isinstance(d, dict):
        raise FindingError(f"{where}: expected dict")
    return Conclusion(
        state=_field(d, "state", str, where, enum=CONCLUSION_STATES, default="UNKNOWN"),
        basis=_field(d, "basis", str, where, allow_none=True, default=None),
        decided_by=_field(d, "decided_by", str, where, allow_none=True, default=None),
        decided_at=_field(d, "decided_at", str, where, allow_none=True, default=None),
        severity_assessed=_field(d, "severity_assessed", str, where,
                                 allow_none=True, default=None),
    )


def _parse_correlation(d, where):
    if not isinstance(d, dict):
        raise FindingError(f"{where}: expected dict")
    return CorrelationRef(
        correlation_key=_field(d, "correlation_key", str, where),
        algorithm=_field(d, "algorithm", str, where, default=CORRELATION_ALGORITHM),
        status=_field(d, "status", str, where, enum=CORRELATION_STATUSES, default="NONE"),
        candidate_group_id=_field(d, "candidate_group_id", str, where,
                                 allow_none=True, default=None),
        confirmed_group_id=_field(d, "confirmed_group_id", str, where,
                                  allow_none=True, default=None),
        confidence=_field(d, "confidence", str, where,
                          enum=CONFIDENCE_LEVELS, default="UNKNOWN"),
    )


def _parse_occurrence(d, where):
    if not isinstance(d, dict):
        raise FindingError(f"{where}: expected dict")
    allowed = {"occurrence_id", "ordinal", "observed_at", "source",
              "raw_severity", "severity_mapped", "evidence_ref", "synthetic"}
    unknown = set(d) - allowed
    if unknown:
        raise FindingError(f"{where}: unknown key(s) {sorted(unknown)}")
    return Occurrence(
        occurrence_id=_field(d, "occurrence_id", str, where),
        ordinal=_field(d, "ordinal", int, where),
        observed_at=_field(d, "observed_at", str, where, allow_none=True, default=None),
        source=_parse_source(_field(d, "source", dict, where), where + ".source"),
        raw_severity=_field(d, "raw_severity", str, where, allow_none=True, default=None),
        severity_mapped=_field(d, "severity_mapped", bool, where, default=False),
        evidence_ref=_parse_evidence_ref(_field(d, "evidence_ref", dict, where),
                                         where + ".evidence_ref"),
        synthetic=_field(d, "synthetic", bool, where, default=False),
    )


def _parse_extensions(d, where):
    if not isinstance(d, dict):
        raise FindingError(f"{where}.extensions: expected dict")
    for k in d:
        if k not in EXTENSION_NAMESPACES:
            raise FindingError(
                f"{where}.extensions: undeclared namespace {k!r}; "
                f"allowed: {EXTENSION_NAMESPACES}")
    return {k: _json_safe(v, where + ".extensions") for k, v in d.items()}


_RECORD_KEYS = {
    "schema_version", "record_type", "contract_version", "granularity",
    "id_algorithm", "id_alias_applied", "legacy_finding_id",
    "severity_origin", "confidence", "confidence_origin", "rule_id_origin",
    "finding", "occurrences", "execution", "coverage", "evidence_refs",
    "verification", "conclusion", "correlation", "review_required",
    "extensions",
}


def parse_finding_record(d, where: str = "FindingRecord") -> "FindingRecord":
    """Strict v2 reader. Unknown bare keys, unknown versions, missing
    required keys, wrong types and multi-occurrence records are ALL errors."""
    if not isinstance(d, dict):
        raise FindingError(f"{where}: expected dict, got {type(d).__name__}")
    unknown = set(d) - _RECORD_KEYS
    if unknown:
        raise FindingError(f"{where}: unknown key(s) {sorted(unknown)}")
    sv = _field(d, "schema_version", int, where)
    if sv != SCHEMA_VERSION_V2:
        raise FindingError(
            f"{where}: unsupported schema_version {sv!r}; no silent downgrade")
    finding = _field(d, "finding", dict, where)
    if set(finding) != set(_FINDING_BASE_KEYS):
        raise FindingError(
            f"{where}.finding: v2 finding block must carry exactly the 13 "
            f"v1 base fields, got {sorted(finding)}")
    recomputed = _compute_finding_id(finding["tool"], finding["finding_type"],
                                     finding["target"], finding["location"],
                                     finding["rule_id"])
    if finding["finding_id"] != recomputed and not d.get("id_alias_applied"):
        raise FindingError(f"{where}.finding: finding_id does not recompute")
    occs = _field(d, "occurrences", list, where)
    if len(occs) != 1:
        raise FindingError(f"{where}: S1 requires exactly 1 occurrence")
    refs = _field(d, "evidence_refs", list, where)
    return FindingRecord(
        finding=finding,
        occurrences=tuple(_parse_occurrence(o, where + ".occurrence") for o in occs),
        execution=_parse_execution(_field(d, "execution", dict, where), where),
        coverage=_parse_coverage(_field(d, "coverage", dict, where), where),
        evidence_refs=tuple(_parse_evidence_ref(e, where + ".evidence_ref")
                            for e in refs),
        verification=_parse_verification(_field(d, "verification", dict, where), where),
        conclusion=_parse_conclusion(_field(d, "conclusion", dict, where), where),
        correlation=_parse_correlation(_field(d, "correlation", dict, where), where),
        review_required=_field(d, "review_required", bool, where),
        extensions=_parse_extensions(_field(d, "extensions", dict, where), where),
        schema_version=sv,
        record_type=_field(d, "record_type", str, where, default="finding_record"),
        contract_version=_field(d, "contract_version", str, where,
                                default=CONTRACT_VERSION),
        granularity=_field(d, "granularity", str, where, default=GRANULARITY),
        id_algorithm=_field(d, "id_algorithm", str, where, default=ID_ALGORITHM),
        id_alias_applied=_field(d, "id_alias_applied", bool, where, default=False),
        legacy_finding_id=_field(d, "legacy_finding_id", str, where,
                                 allow_none=True, default=None),
        severity_origin=_field(d, "severity_origin", str, where,
                               enum=SEVERITY_ORIGINS, default="unknown"),
        confidence=_field(d, "confidence", str, where,
                          enum=CONFIDENCE_LEVELS, default="UNKNOWN"),
        confidence_origin=_field(d, "confidence_origin", str, where,
                                 enum=CONFIDENCE_ORIGINS, default="not_reported"),
        rule_id_origin=_field(d, "rule_id_origin", str, where,
                              enum=RULE_ID_ORIGINS, default="unknown"),
    )


def read_finding_record(d) -> "FindingRecord":
    """Unified read entry: emission dict (v2 payload) OR strict v1 dict.

    Strict v1 reading means: the 13 base keys must be present, finding_id
    must recompute from the five-tuple, and any extra key must be a declared
    legacy alias (moved into extensions["legacy"]). Unknown versions are
    rejected. v1 records are NORMALISED into the single-execution v2 model
    with UNKNOWN coverage / verification / conclusion and PENDING evidence.
    """
    if not isinstance(d, dict):
        raise FindingError(f"read_finding_record: expected dict, got {type(d).__name__}")
    if FINDING_RECORD_KEY in d:
        # The top level is ONLY the v1 compatibility projection. An emission
        # dict declaring any other version, or carrying an undeclared bare
        # key, is rejected outright — never silently downgraded.
        top_sv = d.get("schema_version", 1)
        if top_sv != 1:
            raise FindingError(
                "read_finding_record: emission top level must be the v1 "
                f"compatibility projection (schema_version=1), got {top_sv!r}")
        bad_top = [k for k in d
                   if k not in _FINDING_BASE_KEYS and k not in LEGACY_ALIAS_KEYS]
        if bad_top:
            raise FindingError(
                f"read_finding_record: undeclared emission key(s) {sorted(bad_top)}")
        payload = d[FINDING_RECORD_KEY]
        if not isinstance(payload, dict):
            raise FindingError("read_finding_record: finding_record must be a dict")
        rec = parse_finding_record(payload)
        # Cross-check EVERY v1 base field against the authoritative payload,
        # not just finding_id: a forged projection must never be trusted.
        for k in _FINDING_BASE_KEYS:
            if d.get(k) != rec.finding.get(k):
                raise FindingError(
                    f"read_finding_record: emission {k!r} disagrees with v2 payload")
        return rec
    sv = d.get("schema_version", 1)
    if sv != 1:
        raise FindingError(
            f"read_finding_record: unknown schema_version {sv!r}; "
            "no silent downgrade")
    missing = [k for k in _FINDING_BASE_KEYS if k not in d]
    if missing:
        raise FindingError(f"read_finding_record: v1 missing key(s) {missing}")
    extra = {k: v for k, v in d.items() if k not in _FINDING_BASE_KEYS}
    bad = [k for k in extra if k not in LEGACY_ALIAS_KEYS]
    if bad:
        raise FindingError(
            f"read_finding_record: undeclared v1 key(s) {sorted(bad)}")
    # Reuse the existing, unchanged v1 validator (rejects tampered ids).
    v1 = Finding.from_dict({k: d[k] for k in _FINDING_BASE_KEYS})
    base = v1.to_dict()
    return _assemble_record(
        base_finding=base,
        raw_record=dict(extra) if extra else {
            "type": base["finding_type"], "target": base["target"],
            "location": base["location"], "rule_id": base["rule_id"]},
        raw_record_type=str(extra.get("type") or base["finding_type"]),
        raw_severity=None,
        severity_origin="unknown",
        confidence_origin="unknown",
        rule_id_origin="unknown",
        target_class="other",
        adapter_id=base["tool"],
        execution_status="UNKNOWN",
        reasons=[coverage_reason(
            "V1_MIGRATED_NO_COVERAGE_PROOF", "TOOL_CANNOT_PROVE_COVERAGE",
            "UNPROVABLE", "runner", "v1 record carries no coverage proof", False)],
        proof=[],
        legacy_aliases=extra,
        synthetic=bool(extra.get("synthetic", False)),
        observed_at=None,
    )


# ---- production assembly (real callers: adapters.py / gitleaks.py) --------
def _assemble_record(*, base_finding: dict, raw_record: dict,
                      raw_record_type: str, raw_severity, severity_origin,
                      confidence_origin, rule_id_origin, target_class,
                      adapter_id, execution_status, reasons, proof,
                      legacy_aliases, synthetic, observed_at,
                      step=None, adapter_version=None, counts=None,
                      redaction_applied=False) -> "FindingRecord":
    tool = base_finding["tool"]
    target = base_finding["target"]
    location = base_finding["location"]
    key = compute_correlation_key(target, location, target_class)
    digest = digest_journal(raw_record)
    step_id = None
    target_kind = "net"
    if isinstance(step, dict):
        if "id" in step and isinstance(step["id"], str):
            step_id = step["id"]
        if step.get("target_kind") == "fs_path":
            target_kind = "fs_path"
    occ_id = OCCURRENCE_ID_PREFIX + hashlib.sha256(canonical_id([
        OCCURRENCE_ID_ALGORITHM, base_finding["finding_id"], adapter_id,
        step_id, digest])).hexdigest()[:16]
    source = SourceContext(
        tool=tool, adapter_id=adapter_id, raw_record_type=raw_record_type,
        raw_record=dict(raw_record), raw_record_digest=digest,
        redaction_applied=bool(redaction_applied),
        severity_origin=severity_origin, confidence_origin=confidence_origin,
        rule_id_raw=str(base_finding["rule_id"]),
        rule_version=None, adapter_version=adapter_version,
    )
    ev = EvidenceRef(state="PENDING", record_digest=digest,
                     evidence_kind="observation", evidence_path=None)
    occ = Occurrence(occurrence_id=occ_id, ordinal=0, observed_at=observed_at,
                     source=source, raw_severity=raw_severity,
                     severity_mapped=severity_origin == "system_mapped",
                     evidence_ref=ev, synthetic=bool(synthetic))
    execution = ExecutionContext(
        adapter_id=adapter_id, status=execution_status,
        status_origin="adapter", binding_state="ADAPTER_PARTIAL",
        target_kind=target_kind, run_id=None, step_id=step_id, attempt=None,
        synthetic=bool(synthetic))
    coverage = build_coverage(reasons, proof, execution_status,
                             **(counts or {}))
    verification = Verification()
    conclusion = Conclusion()
    correlation = CorrelationRef(correlation_key=key)
    reasons_all = list(reasons)
    review_required = (
        execution_status != "COMPLETED"
        or any(r.impact in ("INVALIDATES", "UNPROVABLE")
               and r.category not in ("TOOL_CANNOT_PROVE_COVERAGE",
                                      "INFORMATIONAL") for r in reasons_all)
        or verification.state == "NOT_VERIFIABLE"
        or ev.state == "UNVERIFIABLE"
    )
    extensions = {"legacy": _json_safe(dict(legacy_aliases), "legacy")}
    return FindingRecord(
        finding=dict(base_finding), occurrences=(occ,), execution=execution,
        coverage=coverage, verification=verification, conclusion=conclusion,
        correlation=correlation, evidence_refs=(ev,),
        review_required=review_required, extensions=extensions,
        severity_origin=severity_origin, confidence="UNKNOWN",
        confidence_origin=confidence_origin, rule_id_origin=rule_id_origin,
        id_alias_applied=False, legacy_finding_id=None,
    )


def build_finding_record(raw, *, adapter_id, raw_record_type,
                         severity_origin, confidence_origin,
                         rule_id_origin, target_class, execution_status,
                         reasons, proof, legacy_aliases=None,
                         step=None, adapter_version=None, counts=None,
                         observed_at=None, synthetic=False,
                         severity_override=None,
                         evidence_override=None, extra_normalize=None):
    """Adapter-facing production entry: raw tool observation -> Emission dict.

    `raw` is the ORIGINAL tool record and is preserved verbatim (all fields)
    inside SourceContext.raw_record plus the declared legacy aliases. The
    v1 normalizer produces the stable Finding identity; finding_id is never
    recomputed or replaced by S1.
    """
    if not isinstance(raw, dict):
        raise FindingError("build_finding_record: raw must be a dict")
    fn = extra_normalize or NORMALIZERS.get(raw.get("type"))
    if fn is None:
        raise FindingError(
            f"build_finding_record: no normalizer for type {raw.get('type')!r}")
    v1 = fn(raw)
    base = v1.to_dict()
    if severity_override is not None:
        base["severity"] = severity_override
    if evidence_override is not None:
        base["evidence"] = evidence_override
    aliases = dict(legacy_aliases or {})
    aliases.setdefault("type", raw_record_type)
    rec = _assemble_record(
        base_finding=base, raw_record=raw, raw_record_type=raw_record_type,
        raw_severity=(raw.get("severity") if isinstance(raw.get("severity"), str)
                      else None),
        severity_origin=severity_origin, confidence_origin=confidence_origin,
        rule_id_origin=rule_id_origin, target_class=target_class,
        adapter_id=adapter_id, execution_status=execution_status,
        reasons=reasons, proof=proof, legacy_aliases=aliases,
        synthetic=synthetic, observed_at=observed_at, step=step,
        adapter_version=adapter_version, counts=counts,
        redaction_applied=bool(base.get("evidence_redacted")),
    )
    return rec.to_emission_dict(aliases)


def build_finding_record_from_finding(v1_finding, *, raw_record,
                                     raw_record_type, adapter_id,
                                     severity_origin, confidence_origin,
                                     rule_id_origin, target_class,
                                     execution_status, reasons, proof,
                                     legacy_aliases=None, step=None,
                                     adapter_version=None, counts=None,
                                     observed_at=None, synthetic=False):
    """Production entry for adapters that already build a v1 Finding
    (gitleaks path). Keeps the whitelist-extraction security boundary: the
    caller passes only whitelisted metadata as `raw_record`."""
    if not isinstance(v1_finding, Finding):
        raise FindingError("build_finding_record_from_finding expects Finding")
    base = v1_finding.to_dict()
    # Unlike the raw-normalizer path, v1 emission dicts (gitleaks / semgrep)
    # historically carry NO `type` key. S1 must not invent one: `raw_record_type`
    # is metadata for SourceContext only, never a new top-level legacy alias.
    aliases = dict(legacy_aliases or {})
    rec = _assemble_record(
        base_finding=base, raw_record=raw_record,
        raw_record_type=raw_record_type,
        raw_severity=None, severity_origin=severity_origin,
        confidence_origin=confidence_origin, rule_id_origin=rule_id_origin,
        target_class=target_class, adapter_id=adapter_id,
        execution_status=execution_status, reasons=reasons, proof=proof,
        legacy_aliases=aliases, synthetic=synthetic, observed_at=observed_at,
        step=step, adapter_version=adapter_version, counts=counts,
        redaction_applied=bool(base.get("evidence_redacted")),
    )
    return rec.to_emission_dict(aliases)


def execution_diagnostic(code: str, category: str, impact: str,
                         detail: str, *, source: str = "adapter") -> dict:
    """Structured EXECUTION DIAGNOSTIC. Never a Finding, never a finding_id,
    never appended to AdapterResult.findings. Stored in AdapterResult.meta so
    the existing Runner journals it via attempt_end.meta."""
    return coverage_reason(code, category, impact, source, detail,
                           review_required=(impact in ("INVALIDATES", "UNPROVABLE"))
                           ).to_dict()


__all__ = [
    "SCHEMA_VERSION",
    "ALLOWED_SEVERITY",
    "Finding",
    "FindingError",
    "redact_evidence",
    "normalize",
    "normalize_http_service",
    "normalize_nuclei_finding",
    "normalize_bandit_finding",
    "register_normalizer",
    # ---- S1 / v2 unified finding contract ----
    "SCHEMA_VERSION_V2", "CONTRACT_VERSION", "EMISSION_PROFILE",
    "ID_ALGORITHM", "CORRELATION_ALGORITHM", "GRANULARITY",
    "FINDING_RECORD_KEY", "LEGACY_ALIAS_KEYS", "EXTENSION_NAMESPACES",
    "COVERAGE_LEVELS", "COVERAGE_CATEGORIES", "COVERAGE_IMPACTS",
    "REASON_SOURCES", "SEVERITY_ORIGINS", "CONFIDENCE_LEVELS",
    "CONFIDENCE_ORIGINS", "RULE_ID_ORIGINS", "VERIFICATION_STATES",
    "CONCLUSION_STATES", "CORRELATION_STATUSES", "EVIDENCE_REF_STATES",
    "EVIDENCE_KINDS", "BINDING_STATES", "STATUS_ORIGINS", "TARGET_CLASSES",
    "COVERAGE_PROOF_TOKENS",
    "canonical_id", "canonical_journal", "digest_id", "digest_journal",
    "compute_correlation_key", "resolve_coverage",
    "CoverageReason", "coverage_reason", "Coverage", "build_coverage",
    "SourceContext", "ExecutionContext", "EvidenceRef", "Verification",
    "Conclusion", "CorrelationRef", "Observation", "Occurrence",
    "FindingRecord", "parse_finding_record", "read_finding_record",
    "build_finding_record", "build_finding_record_from_finding",
    "execution_diagnostic",
]
