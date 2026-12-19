"""S1 / P0-2 (D-11 phase 3.3) — unified Finding contract acceptance suite.

Run:  python tests/test_s1_finding_contract.py
Exits 0 only when every check passes.

SCOPE: this suite validates the S1 slice ONLY — the v2 data contract, its
strict read path, real production-adapter binding through ToolAdapter.execute(),
coverage precedence, execution-diagnostic separation, Bandit fail-closed
behaviour and the untouched protection boundary. Runner/Journal/consumer
wiring (S2/S3), cross-tool correlation (S4) and OSV (S5) are NOT in scope.
"""
import atexit
import hashlib
import json
import shutil
import sys
import tempfile
import urllib.error
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _pin_canonical import (  # noqa: E402
    canonical_digest,
    canonical_protected_bytes,
    raw_digest,
)

from vuln_hunter import adapters as A  # noqa: E402
from vuln_hunter import findings as F  # noqa: E402
from vuln_hunter.adapters_ext.gitleaks import GitleaksAdapter  # noqa: E402
from vuln_hunter.adapters_ext.semgrep import SemgrepAdapter  # noqa: E402
from vuln_hunter.policy import PolicyEngine  # noqa: E402

failures = 0
checks_run = 0


def check(case_id: str, cond: bool, note: str = ""):
    global failures, checks_run
    checks_run += 1
    if not cond:
        failures += 1
    print(f"[{'PASS' if cond else 'FAIL'}] {case_id} — {note}")


def raises_fe(fn) -> bool:
    try:
        fn()
    except F.FindingError:
        return True
    return False


def current_window() -> str:
    fmt = "%Y-%m-%dT%H:%MZ"
    now = datetime.now(timezone.utc)
    return (f"{(now - timedelta(minutes=5)).strftime(fmt)}"
            f"/{(now + timedelta(hours=2)).strftime(fmt)}")


def base_scope(**kw) -> dict:
    d = {"client": "s1-contract-test", "in_scope": ["127.0.0.1"],
         "out_of_scope": ["none"], "window": current_window(),
         "confirmed_by": "s1-contract-test"}
    d.update(kw)
    return d


class NullLog:
    def write(self, *_a, **_k):
        return None

    def flush(self):
        return None


BASE_KEYS = {
    "schema_version", "finding_id", "tool", "finding_type", "title",
    "severity", "target", "location", "rule_id", "description",
    "evidence", "evidence_redacted", "references",
}

HP_RAW = {"type": "http_service", "url": "http://127.0.0.1:8080/",
          "status": 200, "server": "nginx", "title": "Lab"}
NU_RAW = {"type": "nuclei_finding", "template": "lab-tpl-1", "severity": "high",
          "name": "lab match", "host": "http://127.0.0.1:8080",
          "matched_at": "http://127.0.0.1:8080/"}
BA_RAW = {"type": "bandit_finding", "test_id": "B101", "severity": "HIGH",
          "filename": "lab/a.py", "line": 3, "issue": "lab issue"}


def v1_dict(tool, ftype, rule, location="lab/a.py:1"):
    f = F.Finding(tool=tool, finding_type=ftype, title=f"{tool}: {rule}",
                  severity="high", target="lab", location=location,
                  rule_id=rule, description="lab observation")
    d = f.to_dict()
    d["name"] = "legacy render alias"
    return d


GL_V1 = v1_dict("gitleaks", "gitleaks_finding", "gl-rule-1")
SG_V1 = v1_dict("semgrep", "semgrep_finding", "check-1")


def run_production(adapter_cls, adapter_id, target, raws, meta, step,
                   status="COMPLETED", target_kind="net"):
    """Go through the REAL ToolAdapter.execute() gate (RunTicket + live
    policy). Only _run() is stubbed, so this proves the production entry —
    not a standalone helper — actually consumes the unified contract."""
    pol = PolicyEngine(base_scope(), "vuln_validation")
    ticket = pol.issue_ticket(target, adapter_id, target_kind=target_kind)
    inst = adapter_cls()
    inst._run = lambda t, timeout, log, step=None: A.AdapterResult(
        status, status == "COMPLETED", "stub observation",
        [dict(r) for r in raws], meta=dict(meta))
    return inst.execute(ticket, policy=pol, timeout=5, log=NullLog(), step=step)


def net_step(sid, target, adapter="nuclei"):
    return {"id": sid, "adapter": adapter, "target": target,
            "target_kind": "net"}


def fs_step(sid, target, adapter):
    return {"id": sid, "adapter": adapter, "target": target,
            "target_kind": "fs_path"}


print("=" * 78)
print("S1 / P0-2 UNIFIED FINDING CONTRACT — ACCEPTANCE TESTS")
print("=" * 78)

# ==========================================================================
# A. contract constants + canonical encoding separation
# ==========================================================================
check("S1-A01", F.SCHEMA_VERSION == 1 and F.SCHEMA_VERSION_V2 == 2
      and F.GRANULARITY == "SINGLE_EXECUTION",
      "v1/v2 versions declared; S1 granularity is SINGLE_EXECUTION")
check("S1-A02", F.COVERAGE_LEVELS ==
      ("COMPLETE", "PARTIAL", "INCOMPLETE", "UNKNOWN"),
      "coverage vocabulary is the closed four-level set")
check("S1-A03", F.canonical_id({"a": 1}) == b'{"a":1}'
      and F.canonical_journal({"a": 1}) == b'{"a": 1}',
      "canonical_id (compact) and canonical_journal (default separators) "
      "are byte-distinct and match their respective consumers")
check("S1-A04", F.digest_id({"a": 1}) != F.digest_journal({"a": 1}),
      "identity digests and journal-correlated digests cannot be confused")
check("S1-A05", F.ID_ALGORITHM == "sha256-5tuple-v1"
      and F.CORRELATION_ALGORITHM == "dvs-correlation-v1"
      and F.FINDING_RECORD_KEY == "finding_record",
      "identity / correlation / payload keys are versioned and explicit")

# ==========================================================================
# B. strict v1 read, v2 round-trip, fail-closed rejection
# ==========================================================================
legacy = F.Finding(tool="legacy", finding_type="legacy_finding",
                   title="legacy", severity="low", target="lab",
                   location="lab:1", rule_id="r1", description="d").to_dict()
migrated = F.read_finding_record(legacy)
check("S1-B01", isinstance(migrated, F.FindingRecord)
      and migrated.granularity == "SINGLE_EXECUTION"
      and len(migrated.occurrences) == 1,
      "strict v1 dict migrates into the single-execution v2 model")
check("S1-B02", migrated.coverage.level == "UNKNOWN"
      and migrated.verification.state == "UNKNOWN"
      and migrated.conclusion.state == "UNKNOWN",
      "migrated v1 claims NO coverage / NO verification / NO conclusion")
check("S1-B03", migrated.finding["finding_id"] == legacy["finding_id"]
      and migrated.execution.status == "UNKNOWN",
      "v1 identity preserved; execution status expressed separately")
check("S1-B04", F.parse_finding_record(migrated.to_dict()).to_dict()
      == migrated.to_dict(),
      "v2 round-trip is byte-stable through parse(to_dict(x))")
check("S1-B05", raises_fe(lambda: F.read_finding_record(
      {"schema_version": 9, "tool": "x"})),
      "unknown schema_version rejected (no silent downgrade)")
check("S1-B06", raises_fe(lambda: F.read_finding_record(
      {"schema_version": 1, "evil": 1, **{k: legacy[k] for k in BASE_KEYS}})),
      "undeclared v1 key rejected")
check("S1-B07", raises_fe(lambda: F.read_finding_record(
      {"type": "http_service", "url": "http://x"})),
      "legacy raw tool dict is NOT accepted as a v1 unified record")

emission = F.build_finding_record(
    dict(HP_RAW), adapter_id="http_probe", raw_record_type="http_service",
    severity_origin="system_default", confidence_origin="not_reported",
    rule_id_origin="system_defined", target_class="url",
    execution_status="COMPLETED", reasons=[], proof=[])
rec_hp = F.read_finding_record(emission)
check("S1-B08", isinstance(rec_hp, F.FindingRecord),
      "emission dict reads back through the authoritative v2 payload")
bad = dict(emission)
bad["severity"] = "critical"
check("S1-B09", raises_fe(lambda: F.read_finding_record(bad)),
      "forged v1 projection (severity disagrees with payload) rejected")
bad2 = dict(emission)
bad2["schema_version"] = 9
check("S1-B10", raises_fe(lambda: F.read_finding_record(bad2)),
      "emission top level declaring a non-v1 version rejected")
bad3 = dict(emission)
bad3["undeclared_bare_key"] = 1
check("S1-B11", raises_fe(lambda: F.read_finding_record(bad3)),
      "undeclared bare key on an emission dict rejected")
p = rec_hp.to_dict()
p["bogus_key"] = 1
check("S1-B12", raises_fe(lambda: F.parse_finding_record(p)),
      "unknown key inside v2 payload rejected")
p2 = rec_hp.to_dict()
p2["occurrences"] = [p2["occurrences"][0], p2["occurrences"][0]]
check("S1-B13", raises_fe(lambda: F.parse_finding_record(p2)),
      "multi-occurrence record rejected (S1 forbids cross-run mixing)")
p3 = rec_hp.to_dict()
p3["schema_version"] = 9
check("S1-B14", raises_fe(lambda: F.parse_finding_record(p3)),
      "unknown v2 schema_version rejected")
p4 = rec_hp.to_dict()
p4["review_required"] = "yes"
check("S1-B15", raises_fe(lambda: F.parse_finding_record(p4)),
      "wrong type in a required v2 field rejected")

# ==========================================================================
# C. REAL production path: five adapters bound through ToolAdapter.execute()
# ==========================================================================
S1_FS = tempfile.mkdtemp(prefix="dvs-s1-fs-")
atexit.register(shutil.rmtree, S1_FS, ignore_errors=True)
S1_FS_RULES = str(Path(S1_FS) / "rules.yml")
Path(S1_FS_RULES).write_text("rules: []\n", encoding="utf-8")
CASES = [
    ("http_probe", A.HTTPProbeAdapter, "127.0.0.1:8080", [HP_RAW],
     {"env_policy": "direct"}, net_step("s1-probe", "127.0.0.1:8080", "http_probe"), "net", "raw"),
    ("nuclei", A.NucleiAdapter, "127.0.0.1:8080", [NU_RAW],
     {"output_valid": True}, net_step("s2-nuclei", "127.0.0.1:8080"), "net", "raw"),
    ("bandit", A.BanditAdapter, S1_FS, [BA_RAW],
     {"results_array_valid": True, "results_seen": 1,
      "errors_array_valid": True, "errors_seen": 0},
     fs_step("s3-bandit", S1_FS, "bandit"), "fs_path", "raw"),
    ("gitleaks", GitleaksAdapter, S1_FS, [GL_V1],
     {"records_seen": 1, "records_skipped": 0},
     fs_step("s4-gitleaks", S1_FS, "gitleaks"), "fs_path", "v1"),
    ("semgrep", SemgrepAdapter, S1_FS, [SG_V1],
     {"completeness": "COMPLETE", "records_seen": 1, "records_used": 1,
      "records_skipped": 0, "errors_seen": 0, "paths_skipped": 0,
      "completeness_reasons": []},
     dict(fs_step("s5-semgrep", S1_FS, "semgrep"), semgrep_rules=S1_FS_RULES),
     "fs_path", "v1"),
]
BOUND = {}
for aid, cls, target, raws, meta, step, kind, mode in CASES:
    res = run_production(cls, aid, target, raws, meta, step, target_kind=kind)
    f = res.findings[0]
    rec = F.read_finding_record(f)
    BOUND[aid] = (res, f, rec)
    raw = raws[0]
    ok_aliases = all(k in f and f[k] == v for k, v in raw.items()
                     if k in F.LEGACY_ALIAS_KEYS)
    check(f"S1-C[{aid}]-01", "finding_record" in f
          and isinstance(f["finding_record"], dict),
          f"{aid}: execute() emits the authoritative v2 payload")
    check(f"S1-C[{aid}]-02", set(f) <= (BASE_KEYS | set(F.LEGACY_ALIAS_KEYS)),
          f"{aid}: every top-level key is declared (no undeclared bare keys)")
    check(f"S1-C[{aid}]-03", ok_aliases and all(k in f for k in BASE_KEYS),
          f"{aid}: all 13 base fields present; every declared legacy alias "
          "preserved verbatim")
    check(f"S1-C[{aid}]-03b", f["severity"] in F.ALLOWED_SEVERITY
          and rec.occurrences[0].source.raw_record.get("severity")
          == raw.get("severity"),
          f"{aid}: top-level severity is NORMALISED, while the raw tool "
          "severity stays in SourceContext.raw_record (no evidence loss)")
    check(f"S1-C[{aid}]-04", rec.occurrences[0].source.raw_record == raw,
          f"{aid}: SourceContext.raw_record preserves the ORIGINAL observation")
    check(f"S1-C[{aid}]-05", rec.occurrences[0].source.raw_record_digest
          == F.digest_journal(raw),
          f"{aid}: record_digest is canonical_journal over the raw observation")
    check(f"S1-C[{aid}]-06", rec.finding["finding_id"] == f["finding_id"]
          and rec.execution.status == res.status
          and rec.execution.adapter_id == aid,
          f"{aid}: identity + execution context bound correctly")
    check(f"S1-C[{aid}]-07", rec.evidence_refs[0].state == "PENDING"
          and rec.evidence_refs[0].journal_seq is None,
          f"{aid}: S1 evidence_ref is PENDING, never claims a Journal event")
    check(f"S1-C[{aid}]-08", rec.verification.state == "UNKNOWN"
          and rec.conclusion.state == "UNKNOWN",
          f"{aid}: tool observation is NOT a verified/concluded vulnerability")

check("S1-C09", "type" not in BOUND["gitleaks"][1]
      and "type" not in BOUND["semgrep"][1],
      "v1-mode adapters do not get an invented legacy 'type' key")
check("S1-C10", BOUND["http_probe"][1]["rule_id"] == "http-probe"
      and BOUND["http_probe"][2].finding["rule_id"] == "http-probe",
      "existing http-probe rule id preserved — NO S1 identity migration")

# undeclared / lab stand-ins must never be bound
class LabNuclei(A.ToolAdapter):
    id, risk = "nuclei", "R2"

    def _run(self, target, timeout, log, step=None):
        return A.AdapterResult("COMPLETED", True, "synthetic",
                               [{"type": "nuclei_finding", "template": "lab"}])


lab_res = A._bind_finding_contract(LabNuclei()._run("x", 1, NullLog()),
                                   LabNuclei(), None)
check("S1-C11", "finding_record" not in lab_res.findings[0],
      "synthetic lab stand-in reusing id='nuclei' is NOT laundered into "
      "the authoritative evidence chain")
check("S1-C12", A._bind_finding_contract(BOUND["nuclei"][0],
                                         A.NucleiAdapter(), None).findings[0]
      == BOUND["nuclei"][1],
      "binding is idempotent (never double-wraps)")

# ==========================================================================
# D. identity stability + correlation separation
# ==========================================================================
ids = {F.normalize(dict(NU_RAW)).finding_id for _ in range(5)}
check("S1-D01", len(ids) == 1 and ids.pop() == BOUND["nuclei"][2].finding["finding_id"],
      "finding_id is stable and identical to the unchanged v1 normalizer")
key1 = F.compute_correlation_key("http://EXAMPLE.com:80/a?b=2&a=1#f",
                                 "http://EXAMPLE.com/a?a=1&b=2", "url")
key2 = F.compute_correlation_key("http://example.com/a?a=1&b=2",
                                 "http://example.com/a?a=1&b=2", "url")
check("S1-D02", key1 == key2 and key1.startswith("cor_"),
      "correlation normalisation is deterministic (default port/case/query)")
nrec = BOUND["nuclei"][2]
check("S1-D03", nrec.correlation.correlation_key.startswith("cor_")
      and nrec.correlation.correlation_key != nrec.finding["finding_id"]
      and nrec.correlation.status == "NONE"
      and nrec.correlation.confirmed_group_id is None,
      "correlation_key is candidate-only; never a merge or confirmation")
check("S1-D04", nrec.correlation.algorithm == F.CORRELATION_ALGORITHM
      and nrec.id_algorithm == F.ID_ALGORITHM,
      "identity and correlation algorithms are separately versioned")
check("S1-D05", nrec.id_alias_applied is False
      and nrec.legacy_finding_id is None,
      "S1 declares no identity alias / migration")

# ==========================================================================
# E. coverage precedence + honest proof
# ==========================================================================
check("S1-E01", F.resolve_coverage([], [], "COMPLETED") == "UNKNOWN",
      "no positive proof -> UNKNOWN (COMPLETE is forbidden)")
check("S1-E02", F.resolve_coverage([], ["exit_0"], "FAILED") == "UNKNOWN",
      "non-COMPLETED execution pinned to UNKNOWN even with proof")
inv = F.coverage_reason("X", "EXECUTION_FAILURE", "INVALIDATES", "adapter", "x", True)
deg = F.coverage_reason("Y", "PARTIAL_RESULT", "DEGRADES", "adapter", "x", True)
unp = F.coverage_reason("Z", "TOOL_CANNOT_PROVE_COVERAGE", "UNPROVABLE",
                        "adapter", "x", False)
check("S1-E03", F.resolve_coverage([inv, deg, unp], ["exit_0"], "COMPLETED")
      == "INCOMPLETE",
      "precedence INCOMPLETE > UNKNOWN > PARTIAL > COMPLETE (INVALIDATES wins)")
check("S1-E04", F.resolve_coverage([deg, unp], ["exit_0"], "COMPLETED")
      == "UNKNOWN" and F.resolve_coverage([deg], ["exit_0"], "COMPLETED")
      == "PARTIAL",
      "UNPROVABLE outranks DEGRADES; DEGRADES outranks COMPLETE")
check("S1-E05", F.resolve_coverage([], ["exit_0"], "COMPLETED") == "COMPLETE",
      "COMPLETE requires BOTH positive proof and a COMPLETED execution")
check("S1-E06", BOUND["http_probe"][2].coverage.level == "UNKNOWN"
      and BOUND["nuclei"][2].coverage.level == "UNKNOWN",
      "single HTTP GET and nuclei JSONL never claim complete coverage")
check("S1-E07", BOUND["bandit"][2].coverage.level == "COMPLETE"
      and BOUND["gitleaks"][2].coverage.level == "COMPLETE"
      and BOUND["semgrep"][2].coverage.level == "COMPLETE",
      "tools that DO report positive completeness facts reach COMPLETE")
check("S1-E08", BOUND["http_probe"][2].execution.status == "COMPLETED"
      and BOUND["http_probe"][2].coverage.level == "UNKNOWN",
      "execution status and coverage are independent fields")

# semgrep PARTIAL -> PARTIAL
sg_partial = run_production(
    SemgrepAdapter, "semgrep", S1_FS, [SG_V1],
    {"completeness": "PARTIAL", "records_seen": 1, "records_used": 1,
     "records_skipped": 0, "errors_seen": 0, "paths_skipped": 1,
     "completeness_reasons": ["explained skipped paths"]},
    dict(fs_step("s5-semgrep", S1_FS, "semgrep"), semgrep_rules=S1_FS_RULES),
    target_kind="fs_path")
check("S1-E09", F.read_finding_record(sg_partial.findings[0]).coverage.level
      == "PARTIAL",
      "semgrep PARTIAL completeness maps to PARTIAL coverage")

# FAILED step with partial observations: retained, INCOMPLETE, review_required
failed = run_production(
    A.NucleiAdapter, "nuclei", "127.0.0.1:8080", [NU_RAW],
    {"output_valid": False}, net_step("s2-nuclei", "127.0.0.1:8080"),
    status="FAILED")
frec = F.read_finding_record(failed.findings[0])
check("S1-E10", len(failed.findings) == 1 and frec.execution.status == "FAILED"
      and frec.coverage.level == "INCOMPLETE" and frec.review_required is True,
      "FAILED step keeps partial observations with INCOMPLETE coverage "
      "and review_required=True (no evidence discarded, no false COMPLETE)")

# ==========================================================================
# F. execution diagnostics are NOT security findings
# ==========================================================================
diag = F.execution_diagnostic("HTTP_429_RATE_LIMITED", "EXECUTION_FAILURE",
                              "INVALIDATES", "no observation produced")
check("S1-F01", set(diag) == {"reason_code", "category", "impact", "source",
                              "detail", "review_required"}
      and "finding_id" not in diag and diag["impact"] == "INVALIDATES",
      "execution diagnostic is a structured CoverageReason-shaped record, "
      "never a Finding")


class Fake429:
    def open(self, req, timeout=None):
        raise urllib.error.HTTPError("http://x", 429, "Too Many Requests",
                                    {}, None)


class FakeTransport:
    def open(self, req, timeout=None):
        raise OSError("connection refused")


for label, opener, code in [("429", Fake429(), "HTTP_429_RATE_LIMITED"),
                            ("transport", FakeTransport(), "HTTP_TRANSPORT_ERROR")]:
    with mock.patch.object(A.urllib.request, "build_opener", return_value=opener):
        r = A.HTTPProbeAdapter()._run("127.0.0.1:8080", 5, NullLog())
    check(f"S1-F02[{label}]", r.status == "FAILED" and r.findings == []
          and r.meta["execution_diagnostics"][0]["reason_code"] == code
          and "finding_record" not in json.dumps(r.meta, ensure_ascii=False),
          f"{label} failure produces ZERO findings; diagnostic lives in meta")

# ==========================================================================
# G. Bandit fail-closed on missing / malformed `results`
# ==========================================================================
src_dir = Path(tempfile.mkdtemp(prefix="dvs-s1-bandit-"))


def bandit_run(stdout, rc=0):
    proc = SimpleNamespace(stdout=stdout, stderr="", returncode=rc)
    with mock.patch.object(A.subprocess, "run", return_value=proc):
        return A.BanditAdapter()._run(str(src_dir), 5, NullLog())


for label, payload, rc in [
    ("missing_results", "{}", 0),
    ("null_results", '{"results": null}', 0),
    ("non_list_results", '{"results": "oops"}', 0),
    ("non_object_report", "[]", 0),
    ("invalid_json", "{not json", 0),
    ("error_exit", json.dumps({"results": [BA_RAW], "errors": []}), 2),
]:
    r = bandit_run(payload, rc)
    check(f"S1-G01[{label}]", r.status == "FAILED" and r.findings == [],
          f"bandit {label} -> FAILED with NO findings harvested (fail-closed)")

good = bandit_run(json.dumps({"results": [BA_RAW], "errors": []}), 0)
check("S1-G02", good.status == "COMPLETED" and len(good.findings) == 1
      and good.meta["results_array_valid"] is True,
      "well-formed bandit report still harvests its real finding")
bres = A._bind_finding_contract(good, A.BanditAdapter(), None)
check("S1-G03", F.read_finding_record(bres.findings[0]).coverage.level
      == "COMPLETE",
      "bandit with results + empty errors array proves COMPLETE coverage")
no_errors = bandit_run(json.dumps({"results": [BA_RAW]}), 0)
nres = A._bind_finding_contract(no_errors, A.BanditAdapter(), None)
check("S1-G04", F.read_finding_record(nres.findings[0]).coverage.level
      == "UNKNOWN",
      "bandit without a verifiable errors array never claims COMPLETE")

# ==========================================================================
# H. protection boundary (S1 must NOT touch S2/S3 or frozen artefacts)
# ==========================================================================
# H-1B (V2P-H1A/H-1B): canonical digests recomputed from the git blobs
# of each verified generation (oldest first). The two backfilled entries
# (__main__ initial, adapters S1) were real committed blobs missing from
# the pre-H-1B list. Compared against canonical_digest(current).
HISTORICAL_PROTECTED = {
    "vuln_hunter/runner.py": (
        "29d71dc54f34bc024bde13cc8ec5fcac2745fddeb676ad302aaa5320ebcd842c",
        "ce6ca873acd559c6cf111cec3ce6f26795a6594ef1af82a3855b4e953dbfa1ac",
        "076420ac4f702e5aa7b48fd876b201c3c14914d1b48bfca637576a9368102bd5",
        "67560b5f4e9242dbab291ab3f48b1482a7dfdd0e957235c52dda0ffca2e0b4c6",
    ),
    "vuln_hunter/__main__.py": (
        "f7c26dcc996108c230f91ca1c3942dd76c8a39c2de980c6716d0c8364c79226a",
        "704e58fc26d547a46f29f74156bc38947acfe91069beb0229ee3e224f49a1b58",
    ),
    "vuln_hunter/journal.py": (
        "d111ff77ca81982f37f5f1307d104bbfb46f8c8b03db772b6a876ea8d6e505b8",
    ),
}
# H-1B: legacy raw digests that were written into this test file
# (b1bf8ca6, a6933c943) but have NO matching blob in the object database
# (worktree-only intermediate pins, unverifiable). Kept verbatim, never
# canonicalised, never deletable; compared against raw_digest only.
UNVERIFIED_HISTORICAL_RAW = {
    "vuln_hunter/runner.py": (
        "319905744aca631495abf6a26ee46cd10e30b2c940783858a9c6d6ca1a41fc8b",
        "d48b41fbf46b82f6f5ef4039c1633841d412aa2c286f29aa06f586a72a0bb71c",
        "889864c6b7b83a201c8fad0fb481cc8100756fc032980fecd805951e1d7cf55d",
    ),
    "vuln_hunter/journal.py": (
        "f74be4a5481d676a4b7f7967a3ddbb7b0ead8eab6e8094d13de594a65f7322d3",
        "2453abc7675421cb448f6b0464222a1c4f41cad4f27f25d93ddecacc14436163",
    ),
}
PROTECTED = {
    "vuln_hunter/runner.py":
        "1d7eaf3a41a0eb5a61f8a5ef14acf596b36abfc9d1f892965ecfe74da38da3ed",
    "vuln_hunter/report.py":
        "59caebb3094896f1a6eb0e63de16b87d59c52a6512a77d2e0661a54e60761683",
    "vuln_hunter/journal.py":
        "b29812fd442930b2dbc8699884485b502d0648159dc69b2ede10278b187a1da9",
    "vuln_hunter/__main__.py":
        "fee55a2b774f221a437153d243ecfc455ff499c7f24c2091a654995815392a18",
    "vuln_hunter/planner.py":
        "251f760ab1cc920d4bf1097e5a9ac71839323bda765b7b17b0d54dbdaeddb05f",
    "vuln_hunter/adapters_ext/semgrep.py":
        "5002660a5c3f031fb53c0ea16bc8da1875b6b5edb396db306d4a3dec3df81f3e",
    "vuln_hunter/adapters_ext/gitleaks.py":
        "630139aa1f5187b62b06b2f6f4ff1c77d0c62892eb9d40aff1a165e01522937a",
    "tests/test_d2d1_proccleanup.py":
        "1cd2b9483c4869c4fbad4ecadeafaad8b67a1396b69d8694bb62852a2c194c13",
    "tests/test_d2d0_d2d4.py":
        "24931e8813ba4556f35073a0ae6a338af271ce95b6693c056a65b12479e7456f",
}
for rel, expected in PROTECTED.items():
    actual = canonical_digest(rel, (ROOT / rel).read_bytes())
    check(f"S1-H[{rel.split('/')[-1]}]", actual == expected,
          f"{rel} byte-identical to the authorised current baseline "
          f"in canonical (EOL-normalised) form")

# HISTORICAL_PROTECTED is NOT dead data. Each file's prior generations are
# re-verified as a COMPLETE SET in the SAME caliber as the live pin
# (canonical, EOL-normalised): every listed value must be a well-formed
# sha256 hex string, the tuple must hold no duplicates and no extra entries,
# no historical value may equal the CURRENT canonical pin, and the live
# file's canonical digest must not match any historical value. This proves
# the retained pins were neither deleted nor silently replaced by the
# current one - a format/length/inequality check alone would not.
# H-1B: canonical-vs-canonical comparison; the generation->commit mapping
# was established in V2P-H1A and these canonical values were recomputed from
# the git blobs of each verified generation.
for rel, olds in HISTORICAL_PROTECTED.items():
    cur = PROTECTED[rel]
    actual = canonical_digest(rel, (ROOT / rel).read_bytes())
    check(f"S1-H[hist/{rel.split('/')[-1]}]",
          isinstance(olds, tuple) and len(olds) >= 1
          and len(set(olds)) == len(olds)
          and all(isinstance(o, str) and len(o) == 64
                  and all(c in "0123456789abcdef" for c in o) for o in olds)
          and all(o != cur for o in olds)
          and actual not in olds,
          f"{rel}: {len(olds)} historical canonical pin(s) complete (no "
          f"deletion, no replacement), all distinct from the current "
          f"canonical pin")

# UNVERIFIED_HISTORICAL_RAW is the disjoint set of legacy raw digests that
# have no matching blob in the object database (V2P-H1A). They are compared
# against raw_digest only, kept verbatim, and never canonicalised.
for rel, olds in UNVERIFIED_HISTORICAL_RAW.items():
    actual = raw_digest((ROOT / rel).read_bytes())
    check(f"S1-H[unver/{rel.split('/')[-1]}]",
          isinstance(olds, tuple) and len(olds) >= 1
          and len(set(olds)) == len(olds)
          and all(isinstance(o, str) and len(o) == 64
                  and all(c in "0123456789abcdef" for c in o) for o in olds)
          and actual not in olds,
          f"{rel}: {len(olds)} unverified raw historical pin(s) kept "
          f"verbatim and distinct from the current raw digest")

# ==========================================================================
# I. real Runner -> Journal -> Report compatibility (NO S2/S3 source edits)
# ==========================================================================
from vuln_hunter.journal import (  # noqa: E402
    EvidenceJournal, _canonical, normalize_evidence_ref, verify)
from vuln_hunter.findings import EvidenceRef as FEvidenceRef  # noqa: E402
from vuln_hunter.runner import Executor  # noqa: E402
from vuln_hunter.report import render_report  # noqa: E402

tmpI = Path(tempfile.mkdtemp(prefix="dvs-s1-e2e-"))
jI = EvidenceJournal(tmpI / "journal.jsonl")
polI = PolicyEngine(base_scope(), "vuln_validation")
exI = Executor(polI, jI, tmpI / "ev", sleep_fn=lambda s: None)
instI = A.NucleiAdapter()
instI._run = lambda t, timeout, log, step=None: A.AdapterResult(
    "COMPLETED", True, "stub observation", [dict(NU_RAW)],
    meta={"output_valid": True})
A._REGISTRY["nuclei"] = instI  # test-local registry swap; NO source change
recI = exI.run_step({"id": "s2-nuclei", "adapter": "nuclei",
                     "target": "127.0.0.1:8080", "timeout": 5,
                     "target_kind": "net"})
ends = [e for e in jI.read_all() if e.get("event") == "step_end"]
step_findings = ends[-1]["findings"] if ends else []
check("S1-I01", recI["status"] == "COMPLETED" and len(step_findings) == 1
      and "finding_record" in step_findings[0],
      "real Executor -> Journal step_end persists the authoritative v2 "
      "payload (NOT an isolated data model)")
check("S1-I02", bool(step_findings) and isinstance(
      F.read_finding_record(step_findings[0]), F.FindingRecord),
      "journalled v2 payload reads back through the strict unified reader")
all_f = exI.findings()
check("S1-I03", len(all_f) == 1 and "step" in all_f[0]
      and isinstance(F.read_finding_record(all_f[0]), F.FindingRecord),
      "Runner's step-injected view still reads as a valid emission dict")
reportI = render_report(
    mode="vuln_validation", risk="R2", scope_path="scope.json",
    scope=base_scope(), gate_ok=True, gate_message="ok", plan=[],
    results=exI.results, summary="COMPLETED", findings=all_f,
    journal_path=str(jI.path), decision_trace=None, audit=None)
check("S1-I04", isinstance(reportI, str) and "lab match" in reportI
      and "high" in reportI,
      "frozen report.py still renders the v1 compatibility projection "
      "(name + severity) unchanged")
check("S1-I05", F.canonical_journal({"a": 1}) == _canonical({"a": 1}),
      "canonical_journal is byte-identical to journal._canonical "
      "(the S2 two-phase evidence link can rely on it)")

# ---- S2-a: EvidenceRef -> Journal minimal wiring ----------------------------
jS2 = EvidenceJournal(tmpI / "s2a.jsonl")
refS2 = F.EvidenceRef(state="PENDING",
                      record_digest=F.digest_journal(dict(NU_RAW)),
                      evidence_kind="observation", evidence_path=None)
evS2 = jS2.append_evidence("step_end", refs=[refS2], id="s2-nuclei",
                           status="COMPLETED")
endS2 = [e for e in jS2.read_all() if e.get("event") == "step_end"][-1]
check("S1-I06", evS2["evidence_refs"] == [refS2.to_dict()]
      and endS2["evidence_refs"] == [refS2.to_dict()],
      "step_end carries evidence_refs as exactly EvidenceRef.to_dict() "
      "(survives the journal round-trip)")
check("S1-I06b", F.canonical_journal(evS2["evidence_refs"])
      == F.canonical_journal([refS2.to_dict()]),
      "journalled evidence_refs are canonical_journal-byte-stable")

# forward: a real Executor step_end now exposes the finding's evidence refs.
# The EXPECTED reference is constructed independently of the flow under test
# (fixed PENDING values + digest_journal over the known raw observation), so
# this is not a self-referential comparison against the emitted payload.
exI2 = Executor(polI, jI, tmpI / "ev", sleep_fn=lambda s: None)
recI2 = exI2.run_step({"id": "s2-nuclei-2", "adapter": "nuclei",
                       "target": "127.0.0.1:8080", "timeout": 5,
                       "target_kind": "net"})
ends2 = [e for e in jI.read_all() if e.get("event") == "step_end"
         and e.get("id") == "s2-nuclei-2"]
expected_ref = F.EvidenceRef(
    state="PENDING",
    record_digest=F.digest_journal(dict(NU_RAW)),
    evidence_kind="observation", evidence_path=None).to_dict()
check("S1-I07", bool(ends2) and ends2[-1]["evidence_refs"] == [expected_ref]
      and len(ends2[-1]["evidence_refs"]) == 1
      and ends2[-1]["evidence_refs"][0]["state"] == "PENDING",
      "real Executor step_end attaches the expected PENDING evidence ref "
      "(independent expectation, NOT derived from the emitted payload)")

# backward compatibility: pre-S2 events without evidence_refs stay verifiable.
# The fixture is built through the REAL append() path so the legacy record
# carries a genuine seq/prev/h chain (a hand-written record without those keys
# tripped the fail-closed constructor). append() does NOT add the
# evidence_refs key, which is exactly what makes this a pre-S2 event.
legacy_dir = Path(tempfile.mkdtemp(prefix="dvs-s2a-legacy-"))
lp = legacy_dir / "journal.jsonl"
seed = EvidenceJournal(lp)
seed.append("step_end", id="old")
okL, badL, detailL = verify(lp)
old_rec = json.loads(lp.read_text(encoding="utf-8").splitlines()[0])
jLegacy = EvidenceJournal(lp)
evL = jLegacy.append_evidence("step_end", refs=[], id="new")
okL2, badL2, detailL2 = jLegacy.verify()
check("S1-I07b", okL and badL is None and "chain OK" in detailL
      and "evidence_refs" not in old_rec["rec"]
      and okL2 and badL2 is None and evL["evidence_refs"] == [],
      "pre-S2 events lacking evidence_refs still verify; new evidence "
      "events continue the chain over the legacy record")

# reverse: a malformed reference must never enter the chain silently.
# Both the EvidenceRef path and the serialised-dict path are validated by the
# SAME structural rules, so a hand-written dict cannot bypass the contract.
malformed_ok = True
for bad_ref in (42, "not-a-ref", [1, 2], object(),
                # dict missing required fields
                {"state": "PENDING"},
                # dict with an undeclared extra key
                {**refS2.to_dict(), "extra": 1},
                # wrong field types
                {**refS2.to_dict(), "state": 7},
                {**refS2.to_dict(), "journal_seq": "0"},
                {**refS2.to_dict(), "record_digest": 123}):
    try:
        normalize_evidence_ref(bad_ref)
        malformed_ok = False
    except TypeError:
        pass
check("S1-I07c", malformed_ok,
      "reverse: malformed evidence refs are rejected fail-closed "
      "(never journalled)")

# unified validation: a legal serialised dict is accepted and byte-identical
# to the EvidenceRef's own to_dict(); a non-JSON value inside a dict is caught.
legal_dict = refS2.to_dict()
check("S1-I07d", normalize_evidence_ref(legal_dict) == refS2.to_dict()
      and normalize_evidence_ref(refS2) == legal_dict,
      "unified: serialised dict and EvidenceRef validate by the same rules")
nonjson_ok = True
try:
    normalize_evidence_ref({**refS2.to_dict(), "failure_reason": object()})
    nonjson_ok = False
except TypeError:
    pass
check("S1-I07e", nonjson_ok,
      "reverse: non-JSON field value inside a dict is rejected")

# ==========================================================================
# J. EOL-canonical pin equivalence (V2P-G2-B)
# ==========================================================================
# PROTECTED pins are recorded over the CANONICAL byte form (CRLF -> LF for
# .py only; a lone CR is never treated as a line terminator). The checks
# below prove the canonicalisation is lossless for line endings and still
# sensitive to real content changes.
_lf_sample = b"x = 1\ny = 2\n"
_crlf_sample = b"x = 1\r\ny = 2\r\n"
check("T-PIN-EOL-01",
      canonical_digest("sample.py", _lf_sample)
      == canonical_digest("sample.py", _crlf_sample),
      "LF and CRLF renderings of the same .py content share one "
      "canonical digest")
check("T-PIN-EOL-02",
      canonical_protected_bytes("sample.py", b"x\r\ny\r") == b"x\ny\r",
      "only CRLF is normalised; a lone CR is left untouched")
check("T-PIN-EOL-03",
      canonical_protected_bytes("sample.bin", b"a\r\nb") == b"a\r\nb"
      and canonical_digest("sample.bin", b"a\r\nb") == raw_digest(b"a\r\nb"),
      "a non-.py suffix keeps its raw bytes verbatim (CRLF preserved)")
_runner_bytes = (ROOT / "vuln_hunter" / "runner.py").read_bytes()
_eq_at = _runner_bytes.find(b"=")
assert _eq_at > 0
_runner_mutated = (_runner_bytes[:_eq_at] + b"#"
                  + _runner_bytes[_eq_at + 1:])
check("T-PIN-EOL-04",
      canonical_digest("runner.py", _runner_bytes)
      != canonical_digest("runner.py", _runner_mutated),
      "a single changed code byte still changes the canonical digest")
_eol_forms_ok = True
for _rel, _expected in PROTECTED.items():
    _raw = (ROOT / _rel).read_bytes()
    _lf_form = _raw.replace(b"\r\n", b"\n")
    _crlf_form = _lf_form.replace(b"\n", b"\r\n")
    if canonical_digest(_rel, _lf_form) != _expected:
        _eol_forms_ok = False
    if canonical_digest(_rel, _crlf_form) != _expected:
        _eol_forms_ok = False
check("T-PIN-EOL-05", _eol_forms_ok,
      "every PROTECTED pin is reproduced from both the LF and the CRLF "
      "rendering of the on-disk bytes (nothing written to disk)")
# ---- H-1B: historical generation sets --------------------------------------
_hist_vals = [v for tup in HISTORICAL_PROTECTED.values() for v in tup]
_unver_vals = [v for tup in UNVERIFIED_HISTORICAL_RAW.values() for v in tup]
check("T-PIN-HIST-01",
      len(HISTORICAL_PROTECTED["vuln_hunter/runner.py"]) == 4
      and len(HISTORICAL_PROTECTED["vuln_hunter/__main__.py"]) == 2
      and len(HISTORICAL_PROTECTED["vuln_hunter/journal.py"]) == 1
      and len(UNVERIFIED_HISTORICAL_RAW["vuln_hunter/runner.py"]) == 3
      and len(UNVERIFIED_HISTORICAL_RAW["vuln_hunter/journal.py"]) == 2
      and not (set(_hist_vals) & set(_unver_vals))
      and all(len(v) == 64 and all(c in "0123456789abcdef" for c in v)
              for v in _hist_vals + _unver_vals),
      "canonical and unverified historical sets are disjoint, all 64-hex, "
      "with exact counts 4/2/1 and 3/2")
_hist_ne_current = True
for _rel, _olds in HISTORICAL_PROTECTED.items():
    _cur = canonical_digest(_rel, (ROOT / _rel).read_bytes())
    if any(o == _cur for o in _olds):
        _hist_ne_current = False
check("T-PIN-HIST-02", _hist_ne_current,
      "no canonical historical generation equals its file's current pin")


print("-" * 78)
print(f"S1 / P0-2 CONTRACT ACCEPTANCE: "
      f"{checks_run - failures}/{checks_run} checks passed")
sys.exit(1 if failures else 0)
