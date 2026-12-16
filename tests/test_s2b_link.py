"""S2B-S2A unit tests for vuln_hunter/evidence_link.py (L-01 .. L-11).

Covers the pure-function contract of the 8-key S2-b schema: link_key
determinism / sensitivity / golden vectors, fail-closed inputs, exact
finding_index schema, strict validation, absence of index_seq / index_h,
timezone enforcement, absence of file I/O, and idempotence.

This file only tests the two untracked S2-b files. It does not touch any
existing file and does not implement wiring. Run (when test execution is
authorised):

    python tests/test_s2b_link.py
"""
import os
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from vuln_hunter.evidence_link import (  # noqa: E402
    LINK_KEY_VERSION,
    build_finding_index_record,
    make_link_key,
    validate_finding_index_record,
)

checks_run = 0
failures = 0


def check(case_id: str, cond: bool, note: str = "") -> None:
    global checks_run, failures
    checks_run += 1
    if cond:
        print(f"  PASS {case_id}: {note}")
    else:
        failures += 1
        print(f"  FAIL {case_id}: {note}")


def raises_type_error(fn) -> bool:
    try:
        fn()
    except TypeError:
        return True
    except Exception as exc:  # noqa: BLE001 - report unexpected exception types
        print(f"    (unexpected {type(exc).__name__}: {exc})")
        return False
    return False


JOURNAL_H = "a" * 64
OTHER_JOURNAL_H = "b" * 64
LINKED_AT = "2026-12-16T14:00:00+08:00"
LINK_KEY = make_link_key(1, JOURNAL_H, 0)

# L-11 golden vectors (fixed; must match byte-for-byte).
GOLDEN_VECTOR_1 = "7212a5ef62f10154cf54f3ad91d49d70b7818ef9a2d68c59466f03969887d9eb"
GOLDEN_VECTOR_2 = "7709584ab2c7ff1119b3c8d40b8042caeedb3e9c68ee8d29e77ecc0dd1af0f4d"


def make_rec(**over) -> dict:
    rec = build_finding_index_record(LINK_KEY, 1, JOURNAL_H, 0, LINKED_AT)
    rec.update(over)
    return rec


# ---------------------------------------------------------------------------
print("L-01 link_key determinism / stability")
k1 = make_link_key(1, JOURNAL_H, 0)
k2 = make_link_key(1, JOURNAL_H, 0)
check("L-01", k1 == k2 and k1 == LINK_KEY,
      f"same inputs -> same key ({k1[:16]}...)")

# ---------------------------------------------------------------------------
print("L-02 link_key sensitivity to each input")
base = make_link_key(1, JOURNAL_H, 0)
check("L-02a", make_link_key(2, JOURNAL_H, 0) != base,
      "journal_seq change alters key")
check("L-02b", make_link_key(1, OTHER_JOURNAL_H, 0) != base,
      "journal_h change alters key")
check("L-02c", make_link_key(1, JOURNAL_H, 1) != base,
      "finding_ordinal change alters key")
check("L-02d", LINK_KEY_VERSION == 1, "LINK_KEY_VERSION is 1")

# ---------------------------------------------------------------------------
print("L-03 fail-closed invalid inputs for make_link_key")
check("L-03a", raises_type_error(lambda: make_link_key("1", JOURNAL_H, 0)),
      "journal_seq non-int rejected")
check("L-03b", raises_type_error(lambda: make_link_key(True, JOURNAL_H, 0)),
      "journal_seq bool rejected")
check("L-03c", raises_type_error(lambda: make_link_key(-1, JOURNAL_H, 0)),
      "journal_seq negative rejected")
check("L-03d", raises_type_error(lambda: make_link_key(1, JOURNAL_H.upper(), 0)),
      "journal_h uppercase rejected")
check("L-03e", raises_type_error(lambda: make_link_key(1, "g" * 64, 0)),
      "journal_h non-hex rejected")
check("L-03f", raises_type_error(lambda: make_link_key(1, "a" * 63, 0)),
      "journal_h wrong length rejected")
check("L-03g", raises_type_error(lambda: make_link_key(1, JOURNAL_H, "0")),
      "finding_ordinal non-int rejected")
check("L-03h", raises_type_error(lambda: make_link_key(1, JOURNAL_H, False)),
      "finding_ordinal bool rejected")
check("L-03i", raises_type_error(lambda: make_link_key(1, JOURNAL_H, -1)),
      "finding_ordinal negative rejected")

# ---------------------------------------------------------------------------
print("L-04 build output key set is exact (8 keys)")
rec = make_rec()
expected_keys = {
    "event", "link_key", "journal_seq", "journal_h", "finding_ordinal",
    "linked_at", "state", "failure_reason",
}
check("L-04", set(rec) == expected_keys,
      f"exactly {len(expected_keys)} keys, no extras")

# ---------------------------------------------------------------------------
print("L-05 validate accepts a valid record")
check("L-05", validate_finding_index_record(rec) is None,
      "valid record returns None")

# ---------------------------------------------------------------------------
print("L-06 validate rejects malformed records")
missing = make_rec()
del missing["state"]
check("L-06a", raises_type_error(lambda: validate_finding_index_record(missing)),
      "missing key rejected")
extra = make_rec()
extra["surprise"] = 1
check("L-06b", raises_type_error(lambda: validate_finding_index_record(extra)),
      "extra key rejected")
with_index_seq = make_rec()
with_index_seq["index_seq"] = 0
check("L-06c", raises_type_error(
    lambda: validate_finding_index_record(with_index_seq)),
    "extra index_seq key rejected")
with_index_h = make_rec()
with_index_h["index_h"] = "f" * 64
check("L-06d", raises_type_error(
    lambda: validate_finding_index_record(with_index_h)),
    "extra index_h key rejected")
check("L-06e", raises_type_error(
    lambda: validate_finding_index_record(make_rec(journal_seq="1"))),
    "wrong journal_seq type rejected")
check("L-06f", raises_type_error(
    lambda: validate_finding_index_record(make_rec(state="LINKED"))),
    "state != PENDING rejected")
check("L-06g", raises_type_error(
    lambda: validate_finding_index_record(make_rec(failure_reason="boom"))),
    "failure_reason != None rejected")
check("L-06h", raises_type_error(
    lambda: validate_finding_index_record(make_rec(event="step_end"))),
    "event != finding_index rejected")
check("L-06i", raises_type_error(
    lambda: validate_finding_index_record(["not", "a", "dict"])),
    "non-dict rejected")
check("L-06j", raises_type_error(
    lambda: validate_finding_index_record(make_rec(link_key="g" * 64))),
    "link_key non-hex rejected")
check("L-06k", raises_type_error(
    lambda: validate_finding_index_record(make_rec(link_key=LINK_KEY.upper()))),
    "link_key uppercase rejected")
check("L-06l", raises_type_error(
    lambda: validate_finding_index_record(make_rec(link_key=" " + LINK_KEY))),
    "link_key leading space rejected")
check("L-06m", raises_type_error(
    lambda: validate_finding_index_record(make_rec(link_key="a" * 63))),
    "link_key wrong length rejected")
check("L-06n", raises_type_error(
    lambda: validate_finding_index_record(make_rec(link_key=LINK_KEY + " "))),
    "link_key trailing space rejected")

# ---------------------------------------------------------------------------
print("L-07 record carries no index_seq / index_h")
check("L-07a", "index_seq" not in rec and "index_h" not in rec,
      "8-key record has neither index_seq nor index_h")
check("L-07b", raises_type_error(
    lambda: validate_finding_index_record(make_rec(index_seq=0)))
    and raises_type_error(
    lambda: validate_finding_index_record(make_rec(index_h="f" * 64))),
    "presence of either index field is rejected as an extra key")

# ---------------------------------------------------------------------------
print("L-08 linked_at requires a timezone offset")
check("L-08a", raises_type_error(
    lambda: build_finding_index_record(LINK_KEY, 1, JOURNAL_H, 0,
                                       "2026-12-16T14:00:00")),
    "build rejects naive local time")
check("L-08b", raises_type_error(
    lambda: build_finding_index_record(LINK_KEY, 1, JOURNAL_H, 0, "")),
    "build rejects empty linked_at")
check("L-08c", raises_type_error(
    lambda: validate_finding_index_record(
        make_rec(linked_at="2026-12-16T14:00:00"))),
    "validate rejects naive local time")
check("L-08d", not raises_type_error(
    lambda: build_finding_index_record(LINK_KEY, 1, JOURNAL_H, 0,
                                       "2026-12-16T06:00:00Z")),
    "Z-suffixed UTC accepted")

# ---------------------------------------------------------------------------
print("L-09 module performs no file I/O")
orig_cwd = os.getcwd()
with tempfile.TemporaryDirectory() as tmp:
    os.chdir(tmp)
    try:
        k = make_link_key(3, "c" * 64, 2)
        r = build_finding_index_record(k, 3, "c" * 64, 2, LINKED_AT)
        validate_finding_index_record(r)
        validate_finding_index_record(make_rec())
    finally:
        os.chdir(orig_cwd)
    leftovers = sorted(os.listdir(tmp))
check("L-09", leftovers == [], f"no files created in cwd: {leftovers}")

# ---------------------------------------------------------------------------
print("L-10 idempotence")
r1 = build_finding_index_record(LINK_KEY, 1, JOURNAL_H, 0, LINKED_AT)
r2 = build_finding_index_record(LINK_KEY, 1, JOURNAL_H, 0, LINKED_AT)
check("L-10a", r1 == r2, "repeated build is identical")
check("L-10b", make_link_key(1, JOURNAL_H, 0) == make_link_key(1, JOURNAL_H, 0),
      "repeated make_link_key is identical")

# ---------------------------------------------------------------------------
print("L-11 canonical JSON golden vectors")
check("L-11a", make_link_key(0, "0" * 64, 0) == GOLDEN_VECTOR_1,
      "vector 1: (0, 0*64, 0) matches fixed link_key")
check("L-11b", make_link_key(1, "a" * 64, 2) == GOLDEN_VECTOR_2,
      "vector 2: (1, a*64, 2) matches fixed link_key")

print("-" * 78)
print(f"S2B-S2A EVIDENCE-LINK TESTS: {checks_run - failures}/{checks_run} checks passed")
sys.exit(1 if failures else 0)