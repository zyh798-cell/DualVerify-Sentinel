"""Canonical pin helpers (V2P-G2-B).

Single normalisation entry point for PROTECTED byte pins.

Rules (deliberately narrow, byte-level, no decode):
- only ``.py`` text is CRLF-normalised to LF;
- a lone CR is NEVER treated as a line terminator and is left untouched;
- every other suffix keeps its raw bytes verbatim;
- the digest is always SHA-256 over the (possibly canonicalised) bytes.

The canonical form exists so that a pin does not depend on the checkout's
line-ending flavour (``core.autocrlf`` / ``.gitattributes``).  Raw digests
remain available for legacy generations whose pins were recorded over raw
workspace bytes.
"""
from pathlib import Path
import hashlib

CANONICAL_EOL_SUFFIXES = {".py"}


def canonical_protected_bytes(path, data: bytes) -> bytes:
    if Path(str(path)).suffix.lower() in CANONICAL_EOL_SUFFIXES:
        return data.replace(b"\r\n", b"\n")
    return data


def canonical_digest(path, data: bytes) -> str:
    return hashlib.sha256(
        canonical_protected_bytes(path, data)
    ).hexdigest()


def raw_digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()
