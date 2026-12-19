"""Pre-tool-call verification (V2V-E0).

Pure standard library (re, pathlib). Never writes a journal, never reads a
clock, never imports adapters.py. Raises PreToolRefusal on the first failed
check and returns None when the call is allowed.

Stable error codes: args_invalid / fs_target_invalid /
fs_target_outside_allowed_roots / fs_policy_invalid.

Failure details never include caller-supplied values: no field value, no
exception text, no path is ever interpolated into the message.
"""
from __future__ import annotations

import re
from pathlib import Path

COMMON_STEP_KEYS = frozenset(
    {"id", "adapter", "target", "timeout", "deps", "target_kind"}
)
ADAPTER_OPTION_KEYS = {
    "nuclei": frozenset({"nuclei_ids", "nuclei_tags"}),
    "semgrep": frozenset({"semgrep_rules"}),
}

MAX_TIMEOUT_SECONDS = 3600
DEFAULT_TIMEOUT_SECONDS = 30
MAX_NUCLEI_ITEMS = 100
MAX_NUCLEI_ITEM_LEN = 128
MAX_TARGET_LEN = 2048
MAX_SEMGREP_RULES_LEN = 4096
MAX_ID_LEN = 128

_NUCLEI_ITEM_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}")
_FORBIDDEN_TEXT = ("\x00", "\n", "\r")


class PreToolRefusal(Exception):
    def __init__(self, code: str, field: str = ""):
        self.code = code
        self.field = field
        msg = f"pre-tool verification failed: {code}"
        if field:
            msg += f" [{field}]"
        super().__init__(msg)


def _refuse(code: str, field: str = "") -> None:
    raise PreToolRefusal(code, field)


def _allowed_fs_roots(policy):
    """[0] Read scope.allowed_fs_roots on EVERY call (any adapter)."""
    scope = getattr(policy, "scope", None)
    if not isinstance(scope, dict):
        return None
    if "allowed_fs_roots" not in scope:
        return None
    raw = scope.get("allowed_fs_roots")
    if type(raw) is not list or not raw:
        _refuse("fs_policy_invalid", "scope.allowed_fs_roots")
    roots = []
    for item in raw:
        if not isinstance(item, str) or not item:
            _refuse("fs_policy_invalid", "scope.allowed_fs_roots")
        if any(ch in item for ch in _FORBIDDEN_TEXT):
            _refuse("fs_policy_invalid", "scope.allowed_fs_roots")
        if not Path(item).is_absolute():
            _refuse("fs_policy_invalid", "scope.allowed_fs_roots")
        try:
            resolved = Path(item).resolve(strict=False)
        except (OSError, RuntimeError, ValueError):
            _refuse("fs_policy_invalid", "scope.allowed_fs_roots")
        roots.append(resolved)
    return tuple(roots)


def _check_nuclei_options(step: dict) -> None:
    for field in ("nuclei_ids", "nuclei_tags"):
        if field not in step:
            continue
        value = step.get(field)
        if type(value) is not list or len(value) > MAX_NUCLEI_ITEMS:
            _refuse("args_invalid", field)
        for item in value:
            if not isinstance(item, str):
                _refuse("args_invalid", field)
            if item != item.strip() or len(item) > MAX_NUCLEI_ITEM_LEN:
                _refuse("args_invalid", field)
            if _NUCLEI_ITEM_RE.fullmatch(item) is None:
                _refuse("args_invalid", field)


def _check_semgrep_options(step: dict, roots) -> None:
    if "semgrep_rules" not in step:
        _refuse("args_invalid", "semgrep_rules")
    value = step.get("semgrep_rules")
    if (not isinstance(value, str) or not value.strip()
            or len(value) > MAX_SEMGREP_RULES_LEN):
        _refuse("args_invalid", "semgrep_rules")
    if any(ch in value for ch in _FORBIDDEN_TEXT):
        _refuse("args_invalid", "semgrep_rules")
    try:
        p = Path(value)
        if not p.exists() or not (p.is_file() or p.is_dir()):
            _refuse("args_invalid", "semgrep_rules")
    except PreToolRefusal:
        raise
    except (OSError, RuntimeError, ValueError):
        _refuse("args_invalid", "semgrep_rules")
    if roots is not None:
        try:
            resolved = Path(value).resolve(strict=True)
        except (OSError, RuntimeError, ValueError):
            _refuse("args_invalid", "semgrep_rules")
        if not any(resolved.is_relative_to(root) for root in roots):
            _refuse("args_invalid", "semgrep_rules")


def _check_fs_target(target: str, roots) -> None:
    try:
        p = Path(target)
        if not p.is_absolute():
            _refuse("fs_target_invalid", "target")
        rp = p.resolve(strict=True)
        if not rp.is_dir():
            _refuse("fs_target_invalid", "target")
        if rp == Path(rp.anchor):
            _refuse("fs_target_invalid", "target")
        try:
            home = Path.home()
        except (OSError, RuntimeError, ValueError):
            home = None
        if home is not None and (rp == home or home.is_relative_to(rp)):
            _refuse("fs_target_invalid", "target")
    except PreToolRefusal:
        raise
    except (OSError, RuntimeError, ValueError):
        _refuse("fs_target_invalid", "target")
    if roots is not None:
        if not any(rp.is_relative_to(root) for root in roots):
            _refuse("fs_target_outside_allowed_roots", "target")


def verify_pre_call(*, step, adapter, policy, ticket) -> None:
    """Validate one tool call before execution. First failure raises."""
    # [0] allowed_fs_roots is read FIRST, for every adapter.
    roots = _allowed_fs_roots(policy)

    # [1] step must be a dict.
    if not isinstance(step, dict):
        _refuse("args_invalid", "step")

    # [2] key whitelist.
    adapter_id = getattr(adapter, "id", "")
    if not isinstance(adapter_id, str):
        _refuse("args_invalid", "adapter")
    allowed = COMMON_STEP_KEYS | ADAPTER_OPTION_KEYS.get(adapter_id, frozenset())
    for key in sorted(step, key=str):
        if key not in allowed:
            _refuse("args_invalid", f"step.{key}")

    # [3] adapter field (when present) must equal the live adapter id.
    if "adapter" in step:
        av = step.get("adapter")
        if not isinstance(av, str) or av != adapter_id:
            _refuse("args_invalid", "adapter")

    # [4] id (when present) must be a non-empty bounded str.
    if "id" in step:
        iv = step.get("id")
        if not isinstance(iv, str) or not iv or len(iv) > MAX_ID_LEN:
            _refuse("args_invalid", "id")

    # [5] deps (when present) must be a strict list of str.
    if "deps" in step:
        dv = step.get("deps")
        if type(dv) is not list:
            _refuse("args_invalid", "deps")
        for item in dv:
            if not isinstance(item, str):
                _refuse("args_invalid", "deps")

    # [6] target is required: non-empty bounded str without control breaks.
    if "target" not in step:
        _refuse("args_invalid", "target")
    target = step.get("target")
    if not isinstance(target, str) or not target or len(target) > MAX_TARGET_LEN:
        _refuse("args_invalid", "target")
    if any(ch in target for ch in _FORBIDDEN_TEXT):
        _refuse("args_invalid", "target")

    # [7] target_kind.
    kind = step.get("target_kind", "net")
    if not isinstance(kind, str) or kind not in ("net", "fs_path"):
        _refuse("args_invalid", "target_kind")
    ticket_kind = getattr(ticket, "target_kind", None)

    # [8] timeout: exact int (bool rejected), 1..3600.
    raw_timeout = step.get("timeout", DEFAULT_TIMEOUT_SECONDS)
    if type(raw_timeout) is not int:
        _refuse("args_invalid", "timeout")
    if raw_timeout < 1 or raw_timeout > MAX_TIMEOUT_SECONDS:
        _refuse("args_invalid", "timeout")

    # [9] adapter-specific options.
    if adapter_id == "nuclei":
        _check_nuclei_options(step)
    elif adapter_id == "semgrep":
        _check_semgrep_options(step, roots)

    # [10] filesystem target checks.
    if kind == "fs_path" or ticket_kind == "fs_path":
        _check_fs_target(target, roots)
