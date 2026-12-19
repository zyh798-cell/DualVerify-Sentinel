"""Deterministic, fail-closed risk-adaptive authorization helpers."""
from dataclasses import dataclass
from pathlib import Path

RISK_LEVELS = ("R0", "R1", "R2", "R3", "R4")
SEVERITY_LEVELS = ("info", "low", "medium", "high", "critical")
CAPABILITY_PROFILES = {
    "http_probe": "network_passive",
    "nuclei": "network_active_scan",
    "bandit": "local_static",
    "semgrep": "local_static",
    "gitleaks": "local_secret_scan",
}


@dataclass(frozen=True)
class RiskAdaptiveConfig:
    sensitive_targets: tuple[str, ...]
    sensitive_paths: tuple[Path, ...]
    evidence_trigger_severity: str | None


@dataclass(frozen=True)
class RiskAssessment:
    base_risk: str
    effective_risk: str
    capability: str
    target_sensitive: bool
    evidence_triggered: bool
    max_evidence_severity: str | None
    factors: tuple[str, ...]


def parse_config(scope: dict, hostport_fn) -> RiskAdaptiveConfig | None:
    """Parse the optional scope risk_adaptive object without silent fallback."""
    if "risk_adaptive" not in scope:
        return None
    raw = scope["risk_adaptive"]
    if not isinstance(raw, dict):
        raise ValueError("risk_adaptive must be an object")
    allowed = {"sensitive_targets", "sensitive_paths", "evidence_trigger_severity"}
    unknown = set(raw) - allowed
    if unknown:
        raise ValueError(f"risk_adaptive has unknown key(s): {sorted(unknown)}")

    targets = raw.get("sensitive_targets", [])
    if not isinstance(targets, list):
        raise ValueError("risk_adaptive.sensitive_targets must be a list")
    parsed_targets = []
    for item in targets:
        if not isinstance(item, str) or not item.strip() or hostport_fn(item) is None:
            raise ValueError("risk_adaptive.sensitive_targets entries must be valid host:port targets")
        parsed_targets.append(item)

    paths = raw.get("sensitive_paths", [])
    if not isinstance(paths, list):
        raise ValueError("risk_adaptive.sensitive_paths must be a list")
    parsed_paths = []
    for item in paths:
        if (not isinstance(item, str) or not item.strip()
                or any(ch in item for ch in ("\x00", "\n", "\r"))):
            raise ValueError("risk_adaptive.sensitive_paths entries must be non-empty safe paths")
        path = Path(item)
        if not path.is_absolute():
            raise ValueError("risk_adaptive.sensitive_paths entries must be absolute paths")
        try:
            parsed_paths.append(path.resolve(strict=False))
        except (OSError, ValueError) as exc:
            raise ValueError("risk_adaptive.sensitive_paths entry cannot be resolved") from exc

    trigger = raw.get("evidence_trigger_severity")
    if trigger is not None:
        if not isinstance(trigger, str):
            raise ValueError("risk_adaptive.evidence_trigger_severity must be a severity string or null")
        trigger = trigger.strip().lower()
        if trigger not in SEVERITY_LEVELS:
            raise ValueError("risk_adaptive.evidence_trigger_severity is not a supported severity")

    return RiskAdaptiveConfig(
        sensitive_targets=tuple(parsed_targets),
        sensitive_paths=tuple(parsed_paths),
        evidence_trigger_severity=trigger,
    )


def _finding_is_synthetic(finding: dict) -> bool:
    """Inspect only known finding wrapper keys, with a bounded depth."""
    current = [finding]
    seen = set()
    for _ in range(5):
        next_items = []
        for item in current:
            if not isinstance(item, dict) or id(item) in seen:
                continue
            seen.add(id(item))
            if item.get("synthetic") is True:
                return True
            for key in ("finding", "finding_record", "record", "payload"):
                nested = item.get(key)
                if isinstance(nested, dict):
                    next_items.append(nested)
        current = next_items
    return False


def _finding_severities(finding: dict):
    """Yield severity strings from the supported record shapes, bounded."""
    current = [finding]
    seen = set()
    for _ in range(5):
        next_items = []
        for item in current:
            if not isinstance(item, dict) or id(item) in seen:
                continue
            seen.add(id(item))
            value = item.get("severity")
            if isinstance(value, str):
                yield value
            for key in ("finding", "finding_record", "record", "payload"):
                nested = item.get(key)
                if isinstance(nested, dict):
                    next_items.append(nested)
        current = next_items


def _max_evidence_severity(prior_results: dict) -> str | None:
    ranked = []
    for rec in prior_results.values():
        if not isinstance(rec, dict) or rec.get("status") != "COMPLETED":
            continue
        findings = rec.get("findings")
        if not isinstance(findings, list):
            continue
        for finding in findings:
            if not isinstance(finding, dict) or _finding_is_synthetic(finding):
                continue
            for raw_severity in _finding_severities(finding):
                severity = raw_severity.strip().lower()
                if severity in SEVERITY_LEVELS:
                    ranked.append(severity)
    if not ranked:
        return None
    return max(ranked, key=SEVERITY_LEVELS.index)


def assess_risk(*, base_risk: str, adapter_id: str, target_sensitive: bool,
                config: RiskAdaptiveConfig, prior_results: dict) -> RiskAssessment:
    if base_risk not in RISK_LEVELS:
        raise ValueError(f"unknown base risk: {base_risk!r}")
    if not isinstance(prior_results, dict):
        raise ValueError("prior_results must be a dict")
    capability = CAPABILITY_PROFILES.get(adapter_id, "unknown")
    max_sev = _max_evidence_severity(prior_results)
    trigger = config.evidence_trigger_severity
    evidence_triggered = (
        trigger is not None and max_sev is not None
        and SEVERITY_LEVELS.index(max_sev) >= SEVERITY_LEVELS.index(trigger)
    )

    effective = base_risk
    factors = [f"capability:{capability}"]
    if target_sensitive:
        factors.append("target:sensitive")
    if capability == "unknown":
        effective = "R4"
    else:
        if target_sensitive:
            effective = RISK_LEVELS[min(RISK_LEVELS.index(effective) + 1, 4)]
        if evidence_triggered and capability == "network_active_scan":
            effective = RISK_LEVELS[min(RISK_LEVELS.index(effective) + 1, 4)]
            factors.append(f"evidence:{max_sev}")

    return RiskAssessment(
        base_risk=base_risk,
        effective_risk=effective,
        capability=capability,
        target_sensitive=bool(target_sensitive),
        evidence_triggered=bool(evidence_triggered),
        max_evidence_severity=max_sev,
        factors=tuple(factors),
    )
