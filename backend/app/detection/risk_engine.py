from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional
from flask import current_app, has_app_context
from app.detection.event_repository import (
    count_account_distinct_ips,
    count_account_login_failures,
    count_account_mfa_failures,
    count_ip_distinct_targets,
)
from app.detection.rules import DetectionFinding

SEVERITY_LOW = "LOW"
SEVERITY_MEDIUM = "MEDIUM"
SEVERITY_HIGH = "HIGH"
SEVERITY_CRITICAL = "CRITICAL"

# Default illustrative signal point table matching Step 4.8 specification
DEFAULT_SIGNAL_WEIGHTS: Dict[str, int] = {
    "failed_login_burst": 10,
    "brute_force_account": 60,
    "credential_stuffing_ip": 40,
    "password_spraying_sweep": 45,
    "mfa_failure_account": 60,
    "success_after_failures": 30,
    "distributed_attack_account": 30,
}


def _as_utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def get_risk_policy() -> Dict[str, Any]:
    """
    Return active risk-scoring policy from Flask app configuration (or safe defaults).
    Implements Step 4.8 configurable weights, severity bands, and decay/expiry policy.
    """
    weights = dict(DEFAULT_SIGNAL_WEIGHTS)
    medium_min = 30
    high_min = 60
    critical_min = 80
    decay_enabled = True
    half_life_minutes = 15
    expiry_minutes = 60

    if has_app_context():
        cfg = current_app.config
        weights["failed_login_burst"] = int(cfg.get("RISK_LOW_BURST_POINTS", 10))
        weights["brute_force_account"] = int(cfg.get("BRUTE_FORCE_POINTS", 60))
        weights["credential_stuffing_ip"] = int(cfg.get("CREDENTIAL_STUFFING_POINTS", 40))
        weights["password_spraying_sweep"] = int(cfg.get("PASSWORD_SPRAY_POINTS", 45))
        weights["mfa_failure_account"] = int(cfg.get("MFA_FAILURE_POINTS", 60))
        weights["success_after_failures"] = int(cfg.get("SUCCESS_AFTER_FAIL_POINTS", 30))
        weights["distributed_attack_account"] = int(cfg.get("DISTRIBUTED_ATTACK_POINTS", 30))

        custom_weights = cfg.get("RISK_SIGNAL_WEIGHTS")
        if isinstance(custom_weights, dict):
            for k, v in custom_weights.items():
                weights[str(k)] = max(0, int(v))

        medium_min = int(cfg.get("RISK_BAND_MEDIUM", 30))
        high_min = int(cfg.get("RISK_BAND_HIGH", 60))
        critical_min = int(cfg.get("RISK_BAND_CRITICAL", 80))
        decay_enabled = bool(cfg.get("RISK_SCORE_DECAY_ENABLED", True))
        half_life_minutes = max(1, int(cfg.get("RISK_DECAY_HALF_LIFE_MINUTES", 15)))
        expiry_minutes = max(1, int(cfg.get("RISK_SCORE_EXPIRY_MINUTES", 60)))

    return {
        "score_range": [0, 100],
        "signal_weights": weights,
        "severity_bands": {
            SEVERITY_LOW: [0, max(0, medium_min - 1)],
            SEVERITY_MEDIUM: [medium_min, max(medium_min, high_min - 1)],
            SEVERITY_HIGH: [high_min, max(high_min, critical_min - 1)],
            SEVERITY_CRITICAL: [critical_min, 100],
        },
        "thresholds": {
            "medium": medium_min,
            "high": high_min,
            "critical": critical_min,
        },
        "decay_enabled": decay_enabled,
        "decay_half_life_minutes": half_life_minutes,
        "expiry_minutes": expiry_minutes,
    }


def classify_severity(score: int, policy: Optional[Dict[str, Any]] = None) -> str:
    """
    Map a bounded risk score (0–100) into an AuthShield severity band:
    0–29 LOW, 30–59 MEDIUM, 60–79 HIGH, 80–100 CRITICAL (configurable via policy).
    """
    active_policy = policy or get_risk_policy()
    thresholds = active_policy["thresholds"]
    clamped = max(0, min(int(score), 100))

    if clamped >= thresholds["critical"]:
        return SEVERITY_CRITICAL
    if clamped >= thresholds["high"]:
        return SEVERITY_HIGH
    if clamped >= thresholds["medium"]:
        return SEVERITY_MEDIUM
    return SEVERITY_LOW


def _resolve_finding_raw_points(
    finding: DetectionFinding,
    weights: Dict[str, int],
) -> int:
    """
    Determine raw points for a finding, honoring configured RISK_SIGNAL_WEIGHTS overrides
    while preserving explicit base_points for custom rules or burst escalations.
    """
    if finding.rule_name == "success_after_failures" and finding.evidence.get("prior_burst_escalated"):
        base_pts = weights.get("success_after_failures", finding.base_points)
        bonus_pts = int(finding.evidence.get("burst_bonus_points", 0))
        return max(0, base_pts + bonus_pts)

    if has_app_context():
        custom = current_app.config.get("RISK_SIGNAL_WEIGHTS")
        if isinstance(custom, dict) and finding.rule_name in custom:
            return max(0, int(custom[finding.rule_name]))

    if finding.base_points is not None:
        return max(0, int(finding.base_points))
    return max(0, int(weights.get(finding.rule_name, 0)))


def calculate_risk(
    findings: List[DetectionFinding],
    now: Optional[datetime] = None,
    apply_decay: Optional[bool] = None,
) -> Dict[str, Any]:
    """
    Aggregate unique rule findings into a bounded risk score (0–100), severity label,
    decay/expiry metadata, and contributing signal breakdown (Step 4.8).
    """
    policy = get_risk_policy()
    if not findings:
        return {
            "risk_score": 0,
            "raw_score": 0,
            "severity": SEVERITY_LOW,
            "signals": [],
            "expired_signals": [],
            "deduplicated_rules": 0,
            "policy": {
                "decay_enabled": policy["decay_enabled"],
                "decay_half_life_minutes": policy["decay_half_life_minutes"],
                "expiry_minutes": policy["expiry_minutes"],
            },
        }

    eval_now = _as_utc(now) if now is not None else datetime.now(timezone.utc)
    use_decay = policy["decay_enabled"] if apply_decay is None else bool(apply_decay)
    half_life = policy["decay_half_life_minutes"]
    expiry_minutes = policy["expiry_minutes"]
    weights = policy["signal_weights"]

    # Deduplicate by rule_name so the same rule cannot inflate the score in one evaluation
    unique_by_rule: Dict[str, DetectionFinding] = {}
    deduplicated_rules = 0
    for f in findings:
        if f.rule_name in unique_by_rule:
            deduplicated_rules += 1
            continue
        unique_by_rule[f.rule_name] = f

    seen_event_ids = set()
    raw_total = 0
    effective_total = 0
    signals: List[Dict[str, Any]] = []
    expired_signals: List[Dict[str, Any]] = []

    for rule_name, f in unique_by_rule.items():
        raw_pts = _resolve_finding_raw_points(f, weights)

        # Avoid double-counting identical explicit event IDs within single-event signals
        explicit_event_ids = f.evidence.get("event_ids") if isinstance(f.evidence, dict) else None
        if isinstance(explicit_event_ids, list) and explicit_event_ids:
            new_ids = [eid for eid in explicit_event_ids if eid not in seen_event_ids]
            if not new_ids:
                deduplicated_rules += 1
                continue
            seen_event_ids.update(new_ids)

        finding_ts = _as_utc(f.timestamp) if f.timestamp else eval_now
        age_minutes = max(0.0, (eval_now - finding_ts).total_seconds() / 60.0)

        if age_minutes >= expiry_minutes:
            expired_signals.append({
                "rule": rule_name,
                "alert_type": f.alert_type,
                "raw_points": raw_pts,
                "age_minutes": round(age_minutes, 2),
                "reason": "expired",
            })
            continue

        if use_decay and age_minutes > 1.0:
            decay_factor = round(0.5 ** (age_minutes / half_life), 4)
            effective_pts = int(round(raw_pts * decay_factor))
        else:
            decay_factor = 1.0
            effective_pts = raw_pts

        raw_total += raw_pts
        effective_total += effective_pts
        signals.append({
            "rule": rule_name,
            "alert_type": f.alert_type,
            "raw_points": raw_pts,
            "effective_points": effective_pts,
            "points": effective_pts,
            "decay_factor": decay_factor,
            "age_minutes": round(age_minutes, 2),
        })

    bounded_raw = max(0, min(raw_total, 100))
    bounded_score = max(0, min(effective_total, 100))
    return {
        "risk_score": bounded_score,
        "raw_score": bounded_raw,
        "severity": classify_severity(bounded_score, policy=policy),
        "signals": signals,
        "expired_signals": expired_signals,
        "deduplicated_rules": deduplicated_rules,
        "policy": {
            "decay_enabled": use_decay,
            "decay_half_life_minutes": half_life,
            "expiry_minutes": expiry_minutes,
        },
    }


def assess_activity_risk(
    user_id: Optional[int] = None,
    attempted_identifier: Optional[str] = None,
    source_ip: Optional[str] = None,
    window_minutes: Optional[int] = None,
    now: Optional[datetime] = None,
) -> Dict[str, Any]:
    """
    Evaluate cumulative risk score across recent bounded authentication activity
    for an account and/or source IP, including sub-threshold LOW bursts (+10),
    HIGH bursts (60), MEDIUM distributed/stuffing signals (30–40), and CRITICAL (80–100).
    """
    policy = get_risk_policy()
    eval_now = _as_utc(now) if now is not None else datetime.now(timezone.utc)
    lookback = max(1, int(window_minutes or policy["expiry_minutes"]))
    since = eval_now - timedelta(minutes=lookback)
    weights = policy["signal_weights"]

    low_burst_threshold = 2
    bf_threshold = 5
    cs_threshold = 10
    mfa_threshold = 5
    dist_threshold = 4
    if has_app_context():
        cfg = current_app.config
        low_burst_threshold = max(1, int(cfg.get("RISK_LOW_BURST_THRESHOLD", 2)))
        bf_threshold = max(1, int(cfg.get("BRUTE_FORCE_THRESHOLD", 5)))
        cs_threshold = max(1, int(cfg.get("CREDENTIAL_STUFFING_THRESHOLD", 10)))
        mfa_threshold = max(1, int(cfg.get("MFA_FAILURE_THRESHOLD", 5)))
        dist_threshold = max(2, int(cfg.get("DISTRIBUTED_ATTACK_IP_THRESHOLD", 4)))

    findings: List[DetectionFinding] = []

    if user_id is not None or attempted_identifier:
        login_counts = count_account_login_failures(
            user_id=user_id,
            attempted_identifier=attempted_identifier,
            since=since,
        )
        failures = login_counts["total_failures"]
        if failures >= bf_threshold:
            findings.append(DetectionFinding(
                rule_name="brute_force_account",
                alert_type="BRUTE_FORCE",
                description=f"{failures} failed logins in {lookback}m window.",
                base_points=weights["brute_force_account"],
                target_user_id=user_id,
                attempted_identifier=attempted_identifier,
                timestamp=eval_now,
            ))
        elif failures >= low_burst_threshold:
            findings.append(DetectionFinding(
                rule_name="failed_login_burst",
                alert_type="FAILED_LOGIN_BURST",
                description=f"{failures} failed logins in short window (low-risk warning).",
                base_points=weights["failed_login_burst"],
                target_user_id=user_id,
                attempted_identifier=attempted_identifier,
                timestamp=eval_now,
            ))

        mfa_counts = count_account_mfa_failures(
            user_id=user_id,
            attempted_identifier=attempted_identifier,
            since=since,
        )
        if mfa_counts["total_failures"] >= mfa_threshold:
            findings.append(DetectionFinding(
                rule_name="mfa_failure_account",
                alert_type="MFA_FAILURE",
                description=f"{mfa_counts['total_failures']} MFA failures in {lookback}m window.",
                base_points=weights["mfa_failure_account"],
                target_user_id=user_id,
                attempted_identifier=attempted_identifier,
                timestamp=eval_now,
            ))

        dist_stats = count_account_distinct_ips(
            user_id=user_id,
            attempted_identifier=attempted_identifier,
            since=since,
        )
        if dist_stats["distinct_source_ips"] >= dist_threshold:
            findings.append(DetectionFinding(
                rule_name="distributed_attack_account",
                alert_type="DISTRIBUTED_ATTACK",
                description=f"{dist_stats['distinct_source_ips']} distinct source IPs targeted account.",
                base_points=weights["distributed_attack_account"],
                target_user_id=user_id,
                attempted_identifier=attempted_identifier,
                timestamp=eval_now,
            ))

    if source_ip:
        ip_stats = count_ip_distinct_targets(source_ip=source_ip, since=since)
        if ip_stats["distinct_accounts"] >= cs_threshold:
            findings.append(DetectionFinding(
                rule_name="credential_stuffing_ip",
                alert_type="CREDENTIAL_STUFFING",
                description=f"{ip_stats['distinct_accounts']} distinct accounts targeted by IP.",
                base_points=weights["credential_stuffing_ip"],
                source_ip=source_ip,
                timestamp=eval_now,
            ))

    return calculate_risk(findings, now=eval_now)
