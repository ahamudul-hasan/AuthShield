from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Dict, List, Optional
from flask import current_app, has_app_context
from app.detection.event_types import (
    EVENT_LOGIN_FAILURE,
    EVENT_LOGIN_BLOCKED,
    EVENT_MFA_FAILURE,
    EVENT_LOGIN_SUCCESS,
)
from app.detection.event_repository import (
    count_account_login_failures,
    count_account_mfa_failures,
    count_preceding_account_failures,
    count_account_distinct_ips,
    count_ip_distinct_targets,
    summarize_password_spray_window,
)


@dataclass
class DetectionFinding:
    """Structured finding produced by an individual detection rule."""

    rule_name: str
    alert_type: str
    description: str
    base_points: int
    source_ip: Optional[str] = None
    target_user_id: Optional[int] = None
    attempted_identifier: Optional[str] = None
    evidence: Dict[str, Any] = field(default_factory=dict)
    timestamp: datetime = field(default_factory=lambda: datetime.now(timezone.utc))


TargetedRuleFn = Callable[[Dict[str, Any]], Optional[DetectionFinding]]
SweepRuleFn = Callable[[], List[DetectionFinding]]

# Registries populated by detection rules
_TARGETED_RULES: List[TargetedRuleFn] = []
_SWEEP_RULES: List[SweepRuleFn] = []


def register_targeted_rule(fn: TargetedRuleFn) -> TargetedRuleFn:
    """Register a rule that inspects targeted account/IP activity after an event."""
    if fn not in _TARGETED_RULES:
        _TARGETED_RULES.append(fn)
    return fn


def register_sweep_rule(fn: SweepRuleFn) -> SweepRuleFn:
    """Register a periodic window-based rule executed during scheduled sweeps."""
    if fn not in _SWEEP_RULES:
        _SWEEP_RULES.append(fn)
    return fn


def get_registered_rules() -> Dict[str, List[str]]:
    """Return names of all registered targeted and sweep detection rules."""
    return {
        "targeted": [fn.__name__ for fn in _TARGETED_RULES],
        "sweep": [fn.__name__ for fn in _SWEEP_RULES],
    }


def _read_account_rule_config(
    threshold_key: str,
    window_key: str,
    points_key: str,
    default_threshold: int,
    default_window: int,
    default_points: int,
) -> tuple[int, int, int]:
    """Read threshold, window minutes, and risk points from Flask config or defaults."""
    if has_app_context():
        threshold = int(current_app.config.get(threshold_key, default_threshold))
        window_minutes = int(current_app.config.get(window_key, default_window))
        points = int(current_app.config.get(points_key, default_points))
        return threshold, window_minutes, points
    return default_threshold, default_window, default_points


@register_targeted_rule
def detect_brute_force(event_payload: Dict[str, Any]) -> Optional[DetectionFinding]:
    """
    Step 4.2 — Brute-force detection rule:
    Detects repeated failed login attempts (LOGIN_FAILURE and LOGIN_BLOCKED)
    against one account within a configurable time window.
    Default: 5 failures within 5 minutes -> HIGH severity alert (>= 60 points).
    """
    if event_payload.get("event_type") not in (EVENT_LOGIN_FAILURE, EVENT_LOGIN_BLOCKED):
        return None

    user_id = event_payload.get("user_id")
    attempted_identifier = event_payload.get("attempted_identifier")
    if user_id is None and not attempted_identifier:
        return None

    threshold, window_minutes, points = _read_account_rule_config(
        "BRUTE_FORCE_THRESHOLD",
        "BRUTE_FORCE_WINDOW_MINUTES",
        "BRUTE_FORCE_POINTS",
        5,
        5,
        60,
    )

    since = datetime.now(timezone.utc) - timedelta(minutes=max(1, window_minutes))
    counts = count_account_login_failures(
        user_id=user_id,
        attempted_identifier=attempted_identifier,
        since=since,
    )

    total_failures = counts["total_failures"]
    if total_failures < max(1, threshold):
        return None

    return DetectionFinding(
        rule_name="brute_force_account",
        alert_type="BRUTE_FORCE",
        description=(
            f"Repeated failed login attempts detected: {total_failures} failed "
            f"or blocked attempts within {window_minutes} minute(s)."
        ),
        base_points=points,
        source_ip=event_payload.get("source_ip"),
        target_user_id=user_id,
        attempted_identifier=attempted_identifier,
        evidence={
            "failed_attempts": total_failures,
            "login_failures": counts["login_failures"],
            "login_blocked": counts["login_blocked"],
            "threshold": threshold,
            "window_minutes": window_minutes,
            "distinct_source_ips": counts["distinct_source_ips"],
        },
    )


@register_targeted_rule
def detect_mfa_failure(event_payload: Dict[str, Any]) -> Optional[DetectionFinding]:
    """
    Step 4.5 — MFA-failure detection rule:
    Detects repeated incorrect MFA verification attempts (MFA_FAILURE) for one account
    within a configurable time window, independent of password-login monitoring.
    Default: 5 MFA failures within 5 minutes -> HIGH severity alert (>= 60 points).
    """
    if event_payload.get("event_type") != EVENT_MFA_FAILURE:
        return None

    user_id = event_payload.get("user_id")
    attempted_identifier = event_payload.get("attempted_identifier")
    if user_id is None and not attempted_identifier:
        return None

    threshold, window_minutes, points = _read_account_rule_config(
        "MFA_FAILURE_THRESHOLD",
        "MFA_FAILURE_WINDOW_MINUTES",
        "MFA_FAILURE_POINTS",
        5,
        5,
        60,
    )

    since = datetime.now(timezone.utc) - timedelta(minutes=max(1, window_minutes))
    counts = count_account_mfa_failures(
        user_id=user_id,
        attempted_identifier=attempted_identifier,
        since=since,
    )

    total_failures = counts["total_failures"]
    if total_failures < max(1, threshold):
        return None

    return DetectionFinding(
        rule_name="mfa_failure_account",
        alert_type="MFA_FAILURE",
        description=(
            f"Repeated MFA verification failures detected: {total_failures} failed "
            f"MFA attempt(s) within {window_minutes} minute(s)."
        ),
        base_points=points,
        source_ip=event_payload.get("source_ip"),
        target_user_id=user_id,
        attempted_identifier=attempted_identifier,
        evidence={
            "failed_attempts": total_failures,
            "threshold": threshold,
            "window_minutes": window_minutes,
            "distinct_source_ips": counts["distinct_source_ips"],
            "endpoints": counts["endpoints"],
        },
    )


@register_targeted_rule
def detect_success_after_failure(event_payload: Dict[str, Any]) -> Optional[DetectionFinding]:
    """
    Step 4.6 — Suspicious success-after-failures rule:
    Identifies a successful login shortly after repeated failed login or MFA attempts.
    Scores +30 (MEDIUM) after a moderate failure burst, and escalates to Critical (60 + 30 = 90)
    when the preceding failures already reached brute-force or MFA-failure burst thresholds.
    """
    if event_payload.get("event_type") != EVENT_LOGIN_SUCCESS:
        return None

    user_id = event_payload.get("user_id")
    attempted_identifier = event_payload.get("attempted_identifier")
    if user_id is None and not attempted_identifier:
        return None

    threshold, window_minutes, base_points = _read_account_rule_config(
        "SUCCESS_AFTER_FAIL_THRESHOLD",
        "SUCCESS_AFTER_FAIL_WINDOW_MINUTES",
        "SUCCESS_AFTER_FAIL_POINTS",
        3,
        10,
        30,
    )

    if has_app_context():
        bf_threshold = int(current_app.config.get("BRUTE_FORCE_THRESHOLD", 5))
        bf_points = int(current_app.config.get("BRUTE_FORCE_POINTS", 60))
        mfa_threshold = int(current_app.config.get("MFA_FAILURE_THRESHOLD", 5))
        mfa_points = int(current_app.config.get("MFA_FAILURE_POINTS", 60))
    else:
        bf_threshold, bf_points = 5, 60
        mfa_threshold, mfa_points = 5, 60

    current_ts = None
    raw_ts = event_payload.get("timestamp")
    if isinstance(raw_ts, str):
        try:
            current_ts = datetime.fromisoformat(raw_ts)
        except ValueError:
            current_ts = None
    elif isinstance(raw_ts, datetime):
        current_ts = raw_ts

    anchor_ts = current_ts if current_ts is not None else datetime.now(timezone.utc)
    if anchor_ts.tzinfo is None:
        anchor_ts = anchor_ts.replace(tzinfo=timezone.utc)
    since = anchor_ts - timedelta(minutes=max(1, window_minutes))

    counts = count_preceding_account_failures(
        user_id=user_id,
        attempted_identifier=attempted_identifier,
        since=since,
        current_event_id=event_payload.get("id"),
        current_timestamp=current_ts,
    )

    total_failures = counts["total_failures"]
    if total_failures < max(1, threshold):
        return None

    login_failures = counts["login_failures"]
    mfa_failures = counts["mfa_failures"]
    brute_force_burst = login_failures >= max(1, bf_threshold)
    mfa_burst = mfa_failures >= max(1, mfa_threshold)

    burst_bonus = 0
    if brute_force_burst:
        burst_bonus = max(burst_bonus, bf_points)
    if mfa_burst:
        burst_bonus = max(burst_bonus, mfa_points)

    source_ip = event_payload.get("source_ip")
    failure_ips = counts["failure_source_ips"]
    same_ip_as_failures = bool(source_ip and source_ip in failure_ips)

    return DetectionFinding(
        rule_name="success_after_failures",
        alert_type="SUCCESS_AFTER_FAIL",
        description=(
            f"Successful login after {total_failures} recent failed attempt(s) "
            f"within {window_minutes} minute(s); verify whether legitimate recovery or compromise."
        ),
        base_points=base_points + burst_bonus,
        source_ip=source_ip,
        target_user_id=user_id,
        attempted_identifier=attempted_identifier,
        evidence={
            "failed_attempts": total_failures,
            "login_failures": login_failures,
            "mfa_failures": mfa_failures,
            "prior_burst_escalated": bool(burst_bonus > 0),
            "burst_bonus_points": burst_bonus,
            "distinct_failure_ips": counts["distinct_source_ips"],
            "success_ip_matched_failure_ip": same_ip_as_failures,
            "threshold": threshold,
            "window_minutes": window_minutes,
        },
    )


@register_targeted_rule
def detect_distributed_attack(event_payload: Dict[str, Any]) -> Optional[DetectionFinding]:
    """
    Step 4.7 — Distributed attack detection rule:
    Detects multiple distinct source IPs targeting the same account (via password or
    MFA failure events) within a bounded time window.
    Default: 4 distinct IPs within 10 minutes -> MEDIUM indicator (+30 points),
    which combines with brute-force (+60) to CRITICAL (90) when >= 5 failures also occur.
    """
    if event_payload.get("event_type") not in (
        EVENT_LOGIN_FAILURE,
        EVENT_LOGIN_BLOCKED,
        EVENT_MFA_FAILURE,
    ):
        return None

    user_id = event_payload.get("user_id")
    attempted_identifier = event_payload.get("attempted_identifier")
    if user_id is None and not attempted_identifier:
        return None

    ip_threshold, window_minutes, points = _read_account_rule_config(
        "DISTRIBUTED_ATTACK_IP_THRESHOLD",
        "DISTRIBUTED_ATTACK_WINDOW_MINUTES",
        "DISTRIBUTED_ATTACK_POINTS",
        4,
        10,
        30,
    )

    since = datetime.now(timezone.utc) - timedelta(minutes=max(1, window_minutes))
    stats = count_account_distinct_ips(
        user_id=user_id,
        attempted_identifier=attempted_identifier,
        since=since,
    )

    distinct_ips = stats["distinct_source_ips"]
    if distinct_ips < max(2, ip_threshold):
        return None

    return DetectionFinding(
        rule_name="distributed_attack_account",
        alert_type="DISTRIBUTED_ATTACK",
        description=(
            f"Distributed attack indicator: {distinct_ips} distinct source IPs targeted "
            f"this account within {window_minutes} minute(s)."
        ),
        base_points=points,
        source_ip=None,
        target_user_id=user_id,
        attempted_identifier=attempted_identifier,
        evidence={
            "distinct_source_ips": distinct_ips,
            "source_ips": stats["source_ips"][:20],
            "failed_attempts": stats["total_failures"],
            "login_failures": stats["login_failures"],
            "mfa_failures": stats["mfa_failures"],
            "threshold": ip_threshold,
            "window_minutes": window_minutes,
        },
    )


@register_targeted_rule
def detect_credential_stuffing(event_payload: Dict[str, Any]) -> Optional[DetectionFinding]:
    """
    Step 4.3 — Credential-stuffing detection rule:
    Detects one source IP attempting logins across many distinct accounts
    (including non-existent accounts via HMAC attempted_identifier) within a window.
    Default: 10 distinct accounts within 10 minutes -> MEDIUM severity indicator (40 points).
    """
    if event_payload.get("event_type") not in (EVENT_LOGIN_FAILURE, EVENT_LOGIN_BLOCKED):
        return None

    source_ip = event_payload.get("source_ip")
    if not source_ip:
        return None

    if has_app_context():
        threshold = int(current_app.config.get("CREDENTIAL_STUFFING_THRESHOLD", 10))
        window_minutes = int(current_app.config.get("CREDENTIAL_STUFFING_WINDOW_MINUTES", 10))
        points = int(current_app.config.get("CREDENTIAL_STUFFING_POINTS", 40))
    else:
        threshold = 10
        window_minutes = 10
        points = 40

    since = datetime.now(timezone.utc) - timedelta(minutes=max(1, window_minutes))
    stats = count_ip_distinct_targets(source_ip=source_ip, since=since)

    distinct_accounts = stats["distinct_accounts"]
    if distinct_accounts < max(1, threshold):
        return None

    return DetectionFinding(
        rule_name="credential_stuffing_ip",
        alert_type="CREDENTIAL_STUFFING",
        description=(
            f"Credential-stuffing indicator from {source_ip}: "
            f"{distinct_accounts} distinct accounts targeted within {window_minutes} minute(s)."
        ),
        base_points=points,
        source_ip=source_ip,
        target_user_id=None,
        attempted_identifier=None,
        evidence={
            "distinct_accounts": distinct_accounts,
            "total_attempts": stats["total_attempts"],
            "unknown_account_attempts": stats["unknown_account_attempts"],
            "threshold": threshold,
            "window_minutes": window_minutes,
        },
    )


@register_sweep_rule
def detect_password_spraying() -> List[DetectionFinding]:
    """
    Step 4.4 — Password-spraying indicator rule (periodic sweep):
    Detects low-and-slow failed login fan-out across many distinct accounts
    (staying under per-account lockout thresholds) using safe behavioral signals:
    account distribution, source/User-Agent patterns, and controlled test metadata.
    Never inspects or stores plaintext passwords.
    """
    if has_app_context():
        threshold = max(2, int(current_app.config.get("PASSWORD_SPRAY_THRESHOLD", 6)))
        window_minutes = max(1, int(current_app.config.get("PASSWORD_SPRAY_WINDOW_MINUTES", 15)))
        max_per_account = max(1, int(current_app.config.get("PASSWORD_SPRAY_MAX_ATTEMPTS_PER_ACCOUNT", 2)))
        points = int(current_app.config.get("PASSWORD_SPRAY_POINTS", 45))
    else:
        threshold = 6
        window_minutes = 15
        max_per_account = 2
        points = 45

    since = datetime.now(timezone.utc) - timedelta(minutes=window_minutes)
    stats = summarize_password_spray_window(
        since=since,
        max_attempts_per_account=max_per_account,
    )

    low_attempt_accounts = stats["low_attempt_accounts"]
    avg_attempts = stats["avg_attempts_per_account"]
    max_avg_allowed = max(2.5, float(max_per_account) + 0.5)

    # Low-and-slow fan-out requires many thinly targeted accounts rather than single-account brute force
    if low_attempt_accounts < threshold or avg_attempts > max_avg_allowed:
        return []

    distinct_ips = stats["distinct_source_ips"]
    shared_ip_concentration = (
        distinct_ips == 1
        or (distinct_ips > 0 and (low_attempt_accounts / distinct_ips) >= 2.0)
    )
    uniform_client_signal = stats["dominant_user_agent_ratio"] >= 0.7
    existing_account_focus = stats["existing_accounts_targeted"] >= max(2, threshold // 2)
    metadata_signal = stats["max_metadata_accounts"] >= max(3, threshold // 2)

    signals_present = [
        name
        for name, active in (
            ("low_per_account_distribution", True),
            ("concentrated_source_ips", shared_ip_concentration),
            ("uniform_user_agent", uniform_client_signal),
            ("existing_account_targeting", existing_account_focus),
            ("controlled_test_metadata", metadata_signal),
        )
        if active
    ]

    # Require at least one corroborating source/distribution/metadata signal beyond account count alone
    if len(signals_present) < 2:
        return []

    return [
        DetectionFinding(
            rule_name="password_spraying_sweep",
            alert_type="PASSWORD_SPRAY",
            description=(
                f"Password-spraying indicator: {low_attempt_accounts} distinct accounts "
                f"averaged {avg_attempts} failed attempts across {distinct_ips} source IP(s) "
                f"within {window_minutes} minute(s)."
            ),
            base_points=points,
            source_ip=stats["primary_source_ip"],
            target_user_id=None,
            attempted_identifier=None,
            evidence={
                "distinct_accounts": stats["distinct_accounts"],
                "low_attempt_accounts": low_attempt_accounts,
                "existing_accounts_targeted": stats["existing_accounts_targeted"],
                "total_attempts": stats["total_attempts"],
                "avg_attempts_per_account": avg_attempts,
                "max_attempts_per_account_observed": stats["max_attempts_per_account_observed"],
                "distinct_source_ips": distinct_ips,
                "dominant_user_agent_ratio": stats["dominant_user_agent_ratio"],
                "matched_metadata_tags": stats["matched_metadata_tags"],
                "safe_signals": signals_present,
                "threshold": threshold,
                "window_minutes": window_minutes,
            },
        )
    ]


def evaluate_targeted_rules(event_payload: Dict[str, Any]) -> List[DetectionFinding]:
    """Run all registered targeted rules scoped to the incoming event's account/IP."""
    findings: List[DetectionFinding] = []
    for rule_fn in _TARGETED_RULES:
        result = rule_fn(event_payload)
        if result is not None:
            findings.append(result)
    return findings


def evaluate_sweep_rules() -> List[DetectionFinding]:
    """Run all registered periodic sweep rules over recent bounded time windows."""
    findings: List[DetectionFinding] = []
    for rule_fn in _SWEEP_RULES:
        results = rule_fn()
        if results:
            findings.extend(results)
    return findings
