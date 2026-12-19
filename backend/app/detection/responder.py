import ipaddress
import logging
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional, Tuple
from flask import current_app, has_app_context
from sqlalchemy.exc import SQLAlchemyError
from app.extensions import db
from app.models.defense_action import (
    ACTION_ADMIN_NOTIFY,
    ACTION_FLAG_ACCOUNT_REVIEW,
    ACTION_TEMP_IP_BLOCK,
    ACTION_TIGHTEN_RATE_LIMIT,
    DEFENSE_STATUS_ACTIVE,
    DEFENSE_STATUS_EXPIRED,
    DEFENSE_STATUS_REVERSED,
    DefenseAction,
)
from app.models.security_event import SecurityEvent
from app.detection.event_collector import (
    record_security_event,
    sanitize_details,
    sanitize_string,
)
from app.detection.event_types import (
    EVENT_ADMIN_ACTION,
    EVENT_IP_BLOCKED,
    EVENT_IP_UNBLOCKED,
    EVENT_LOGIN_SUCCESS,
)
from app.detection.fail2ban_bridge import exec_fail2ban_client, validate_ip_address
from app.detection.rules import DetectionFinding

logger = logging.getLogger("authshield.responder")


def _as_utc(dt: Optional[datetime], fallback: datetime) -> datetime:
    if dt is None:
        return fallback
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def get_response_policy() -> Dict[str, Any]:
    """Return active Step 5.4 cautious automated response policy."""
    if has_app_context():
        cfg = current_app.config
        return {
            "enabled": bool(cfg.get("AUTO_RESPONSE_ENABLED", True)),
            "min_score": int(cfg.get("AUTO_RESPONSE_MIN_SCORE", 60)),
            "critical_score": int(cfg.get("AUTO_RESPONSE_CRITICAL_SCORE", 80)),
            "ip_ban_minutes": max(1, int(cfg.get("AUTO_RESPONSE_IP_BAN_MINUTES", 15))),
            "throttle_minutes": max(1, int(cfg.get("AUTO_RESPONSE_THROTTLE_MINUTES", 15))),
            "throttled_limit": str(cfg.get("AUTO_RESPONSE_THROTTLED_LIMIT", "2 per minute")),
            "shared_ip_allowlist": list(cfg.get("AUTO_RESPONSE_SHARED_IP_ALLOWLIST", ["127.0.0.1", "::1"])),
        }
    return {
        "enabled": True,
        "min_score": 60,
        "critical_score": 80,
        "ip_ban_minutes": 15,
        "throttle_minutes": 15,
        "throttled_limit": "2 per minute",
        "shared_ip_allowlist": ["127.0.0.1", "::1"],
    }


def is_protected_or_shared_ip(source_ip: Optional[str]) -> Tuple[bool, str]:
    """
    Guard against blindly blocking shared university, office, mobile, or loopback gateways.
    Returns (True, reason) if IP is in allowlist or shows multiple distinct recent
    successful user logins.
    """
    valid_ip = validate_ip_address(source_ip)
    if not valid_ip:
        return True, "missing_or_invalid_ip"

    policy = get_response_policy()
    ip_obj = ipaddress.ip_address(valid_ip)
    for entry in policy["shared_ip_allowlist"]:
        try:
            if "/" in entry:
                if ip_obj in ipaddress.ip_network(entry, strict=False):
                    return True, f"allowlisted_cidr:{entry}"
            else:
                if ip_obj == ipaddress.ip_address(entry):
                    return True, f"allowlisted_ip:{entry}"
        except ValueError:
            continue

    if has_app_context():
        try:
            since = datetime.now(timezone.utc) - timedelta(hours=24)
            rows = (
                SecurityEvent.query.filter(
                    SecurityEvent.source_ip == valid_ip,
                    SecurityEvent.event_type == EVENT_LOGIN_SUCCESS,
                    SecurityEvent.user_id.isnot(None),
                    SecurityEvent.timestamp >= since,
                )
                .all()
            )
            distinct_users = {r.user_id for r in rows if r.user_id is not None}
            if len(distinct_users) >= 2:
                return True, f"shared_nat_detected:{len(distinct_users)}_distinct_users"
        except SQLAlchemyError:
            db.session.rollback()

    return False, ""


def _expire_stale_actions(now: datetime) -> None:
    """Expire time-bounded actions whose expires_at timestamp has passed."""
    if not has_app_context():
        return
    try:
        active_with_ttl = DefenseAction.query.filter(
            DefenseAction.status == DEFENSE_STATUS_ACTIVE,
            DefenseAction.expires_at.isnot(None),
        ).all()
        changed = False
        expired_ips: List[Tuple[str, Optional[int]]] = []
        for row in active_with_ttl:
            if _as_utc(row.expires_at, now) <= now:
                row.status = DEFENSE_STATUS_EXPIRED
                changed = True
                if row.action_type == ACTION_TEMP_IP_BLOCK and row.source_ip:
                    expired_ips.append((row.source_ip, row.id))
        if changed:
            db.session.commit()
        for ip_addr, act_id in expired_ips:
            if bool(current_app.config.get("FAIL2BAN_ENABLED", False)):
                exec_fail2ban_client(
                    "unban",
                    ip_addr,
                    reason=f"ttl_expired_action_{act_id}",
                    actor="auto_responder_expiry",
                )
            else:
                record_security_event(
                    EVENT_IP_UNBLOCKED,
                    source_ip=ip_addr,
                    success=True,
                    details={"source": "auto_responder", "action_id": act_id, "reason": "ttl_expired"},
                )
    except SQLAlchemyError:
        db.session.rollback()


def _find_active_duplicate(
    action_type: str,
    source_ip: Optional[str],
    target_user_id: Optional[int],
) -> Optional[DefenseAction]:
    query = DefenseAction.query.filter(
        DefenseAction.action_type == action_type,
        DefenseAction.status == DEFENSE_STATUS_ACTIVE,
    )
    if source_ip:
        query = query.filter(DefenseAction.source_ip == source_ip)
    else:
        query = query.filter(DefenseAction.source_ip.is_(None))
    if target_user_id is not None:
        query = query.filter(DefenseAction.target_user_id == target_user_id)
    else:
        query = query.filter(DefenseAction.target_user_id.is_(None))
    return query.first()


def _create_action(
    action_type: str,
    risk_score: int,
    reason: str,
    source_ip: Optional[str] = None,
    target_user_id: Optional[int] = None,
    alert_id: Optional[int] = None,
    ttl_minutes: Optional[int] = None,
    details: Optional[Dict[str, Any]] = None,
    created_by: str = "auto_responder",
) -> Optional[Dict[str, Any]]:
    if not has_app_context():
        return None
    now = datetime.now(timezone.utc)
    _expire_stale_actions(now)

    try:
        existing = _find_active_duplicate(action_type, source_ip, target_user_id)
        if existing is not None:
            if int(risk_score) >= int(existing.risk_score or 0):
                existing.risk_score = max(int(existing.risk_score or 0), int(risk_score))
                existing.reason = sanitize_string(reason, max_length=255) or existing.reason
            merged_details = dict(existing.details or {})
            merged_details.update(sanitize_details(details))
            existing.details = merged_details
            if ttl_minutes:
                new_exp = now + timedelta(minutes=max(1, ttl_minutes))
                if not existing.expires_at or _as_utc(existing.expires_at, now) < new_exp:
                    existing.expires_at = new_exp
            db.session.commit()
            return existing.to_dict()

        expires_at = now + timedelta(minutes=max(1, ttl_minutes)) if ttl_minutes else None
        action_row = DefenseAction(
            action_type=action_type,
            status=DEFENSE_STATUS_ACTIVE,
            source_ip=validate_ip_address(source_ip) if source_ip else None,
            target_user_id=target_user_id,
            alert_id=alert_id,
            risk_score=max(0, min(100, int(risk_score))),
            reason=sanitize_string(reason, max_length=255) or action_type,
            details=sanitize_details(details),
            created_at=now,
            expires_at=expires_at,
            created_by=sanitize_string(created_by, max_length=64) or "auto_responder",
        )
        db.session.add(action_row)
        db.session.commit()

        # Mandatory audit record for every defensive response action (Step 5.4)
        if action_type == ACTION_TEMP_IP_BLOCK and action_row.source_ip:
            if bool(current_app.config.get("FAIL2BAN_ENABLED", False)):
                exec_fail2ban_client(
                    "ban",
                    action_row.source_ip,
                    reason=f"auto_response:{reason}",
                    actor=created_by,
                )
            else:
                record_security_event(
                    EVENT_IP_BLOCKED,
                    user_id=target_user_id,
                    source_ip=action_row.source_ip,
                    success=True,
                    details={
                        "source": "auto_responder",
                        "defense_action_id": action_row.id,
                        "alert_id": alert_id,
                        "risk_score": action_row.risk_score,
                        "expires_at": expires_at.isoformat() if expires_at else None,
                        "reason": action_row.reason,
                    },
                )
        else:
            record_security_event(
                EVENT_ADMIN_ACTION,
                user_id=target_user_id,
                source_ip=action_row.source_ip,
                success=True,
                details={
                    "action": f"auto_response_{action_type.lower()}",
                    "defense_action_id": action_row.id,
                    "action_type": action_type,
                    "alert_id": alert_id,
                    "risk_score": action_row.risk_score,
                    "reason": action_row.reason,
                },
            )

        return action_row.to_dict()
    except SQLAlchemyError as exc:
        db.session.rollback()
        logger.warning("Failed to record defense action %s: %s", action_type, exc)
        return None


def evaluate_automated_response(
    findings: List[DetectionFinding],
    risk_assessment: Dict[str, Any],
    alerts: List[Dict[str, Any]],
) -> List[Dict[str, Any]]:
    """
    Trigger cautious, reversible defensive actions for selected high-confidence detections.
    Shared/allowlisted IPs are never blindly blocked (falling back to throttling & review).
    """
    if not has_app_context() or not findings:
        return []

    policy = get_response_policy()
    if not policy["enabled"]:
        return []

    score = int(risk_assessment.get("risk_score", 0))
    if score < policy["min_score"]:
        return []

    primary_alert = alerts[0] if alerts else {}
    alert_id = primary_alert.get("id")
    source_ip = primary_alert.get("source_ip") or findings[0].source_ip
    target_user_id = primary_alert.get("target_user_id")
    if target_user_id is None:
        target_user_id = findings[0].target_user_id
    alert_types = sorted({f.alert_type for f in findings})

    actions_taken: List[Dict[str, Any]] = []

    # 1. Notify administrator on HIGH / CRITICAL detections
    ip_block_skipped_reason = None
    if source_ip and score >= policy["critical_score"]:
        protected, protected_reason = is_protected_or_shared_ip(source_ip)
        if protected:
            ip_block_skipped_reason = protected_reason
        else:
            blocked = _create_action(
                action_type=ACTION_TEMP_IP_BLOCK,
                risk_score=score,
                reason=f"Critical risk ({score}) from {source_ip}: {', '.join(alert_types)}",
                source_ip=source_ip,
                target_user_id=target_user_id,
                alert_id=alert_id,
                ttl_minutes=policy["ip_ban_minutes"],
                details={"alert_types": alert_types, "ttl_minutes": policy["ip_ban_minutes"]},
            )
            if blocked:
                actions_taken.append(blocked)

    # 2. Tighten rate limits for suspicious IP activity
    if source_ip and validate_ip_address(source_ip):
        throttled = _create_action(
            action_type=ACTION_TIGHTEN_RATE_LIMIT,
            risk_score=score,
            reason=f"Tightened rate limit ({policy['throttled_limit']}) for {source_ip}",
            source_ip=source_ip,
            target_user_id=None,
            alert_id=alert_id,
            ttl_minutes=policy["throttle_minutes"],
            details={"throttled_limit": policy["throttled_limit"], "alert_types": alert_types},
        )
        if throttled:
            actions_taken.append(throttled)

    # 3. Mark targeted account for administrative review (and additional verification on compromise)
    if target_user_id is not None:
        require_extra_check = "SUCCESS_AFTER_FAIL" in alert_types
        flagged = _create_action(
            action_type=ACTION_FLAG_ACCOUNT_REVIEW,
            risk_score=score,
            reason=f"Account flagged for review ({', '.join(alert_types)})",
            source_ip=None,
            target_user_id=target_user_id,
            alert_id=alert_id,
            ttl_minutes=None,
            details={
                "alert_types": alert_types,
                "require_additional_verification": require_extra_check,
            },
        )
        if flagged:
            actions_taken.append(flagged)

    # 4. Administrator notification record
    notify_details: Dict[str, Any] = {
        "alert_types": alert_types,
        "severity": risk_assessment.get("severity", "HIGH"),
    }
    if ip_block_skipped_reason:
        notify_details["ip_block_skipped_reason"] = ip_block_skipped_reason

    notified = _create_action(
        action_type=ACTION_ADMIN_NOTIFY,
        risk_score=score,
        reason=f"Admin alert notification for {', '.join(alert_types)} (score={score})",
        source_ip=source_ip,
        target_user_id=target_user_id,
        alert_id=alert_id,
        ttl_minutes=None,
        details=notify_details,
    )
    if notified:
        actions_taken.append(notified)

    return actions_taken


def is_ip_restricted(source_ip: Optional[str]) -> bool:
    """Return True if source_ip currently has an active, non-expired TEMP_IP_BLOCK."""
    valid_ip = validate_ip_address(source_ip)
    if not valid_ip or not has_app_context():
        return False
    now = datetime.now(timezone.utc)
    _expire_stale_actions(now)
    try:
        return (
            DefenseAction.query.filter(
                DefenseAction.action_type == ACTION_TEMP_IP_BLOCK,
                DefenseAction.status == DEFENSE_STATUS_ACTIVE,
                DefenseAction.source_ip == valid_ip,
            ).first()
            is not None
        )
    except SQLAlchemyError:
        db.session.rollback()
        return False


def is_ip_throttled(source_ip: Optional[str]) -> bool:
    """Return True if source_ip currently has an active TIGHTEN_RATE_LIMIT action."""
    valid_ip = validate_ip_address(source_ip)
    if not valid_ip or not has_app_context():
        return False
    now = datetime.now(timezone.utc)
    _expire_stale_actions(now)
    try:
        return (
            DefenseAction.query.filter(
                DefenseAction.action_type == ACTION_TIGHTEN_RATE_LIMIT,
                DefenseAction.status == DEFENSE_STATUS_ACTIVE,
                DefenseAction.source_ip == valid_ip,
            ).first()
            is not None
        )
    except SQLAlchemyError:
        db.session.rollback()
        return False


def is_account_flagged_for_review(user_id: Optional[int]) -> bool:
    """Return True if user_id has an active FLAG_ACCOUNT_REVIEW defense record."""
    if user_id is None or not has_app_context():
        return False
    try:
        return (
            DefenseAction.query.filter(
                DefenseAction.action_type == ACTION_FLAG_ACCOUNT_REVIEW,
                DefenseAction.status == DEFENSE_STATUS_ACTIVE,
                DefenseAction.target_user_id == user_id,
            ).first()
            is not None
        )
    except SQLAlchemyError:
        db.session.rollback()
        return False


def reverse_defense_action(
    action_id: int,
    reversed_by: str,
    reason: str = "admin_reversed",
) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
    """
    Safely reverse/unban an automated defense action and write an audit event (Step 5.4).
    """
    if not has_app_context():
        return None, "no_app_context"

    now = datetime.now(timezone.utc)
    actor = sanitize_string(reversed_by, max_length=64) or "admin"
    clean_reason = sanitize_string(reason, max_length=255) or "admin_reversed"

    try:
        row = db.session.get(DefenseAction, action_id)
        if not row:
            return None, "not_found"
        if row.status != DEFENSE_STATUS_ACTIVE:
            return row.to_dict(), "already_inactive"

        row.status = DEFENSE_STATUS_REVERSED
        row.reversed_at = now
        row.reversed_by = actor
        row.reversal_reason = clean_reason
        db.session.commit()

        if row.action_type == ACTION_TEMP_IP_BLOCK and row.source_ip:
            if bool(current_app.config.get("FAIL2BAN_ENABLED", False)):
                exec_fail2ban_client(
                    "unban",
                    row.source_ip,
                    reason=clean_reason,
                    actor=actor,
                )
            else:
                record_security_event(
                    EVENT_IP_UNBLOCKED,
                    user_id=row.target_user_id,
                    source_ip=row.source_ip,
                    success=True,
                    details={
                        "source": "auto_responder",
                        "defense_action_id": row.id,
                        "reversed_by": actor,
                        "reason": clean_reason,
                    },
                )
        else:
            record_security_event(
                EVENT_ADMIN_ACTION,
                user_id=row.target_user_id,
                source_ip=row.source_ip,
                success=True,
                details={
                    "action": "defense_action_reversed",
                    "defense_action_id": row.id,
                    "action_type": row.action_type,
                    "reversed_by": actor,
                    "reason": clean_reason,
                },
            )

        return row.to_dict(), "reversed"
    except SQLAlchemyError:
        db.session.rollback()
        return None, "db_error"


def query_defense_actions(
    status: Optional[str] = None,
    action_type: Optional[str] = None,
    source_ip: Optional[str] = None,
    target_user_id: Optional[int] = None,
    limit: int = 100,
    offset: int = 0,
) -> Tuple[List[Dict[str, Any]], int]:
    """Query defense actions newest-first with optional filters."""
    if not has_app_context():
        return [], 0
    _expire_stale_actions(datetime.now(timezone.utc))
    try:
        query = DefenseAction.query
        if status:
            query = query.filter(DefenseAction.status == status.strip().upper())
        if action_type:
            query = query.filter(DefenseAction.action_type == action_type.strip().upper())
        if source_ip:
            query = query.filter(DefenseAction.source_ip == source_ip.strip())
        if target_user_id is not None:
            query = query.filter(DefenseAction.target_user_id == target_user_id)

        total = query.count()
        rows = (
            query.order_by(DefenseAction.created_at.desc(), DefenseAction.id.desc())
            .offset(max(0, offset))
            .limit(max(1, min(limit, 500)))
            .all()
        )
        return [r.to_dict() for r in rows], total
    except SQLAlchemyError:
        db.session.rollback()
        return [], 0


def clear_defense_actions() -> None:
    """Clear stored defense actions (useful for isolated tests)."""
    if has_app_context():
        try:
            DefenseAction.query.delete(synchronize_session=False)
            db.session.commit()
        except SQLAlchemyError:
            db.session.rollback()
