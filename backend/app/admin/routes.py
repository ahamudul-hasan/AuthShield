from datetime import datetime, time, timedelta, timezone
from typing import Any, Dict, List, Optional
from flask import Blueprint, jsonify, request, g
from sqlalchemy import or_
from app.extensions import db
from app.models.defense_action import (
    ACTION_FLAG_ACCOUNT_REVIEW,
    DEFENSE_STATUS_ACTIVE,
    DefenseAction,
)
from app.models.security_alert import SecurityAlert
from app.models.session import UserSession
from app.models.user import User
from app.auth.rbac import admin_required, VALID_ROLES
from app.auth.session_manager import revoke_all_sessions
from app.detection.event_collector import resolve_client_ip
from app.detection.events import (
    record_security_event,
    EVENT_ADMIN_ACTION,
)
from app.detection.event_repository import query_events
from app.detection.event_types import (
    EVENT_ACCOUNT_LOCKED,
    EVENT_IP_BLOCKED,
    EVENT_LOGIN_BLOCKED,
    EVENT_LOGIN_FAILURE,
    EVENT_MFA_FAILURE,
    EVENT_RATE_LIMITED,
)

admin_bp = Blueprint("admin", __name__, url_prefix="/api")


@admin_bp.route("/users", methods=["GET"])
@admin_required
def list_users():
    """Admin-only user-security overview listing accounts without sensitive credentials."""
    now = datetime.now(timezone.utc)
    users = User.query.order_by(User.id.asc()).all()

    active_session_counts: Dict[int, int] = {}
    for sess in UserSession.query.filter_by(is_revoked=False).all():
        exp = _as_utc(sess.expires_at)
        if exp is None or exp > now:
            active_session_counts[sess.user_id] = active_session_counts.get(sess.user_id, 0) + 1

    flagged_user_ids: set[int] = set()
    flag_rows = DefenseAction.query.filter(
        DefenseAction.action_type == ACTION_FLAG_ACCOUNT_REVIEW,
        DefenseAction.status == DEFENSE_STATUS_ACTIVE,
        DefenseAction.target_user_id.isnot(None),
    ).all()
    for flag in flag_rows:
        exp = _as_utc(flag.expires_at)
        if exp is None or exp > now:
            flagged_user_ids.add(flag.target_user_id)

    serialized = []
    for u in users:
        item = u.to_dict(include_admin_fields=True)
        item["active_sessions_count"] = active_session_counts.get(u.id, 0)
        item["flagged_for_review"] = u.id in flagged_user_ids
        serialized.append(item)

    return jsonify({
        "users": serialized,
        "total": len(serialized),
    }), 200


@admin_bp.route("/users/<int:user_id>/unlock", methods=["POST"])
@admin_required
def unlock_user_account(user_id: int):
    """Admin-only endpoint to clear temporary account lockout and failed_attempts."""
    target = db.session.get(User, user_id)
    if not target:
        return jsonify({"error": "NotFound", "message": "User not found."}), 404

    previous_attempts = target.failed_attempts
    had_lockout = target.is_locked
    target.failed_attempts = 0
    target.lockout_until = None
    target.updated_at = datetime.now(timezone.utc)
    db.session.commit()

    record_security_event(
        EVENT_ADMIN_ACTION,
        user_id=g.current_user.id,
        username=g.current_user.username,
        ip_address=resolve_client_ip(),
        details={
            "action": "account_unlocked",
            "target_user_id": target.id,
            "target_username": target.username,
            "previous_failed_attempts": previous_attempts,
            "had_active_lockout": had_lockout,
        },
    )

    return jsonify({
        "message": f"Account '{target.username}' unlocked.",
        "user": target.to_dict(include_admin_fields=True),
    }), 200


@admin_bp.route("/users/<int:user_id>/revoke-sessions", methods=["POST"])
@admin_required
def admin_revoke_user_sessions(user_id: int):
    """Admin-only endpoint to revoke all active sessions for a target user."""
    target = db.session.get(User, user_id)
    if not target:
        return jsonify({"error": "NotFound", "message": "User not found."}), 404

    revoked_count = revoke_all_sessions(target.id)
    record_security_event(
        EVENT_ADMIN_ACTION,
        user_id=g.current_user.id,
        username=g.current_user.username,
        ip_address=resolve_client_ip(),
        details={
            "action": "admin_sessions_revoked",
            "target_user_id": target.id,
            "target_username": target.username,
            "revoked_count": revoked_count,
        },
    )

    return jsonify({
        "message": f"Revoked {revoked_count} active session(s) for '{target.username}'.",
        "revoked_count": revoked_count,
    }), 200


@admin_bp.route("/users/<int:user_id>/role", methods=["PATCH"])
@admin_required
def update_user_role(user_id: int):
    """Admin-only endpoint to change a user's role and revoke their old sessions."""
    data = request.get_json(silent=True) or {}
    new_role = data.get("role", "").strip().lower()

    if new_role not in VALID_ROLES:
        return jsonify({
            "error": "Bad Request",
            "message": f"Invalid role. Allowed roles: {', '.join(VALID_ROLES)}.",
        }), 400

    target = db.session.get(User, user_id)
    if not target:
        return jsonify({"error": "NotFound", "message": "User not found."}), 404

    if target.id == g.current_user.id and new_role != "admin":
        return jsonify({
            "error": "Bad Request",
            "message": "Administrators cannot remove their own admin role.",
        }), 400

    old_role = target.role
    target.role = new_role
    target.updated_at = datetime.now(timezone.utc)
    db.session.commit()

    # Rotate/revoke sessions on privilege change (Step 2.7 Task 4)
    revoked_sessions = revoke_all_sessions(target.id) if old_role != new_role else 0

    record_security_event(
        EVENT_ADMIN_ACTION,
        user_id=g.current_user.id,
        username=g.current_user.username,
        ip_address=request.remote_addr,
        details={
            "action": "role_updated",
            "target_user_id": target.id,
            "target_username": target.username,
            "old_role": old_role,
            "new_role": new_role,
            "revoked_sessions": revoked_sessions,
        },
    )

    return jsonify({
        "message": f"User '{target.username}' role updated to '{new_role}'.",
        "user": target.to_dict(include_admin_fields=True),
    }), 200


@admin_bp.route("/users/<int:user_id>/status", methods=["PATCH"])
@admin_required
def update_user_status(user_id: int):
    """Admin-only endpoint to activate or deactivate a user account."""
    data = request.get_json(silent=True) or {}
    if "is_active" not in data or not isinstance(data["is_active"], bool):
        return jsonify({
            "error": "Bad Request",
            "message": "Boolean field 'is_active' is required.",
        }), 400

    target = db.session.get(User, user_id)
    if not target:
        return jsonify({"error": "NotFound", "message": "User not found."}), 404

    if target.id == g.current_user.id and not data["is_active"]:
        return jsonify({
            "error": "Bad Request",
            "message": "Administrators cannot deactivate their own account.",
        }), 400

    target.is_active = data["is_active"]
    target.updated_at = datetime.now(timezone.utc)
    db.session.commit()

    revoked_sessions = revoke_all_sessions(target.id) if not target.is_active else 0

    record_security_event(
        EVENT_ADMIN_ACTION,
        user_id=g.current_user.id,
        username=g.current_user.username,
        ip_address=request.remote_addr,
        details={
            "action": "account_status_updated",
            "target_user_id": target.id,
            "target_username": target.username,
            "is_active": target.is_active,
            "revoked_sessions": revoked_sessions,
        },
    )

    return jsonify({
        "message": f"User '{target.username}' is now {'active' if target.is_active else 'inactive'}.",
        "user": target.to_dict(include_admin_fields=True),
    }), 200


_INCIDENT_EVENT_TYPES = frozenset({
    EVENT_LOGIN_FAILURE,
    EVENT_LOGIN_BLOCKED,
    EVENT_ACCOUNT_LOCKED,
    EVENT_MFA_FAILURE,
    EVENT_RATE_LIMITED,
    EVENT_IP_BLOCKED,
})


def _as_utc(dt: Optional[datetime]) -> Optional[datetime]:
    if dt is None:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _serialize_enriched_events(events: list) -> List[Dict[str, Any]]:
    """Attach resolved username and matching SecurityAlert summary to event payloads."""
    if not events:
        return []

    user_ids = {e.user_id for e in events if e.user_id is not None}
    source_ips = {e.source_ip for e in events if e.source_ip}

    username_map: Dict[int, str] = {}
    if user_ids:
        rows = db.session.query(User.id, User.username).filter(User.id.in_(user_ids)).all()
        username_map = {uid: uname for uid, uname in rows}

    candidate_alerts: List[SecurityAlert] = []
    alert_filters = []
    if user_ids:
        alert_filters.append(SecurityAlert.target_user_id.in_(user_ids))
    if source_ips:
        alert_filters.append(SecurityAlert.source_ip.in_(source_ips))

    if alert_filters:
        candidate_alerts = (
            SecurityAlert.query.filter(or_(*alert_filters))
            .order_by(SecurityAlert.last_seen.desc(), SecurityAlert.id.desc())
            .limit(100)
            .all()
        )

    enriched: List[Dict[str, Any]] = []
    for event in events:
        item = event.to_dict()
        item["username"] = username_map.get(event.user_id) if event.user_id is not None else None
        item["related_alert"] = None

        is_incident_event = (
            event.event_type in _INCIDENT_EVENT_TYPES or event.success is False
        )
        if is_incident_event and candidate_alerts:
            event_ts = _as_utc(event.timestamp)
            for alert in candidate_alerts:
                ip_match = bool(event.source_ip and alert.source_ip == event.source_ip)
                user_match = bool(
                    event.user_id is not None and alert.target_user_id == event.user_id
                )
                if not (ip_match or user_match):
                    continue
                if event_ts is not None:
                    first_seen = _as_utc(alert.first_seen)
                    last_seen = _as_utc(alert.last_seen)
                    if first_seen and event_ts < first_seen - timedelta(minutes=5):
                        continue
                    if last_seen and event_ts > last_seen + timedelta(minutes=10):
                        continue
                item["related_alert"] = {
                    "id": alert.id,
                    "alert_type": alert.alert_type,
                    "severity": alert.severity,
                    "status": alert.status,
                    "risk_score": alert.risk_score,
                }
                break

        enriched.append(item)

    return enriched


def _parse_event_date(raw_value: Optional[str], end_of_day: bool = False) -> Optional[datetime]:
    if not raw_value or not raw_value.strip():
        return None
    text = raw_value.strip()
    if len(text) == 10 and text[4] == "-" and text[7] == "-":
        parsed_date = datetime.strptime(text, "%Y-%m-%d").date()
        bound = time.max if end_of_day else time.min
        return datetime.combine(parsed_date, bound, tzinfo=timezone.utc)
    dt = datetime.fromisoformat(text.replace("Z", "+00:00"))
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


@admin_bp.route("/events", methods=["GET"])
@admin_required
def list_security_events():
    """Admin-only security events endpoint backed by PostgreSQL security_events."""
    event_type = request.args.get("event_type") or None
    user_id = request.args.get("user_id", type=int)
    source_ip = request.args.get("source_ip") or None
    search = request.args.get("search") or None
    raw_success = request.args.get("success")
    success_filter: Optional[bool] = None
    if raw_success is not None and raw_success != "":
        if raw_success.lower() == "true":
            success_filter = True
        elif raw_success.lower() == "false":
            success_filter = False
    try:
        since = _parse_event_date(request.args.get("date_from"), end_of_day=False)
        until = _parse_event_date(request.args.get("date_to"), end_of_day=True)
    except ValueError:
        return jsonify({
            "error": "Bad Request",
            "message": "date_from and date_to must be valid ISO dates (YYYY-MM-DD).",
        }), 400

    limit = request.args.get("limit", 100, type=int)
    offset = request.args.get("offset", 0, type=int)

    events, total = query_events(
        event_type=event_type,
        user_id=user_id,
        source_ip=source_ip,
        success=success_filter,
        since=since,
        until=until,
        search=search,
        limit=limit,
        offset=offset,
    )
    return jsonify({
        "events": _serialize_enriched_events(events),
        "total": total,
        "server_time": datetime.now(timezone.utc).isoformat(),
    }), 200
