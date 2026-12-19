from datetime import datetime, time, timezone
from typing import Any, Dict, List, Optional
from flask import Blueprint, g, jsonify, request
from app.auth.rbac import admin_required
from app.extensions import db
from app.models.security_alert import VALID_ALERT_STATUSES
from app.models.user import User
from app.detection.alert_manager import (
    get_alert_by_id,
    query_alerts,
    update_alert_status,
)
from app.detection.event_collector import record_security_event, resolve_client_ip
from app.detection.event_types import EVENT_ADMIN_ACTION

alerts_bp = Blueprint("alerts", __name__, url_prefix="/api/alerts")


def _parse_date_param(raw_value: Optional[str], end_of_day: bool = False) -> Optional[datetime]:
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


def _attach_target_usernames(alerts: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    user_ids = {
        a["target_user_id"]
        for a in alerts
        if a.get("target_user_id") is not None
    }
    username_map: Dict[int, str] = {}
    if user_ids:
        rows = db.session.query(User.id, User.username).filter(User.id.in_(user_ids)).all()
        username_map = {uid: uname for uid, uname in rows}
    for alert in alerts:
        uid = alert.get("target_user_id")
        alert["target_username"] = username_map.get(uid) if uid is not None else None
    return alerts


@alerts_bp.route("", methods=["GET"])
@admin_required
def list_alerts():
    """Admin-only alerts listing endpoint with optional filtering and pagination."""
    status = request.args.get("status") or None
    alert_type = request.args.get("alert_type") or None
    severity = request.args.get("severity") or None
    try:
        since = _parse_date_param(request.args.get("date_from"), end_of_day=False)
        until = _parse_date_param(request.args.get("date_to"), end_of_day=True)
    except ValueError:
        return jsonify({
            "error": "Bad Request",
            "message": "date_from and date_to must be valid ISO dates (YYYY-MM-DD).",
        }), 400

    try:
        limit = int(request.args.get("limit", 100))
        offset = int(request.args.get("offset", 0))
    except (TypeError, ValueError):
        return jsonify({
            "error": "Bad Request",
            "message": "limit and offset must be valid integers.",
        }), 400

    alerts, total = query_alerts(
        status=status,
        alert_type=alert_type,
        severity=severity,
        since=since,
        until=until,
        limit=limit,
        offset=offset,
    )
    _attach_target_usernames(alerts)
    return jsonify({
        "status": "ok",
        "alerts": alerts,
        "total": total,
    }), 200


@alerts_bp.route("/<int:alert_id>", methods=["GET"])
@admin_required
def get_alert_detail(alert_id: int):
    """Admin-only single alert inspection endpoint (Step 4.9)."""
    alert = get_alert_by_id(alert_id)
    if not alert:
        return jsonify({
            "error": "Not Found",
            "message": "Security alert not found.",
        }), 404
    _attach_target_usernames([alert])
    return jsonify({
        "status": "ok",
        "alert": alert,
    }), 200


@alerts_bp.route("/<int:alert_id>/status", methods=["PATCH"])
@admin_required
def change_alert_status(alert_id: int):
    """Admin-only alert investigation status transition endpoint (Step 5.1)."""
    data = request.get_json(silent=True) or {}
    raw_status = data.get("status")
    if not isinstance(raw_status, str) or not raw_status.strip():
        return jsonify({
            "error": "Bad Request",
            "message": (
                f"Field 'status' is required. Allowed statuses: "
                f"{', '.join(sorted(VALID_ALERT_STATUSES))}."
            ),
        }), 400

    new_status = raw_status.strip().upper()
    if new_status not in VALID_ALERT_STATUSES:
        return jsonify({
            "error": "Bad Request",
            "message": (
                f"Invalid status '{raw_status}'. Allowed statuses: "
                f"{', '.join(sorted(VALID_ALERT_STATUSES))}."
            ),
        }), 400

    updated, result_info = update_alert_status(
        alert_id=alert_id,
        new_status=new_status,
        updated_by=g.current_user.username,
    )
    if updated is None:
        return jsonify({
            "error": "Not Found",
            "message": "Security alert not found.",
        }), 404

    old_status = result_info
    record_security_event(
        EVENT_ADMIN_ACTION,
        user_id=g.current_user.id,
        username=g.current_user.username,
        ip_address=resolve_client_ip(),
        success=True,
        details={
            "action": "alert_status_updated",
            "alert_id": alert_id,
            "alert_type": updated["alert_type"],
            "old_status": old_status,
            "new_status": updated["status"],
        },
    )

    return jsonify({
        "status": "ok",
        "message": f"Alert #{alert_id} status updated to '{updated['status']}'.",
        "alert": updated,
    }), 200
