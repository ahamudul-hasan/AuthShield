import hmac
from flask import Blueprint, current_app, g, jsonify, request
from app.auth.rbac import admin_required
from app.auth.session_manager import get_session_by_token, get_token_from_request
from app.detection.fail2ban_bridge import (
    exec_fail2ban_client,
    get_fail2ban_status,
    record_fail2ban_action,
)
from app.models.user import User
from app.extensions import db

defense_bp = Blueprint("defense", __name__, url_prefix="/api/defense")


def _authenticate_webhook_or_admin() -> tuple[bool, str]:
    """
    Authorize Fail2Ban webhook callbacks via either:
    1. Valid `X-Fail2Ban-Secret` matching configured `FAIL2BAN_WEBHOOK_SECRET`, OR
    2. An authenticated `admin` session token/cookie.
    """
    configured_secret = current_app.config.get("FAIL2BAN_WEBHOOK_SECRET")
    provided_secret = request.headers.get("X-Fail2Ban-Secret", "")
    if isinstance(configured_secret, str) and configured_secret and provided_secret:
        if hmac.compare_digest(provided_secret, configured_secret):
            return True, "fail2ban_webhook"

    token = get_token_from_request()
    if token:
        sess = get_session_by_token(token)
        if sess:
            user = db.session.get(User, sess.user_id)
            if user and user.is_active and user.role == "admin":
                return True, user.username

    return False, ""


@defense_bp.route("/fail2ban/webhook", methods=["POST"])
def fail2ban_webhook():
    """
    Receive Fail2Ban ban/unban notifications and log them as IP_BLOCKED / IP_UNBLOCKED
    security events (Step 5.3 item 6).
    """
    authorized, actor = _authenticate_webhook_or_admin()
    if not authorized:
        return jsonify({
            "error": "Unauthorized",
            "message": "Valid Fail2Ban hook secret or administrator session is required.",
        }), 401

    data = request.get_json(silent=True) or {}
    action = str(data.get("action", "")).strip().lower()
    ip_addr = str(data.get("ip", "")).strip()
    jail = data.get("jail")
    reason = data.get("reason")

    try:
        event = record_fail2ban_action(
            action=action,
            ip_address=ip_addr,
            jail=jail,
            reason=reason,
            actor=actor,
        )
    except ValueError as exc:
        return jsonify({"error": "Bad Request", "message": str(exc)}), 400

    return jsonify({
        "status": "ok",
        "event": event,
    }), 201


@defense_bp.route("/fail2ban/status", methods=["GET"])
@admin_required
def fail2ban_status():
    """Admin-only Fail2Ban integration status inspection endpoint."""
    jail = request.args.get("jail")
    try:
        info = get_fail2ban_status(jail=jail)
    except ValueError as exc:
        return jsonify({"error": "Bad Request", "message": str(exc)}), 400

    return jsonify({"status": "ok", "fail2ban": info}), 200


@defense_bp.route("/fail2ban/<string:action>", methods=["POST"])
@admin_required
def fail2ban_manage_ip(action: str):
    """Admin-only manual Fail2Ban ban/unban endpoint recording IP_BLOCKED / IP_UNBLOCKED."""
    if action not in ("ban", "unban"):
        return jsonify({"error": "Not Found", "message": "Unknown defense action."}), 404

    data = request.get_json(silent=True) or {}
    ip_addr = str(data.get("ip", "")).strip()
    jail = data.get("jail")
    reason = data.get("reason")

    try:
        result = exec_fail2ban_client(
            action=action,
            ip_address=ip_addr,
            jail=jail,
            reason=reason,
            actor=g.current_user.username,
        )
    except ValueError as exc:
        return jsonify({"error": "Bad Request", "message": str(exc)}), 400

    return jsonify({"status": "ok", **result}), 200
