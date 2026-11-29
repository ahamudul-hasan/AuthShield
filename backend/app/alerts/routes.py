from flask import Blueprint, jsonify, request
from app.auth.rbac import admin_required
from app.detection.alert_manager import get_alert_by_id, query_alerts

alerts_bp = Blueprint("alerts", __name__, url_prefix="/api/alerts")


@alerts_bp.route("", methods=["GET"])
@admin_required
def list_alerts():
    """Admin-only alerts listing endpoint with optional filtering and pagination."""
    status = request.args.get("status")
    alert_type = request.args.get("alert_type")
    severity = request.args.get("severity")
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
        limit=limit,
        offset=offset,
    )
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
    return jsonify({
        "status": "ok",
        "alert": alert,
    }), 200
