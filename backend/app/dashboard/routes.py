from collections import defaultdict
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional
from flask import Blueprint, jsonify, request
from sqlalchemy import func
from app.auth.rbac import admin_required
from app.detection.alert_manager import count_active_alerts
from app.detection.event_repository import count_total_events
from app.detection.event_types import EVENT_LOGIN_FAILURE, EVENT_LOGIN_SUCCESS
from app.detection.responder import _expire_stale_actions, is_protected_or_shared_ip
from app.extensions import db
from app.models.defense_action import (
    ACTION_TEMP_IP_BLOCK,
    ACTION_TIGHTEN_RATE_LIMIT,
    DEFENSE_STATUS_ACTIVE,
    DefenseAction,
)
from app.models.security_alert import (
    ALERT_STATUS_INVESTIGATING,
    ALERT_STATUS_OPEN,
    SecurityAlert,
)
from app.models.security_event import SecurityEvent
from app.models.session import UserSession
from app.models.user import User

dashboard_bp = Blueprint("dashboard", __name__, url_prefix="/api/dashboard")

_SEVERITY_ORDER = ("CRITICAL", "HIGH", "MEDIUM", "LOW")


def _as_utc(dt: Optional[datetime]) -> Optional[datetime]:
    if dt is None:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _count_active_sessions(now: datetime) -> int:
    """Count non-revoked, unexpired user sessions."""
    sessions = UserSession.query.filter_by(is_revoked=False).all()
    return sum(
        1
        for sess in sessions
        if sess.expires_at is None or _as_utc(sess.expires_at) > now
    )


def _count_locked_users(now: datetime) -> int:
    """Count user accounts with an active temporary lockout."""
    rows = db.session.query(User.lockout_until).filter(User.lockout_until.isnot(None)).all()
    return sum(
        1
        for (lockout_until,) in rows
        if lockout_until is not None and _as_utc(lockout_until) > now
    )


def _build_auth_timeline(now: datetime, hours: int) -> List[Dict[str, Any]]:
    """
    Build time-bucketed successful vs. failed login counts in UTC.
    Uses hourly buckets for <= 48h and daily buckets for longer windows.
    """
    use_daily = hours > 48
    if use_daily:
        days = max(1, (hours + 23) // 24)
        start_bucket = (now - timedelta(days=days - 1)).replace(
            hour=0, minute=0, second=0, microsecond=0
        )
        bucket_starts = [start_bucket + timedelta(days=i) for i in range(days)]
        label_fmt = "%b %d"
    else:
        start_bucket = (now - timedelta(hours=hours - 1)).replace(
            minute=0, second=0, microsecond=0
        )
        bucket_starts = [start_bucket + timedelta(hours=i) for i in range(hours)]
        label_fmt = "%H:%M"

    buckets: Dict[str, Dict[str, Any]] = {}
    for dt in bucket_starts:
        key = dt.isoformat()
        buckets[key] = {
            "bucket": key,
            "label": dt.strftime(label_fmt),
            "successful_logins": 0,
            "failed_logins": 0,
            "total_events": 0,
        }

    events = (
        db.session.query(SecurityEvent.timestamp, SecurityEvent.event_type)
        .filter(SecurityEvent.timestamp >= start_bucket)
        .all()
    )
    for ts, event_type in events:
        dt = _as_utc(ts)
        if dt is None or dt < start_bucket:
            continue
        if use_daily:
            b_dt = dt.replace(hour=0, minute=0, second=0, microsecond=0)
        else:
            b_dt = dt.replace(minute=0, second=0, microsecond=0)
        entry = buckets.get(b_dt.isoformat())
        if entry is None:
            continue
        entry["total_events"] += 1
        if event_type == EVENT_LOGIN_SUCCESS:
            entry["successful_logins"] += 1
        elif event_type == EVENT_LOGIN_FAILURE:
            entry["failed_logins"] += 1

    return list(buckets.values())


def _get_username_map(user_ids: set[int]) -> Dict[int, str]:
    if not user_ids:
        return {}
    rows = db.session.query(User.id, User.username).filter(User.id.in_(user_ids)).all()
    return {uid: uname for uid, uname in rows}


def _collect_dashboard_data(hours: int = 24) -> Dict[str, Any]:
    now = datetime.now(timezone.utc)
    _expire_stale_actions(now)

    total_users = User.query.count()
    mfa_enabled_users = User.query.filter_by(mfa_enabled=True).count()
    locked_users = _count_locked_users(now)
    active_sessions = _count_active_sessions(now)
    total_events = count_total_events()
    successful_logins = SecurityEvent.query.filter_by(event_type=EVENT_LOGIN_SUCCESS).count()
    failed_logins = SecurityEvent.query.filter_by(event_type=EVENT_LOGIN_FAILURE).count()

    active_alerts = count_active_alerts()
    open_alerts = SecurityAlert.query.filter(
        SecurityAlert.status.in_((ALERT_STATUS_OPEN, ALERT_STATUS_INVESTIGATING))
    ).count()

    active_block_rows = (
        DefenseAction.query.filter(
            DefenseAction.action_type == ACTION_TEMP_IP_BLOCK,
            DefenseAction.status == DEFENSE_STATUS_ACTIVE,
        )
        .order_by(DefenseAction.created_at.desc())
        .all()
    )
    active_block_rows = [
        row
        for row in active_block_rows
        if row.expires_at is None or _as_utc(row.expires_at) > now
    ]
    blocked_ip_set = {row.source_ip for row in active_block_rows if row.source_ip}

    # Alert severity breakdown
    severity_totals = {sev: 0 for sev in _SEVERITY_ORDER}
    severity_open = {sev: 0 for sev in _SEVERITY_ORDER}
    sev_rows = (
        db.session.query(SecurityAlert.severity, SecurityAlert.status, func.count(SecurityAlert.id))
        .group_by(SecurityAlert.severity, SecurityAlert.status)
        .all()
    )
    for severity, status, count in sev_rows:
        sev_key = (severity or "LOW").upper()
        if sev_key not in severity_totals:
            continue
        severity_totals[sev_key] += int(count)
        if status in (ALERT_STATUS_OPEN, ALERT_STATUS_INVESTIGATING):
            severity_open[sev_key] += int(count)

    alert_severity_breakdown = [
        {
            "severity": sev,
            "count": severity_totals[sev],
            "open_count": severity_open[sev],
        }
        for sev in _SEVERITY_ORDER
    ]

    # Targeted accounts & suspicious IPs from real failure events and alerts
    failure_events = (
        db.session.query(
            SecurityEvent.user_id,
            SecurityEvent.attempted_identifier,
            SecurityEvent.source_ip,
            SecurityEvent.timestamp,
        )
        .filter(SecurityEvent.event_type == EVENT_LOGIN_FAILURE)
        .all()
    )
    all_alerts_summary = db.session.query(
        SecurityAlert.target_user_id,
        SecurityAlert.source_ip,
        SecurityAlert.last_seen,
    ).all()

    account_stats: Dict[str, Dict[str, Any]] = {}
    ip_stats: Dict[str, Dict[str, Any]] = {}
    ip_targets: Dict[str, set[str]] = defaultdict(set)
    referenced_user_ids: set[int] = set()

    for user_id, attempted_id, source_ip, ts in failure_events:
        ts_utc = _as_utc(ts)
        if user_id is not None:
            referenced_user_ids.add(user_id)
            acc_key = f"user:{user_id}"
        elif attempted_id:
            acc_key = f"ident:{attempted_id[:12]}"
        else:
            acc_key = "unknown"

        if acc_key != "unknown":
            entry = account_stats.setdefault(
                acc_key,
                {
                    "user_id": user_id,
                    "attempted_prefix": attempted_id[:12] if user_id is None and attempted_id else None,
                    "failed_attempts": 0,
                    "alert_count": 0,
                    "last_attempt": None,
                },
            )
            entry["failed_attempts"] += 1
            if ts_utc and (entry["last_attempt"] is None or ts_utc > entry["last_attempt"]):
                entry["last_attempt"] = ts_utc

        if source_ip:
            ip_entry = ip_stats.setdefault(
                source_ip,
                {
                    "source_ip": source_ip,
                    "failed_attempts": 0,
                    "alert_count": 0,
                    "last_seen": None,
                },
            )
            ip_entry["failed_attempts"] += 1
            if acc_key != "unknown":
                ip_targets[source_ip].add(acc_key)
            if ts_utc and (ip_entry["last_seen"] is None or ts_utc > ip_entry["last_seen"]):
                ip_entry["last_seen"] = ts_utc

    for target_user_id, source_ip, last_seen in all_alerts_summary:
        ts_utc = _as_utc(last_seen)
        if target_user_id is not None:
            referenced_user_ids.add(target_user_id)
            acc_key = f"user:{target_user_id}"
            entry = account_stats.setdefault(
                acc_key,
                {
                    "user_id": target_user_id,
                    "attempted_prefix": None,
                    "failed_attempts": 0,
                    "alert_count": 0,
                    "last_attempt": None,
                },
            )
            entry["alert_count"] += 1
            if ts_utc and (entry["last_attempt"] is None or ts_utc > entry["last_attempt"]):
                entry["last_attempt"] = ts_utc

        if source_ip:
            ip_entry = ip_stats.setdefault(
                source_ip,
                {
                    "source_ip": source_ip,
                    "failed_attempts": 0,
                    "alert_count": 0,
                    "last_seen": None,
                },
            )
            ip_entry["alert_count"] += 1
            if target_user_id is not None:
                ip_targets[source_ip].add(f"user:{target_user_id}")
            if ts_utc and (ip_entry["last_seen"] is None or ts_utc > ip_entry["last_seen"]):
                ip_entry["last_seen"] = ts_utc

    recent_alert_rows = (
        SecurityAlert.query.order_by(SecurityAlert.last_seen.desc(), SecurityAlert.id.desc())
        .limit(8)
        .all()
    )
    recent_event_rows = (
        SecurityEvent.query.order_by(SecurityEvent.timestamp.desc(), SecurityEvent.id.desc())
        .limit(10)
        .all()
    )

    for row in recent_alert_rows:
        if row.target_user_id is not None:
            referenced_user_ids.add(row.target_user_id)
    for row in recent_event_rows:
        if row.user_id is not None:
            referenced_user_ids.add(row.user_id)

    username_map = _get_username_map(referenced_user_ids)

    top_targeted_accounts = sorted(
        (
            {
                "account": (
                    username_map.get(entry["user_id"], f"user#{entry['user_id']}")
                    if entry["user_id"] is not None
                    else f"unknown:{entry['attempted_prefix']}"
                ),
                "user_id": entry["user_id"],
                "failed_attempts": entry["failed_attempts"],
                "alert_count": entry["alert_count"],
                "last_attempt": entry["last_attempt"].isoformat() if entry["last_attempt"] else None,
            }
            for entry in account_stats.values()
        ),
        key=lambda item: (item["failed_attempts"], item["alert_count"]),
        reverse=True,
    )[:5]

    top_suspicious_ips = sorted(
        (
            {
                "source_ip": entry["source_ip"],
                "failed_attempts": entry["failed_attempts"],
                "targeted_accounts": len(ip_targets.get(entry["source_ip"], set())),
                "alert_count": entry["alert_count"],
                "is_blocked": entry["source_ip"] in blocked_ip_set,
                "last_seen": entry["last_seen"].isoformat() if entry["last_seen"] else None,
            }
            for entry in ip_stats.values()
        ),
        key=lambda item: (item["failed_attempts"], item["alert_count"], int(item["is_blocked"])),
        reverse=True,
    )[:5]

    recent_alerts = []
    for row in recent_alert_rows:
        item = row.to_dict()
        item["target_username"] = (
            username_map.get(row.target_user_id) if row.target_user_id is not None else None
        )
        recent_alerts.append(item)

    recent_events = []
    for row in recent_event_rows:
        item = row.to_dict()
        item["username"] = username_map.get(row.user_id) if row.user_id is not None else None
        recent_events.append(item)

    blocked_ip_list = [
        {
            "id": row.id,
            "source_ip": row.source_ip,
            "risk_score": row.risk_score,
            "reason": row.reason,
            "created_at": row.created_at.isoformat() if row.created_at else None,
            "expires_at": row.expires_at.isoformat() if row.expires_at else None,
        }
        for row in active_block_rows
        if row.source_ip
    ]

    return {
        "status": "ok",
        "window_hours": hours,
        "generated_at": now.isoformat(),
        "total_users": total_users,
        "total_events": total_events,
        "active_alerts": active_alerts,
        "active_sessions": active_sessions,
        "kpis": {
            "registered_users": total_users,
            "mfa_enabled_users": mfa_enabled_users,
            "successful_logins": successful_logins,
            "failed_logins": failed_logins,
            "active_sessions": active_sessions,
            "open_alerts": open_alerts,
            "blocked_ips": len(blocked_ip_set),
            "locked_users": locked_users,
            "total_events": total_events,
        },
        "auth_timeline": _build_auth_timeline(now, hours),
        "alert_severity_breakdown": alert_severity_breakdown,
        "top_targeted_accounts": top_targeted_accounts,
        "top_suspicious_ips": top_suspicious_ips,
        "blocked_ip_list": blocked_ip_list,
        "recent_alerts": recent_alerts,
        "recent_events": recent_events,
    }


@dashboard_bp.route("/stats", methods=["GET"])
@dashboard_bp.route("/summary", methods=["GET"])
@admin_required
def dashboard_stats():
    """Admin-only dashboard summary counts endpoint."""
    now = datetime.now(timezone.utc)
    _expire_stale_actions(now)
    total_users = User.query.count()
    mfa_enabled_users = User.query.filter_by(mfa_enabled=True).count()
    locked_users = _count_locked_users(now)
    active_sessions = _count_active_sessions(now)
    total_events = count_total_events()
    active_alerts = count_active_alerts()
    successful_logins = SecurityEvent.query.filter_by(event_type=EVENT_LOGIN_SUCCESS).count()
    failed_logins = SecurityEvent.query.filter_by(event_type=EVENT_LOGIN_FAILURE).count()
    blocked_ips = (
        db.session.query(func.count(func.distinct(DefenseAction.source_ip)))
        .filter(
            DefenseAction.action_type == ACTION_TEMP_IP_BLOCK,
            DefenseAction.status == DEFENSE_STATUS_ACTIVE,
            DefenseAction.source_ip.isnot(None),
        )
        .scalar()
        or 0
    )

    return jsonify({
        "status": "ok",
        "total_users": total_users,
        "mfa_enabled_users": mfa_enabled_users,
        "successful_logins": successful_logins,
        "failed_logins": failed_logins,
        "total_events": total_events,
        "active_alerts": active_alerts,
        "active_sessions": active_sessions,
        "blocked_ips": int(blocked_ips),
        "locked_users": locked_users,
    }), 200


@dashboard_bp.route("/overview", methods=["GET"])
@admin_required
def dashboard_overview():
    """Admin-only full dashboard overview endpoint with KPIs, charts, and activity tables (Step 6.4)."""
    raw_hours = request.args.get("hours", "24")
    try:
        hours = int(raw_hours)
    except (TypeError, ValueError):
        return jsonify({
            "error": "Bad Request",
            "message": "Query parameter 'hours' must be a valid integer.",
        }), 400
    hours = max(1, min(hours, 168))
    return jsonify(_collect_dashboard_data(hours=hours)), 200


@dashboard_bp.route("/analytics", methods=["GET"])
@admin_required
def dashboard_analytics():
    """
    Admin-only historical security analytics endpoint (Step 6.9).
    Computes failure trends, success vs. failure totals, severity/type breakdowns,
    top targeted accounts, and alert resolution response times directly from DB.
    """
    raw_hours = request.args.get("hours", "168")
    try:
        hours = int(raw_hours)
    except (TypeError, ValueError):
        return jsonify({
            "error": "Bad Request",
            "message": "Query parameter 'hours' must be a valid integer.",
        }), 400
    hours = max(1, min(hours, 720))

    now = datetime.now(timezone.utc)
    cutoff = now - timedelta(hours=hours)

    window_events = (
        db.session.query(
            SecurityEvent.event_type,
            SecurityEvent.user_id,
            SecurityEvent.attempted_identifier,
            SecurityEvent.timestamp,
        )
        .filter(SecurityEvent.timestamp >= cutoff)
        .all()
    )

    total_events = len(window_events)
    successful_logins = 0
    failed_logins = 0
    account_failures: Dict[str, Dict[str, Any]] = {}
    referenced_user_ids: set[int] = set()

    for event_type, user_id, attempted_id, ts in window_events:
        ts_utc = _as_utc(ts)
        if event_type == EVENT_LOGIN_SUCCESS:
            successful_logins += 1
        elif event_type == EVENT_LOGIN_FAILURE:
            failed_logins += 1
            if user_id is not None:
                referenced_user_ids.add(user_id)
                acc_key = f"user:{user_id}"
            elif attempted_id:
                acc_key = f"ident:{attempted_id[:12]}"
            else:
                acc_key = "unknown"

            if acc_key != "unknown":
                entry = account_failures.setdefault(
                    acc_key,
                    {
                        "user_id": user_id,
                        "attempted_prefix": attempted_id[:12] if user_id is None and attempted_id else None,
                        "failed_attempts": 0,
                        "alert_count": 0,
                        "last_attempt": None,
                    },
                )
                entry["failed_attempts"] += 1
                if ts_utc and (entry["last_attempt"] is None or ts_utc > entry["last_attempt"]):
                    entry["last_attempt"] = ts_utc

    window_alerts = (
        SecurityAlert.query.filter(SecurityAlert.created_at >= cutoff)
        .order_by(SecurityAlert.created_at.desc())
        .all()
    )

    severity_totals = {sev: 0 for sev in _SEVERITY_ORDER}
    severity_open = {sev: 0 for sev in _SEVERITY_ORDER}
    type_counts: Dict[str, Dict[str, int]] = {}
    response_times_all: List[float] = []
    response_times_by_type: Dict[str, List[float]] = defaultdict(list)

    for alert in window_alerts:
        sev_key = (alert.severity or "LOW").upper()
        is_open = alert.status in (ALERT_STATUS_OPEN, ALERT_STATUS_INVESTIGATING)
        if sev_key in severity_totals:
            severity_totals[sev_key] += 1
            if is_open:
                severity_open[sev_key] += 1

        t_entry = type_counts.setdefault(alert.alert_type, {"count": 0, "open_count": 0})
        t_entry["count"] += 1
        if is_open:
            t_entry["open_count"] += 1

        if alert.target_user_id is not None:
            referenced_user_ids.add(alert.target_user_id)
            acc_key = f"user:{alert.target_user_id}"
            acc_entry = account_failures.setdefault(
                acc_key,
                {
                    "user_id": alert.target_user_id,
                    "attempted_prefix": None,
                    "failed_attempts": 0,
                    "alert_count": 0,
                    "last_attempt": None,
                },
            )
            acc_entry["alert_count"] += 1
            ts_utc = _as_utc(alert.last_seen or alert.created_at)
            if ts_utc and (acc_entry["last_attempt"] is None or ts_utc > acc_entry["last_attempt"]):
                acc_entry["last_attempt"] = ts_utc

        if alert.resolved_at is not None and alert.created_at is not None:
            created_utc = _as_utc(alert.created_at)
            resolved_utc = _as_utc(alert.resolved_at)
            if created_utc and resolved_utc and resolved_utc >= created_utc:
                minutes = round((resolved_utc - created_utc).total_seconds() / 60.0, 2)
                response_times_all.append(minutes)
                response_times_by_type[alert.alert_type].append(minutes)

    username_map = _get_username_map(referenced_user_ids)

    total_auth = successful_logins + failed_logins
    failure_rate_pct = round((failed_logins / total_auth) * 100, 1) if total_auth > 0 else 0.0
    avg_response_minutes = (
        round(sum(response_times_all) / len(response_times_all), 2)
        if response_times_all
        else None
    )

    alert_severity_breakdown = [
        {
            "severity": sev,
            "count": severity_totals[sev],
            "open_count": severity_open[sev],
        }
        for sev in _SEVERITY_ORDER
    ]

    alert_type_breakdown = sorted(
        (
            {
                "alert_type": alert_type,
                "count": counts["count"],
                "open_count": counts["open_count"],
            }
            for alert_type, counts in type_counts.items()
        ),
        key=lambda item: item["count"],
        reverse=True,
    )

    top_targeted_accounts = sorted(
        (
            {
                "account": (
                    username_map.get(entry["user_id"], f"user#{entry['user_id']}")
                    if entry["user_id"] is not None
                    else f"unknown:{entry['attempted_prefix']}"
                ),
                "user_id": entry["user_id"],
                "failed_attempts": entry["failed_attempts"],
                "alert_count": entry["alert_count"],
                "last_attempt": entry["last_attempt"].isoformat() if entry["last_attempt"] else None,
            }
            for entry in account_failures.values()
        ),
        key=lambda item: (item["failed_attempts"], item["alert_count"]),
        reverse=True,
    )[:8]

    alert_response_breakdown = sorted(
        (
            {
                "alert_type": alert_type,
                "count": len(values),
                "avg_response_minutes": round(sum(values) / len(values), 2),
                "min_response_minutes": min(values),
                "max_response_minutes": max(values),
            }
            for alert_type, values in response_times_by_type.items()
        ),
        key=lambda item: item["avg_response_minutes"],
        reverse=True,
    )

    return jsonify({
        "status": "ok",
        "window_hours": hours,
        "generated_at": now.isoformat(),
        "summary": {
            "total_events": total_events,
            "successful_logins": successful_logins,
            "failed_logins": failed_logins,
            "failure_rate_pct": failure_rate_pct,
            "total_alerts": len(window_alerts),
            "resolved_alerts": len(response_times_all),
            "avg_alert_response_minutes": avg_response_minutes,
        },
        "auth_timeline": _build_auth_timeline(now, hours),
        "alert_severity_breakdown": alert_severity_breakdown,
        "alert_type_breakdown": alert_type_breakdown,
        "top_targeted_accounts": top_targeted_accounts,
        "alert_response_breakdown": alert_response_breakdown,
    }), 200


@dashboard_bp.route("/ip-analysis", methods=["GET"])
@admin_required
def dashboard_ip_analysis():
    """
    Admin-only IP analysis endpoint grouping authentication events, targeted accounts,
    related alerts, and active automated defense blocks by source IP (Step 6.7).
    """
    now = datetime.now(timezone.utc)
    _expire_stale_actions(now)

    ip_filter = (request.args.get("ip") or "").strip()
    only_blocked = (request.args.get("only_blocked") or "").strip().lower() == "true"
    try:
        limit = int(request.args.get("limit", 50))
    except (TypeError, ValueError):
        return jsonify({
            "error": "Bad Request",
            "message": "Query parameter 'limit' must be a valid integer.",
        }), 400
    limit = max(1, min(limit, 200))

    event_query = db.session.query(
        SecurityEvent.source_ip,
        SecurityEvent.event_type,
        SecurityEvent.user_id,
        SecurityEvent.attempted_identifier,
        SecurityEvent.timestamp,
    ).filter(SecurityEvent.source_ip.isnot(None))
    if ip_filter:
        event_query = event_query.filter(SecurityEvent.source_ip.contains(ip_filter))

    ip_map: Dict[str, Dict[str, Any]] = {}
    ip_targets: Dict[str, set[str]] = defaultdict(set)

    for source_ip, event_type, user_id, attempted_id, ts in event_query.all():
        if not source_ip:
            continue
        ts_utc = _as_utc(ts)
        entry = ip_map.setdefault(
            source_ip,
            {
                "source_ip": source_ip,
                "failed_attempts": 0,
                "successful_logins": 0,
                "total_events": 0,
                "most_recent_activity": None,
                "related_alerts": [],
            },
        )
        entry["total_events"] += 1
        if event_type == EVENT_LOGIN_FAILURE:
            entry["failed_attempts"] += 1
        elif event_type == EVENT_LOGIN_SUCCESS:
            entry["successful_logins"] += 1

        if event_type == EVENT_LOGIN_FAILURE:
            if user_id is not None:
                ip_targets[source_ip].add(f"user:{user_id}")
            elif attempted_id:
                ip_targets[source_ip].add(f"ident:{attempted_id[:12]}")

        if ts_utc and (
            entry["most_recent_activity"] is None or ts_utc > entry["most_recent_activity"]
        ):
            entry["most_recent_activity"] = ts_utc

    alert_query = SecurityAlert.query.filter(SecurityAlert.source_ip.isnot(None))
    if ip_filter:
        alert_query = alert_query.filter(SecurityAlert.source_ip.contains(ip_filter))
    alerts = alert_query.order_by(SecurityAlert.last_seen.desc(), SecurityAlert.id.desc()).all()

    for alert in alerts:
        source_ip = alert.source_ip
        if not source_ip:
            continue
        ts_utc = _as_utc(alert.last_seen or alert.created_at)
        entry = ip_map.setdefault(
            source_ip,
            {
                "source_ip": source_ip,
                "failed_attempts": 0,
                "successful_logins": 0,
                "total_events": 0,
                "most_recent_activity": None,
                "related_alerts": [],
            },
        )
        if alert.target_user_id is not None:
            ip_targets[source_ip].add(f"user:{alert.target_user_id}")
        if ts_utc and (
            entry["most_recent_activity"] is None or ts_utc > entry["most_recent_activity"]
        ):
            entry["most_recent_activity"] = ts_utc
        entry["related_alerts"].append({
            "id": alert.id,
            "alert_type": alert.alert_type,
            "severity": alert.severity,
            "status": alert.status,
            "risk_score": alert.risk_score,
            "description": alert.description,
            "last_seen": alert.last_seen.isoformat() if alert.last_seen else None,
        })

    action_query = DefenseAction.query.filter(
        DefenseAction.status == DEFENSE_STATUS_ACTIVE,
        DefenseAction.source_ip.isnot(None),
    )
    if ip_filter:
        action_query = action_query.filter(DefenseAction.source_ip.contains(ip_filter))

    active_blocks: Dict[str, Dict[str, Any]] = {}
    throttled_ips: set[str] = set()
    for action in action_query.order_by(DefenseAction.created_at.desc()).all():
        if action.expires_at is not None and _as_utc(action.expires_at) <= now:
            continue
        if action.action_type == ACTION_TEMP_IP_BLOCK and action.source_ip:
            if action.source_ip not in active_blocks:
                active_blocks[action.source_ip] = {
                    "id": action.id,
                    "action_type": action.action_type,
                    "risk_score": action.risk_score,
                    "reason": action.reason,
                    "created_at": action.created_at.isoformat() if action.created_at else None,
                    "expires_at": action.expires_at.isoformat() if action.expires_at else None,
                }
        elif action.action_type == ACTION_TIGHTEN_RATE_LIMIT and action.source_ip:
            throttled_ips.add(action.source_ip)

    results: List[Dict[str, Any]] = []
    for source_ip, entry in ip_map.items():
        is_blocked = source_ip in active_blocks
        if only_blocked and not is_blocked:
            continue
        shared_flag, shared_reason = is_protected_or_shared_ip(source_ip)
        results.append({
            "source_ip": source_ip,
            "failed_attempts": entry["failed_attempts"],
            "successful_logins": entry["successful_logins"],
            "total_events": entry["total_events"],
            "targeted_accounts": len(ip_targets.get(source_ip, set())),
            "most_recent_activity": (
                entry["most_recent_activity"].isoformat()
                if entry["most_recent_activity"]
                else None
            ),
            "related_alerts": entry["related_alerts"],
            "related_alerts_count": len(entry["related_alerts"]),
            "is_blocked": is_blocked,
            "is_throttled": source_ip in throttled_ips,
            "active_block_action": active_blocks.get(source_ip),
            "is_shared_or_allowlisted": shared_flag,
            "shared_reason": shared_reason if shared_flag else None,
        })

    results.sort(
        key=lambda item: (
            int(item["is_blocked"]),
            item["failed_attempts"],
            item["related_alerts_count"],
            item["total_events"],
        ),
        reverse=True,
    )

    total = len(results)
    return jsonify({
        "status": "ok",
        "ips": results[:limit],
        "total": total,
        "generated_at": now.isoformat(),
    }), 200
