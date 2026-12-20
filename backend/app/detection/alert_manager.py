import logging
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional, Tuple
from flask import current_app, has_app_context
from sqlalchemy.exc import SQLAlchemyError
from app.extensions import db
from app.models.security_alert import (
    ALERT_STATUS_DISMISSED,
    ALERT_STATUS_INVESTIGATING,
    ALERT_STATUS_OPEN,
    ALERT_STATUS_RESOLVED,
    VALID_ALERT_STATUSES,
    SecurityAlert,
)
from app.detection.event_collector import sanitize_details, sanitize_string
from app.detection.risk_engine import classify_severity
from app.detection.rules import DetectionFinding

logger = logging.getLogger("authshield.alert_manager")

# Fallback in-memory buffer used only when running outside an app/DB context
_ALERTS: List[Dict[str, Any]] = []
_NEXT_ALERT_ID = 1


def build_incident_key(finding: DetectionFinding) -> str:
    """
    Build a deterministic grouping key for identifying incidents (Steps 4.9–4.10).
    """
    target = (
        str(finding.target_user_id)
        if finding.target_user_id is not None
        else (finding.attempted_identifier or "unknown")
    )
    source = finding.source_ip or "unknown"
    return f"{finding.alert_type}:{target}:{source}"


def _as_utc(dt: Optional[datetime], fallback: datetime) -> datetime:
    if dt is None:
        return fallback
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _normalize_event_count(finding: DetectionFinding) -> int:
    evidence = finding.evidence or {}
    count = evidence.get("failed_attempts") or evidence.get("total_attempts") or 1
    try:
        return max(1, int(count))
    except (TypeError, ValueError):
        return 1


def _get_grouping_window_minutes() -> int:
    if has_app_context():
        return max(1, int(current_app.config.get("ALERT_GROUPING_WINDOW_MINUTES", 30)))
    return 30


def _merge_alert_fields(
    target_alert: SecurityAlert,
    finding: DetectionFinding,
    score: int,
    now: datetime,
    event_ts: datetime,
) -> None:
    """Update an existing active DB incident with new evidence from the same attack."""
    target_alert.risk_score = max(int(target_alert.risk_score or 0), score)
    target_alert.severity = classify_severity(target_alert.risk_score)
    target_alert.description = (
        sanitize_string(finding.description, max_length=512) or target_alert.description
    )
    target_alert.evidence = sanitize_details(finding.evidence)
    target_alert.event_count = max(
        int(target_alert.event_count or 1), _normalize_event_count(finding)
    )
    target_alert.first_seen = min(_as_utc(target_alert.first_seen, now), event_ts)
    target_alert.last_seen = max(_as_utc(target_alert.last_seen, now), event_ts, now)
    target_alert.updated_at = now
    if finding.target_user_id is not None and target_alert.target_user_id is None:
        target_alert.target_user_id = finding.target_user_id


def process_findings(
    findings: List[DetectionFinding],
    risk_assessment: Dict[str, Any],
) -> List[Dict[str, Any]]:
    """
    Convert scored detection findings into persisted SecurityAlert records (Step 4.9),
    grouping ongoing incidents by incident_key within ALERT_GROUPING_WINDOW_MINUTES
    to prevent duplicate alerts (Step 4.10).
    """
    global _NEXT_ALERT_ID
    if not findings:
        return []

    now = datetime.now(timezone.utc)
    now_iso = now.isoformat()
    grouping_cutoff = now - timedelta(minutes=_get_grouping_window_minutes())
    created_or_updated: List[Dict[str, Any]] = []

    if has_app_context():
        try:
            touched_alerts: Dict[str, SecurityAlert] = {}
            ordered_alerts: List[SecurityAlert] = []
            for f in findings:
                incident_key = build_incident_key(f)
                event_ts = _as_utc(f.timestamp, now)
                last_seen = max(event_ts, now)
                score = max(0, min(100, int(risk_assessment.get("risk_score", f.base_points))))

                existing = touched_alerts.get(incident_key)
                if existing is None:
                    candidate = (
                        SecurityAlert.query.filter(
                            SecurityAlert.incident_key == incident_key,
                            SecurityAlert.status.in_([ALERT_STATUS_OPEN, ALERT_STATUS_INVESTIGATING]),
                        )
                        .order_by(SecurityAlert.last_seen.desc(), SecurityAlert.id.desc())
                        .first()
                    )
                    if candidate is not None and _as_utc(candidate.last_seen, now) >= grouping_cutoff:
                        existing = candidate

                if existing is not None:
                    _merge_alert_fields(existing, f, score, now, event_ts)
                    touched_alerts[incident_key] = existing
                    if existing not in ordered_alerts:
                        ordered_alerts.append(existing)
                else:
                    severity = classify_severity(score) if "severity" not in risk_assessment else str(
                        risk_assessment.get("severity", "LOW")
                    ).upper()
                    alert = SecurityAlert(
                        incident_key=incident_key,
                        alert_type=sanitize_string(f.alert_type, max_length=64) or "UNKNOWN",
                        severity=sanitize_string(severity, max_length=16) or "LOW",
                        risk_score=score,
                        source_ip=sanitize_string(f.source_ip, max_length=45) if f.source_ip else None,
                        target_user_id=f.target_user_id,
                        description=sanitize_string(f.description, max_length=512) or "Security alert",
                        evidence=sanitize_details(f.evidence),
                        status=ALERT_STATUS_OPEN,
                        event_count=_normalize_event_count(f),
                        first_seen=event_ts,
                        last_seen=last_seen,
                        created_at=now,
                        updated_at=now,
                        updated_by=None,
                        resolved_at=None,
                    )
                    db.session.add(alert)
                    touched_alerts[incident_key] = alert
                    ordered_alerts.append(alert)

            db.session.commit()
            serialized = [a.to_dict() for a in ordered_alerts]
            try:
                from app.realtime import emit_security_alert
                for alert_item in serialized:
                    emit_security_alert(alert_item)
            except Exception:
                pass
            return serialized
        except SQLAlchemyError as exc:
            db.session.rollback()
            logger.warning("Failed to persist alerts to DB, falling back to memory buffer: %s", exc)

    for f in findings:
        incident_key = build_incident_key(f)
        event_ts = _as_utc(f.timestamp, now)
        first_seen_iso = event_ts.isoformat()
        score = max(0, min(100, int(risk_assessment.get("risk_score", f.base_points))))

        existing_mem = None
        for candidate in reversed(_ALERTS):
            if (
                candidate["incident_key"] == incident_key
                and candidate["status"] in (ALERT_STATUS_OPEN, ALERT_STATUS_INVESTIGATING)
            ):
                try:
                    cand_last = _as_utc(datetime.fromisoformat(candidate["last_seen"]), now)
                except (TypeError, ValueError):
                    cand_last = now
                if cand_last >= grouping_cutoff:
                    existing_mem = candidate
                break

        if existing_mem is not None:
            existing_mem["risk_score"] = max(int(existing_mem.get("risk_score", 0)), score)
            existing_mem["severity"] = classify_severity(existing_mem["risk_score"])
            existing_mem["description"] = (
                sanitize_string(f.description, max_length=512) or existing_mem["description"]
            )
            existing_mem["evidence"] = sanitize_details(f.evidence)
            existing_mem["event_count"] = max(
                int(existing_mem.get("event_count", 1)), _normalize_event_count(f)
            )
            existing_mem["last_seen"] = now_iso
            existing_mem["updated_at"] = now_iso
            if existing_mem not in created_or_updated:
                created_or_updated.append(existing_mem)
        else:
            severity = str(risk_assessment.get("severity", classify_severity(score))).upper()
            alert_dict = {
                "id": _NEXT_ALERT_ID,
                "incident_key": incident_key,
                "alert_type": f.alert_type,
                "severity": severity,
                "risk_score": score,
                "source_ip": f.source_ip,
                "target_user_id": f.target_user_id,
                "description": sanitize_string(f.description, max_length=512) or "Security alert",
                "evidence": sanitize_details(f.evidence),
                "status": ALERT_STATUS_OPEN,
                "event_count": _normalize_event_count(f),
                "first_seen": first_seen_iso,
                "last_seen": now_iso,
                "created_at": now_iso,
                "updated_at": now_iso,
                "updated_by": None,
                "resolved_at": None,
            }
            _NEXT_ALERT_ID += 1
            _ALERTS.append(alert_dict)
            if len(_ALERTS) > 500:
                _ALERTS.pop(0)
            created_or_updated.append(alert_dict)

    return created_or_updated


def query_alerts(
    status: Optional[str] = None,
    alert_type: Optional[str] = None,
    severity: Optional[str] = None,
    since: Optional[datetime] = None,
    until: Optional[datetime] = None,
    limit: int = 100,
    offset: int = 0,
) -> Tuple[List[Dict[str, Any]], int]:
    """
    Query stored alerts newest-first with optional filters and pagination.
    Returns (alerts_list, total_matching_count).
    """
    if has_app_context():
        try:
            query = SecurityAlert.query
            if status:
                query = query.filter(SecurityAlert.status == status.strip().upper())
            if alert_type:
                query = query.filter(SecurityAlert.alert_type == alert_type.strip().upper())
            if severity:
                query = query.filter(SecurityAlert.severity == severity.strip().upper())
            if since is not None:
                query = query.filter(SecurityAlert.created_at >= since)
            if until is not None:
                query = query.filter(SecurityAlert.created_at <= until)

            total = query.count()
            bounded_limit = max(1, min(limit, 500))
            bounded_offset = max(0, offset)
            rows = (
                query.order_by(SecurityAlert.created_at.desc(), SecurityAlert.id.desc())
                .offset(bounded_offset)
                .limit(bounded_limit)
                .all()
            )
            return [r.to_dict() for r in rows], total
        except SQLAlchemyError as exc:
            db.session.rollback()
            logger.warning("Failed to query alerts from DB, using memory buffer: %s", exc)

    results = list(reversed(_ALERTS))
    if status:
        results = [a for a in results if a["status"].upper() == status.strip().upper()]
    if alert_type:
        results = [a for a in results if a["alert_type"].upper() == alert_type.strip().upper()]
    if severity:
        results = [a for a in results if a["severity"].upper() == severity.strip().upper()]

    total = len(results)
    bounded_limit = max(1, min(limit, 500))
    bounded_offset = max(0, offset)
    return results[bounded_offset:bounded_offset + bounded_limit], total


def get_alerts(
    status: Optional[str] = None,
    alert_type: Optional[str] = None,
    severity: Optional[str] = None,
    limit: int = 100,
    offset: int = 0,
) -> List[Dict[str, Any]]:
    """Return stored alerts newest-first, optionally filtered by status, alert_type, or severity."""
    alerts, _ = query_alerts(
        status=status,
        alert_type=alert_type,
        severity=severity,
        limit=limit,
        offset=offset,
    )
    return alerts


def get_alert_by_id(alert_id: int) -> Optional[Dict[str, Any]]:
    """Fetch a single security alert by its primary identifier."""
    if has_app_context():
        try:
            row = db.session.get(SecurityAlert, alert_id)
            return row.to_dict() if row else None
        except SQLAlchemyError:
            db.session.rollback()

    for a in _ALERTS:
        if a["id"] == alert_id:
            return a
    return None


def update_alert_status(
    alert_id: int,
    new_status: str,
    updated_by: str,
) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
    """
    Transition an alert's investigation status (Step 5.1).
    Records who changed the status (`updated_by`), when (`updated_at`), and manages
    `resolved_at` (set on RESOLVED/DISMISSED, cleared if reopened to OPEN/INVESTIGATING).
    Returns (updated_alert_dict, old_status_or_error_code).
    """
    status_upper = str(new_status or "").strip().upper()
    if status_upper not in VALID_ALERT_STATUSES:
        return None, "invalid_status"

    now = datetime.now(timezone.utc)
    actor = sanitize_string(updated_by, max_length=64) or "admin"

    if has_app_context():
        try:
            row = db.session.get(SecurityAlert, alert_id)
            if not row:
                return None, "not_found"

            old_status = row.status
            row.status = status_upper
            row.updated_at = now
            row.updated_by = actor
            if status_upper in (ALERT_STATUS_RESOLVED, ALERT_STATUS_DISMISSED):
                row.resolved_at = row.resolved_at or now
            else:
                row.resolved_at = None

            db.session.commit()
            updated_dict = row.to_dict()
            try:
                from app.realtime import emit_security_alert
                emit_security_alert(updated_dict)
            except Exception:
                pass
            return updated_dict, old_status
        except SQLAlchemyError as exc:
            db.session.rollback()
            logger.warning("Failed to update alert status in DB, falling back to memory buffer: %s", exc)

    for alert in _ALERTS:
        if alert["id"] == alert_id:
            old_status = alert["status"]
            now_iso = now.isoformat()
            alert["status"] = status_upper
            alert["updated_at"] = now_iso
            alert["updated_by"] = actor
            if status_upper in (ALERT_STATUS_RESOLVED, ALERT_STATUS_DISMISSED):
                alert["resolved_at"] = alert.get("resolved_at") or now_iso
            else:
                alert["resolved_at"] = None
            return dict(alert), old_status

    return None, "not_found"


def count_active_alerts() -> int:
    """Return count of alerts currently OPEN or INVESTIGATING."""
    if has_app_context():
        try:
            return SecurityAlert.query.filter(
                SecurityAlert.status.in_([ALERT_STATUS_OPEN, ALERT_STATUS_INVESTIGATING])
            ).count()
        except SQLAlchemyError:
            db.session.rollback()

    return sum(
        1 for a in _ALERTS if a["status"] in (ALERT_STATUS_OPEN, ALERT_STATUS_INVESTIGATING)
    )


def clear_alerts() -> None:
    """Clear stored alerts (useful for isolated tests)."""
    global _NEXT_ALERT_ID
    _ALERTS.clear()
    _NEXT_ALERT_ID = 1

    if has_app_context():
        try:
            SecurityAlert.query.delete(synchronize_session=False)
            db.session.commit()
        except SQLAlchemyError:
            db.session.rollback()
