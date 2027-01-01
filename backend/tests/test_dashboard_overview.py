from datetime import datetime, timedelta, timezone
import pytest
from app import create_app
from app.auth.password import hash_password
from app.auth.session_manager import create_session
from app.detection.event_types import EVENT_LOGIN_FAILURE, EVENT_LOGIN_SUCCESS
from app.extensions import db
from app.models.defense_action import (
    ACTION_TEMP_IP_BLOCK,
    DEFENSE_STATUS_ACTIVE,
    DefenseAction,
)
from app.models.security_alert import (
    ALERT_STATUS_INVESTIGATING,
    ALERT_STATUS_OPEN,
    ALERT_STATUS_RESOLVED,
    SecurityAlert,
)
from app.models.security_event import SecurityEvent
from app.models.session import UserSession
from app.models.user import User


@pytest.fixture
def app():
    app = create_app("testing")
    with app.app_context():
        db.create_all()
        yield app
        db.session.remove()
        db.drop_all()


@pytest.fixture
def client(app):
    return app.test_client()


def _create_user(username: str, email: str, role: str = "user", mfa_enabled: bool = False) -> User:
    user = User(
        username=username,
        email=email,
        password_hash=hash_password("copper-harbor-velvet-lantern"),
        password_algorithm="argon2id",
        role=role,
        mfa_enabled=mfa_enabled,
        is_active=True,
    )
    db.session.add(user)
    db.session.commit()
    return user


def _auth_headers(user: User) -> dict:
    _, raw_token = create_session(user.id, ip_address="127.0.0.1", user_agent="pytest")
    return {"Authorization": f"Bearer {raw_token}"}


def test_overview_requires_admin_role(app, client):
    """Unauthenticated gets 401 and regular user gets 403 on /api/dashboard/overview."""
    res_unauth = client.get("/api/dashboard/overview")
    assert res_unauth.status_code == 401

    with app.app_context():
        regular = _create_user("alice", "alice@example.com", role="user")
        headers = _auth_headers(regular)

    res_user = client.get("/api/dashboard/overview", headers=headers)
    assert res_user.status_code == 403


def test_overview_invalid_hours_returns_400(app, client):
    with app.app_context():
        admin = _create_user("admin_bad_param", "admin_bad@example.com", role="admin")
        headers = _auth_headers(admin)

    res = client.get("/api/dashboard/overview?hours=abc", headers=headers)
    assert res.status_code == 400


def test_overview_empty_events_returns_zero_metrics(app, client):
    """Fresh database reports exact counts with zero fabricated events, alerts, or blocks."""
    with app.app_context():
        admin = _create_user("solo_admin", "solo_admin@example.com", role="admin")
        headers = _auth_headers(admin)

    res = client.get("/api/dashboard/overview?hours=24", headers=headers)
    assert res.status_code == 200
    body = res.get_json()

    assert body["status"] == "ok"
    assert body["window_hours"] == 24
    assert body["kpis"]["registered_users"] == 1
    assert body["kpis"]["mfa_enabled_users"] == 0
    assert body["kpis"]["successful_logins"] == 0
    assert body["kpis"]["failed_logins"] == 0
    assert body["kpis"]["active_sessions"] == 1
    assert body["kpis"]["open_alerts"] == 0
    assert body["kpis"]["blocked_ips"] == 0
    assert body["kpis"]["locked_users"] == 0
    assert len(body["auth_timeline"]) == 24
    assert body["top_targeted_accounts"] == []
    assert body["top_suspicious_ips"] == []
    assert body["blocked_ip_list"] == []
    assert body["recent_alerts"] == []


def test_overview_aggregates_real_database_records(app, client):
    """Dashboard KPIs, charts, rankings, blocks, and recent tables match database records."""
    now = datetime.now(timezone.utc)
    with app.app_context():
        admin = _create_user("sec_admin", "sec_admin@example.com", role="admin", mfa_enabled=True)
        victim = _create_user("victim_one", "victim_one@example.com", role="user", mfa_enabled=False)
        safe_user = _create_user("safe_user", "safe_user@example.com", role="user", mfa_enabled=True)
        victim.lockout_until = now + timedelta(minutes=15)
        safe_user.lockout_until = now - timedelta(minutes=5)  # Expired, should NOT count
        db.session.commit()

        headers = _auth_headers(admin)

        # Add one expired session and one revoked session (should NOT count as active)
        db.session.add(
            UserSession(
                user_id=victim.id,
                session_hash="expired_hash_value_0001",
                expires_at=now - timedelta(hours=1),
                is_revoked=False,
            )
        )
        db.session.add(
            UserSession(
                user_id=victim.id,
                session_hash="revoked_hash_value_0002",
                expires_at=now + timedelta(hours=1),
                is_revoked=True,
            )
        )

        # Add login success and failure events
        events = [
            SecurityEvent(
                event_type=EVENT_LOGIN_SUCCESS,
                user_id=admin.id,
                source_ip="10.0.0.5",
                timestamp=now - timedelta(minutes=20),
                success=True,
                details={},
            ),
            SecurityEvent(
                event_type=EVENT_LOGIN_FAILURE,
                user_id=victim.id,
                source_ip="203.0.113.50",
                timestamp=now - timedelta(minutes=15),
                success=False,
                details={},
            ),
            SecurityEvent(
                event_type=EVENT_LOGIN_FAILURE,
                user_id=victim.id,
                source_ip="203.0.113.50",
                timestamp=now - timedelta(minutes=10),
                success=False,
                details={},
            ),
            SecurityEvent(
                event_type=EVENT_LOGIN_FAILURE,
                user_id=None,
                attempted_identifier="abcdef1234567890",
                source_ip="198.51.100.77",
                timestamp=now - timedelta(minutes=5),
                success=False,
                details={},
            ),
        ]
        db.session.add_all(events)

        # Add alerts across severities and statuses
        db.session.add_all([
            SecurityAlert(
                alert_type="BRUTE_FORCE",
                severity="CRITICAL",
                risk_score=92,
                source_ip="203.0.113.50",
                target_user_id=victim.id,
                description="Repeated brute force attempts",
                incident_key="BRUTE_FORCE:victim:203.0.113.50",
                status=ALERT_STATUS_OPEN,
                first_seen=now - timedelta(minutes=15),
                last_seen=now - timedelta(minutes=10),
            ),
            SecurityAlert(
                alert_type="PASSWORD_SPRAY",
                severity="HIGH",
                risk_score=70,
                source_ip="198.51.100.77",
                target_user_id=None,
                description="Password spray detected",
                incident_key="PASSWORD_SPRAY:198.51.100.77",
                status=ALERT_STATUS_INVESTIGATING,
                first_seen=now - timedelta(minutes=8),
                last_seen=now - timedelta(minutes=5),
            ),
            SecurityAlert(
                alert_type="MFA_FAILURE",
                severity="MEDIUM",
                risk_score=40,
                source_ip="192.0.2.9",
                target_user_id=victim.id,
                description="Resolved MFA failures",
                incident_key="MFA_FAILURE:victim:192.0.2.9",
                status=ALERT_STATUS_RESOLVED,
                first_seen=now - timedelta(hours=2),
                last_seen=now - timedelta(hours=2),
            ),
        ])

        # Active IP block + expired IP block (expired should be excluded after auto-expiry)
        db.session.add_all([
            DefenseAction(
                action_type=ACTION_TEMP_IP_BLOCK,
                status=DEFENSE_STATUS_ACTIVE,
                source_ip="203.0.113.50",
                risk_score=92,
                reason="Critical brute force detection",
                expires_at=now + timedelta(minutes=15),
            ),
            DefenseAction(
                action_type=ACTION_TEMP_IP_BLOCK,
                status=DEFENSE_STATUS_ACTIVE,
                source_ip="192.0.2.99",
                risk_score=85,
                reason="Old expired block",
                expires_at=now - timedelta(minutes=5),
            ),
        ])
        db.session.commit()

    res = client.get("/api/dashboard/overview?hours=72", headers=headers)
    assert res.status_code == 200
    body = res.get_json()

    kpis = body["kpis"]
    assert kpis["registered_users"] == 3
    assert kpis["mfa_enabled_users"] == 2
    assert kpis["successful_logins"] == 1
    assert kpis["failed_logins"] == 3
    assert kpis["active_sessions"] == 1
    assert kpis["open_alerts"] == 2
    assert kpis["blocked_ips"] == 1
    assert kpis["locked_users"] == 1
    assert body["window_hours"] == 72

    # Daily buckets for hours=72
    assert len(body["auth_timeline"]) == 3
    assert sum(p["successful_logins"] for p in body["auth_timeline"]) == 1
    assert sum(p["failed_logins"] for p in body["auth_timeline"]) == 3

    sev_map = {item["severity"]: item for item in body["alert_severity_breakdown"]}
    assert sev_map["CRITICAL"]["count"] == 1
    assert sev_map["CRITICAL"]["open_count"] == 1
    assert sev_map["HIGH"]["count"] == 1
    assert sev_map["HIGH"]["open_count"] == 1
    assert sev_map["MEDIUM"]["count"] == 1
    assert sev_map["MEDIUM"]["open_count"] == 0
    assert sev_map["LOW"]["count"] == 0

    assert body["top_targeted_accounts"][0]["account"] == "victim_one"
    assert body["top_targeted_accounts"][0]["failed_attempts"] == 2
    assert body["top_targeted_accounts"][0]["alert_count"] == 2

    top_ip = body["top_suspicious_ips"][0]
    assert top_ip["source_ip"] == "203.0.113.50"
    assert top_ip["failed_attempts"] == 2
    assert top_ip["alert_count"] == 1
    assert top_ip["is_blocked"] is True

    assert len(body["blocked_ip_list"]) == 1
    assert body["blocked_ip_list"][0]["source_ip"] == "203.0.113.50"
    assert len(body["recent_alerts"]) == 3
    assert body["recent_alerts"][0]["alert_type"] == "PASSWORD_SPRAY"
    assert body["recent_alerts"][0]["target_username"] is None
    assert body["recent_alerts"][1]["alert_type"] == "BRUTE_FORCE"
    assert body["recent_alerts"][1]["target_username"] == "victim_one"
    assert len(body["recent_events"]) >= 4

    # Backward-compatible /summary check
    summary_res = client.get("/api/dashboard/summary", headers=headers)
    assert summary_res.status_code == 200
    summary = summary_res.get_json()
    assert summary["total_users"] == 3
    assert summary["mfa_enabled_users"] == 2
    assert summary["successful_logins"] == 1
    assert summary["failed_logins"] == 3
    assert summary["blocked_ips"] == 1
    assert summary["locked_users"] == 1
