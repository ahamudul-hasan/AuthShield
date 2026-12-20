from datetime import datetime, timedelta, timezone
import pytest
from app import create_app
from app.auth.password import hash_password
from app.auth.session_manager import create_session
from app.detection.event_types import EVENT_LOGIN_FAILURE, EVENT_LOGIN_SUCCESS
from app.extensions import db
from app.models.security_alert import (
    ALERT_STATUS_OPEN,
    ALERT_STATUS_RESOLVED,
    SecurityAlert,
)
from app.models.security_event import SecurityEvent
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


def test_analytics_requires_admin_and_validates_hours(app, client):
    assert client.get("/api/dashboard/analytics").status_code == 401
    with app.app_context():
        user = User(
            username="ana_user",
            email="ana_user@example.com",
            password_hash=hash_password("copper-harbor-velvet-lantern"),
            password_algorithm="argon2id",
            role="user",
            is_active=True,
        )
        db.session.add(user)
        db.session.commit()
        _, user_tok = create_session(user.id, ip_address="127.0.0.1", user_agent="pytest")

        admin = User(
            username="ana_admin",
            email="ana_admin@example.com",
            password_hash=hash_password("copper-harbor-velvet-lantern"),
            password_algorithm="argon2id",
            role="admin",
            is_active=True,
        )
        db.session.add(admin)
        db.session.commit()
        _, admin_tok = create_session(admin.id, ip_address="127.0.0.1", user_agent="pytest")

    assert client.get(
        "/api/dashboard/analytics",
        headers={"Authorization": f"Bearer {user_tok}"},
    ).status_code == 403
    assert client.get(
        "/api/dashboard/analytics?hours=bad",
        headers={"Authorization": f"Bearer {admin_tok}"},
    ).status_code == 400


def test_analytics_totals_and_audit_search_match_database(app, client):
    """Compare analytics aggregations and searchable /api/events results with direct DB counts."""
    now = datetime.now(timezone.utc)
    with app.app_context():
        admin = User(
            username="analytics_admin",
            email="analytics_admin@example.com",
            password_hash=hash_password("copper-harbor-velvet-lantern"),
            password_algorithm="argon2id",
            role="admin",
            is_active=True,
        )
        victim = User(
            username="charlie_target",
            email="charlie@example.com",
            password_hash=hash_password("copper-harbor-velvet-lantern"),
            password_algorithm="argon2id",
            role="user",
            is_active=True,
        )
        db.session.add_all([admin, victim])
        db.session.commit()
        _, admin_token = create_session(admin.id, ip_address="127.0.0.1", user_agent="pytest")

        db.session.add_all([
            SecurityEvent(
                event_type=EVENT_LOGIN_SUCCESS,
                user_id=admin.id,
                source_ip="10.0.0.1",
                timestamp=now - timedelta(hours=2),
                success=True,
                details={},
            ),
            SecurityEvent(
                event_type=EVENT_LOGIN_FAILURE,
                user_id=victim.id,
                source_ip="203.0.113.200",
                timestamp=now - timedelta(hours=1),
                success=False,
                details={},
            ),
            SecurityEvent(
                event_type=EVENT_LOGIN_FAILURE,
                user_id=victim.id,
                source_ip="203.0.113.200",
                timestamp=now - timedelta(minutes=30),
                success=False,
                details={},
            ),
            # Old event outside 24h window
            SecurityEvent(
                event_type=EVENT_LOGIN_FAILURE,
                user_id=victim.id,
                source_ip="192.0.2.5",
                timestamp=now - timedelta(days=5),
                success=False,
                details={},
            ),
        ])

        db.session.add_all([
            SecurityAlert(
                alert_type="BRUTE_FORCE",
                severity="HIGH",
                risk_score=75,
                source_ip="203.0.113.200",
                target_user_id=victim.id,
                description="Brute force detected",
                incident_key="BRUTE_FORCE:charlie:203.0.113.200",
                status=ALERT_STATUS_RESOLVED,
                created_at=now - timedelta(minutes=40),
                resolved_at=now - timedelta(minutes=25),
            ),
            SecurityAlert(
                alert_type="PASSWORD_SPRAY",
                severity="CRITICAL",
                risk_score=90,
                source_ip="203.0.113.200",
                target_user_id=victim.id,
                description="Open spray alert",
                incident_key="PASSWORD_SPRAY:203.0.113.200",
                status=ALERT_STATUS_OPEN,
                created_at=now - timedelta(minutes=20),
            ),
        ])
        db.session.commit()

    headers = {"Authorization": f"Bearer {admin_token}"}
    res = client.get("/api/dashboard/analytics?hours=24", headers=headers)
    assert res.status_code == 200
    body = res.get_json()

    summary = body["summary"]
    assert summary["successful_logins"] == 1
    assert summary["failed_logins"] == 2
    assert summary["failure_rate_pct"] == 66.7
    assert summary["total_alerts"] == 2
    assert summary["resolved_alerts"] == 1
    assert summary["avg_alert_response_minutes"] == 15.0

    assert sum(p["failed_logins"] for p in body["auth_timeline"]) == 2
    assert sum(p["successful_logins"] for p in body["auth_timeline"]) == 1
    assert sum(item["count"] for item in body["alert_severity_breakdown"]) == 2
    assert body["alert_type_breakdown"][0]["count"] == 1
    assert body["top_targeted_accounts"][0]["account"] == "charlie_target"
    assert body["top_targeted_accounts"][0]["failed_attempts"] == 2
    assert body["alert_response_breakdown"][0]["alert_type"] == "BRUTE_FORCE"
    assert body["alert_response_breakdown"][0]["avg_response_minutes"] == 15.0

    # Searchable audit logs by username and date filter
    today = now.strftime("%Y-%m-%d")
    search_res = client.get(
        f"/api/events?search=charlie_target&date_from={today}&date_to={today}",
        headers=headers,
    )
    assert search_res.status_code == 200
    assert search_res.get_json()["total"] == 2

    bad_date = client.get("/api/events?date_from=invalid", headers=headers)
    assert bad_date.status_code == 400
