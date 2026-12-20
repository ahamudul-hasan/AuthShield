from datetime import datetime, timedelta, timezone
import pytest
from app import create_app
from app.auth.password import hash_password
from app.auth.session_manager import create_session
from app.detection.event_types import EVENT_LOGIN_FAILURE, EVENT_LOGIN_SUCCESS
from app.extensions import db
from app.models.defense_action import (
    ACTION_TEMP_IP_BLOCK,
    ACTION_TIGHTEN_RATE_LIMIT,
    DEFENSE_STATUS_ACTIVE,
    DefenseAction,
)
from app.models.security_alert import ALERT_STATUS_OPEN, SecurityAlert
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


def test_ip_analysis_requires_admin(app, client):
    assert client.get("/api/dashboard/ip-analysis").status_code == 401
    with app.app_context():
        user = User(
            username="normal_ip_user",
            email="normal_ip@example.com",
            password_hash=hash_password("copper-harbor-velvet-lantern"),
            password_algorithm="argon2id",
            role="user",
            is_active=True,
        )
        db.session.add(user)
        db.session.commit()
        _, tok = create_session(user.id, ip_address="127.0.0.1", user_agent="pytest")
    assert client.get(
        "/api/dashboard/ip-analysis",
        headers={"Authorization": f"Bearer {tok}"},
    ).status_code == 403


def test_ip_analysis_groups_and_filters_by_ip(app, client):
    """Verify IP grouping, targeted account counts, alerts, blocks, and ?ip= filter match DB."""
    now = datetime.now(timezone.utc)
    with app.app_context():
        admin = User(
            username="ip_admin",
            email="ip_admin@example.com",
            password_hash=hash_password("copper-harbor-velvet-lantern"),
            password_algorithm="argon2id",
            role="admin",
            is_active=True,
        )
        u1 = User(
            username="target_alpha",
            email="alpha@example.com",
            password_hash=hash_password("copper-harbor-velvet-lantern"),
            password_algorithm="argon2id",
            role="user",
            is_active=True,
        )
        u2 = User(
            username="target_beta",
            email="beta@example.com",
            password_hash=hash_password("copper-harbor-velvet-lantern"),
            password_algorithm="argon2id",
            role="user",
            is_active=True,
        )
        db.session.add_all([admin, u1, u2])
        db.session.commit()

        _, raw_token = create_session(admin.id, ip_address="127.0.0.1", user_agent="pytest")
        admin_headers = {"Authorization": f"Bearer {raw_token}"}

        db.session.add_all([
            SecurityEvent(
                event_type=EVENT_LOGIN_FAILURE,
                user_id=u1.id,
                source_ip="203.0.113.77",
                timestamp=now - timedelta(minutes=10),
                success=False,
                details={},
            ),
            SecurityEvent(
                event_type=EVENT_LOGIN_FAILURE,
                user_id=u2.id,
                source_ip="203.0.113.77",
                timestamp=now - timedelta(minutes=5),
                success=False,
                details={},
            ),
            SecurityEvent(
                event_type=EVENT_LOGIN_SUCCESS,
                user_id=u1.id,
                source_ip="198.51.100.12",
                timestamp=now - timedelta(minutes=2),
                success=True,
                details={},
            ),
        ])

        db.session.add(
            SecurityAlert(
                alert_type="PASSWORD_SPRAY",
                severity="CRITICAL",
                risk_score=88,
                source_ip="203.0.113.77",
                target_user_id=u2.id,
                description="Multi-account failures from 203.0.113.77",
                incident_key="PASSWORD_SPRAY:203.0.113.77",
                status=ALERT_STATUS_OPEN,
                first_seen=now - timedelta(minutes=10),
                last_seen=now - timedelta(minutes=5),
            )
        )

        db.session.add_all([
            DefenseAction(
                action_type=ACTION_TEMP_IP_BLOCK,
                status=DEFENSE_STATUS_ACTIVE,
                source_ip="203.0.113.77",
                risk_score=88,
                reason="Critical spray block",
                expires_at=now + timedelta(minutes=15),
            ),
            DefenseAction(
                action_type=ACTION_TIGHTEN_RATE_LIMIT,
                status=DEFENSE_STATUS_ACTIVE,
                source_ip="198.51.100.12",
                risk_score=65,
                reason="Throttled suspicious IP",
                expires_at=now + timedelta(minutes=15),
            ),
        ])
        db.session.commit()

    # Filtered query for test IP
    res = client.get("/api/dashboard/ip-analysis?ip=203.0.113.77", headers=admin_headers)
    assert res.status_code == 200
    body = res.get_json()
    assert body["total"] == 1
    ip_row = body["ips"][0]
    assert ip_row["source_ip"] == "203.0.113.77"
    assert ip_row["failed_attempts"] == 2
    assert ip_row["targeted_accounts"] == 2
    assert ip_row["related_alerts_count"] == 1
    assert ip_row["is_blocked"] is True
    assert ip_row["active_block_action"] is not None

    # Cross-check with /api/events?source_ip=...
    events_res = client.get("/api/events?source_ip=203.0.113.77", headers=admin_headers)
    assert events_res.status_code == 200
    assert events_res.get_json()["total"] == 2

    # Blocked-only filter
    blocked_res = client.get("/api/dashboard/ip-analysis?only_blocked=true", headers=admin_headers)
    assert blocked_res.status_code == 200
    assert blocked_res.get_json()["total"] == 1
