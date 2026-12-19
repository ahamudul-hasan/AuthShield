import pytest
from app import create_app
from app.extensions import db
from app.models.user import User
from app.models.security_alert import (
    ALERT_STATUS_DISMISSED,
    ALERT_STATUS_INVESTIGATING,
    ALERT_STATUS_OPEN,
    ALERT_STATUS_RESOLVED,
    SecurityAlert,
)
from app.models.security_event import SecurityEvent
from app.auth.password import hash_password
from app.auth.session_manager import create_session
from app.detection.alert_manager import clear_alerts, count_active_alerts
from app.detection.event_collector import clear_recent_security_events
from app.detection.event_types import EVENT_ADMIN_ACTION


@pytest.fixture
def app():
    app = create_app("testing")
    with app.app_context():
        db.create_all()
        clear_alerts()
        clear_recent_security_events()
        yield app
        clear_alerts()
        clear_recent_security_events()
        db.session.remove()
        db.drop_all()


@pytest.fixture
def client(app):
    return app.test_client()


@pytest.fixture
def seeded(app):
    with app.app_context():
        admin = User(
            username="workflow_admin",
            email="workflow_admin@example.com",
            password_hash=hash_password("obsidian-forest-lantern-tide"),
            password_algorithm="argon2id",
            role="admin",
        )
        regular = User(
            username="workflow_user",
            email="workflow_user@example.com",
            password_hash=hash_password("silver-beacon-cedar-harbor"),
            password_algorithm="argon2id",
            role="user",
        )
        db.session.add_all([admin, regular])
        db.session.commit()

        _, admin_token = create_session(admin.id, ip_address="127.0.0.1", user_agent="Admin")
        _, user_token = create_session(regular.id, ip_address="127.0.0.1", user_agent="User")

        alert = SecurityAlert(
            alert_type="BRUTE_FORCE",
            severity="HIGH",
            risk_score=60,
            source_ip="203.0.113.55",
            target_user_id=regular.id,
            description="Repeated failed login attempts detected",
            evidence={"failed_attempts": 5, "window_minutes": 5},
            status=ALERT_STATUS_OPEN,
            incident_key=f"BRUTE_FORCE:{regular.id}:203.0.113.55",
            event_count=5,
        )
        db.session.add(alert)
        db.session.commit()

        return {
            "admin_id": admin.id,
            "admin_username": admin.username,
            "admin_token": admin_token,
            "user_token": user_token,
            "alert_id": alert.id,
        }


def test_admin_can_transition_alert_open_investigating_resolved_and_reopen(client, app, seeded):
    """
    Step 5.1 Check:
    Admin transitions an alert OPEN -> INVESTIGATING -> RESOLVED -> OPEN, recording
    updated_by, updated_at, resolved_at, active alert counts, and ADMIN_ACTION audit logs.
    """
    headers = {"Authorization": f"Bearer {seeded['admin_token']}"}
    alert_id = seeded["alert_id"]

    # 1. OPEN -> INVESTIGATING
    r1 = client.patch(
        f"/api/alerts/{alert_id}/status",
        json={"status": "investigating"},
        headers=headers,
    )
    assert r1.status_code == 200
    a1 = r1.get_json()["alert"]
    assert a1["status"] == ALERT_STATUS_INVESTIGATING
    assert a1["updated_by"] == seeded["admin_username"]
    assert a1["updated_at"] is not None
    assert a1["resolved_at"] is None
    with app.app_context():
        assert count_active_alerts() == 1

    # 2. INVESTIGATING -> RESOLVED
    r2 = client.patch(
        f"/api/alerts/{alert_id}/status",
        json={"status": "RESOLVED"},
        headers=headers,
    )
    assert r2.status_code == 200
    a2 = r2.get_json()["alert"]
    assert a2["status"] == ALERT_STATUS_RESOLVED
    assert a2["updated_by"] == seeded["admin_username"]
    assert a2["resolved_at"] is not None
    first_resolved_at = a2["resolved_at"]
    with app.app_context():
        assert count_active_alerts() == 0

    # 3. RESOLVED -> DISMISSED keeps original resolved_at timestamp
    r3 = client.patch(
        f"/api/alerts/{alert_id}/status",
        json={"status": "DISMISSED"},
        headers=headers,
    )
    assert r3.status_code == 200
    assert r3.get_json()["alert"]["status"] == ALERT_STATUS_DISMISSED
    assert r3.get_json()["alert"]["resolved_at"] == first_resolved_at

    # 4. Reopen back to OPEN clears resolved_at and restores active count
    r4 = client.patch(
        f"/api/alerts/{alert_id}/status",
        json={"status": "OPEN"},
        headers=headers,
    )
    assert r4.status_code == 200
    a4 = r4.get_json()["alert"]
    assert a4["status"] == ALERT_STATUS_OPEN
    assert a4["resolved_at"] is None
    with app.app_context():
        assert count_active_alerts() == 1
        events = SecurityEvent.query.filter_by(event_type=EVENT_ADMIN_ACTION).all()
        assert len(events) == 4
        assert all(ev.details.get("action") == "alert_status_updated" for ev in events)


def test_normal_user_and_unauthenticated_cannot_update_alert(client, app, seeded):
    """Unauthenticated gets 401 and regular user gets 403 without modifying alert status."""
    alert_id = seeded["alert_id"]

    # Unauthenticated
    unauth = client.patch(
        f"/api/alerts/{alert_id}/status",
        json={"status": "RESOLVED"},
    )
    assert unauth.status_code == 401

    # Normal user
    forbidden = client.patch(
        f"/api/alerts/{alert_id}/status",
        json={"status": "RESOLVED"},
        headers={"Authorization": f"Bearer {seeded['user_token']}"},
    )
    assert forbidden.status_code == 403

    with app.app_context():
        row = db.session.get(SecurityAlert, alert_id)
        assert row.status == ALERT_STATUS_OPEN
        assert row.updated_by is None
        assert row.resolved_at is None


def test_invalid_status_and_missing_alert_handled(client, seeded):
    """Invalid/missing status returns 400; nonexistent alert returns 404."""
    headers = {"Authorization": f"Bearer {seeded['admin_token']}"}
    alert_id = seeded["alert_id"]

    assert client.patch(
        f"/api/alerts/{alert_id}/status",
        json={},
        headers=headers,
    ).status_code == 400

    assert client.patch(
        f"/api/alerts/{alert_id}/status",
        json={"status": "CLOSED_INVALID"},
        headers=headers,
    ).status_code == 400

    assert client.patch(
        "/api/alerts/999999/status",
        json={"status": "RESOLVED"},
        headers=headers,
    ).status_code == 404
