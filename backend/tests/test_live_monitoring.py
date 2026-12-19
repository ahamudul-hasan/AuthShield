import pytest
from app import create_app
from app.auth.password import hash_password
from app.auth.session_manager import create_session
from app.detection.alert_manager import clear_alerts
from app.detection.event_collector import clear_recent_security_events
from app.extensions import db
from app.models.security_alert import SecurityAlert
from app.models.user import User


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


def test_events_endpoint_returns_username_related_alert_and_success_filter(app, client):
    """Triggering a login failure records an enriched event with username and related_alert."""
    with app.app_context():
        admin = User(
            username="live_admin",
            email="live_admin@example.com",
            password_hash=hash_password("copper-harbor-velvet-lantern"),
            password_algorithm="argon2id",
            role="admin",
            is_active=True,
        )
        target = User(
            username="target_user",
            email="target_user@example.com",
            password_hash=hash_password("copper-harbor-velvet-lantern"),
            password_algorithm="argon2id",
            role="user",
            is_active=True,
        )
        db.session.add_all([admin, target])
        db.session.commit()

        _, raw_token = create_session(admin.id, ip_address="127.0.0.1", user_agent="pytest")
        admin_headers = {"Authorization": f"Bearer {raw_token}"}
        target_id = target.id

    # Trigger a real login failure through /api/auth/login
    login_res = client.post(
        "/api/auth/login",
        json={"username": "target_user", "password": "WrongPassword!123"},
        environ_base={"REMOTE_ADDR": "198.51.100.44"},
    )
    assert login_res.status_code == 401

    # Seed a matching alert for the same IP/target
    with app.app_context():
        alert = SecurityAlert(
            alert_type="BRUTE_FORCE",
            severity="HIGH",
            risk_score=75,
            source_ip="198.51.100.44",
            target_user_id=target_id,
            description="Repeated failed logins",
            incident_key="BRUTE_FORCE:target:198.51.100.44",
        )
        db.session.add(alert)
        db.session.commit()
        alert_id = alert.id

    res = client.get("/api/events?event_type=LOGIN_FAILURE&success=false", headers=admin_headers)
    assert res.status_code == 200
    body = res.get_json()

    assert "server_time" in body
    assert body["total"] >= 1
    matching = [e for e in body["events"] if e["username"] == "target_user"]
    assert len(matching) >= 1
    ev = matching[0]
    assert ev["event_type"] == "LOGIN_FAILURE"
    assert ev["success"] is False
    assert ev["related_alert"] is not None
    assert ev["related_alert"]["id"] == alert_id
    assert ev["related_alert"]["alert_type"] == "BRUTE_FORCE"
