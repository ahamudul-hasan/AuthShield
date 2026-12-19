from datetime import datetime, timedelta, timezone
import pytest
from app import create_app
from app.auth.password import hash_password
from app.auth.session_manager import create_session
from app.detection.alert_manager import clear_alerts
from app.detection.event_collector import clear_recent_security_events
from app.extensions import db
from app.models.security_alert import ALERT_STATUS_OPEN, SecurityAlert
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


def test_brute_force_triggers_alert_with_explanation_and_date_filters(app, client):
    """Triggering brute force creates a BRUTE_FORCE alert inspectable with explanation and date filters."""
    with app.app_context():
        admin = User(
            username="alert_admin",
            email="alert_admin@example.com",
            password_hash=hash_password("copper-harbor-velvet-lantern"),
            password_algorithm="argon2id",
            role="admin",
            is_active=True,
        )
        victim = User(
            username="bf_victim",
            email="bf_victim@example.com",
            password_hash=hash_password("copper-harbor-velvet-lantern"),
            password_algorithm="argon2id",
            role="user",
            is_active=True,
        )
        db.session.add_all([admin, victim])
        db.session.commit()

        _, raw_token = create_session(admin.id, ip_address="127.0.0.1", user_agent="pytest")
        admin_headers = {"Authorization": f"Bearer {raw_token}"}

        # Also add an older alert outside today's date range to test date_from / date_to
        old_alert = SecurityAlert(
            alert_type="PASSWORD_SPRAY",
            severity="MEDIUM",
            risk_score=45,
            source_ip="192.0.2.111",
            description="Old alert outside today's window",
            incident_key="PASSWORD_SPRAY:old:192.0.2.111",
            status=ALERT_STATUS_OPEN,
            created_at=datetime.now(timezone.utc) - timedelta(days=5),
        )
        db.session.add(old_alert)
        db.session.commit()

    # Trigger 5 failed logins (brute-force threshold) from one IP
    for _ in range(5):
        res = client.post(
            "/api/auth/login",
            json={"username": "bf_victim", "password": "WrongPassword!123"},
            environ_base={"REMOTE_ADDR": "203.0.113.88"},
        )
        assert res.status_code in (401, 403)

    today_str = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    res_alerts = client.get(
        f"/api/alerts?alert_type=BRUTE_FORCE&date_from={today_str}&date_to={today_str}",
        headers=admin_headers,
    )
    assert res_alerts.status_code == 200
    body = res_alerts.get_json()
    assert body["total"] >= 1

    bf_alert = body["alerts"][0]
    assert bf_alert["alert_type"] == "BRUTE_FORCE"
    assert bf_alert["target_username"] == "bf_victim"
    assert bf_alert["source_ip"] == "203.0.113.88"
    assert isinstance(bf_alert["description"], str) and len(bf_alert["description"]) > 10
    assert isinstance(bf_alert["evidence"], dict) and len(bf_alert["evidence"]) > 0

    bad_date = client.get("/api/alerts?date_from=not-a-date", headers=admin_headers)
    assert bad_date.status_code == 400
