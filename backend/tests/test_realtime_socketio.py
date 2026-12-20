import pytest
from app import create_app
from app.auth.password import hash_password
from app.auth.session_manager import create_session
from app.detection.alert_manager import clear_alerts, process_findings
from app.detection.event_collector import clear_recent_security_events, record_security_event
from app.detection.event_types import EVENT_LOGIN_FAILURE
from app.detection.rules import DetectionFinding
from app.extensions import db, socketio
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


def test_unauthenticated_socket_connection_rejected(app):
    """Socket.IO rejects connections without a valid session cookie or token."""
    client = socketio.test_client(app)
    assert not client.is_connected()


def test_authorized_admin_receives_events_and_alerts_while_normal_user_isolated(app):
    """
    Admin clients receive live security_event and security_alert broadcasts;
    normal users are isolated in their own room and receive neither.
    """
    with app.app_context():
        admin = User(
            username="ws_admin",
            email="ws_admin@example.com",
            password_hash=hash_password("copper-harbor-velvet-lantern"),
            password_algorithm="argon2id",
            role="admin",
            is_active=True,
        )
        regular = User(
            username="ws_user",
            email="ws_user@example.com",
            password_hash=hash_password("copper-harbor-velvet-lantern"),
            password_algorithm="argon2id",
            role="user",
            is_active=True,
        )
        db.session.add_all([admin, regular])
        db.session.commit()

        _, admin_token = create_session(admin.id, ip_address="127.0.0.1", user_agent="pytest")
        _, user_token = create_session(regular.id, ip_address="127.0.0.1", user_agent="pytest")
        regular_id = regular.id

        admin_ws = socketio.test_client(app, auth={"token": admin_token})
        user_ws = socketio.test_client(app, auth={"token": user_token})

        assert admin_ws.is_connected()
        assert user_ws.is_connected()

        # Clear initial 'connected' handshakes
        admin_connect_msgs = admin_ws.get_received()
        user_connect_msgs = user_ws.get_received()
        assert any(
            m["name"] == "connected" and m["args"][0]["room"] == "admins"
            for m in admin_connect_msgs
        )
        assert any(
            m["name"] == "connected" and m["args"][0]["room"] == f"user:{regular_id}"
            for m in user_connect_msgs
        )

        # Trigger a live security event
        record_security_event(
            EVENT_LOGIN_FAILURE,
            user_id=regular_id,
            username="ws_user",
            source_ip="203.0.113.55",
            success=False,
        )

        admin_msgs = admin_ws.get_received()
        user_msgs = user_ws.get_received()

        event_pushes = [m["args"][0] for m in admin_msgs if m["name"] == "security_event"]
        assert len(event_pushes) >= 1
        assert event_pushes[0]["event_type"] == EVENT_LOGIN_FAILURE
        assert event_pushes[0]["source_ip"] == "203.0.113.55"
        assert user_msgs == []

        # Trigger a live security alert
        finding = DetectionFinding(
            rule_name="brute_force_ip",
            alert_type="BRUTE_FORCE",
            base_points=65,
            source_ip="203.0.113.55",
            target_user_id=regular_id,
            description="Live brute force test alert",
            evidence={"failed_attempts": 5},
        )
        process_findings([finding], {"risk_score": 75, "severity": "HIGH"})

        admin_alert_msgs = admin_ws.get_received()
        user_alert_msgs = user_ws.get_received()

        alert_pushes = [m["args"][0] for m in admin_alert_msgs if m["name"] == "security_alert"]
        assert len(alert_pushes) == 1
        assert alert_pushes[0]["alert_type"] == "BRUTE_FORCE"
        assert alert_pushes[0]["severity"] == "HIGH"
        assert user_alert_msgs == []

        admin_ws.disconnect()
        user_ws.disconnect()
