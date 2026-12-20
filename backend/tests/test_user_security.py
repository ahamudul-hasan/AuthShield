from datetime import datetime, timedelta, timezone
import pytest
from app import create_app
from app.auth.password import hash_password
from app.auth.session_manager import create_session
from app.detection.event_types import EVENT_ADMIN_ACTION
from app.extensions import db
from app.models.defense_action import (
    ACTION_FLAG_ACCOUNT_REVIEW,
    DEFENSE_STATUS_ACTIVE,
    DefenseAction,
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


def test_normal_user_cannot_access_user_management_apis(app, client):
    """Unauthenticated gets 401 and regular user gets 403 across all user-management endpoints."""
    with app.app_context():
        normal = User(
            username="regular_u",
            email="regular_u@example.com",
            password_hash=hash_password("copper-harbor-velvet-lantern"),
            password_algorithm="argon2id",
            role="user",
            is_active=True,
        )
        db.session.add(normal)
        db.session.commit()
        uid = normal.id
        _, tok = create_session(normal.id, ip_address="127.0.0.1", user_agent="pytest")

    headers = {"Authorization": f"Bearer {tok}"}

    endpoints = [
        ("GET", "/api/users", None),
        ("PATCH", f"/api/users/{uid}/role", {"role": "admin"}),
        ("PATCH", f"/api/users/{uid}/status", {"is_active": False}),
        ("POST", f"/api/users/{uid}/unlock", None),
        ("POST", f"/api/users/{uid}/revoke-sessions", None),
    ]

    for method, path, payload in endpoints:
        unauth_res = client.open(path, method=method, json=payload)
        assert unauth_res.status_code == 401, f"Expected 401 for unauth {method} {path}"

        user_res = client.open(path, method=method, json=payload, headers=headers)
        assert user_res.status_code == 403, f"Expected 403 for user {method} {path}"


def test_admin_user_security_list_unlock_and_revoke_sessions_logged(app, client):
    """Admin can view session/review posture, unlock accounts, revoke sessions, and emit audit events."""
    now = datetime.now(timezone.utc)
    with app.app_context():
        admin = User(
            username="sec_mgr",
            email="sec_mgr@example.com",
            password_hash=hash_password("copper-harbor-velvet-lantern"),
            password_algorithm="argon2id",
            role="admin",
            is_active=True,
        )
        locked_user = User(
            username="locked_target",
            email="locked_target@example.com",
            password_hash=hash_password("copper-harbor-velvet-lantern"),
            password_algorithm="argon2id",
            role="user",
            is_active=True,
            mfa_enabled=True,
            failed_attempts=5,
            lockout_until=now + timedelta(minutes=15),
        )
        db.session.add_all([admin, locked_user])
        db.session.commit()

        _, admin_token = create_session(admin.id, ip_address="127.0.0.1", user_agent="pytest")
        create_session(locked_user.id, ip_address="203.0.113.10", user_agent="chrome")
        create_session(locked_user.id, ip_address="203.0.113.11", user_agent="firefox")

        db.session.add(
            DefenseAction(
                action_type=ACTION_FLAG_ACCOUNT_REVIEW,
                status=DEFENSE_STATUS_ACTIVE,
                target_user_id=locked_user.id,
                risk_score=70,
                reason="Suspicious login attempts",
            )
        )
        db.session.commit()
        target_id = locked_user.id

    headers = {"Authorization": f"Bearer {admin_token}"}

    list_res = client.get("/api/users", headers=headers)
    assert list_res.status_code == 200
    users = list_res.get_json()["users"]
    target_row = next(u for u in users if u["id"] == target_id)
    assert target_row["mfa_enabled"] is True
    assert target_row["is_locked"] is True
    assert target_row["active_sessions_count"] == 2
    assert target_row["flagged_for_review"] is True

    unlock_res = client.post(f"/api/users/{target_id}/unlock", headers=headers)
    assert unlock_res.status_code == 200
    assert unlock_res.get_json()["user"]["is_locked"] is False
    assert unlock_res.get_json()["user"]["failed_attempts"] == 0

    revoke_res = client.post(f"/api/users/{target_id}/revoke-sessions", headers=headers)
    assert revoke_res.status_code == 200
    assert revoke_res.get_json()["revoked_count"] == 2

    with app.app_context():
        admin_events = (
            SecurityEvent.query.filter_by(event_type=EVENT_ADMIN_ACTION)
            .order_by(SecurityEvent.id.desc())
            .all()
        )
        actions = [e.details.get("action") for e in admin_events if e.details]
        assert "account_unlocked" in actions
        assert "admin_sessions_revoked" in actions
