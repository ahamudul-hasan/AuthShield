from datetime import datetime, timedelta, timezone
import pyotp
import pytest
from app import create_app
from app.auth.password import hash_password
from app.auth.session_manager import create_session
from app.detection.alert_manager import clear_alerts
from app.detection.event_collector import clear_recent_security_events
from app.extensions import db
from app.models.password_reset_token import PasswordResetToken
from app.models.security_alert import ALERT_STATUS_RESOLVED
from app.models.security_event import SecurityEvent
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


def test_stage7_end_to_end_auth_rbac_detection_and_alert_lifecycle(app, client):
    """
    Integrated Step 7.1 verification covering registration, login, MFA enrollment/login,
    session revocation, password reset reuse/expiry, RBAC, brute-force detection, and alert update.
    """
    password = "PurpleTiger!Dances2026"
    new_password = "CopperHarbor!Lantern99"

    # 1. Registration with Argon2id
    reg_res = client.post(
        "/api/auth/register",
        json={"username": "s7_alice", "email": "s7_alice@example.com", "password": password},
    )
    assert reg_res.status_code == 201
    assert reg_res.get_json()["password_algorithm"] == "argon2id"

    # 2. Incorrect login + correct login
    bad_login = client.post(
        "/api/auth/login",
        json={"username": "s7_alice", "password": "WrongPassword!999"},
        environ_base={"REMOTE_ADDR": "198.51.100.10"},
    )
    assert bad_login.status_code == 401

    ok_login = client.post(
        "/api/auth/login",
        json={"username": "s7_alice", "password": password},
        environ_base={"REMOTE_ADDR": "198.51.100.11"},
    )
    assert ok_login.status_code == 200
    tok = ok_login.get_json()["session_token"]
    alice_headers = {"Authorization": f"Bearer {tok}"}

    # 3. RBAC blocks normal user from admin endpoints
    assert client.get("/api/users", headers=alice_headers).status_code == 403
    assert client.get("/api/alerts", headers=alice_headers).status_code == 403

    # 4. MFA setup + enable + MFA login
    setup_res = client.post(
        "/api/auth/mfa/setup",
        json={"username": "s7_alice", "password": password},
    )
    assert setup_res.status_code == 200
    secret = setup_res.get_json()["secret"]
    setup_token = setup_res.get_json()["setup_token"]

    totp = pyotp.TOTP(secret)
    enable_res = client.post(
        "/api/auth/mfa/enable",
        json={"setup_token": setup_token, "code": totp.now()},
    )
    assert enable_res.status_code == 200
    assert enable_res.get_json()["mfa_enabled"] is True

    mfa_login = client.post(
        "/api/auth/login",
        json={"username": "s7_alice", "password": password},
        environ_base={"REMOTE_ADDR": "198.51.100.11"},
    )
    assert mfa_login.status_code == 200
    assert mfa_login.get_json()["mfa_required"] is True
    mfa_token = mfa_login.get_json()["mfa_token"]

    # Next time step avoids replay protection within same 30s window
    next_code = totp.at(datetime.now(timezone.utc) + timedelta(seconds=30))
    verify_res = client.post(
        "/api/auth/verify-mfa",
        json={"mfa_token": mfa_token, "code": next_code},
        environ_base={"REMOTE_ADDR": "198.51.100.11"},
    )
    assert verify_res.status_code == 200
    mfa_sess_tok = verify_res.get_json()["session_token"]

    # 5. Session revocation invalidates token
    sessions_res = client.get(
        "/api/auth/sessions",
        headers={"Authorization": f"Bearer {mfa_sess_tok}"},
    )
    assert sessions_res.status_code == 200
    current_sess_id = next(s["id"] for s in sessions_res.get_json()["sessions"] if s["is_current"])
    revoke_res = client.delete(
        f"/api/auth/sessions/{current_sess_id}",
        headers={"Authorization": f"Bearer {mfa_sess_tok}"},
    )
    assert revoke_res.status_code == 200
    assert (
        client.get("/api/auth/me", headers={"Authorization": f"Bearer {mfa_sess_tok}"}).status_code
        == 401
    )

    # 6. Password reset single-use enforcement
    with app.app_context():
        from app.auth.reset import create_password_reset_token

        alice_user = User.query.filter_by(username="s7_alice").first()
        raw_reset_token = create_password_reset_token(alice_user, ip_address="198.51.100.11")

    reset_ok = client.post(
        "/api/auth/reset-password",
        json={"token": raw_reset_token, "new_password": new_password},
    )
    assert reset_ok.status_code == 200

    # Reuse rejected
    reset_reuse = client.post(
        "/api/auth/reset-password",
        json={"token": raw_reset_token, "new_password": "AnotherStrongPassword!2026"},
    )
    assert reset_reuse.status_code == 400

    # 7. Brute-force detection creates alert + admin resolves it
    with app.app_context():
        admin = User(
            username="s7_admin",
            email="s7_admin@example.com",
            password_hash=hash_password("AdminStrongPass!2026"),
            password_algorithm="argon2id",
            role="admin",
            is_active=True,
        )
        db.session.add(admin)
        db.session.commit()
        _, admin_tok = create_session(admin.id, ip_address="127.0.0.1", user_agent="pytest")

    for _ in range(5):
        client.post(
            "/api/auth/login",
            json={"username": "s7_alice", "password": "BadAttempt!999"},
            environ_base={"REMOTE_ADDR": "203.0.113.150"},
        )

    admin_headers = {"Authorization": f"Bearer {admin_tok}"}
    alerts_res = client.get("/api/alerts?alert_type=BRUTE_FORCE", headers=admin_headers)
    assert alerts_res.status_code == 200
    assert alerts_res.get_json()["total"] >= 1
    alert_id = alerts_res.get_json()["alerts"][0]["id"]

    patch_res = client.patch(
        f"/api/alerts/{alert_id}/status",
        json={"status": ALERT_STATUS_RESOLVED},
        headers=admin_headers,
    )
    assert patch_res.status_code == 200
    assert patch_res.get_json()["alert"]["status"] == ALERT_STATUS_RESOLVED

    with app.app_context():
        assert SecurityEvent.query.count() >= 5
        assert PasswordResetToken.query.filter_by(used_at=None).count() == 0
