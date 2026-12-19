import pytest
from app import create_app
from app.config import TestingConfig
from app.extensions import db, limiter
from app.auth.rate_limit import rate_limit_account_key, rate_limit_ip_key
from app.detection.alert_manager import clear_alerts
from app.detection.event_collector import (
    clear_recent_security_events,
    get_recent_security_events,
)
from app.detection.event_types import EVENT_RATE_LIMITED


@pytest.fixture
def rl_app(monkeypatch):
    monkeypatch.setattr(TestingConfig, "RATELIMIT_ENABLED", True)
    app = create_app("testing")
    app.config["RATELIMIT_LOGIN_IP"] = "6 per minute"
    app.config["RATELIMIT_LOGIN_ACCOUNT"] = "3 per minute"
    app.config["RATELIMIT_REGISTER_IP"] = "2 per minute"
    app.config["RATELIMIT_MFA_VERIFY_IP"] = "3 per minute"
    app.config["RATELIMIT_MFA_VERIFY_ACCOUNT"] = "2 per minute"
    app.config["RATELIMIT_RECOVERY_IP"] = "3 per minute"
    app.config["RATELIMIT_RECOVERY_ACCOUNT"] = "2 per minute"
    app.config["RATELIMIT_PASSWORD_RESET_REQUEST_IP"] = "4 per minute"
    app.config["RATELIMIT_PASSWORD_RESET_REQUEST_ACCOUNT"] = "2 per minute"

    with app.app_context():
        db.create_all()
        clear_alerts()
        clear_recent_security_events()
        limiter.reset()
        yield app
        limiter.reset()
        limiter.enabled = False
        clear_alerts()
        clear_recent_security_events()
        db.session.remove()
        db.drop_all()


@pytest.fixture
def client(rl_app):
    return rl_app.test_client()


def test_login_account_limit_protects_shared_nat_and_throttles_rotating_ips(client):
    """
    Step 5.2 Check (shared network & account context):
    - Exhausting alice's account limit (3/min) blocks alice with HTTP 429 even from a new IP.
    - bob behind the same shared NAT IP can still attempt login until the IP cap (6/min).
    """
    shared_ip = "203.0.113.50"

    # Below account limit (3 allowed)
    for _ in range(3):
        res = client.post(
            "/api/auth/login",
            json={"username": "alice", "password": "WrongPassword!1"},
            environ_base={"REMOTE_ADDR": shared_ip},
        )
        assert res.status_code == 401

    # Above account limit (4th request for alice -> 429 even from a DIFFERENT IP)
    blocked = client.post(
        "/api/auth/login",
        json={"username": "alice", "password": "WrongPassword!2"},
        environ_base={"REMOTE_ADDR": "203.0.113.99"},
    )
    assert blocked.status_code == 429
    assert blocked.get_json()["error"] == "Too Many Requests"

    # Another user (bob) on the same shared IP is NOT blocked by alice's account bucket
    bob_res = client.post(
        "/api/auth/login",
        json={"username": "bob", "password": "WrongPassword!1"},
        environ_base={"REMOTE_ADDR": shared_ip},
    )
    assert bob_res.status_code == 401

    # Verify RATE_LIMITED event was emitted for the 429 response
    events = get_recent_security_events(EVENT_RATE_LIMITED)
    assert len(events) >= 1
    assert events[-1]["details"]["path"] == "/api/auth/login"


def test_registration_and_password_reset_and_mfa_and_recovery_limits(client):
    """Verify requests below configured limits succeed/pass through and above return 429."""
    ip = "198.51.100.70"

    # Registration: 2 allowed, 3rd -> 429
    for idx in range(2):
        res = client.post(
            "/api/auth/register",
            json={
                "username": f"rl_user_{idx}",
                "email": f"rl_user_{idx}@example.com",
                "password": "copper-harbor-velvet-lantern",
            },
            environ_base={"REMOTE_ADDR": ip},
        )
        assert res.status_code == 201
    assert client.post(
        "/api/auth/register",
        json={
            "username": "rl_user_2",
            "email": "rl_user_2@example.com",
            "password": "copper-harbor-velvet-lantern",
        },
        environ_base={"REMOTE_ADDR": ip},
    ).status_code == 429

    # Forgot password: 2 allowed per account, 3rd -> 429
    for _ in range(2):
        assert client.post(
            "/api/auth/forgot-password",
            json={"email": "rl_user_0@example.com"},
            environ_base={"REMOTE_ADDR": ip},
        ).status_code == 200
    assert client.post(
        "/api/auth/forgot-password",
        json={"email": "rl_user_0@example.com"},
        environ_base={"REMOTE_ADDR": ip},
    ).status_code == 429

    # MFA verification with invalid token falls back to account bucket (2 allowed, 3rd -> 429)
    for _ in range(2):
        res = client.post(
            "/api/auth/verify-mfa",
            json={"mfa_token": "invalid-token", "code": "123456"},
            environ_base={"REMOTE_ADDR": "198.51.100.71"},
        )
        assert res.status_code == 401
    assert client.post(
        "/api/auth/verify-mfa",
        json={"mfa_token": "invalid-token", "code": "123456"},
        environ_base={"REMOTE_ADDR": "198.51.100.71"},
    ).status_code == 429

    # Recovery verification: 2 allowed per account, 3rd -> 429
    for _ in range(2):
        res = client.post(
            "/api/auth/recovery",
            json={"username": "rl_user_0", "password": "wrong", "recovery_code": "XXXX-YYYY"},
            environ_base={"REMOTE_ADDR": "198.51.100.72"},
        )
        assert res.status_code == 401
    assert client.post(
        "/api/auth/recovery",
        json={"username": "rl_user_0", "password": "wrong", "recovery_code": "XXXX-YYYY"},
        environ_base={"REMOTE_ADDR": "198.51.100.72"},
    ).status_code == 429


def test_rate_limit_keys_hash_identifiers_and_respect_trusted_proxies(rl_app):
    """Account keys never expose plaintext usernames/emails and IP keys respect TRUSTED_PROXIES."""
    rl_app.config["TRUSTED_PROXIES"] = ["10.0.0.1"]

    with rl_app.test_request_context(
        "/api/auth/login",
        method="POST",
        json={"username": "SecretUser@Example.COM"},
        environ_base={"REMOTE_ADDR": "10.0.0.1"},
        headers={"X-Forwarded-For": "198.51.100.42, 10.0.0.1"},
    ):
        ip_key = rate_limit_ip_key()
        acct_key = rate_limit_account_key()
        assert ip_key == "ip:198.51.100.42"
        assert acct_key.startswith("acct:")
        assert "secretuser" not in acct_key.lower()
        assert "example.com" not in acct_key.lower()

    # Untrusted proxy cannot spoof X-Forwarded-For
    with rl_app.test_request_context(
        "/api/auth/login",
        method="POST",
        json={"username": "alice"},
        environ_base={"REMOTE_ADDR": "10.0.0.99"},
        headers={"X-Forwarded-For": "203.0.113.200"},
    ):
        assert rate_limit_ip_key() == "ip:10.0.0.99"
