import os
import pytest
from app import create_app
from app.auth.password import hash_password
from app.auth.session_manager import create_session
from app.config import ProductionConfig
from app.extensions import db
from app.models.user import User


def test_production_rejects_weak_secret_key(monkeypatch):
    """ProductionConfig must refuse to boot with default or short SECRET_KEY."""
    monkeypatch.setattr(ProductionConfig, "SECRET_KEY", "dev-secret-key-change-in-production")
    with pytest.raises(RuntimeError, match="SECRET_KEY"):
        create_app("production")

    monkeypatch.setattr(ProductionConfig, "SECRET_KEY", "short-key")
    with pytest.raises(RuntimeError, match="SECRET_KEY"):
        create_app("production")


def test_production_config_defaults_and_https_enforcement(monkeypatch):
    """Production enforces DEBUG=False, HTTPS, Secure cookies, CSRF, and HSTS."""
    monkeypatch.setattr(
        ProductionConfig,
        "SECRET_KEY",
        "super-strong-random-production-secret-key-value-2026",
    )
    monkeypatch.setattr(ProductionConfig, "SQLALCHEMY_DATABASE_URI", "sqlite:///:memory:")
    app = create_app("production")
    assert app.debug is False
    assert app.config["SESSION_COOKIE_SECURE"] is True
    assert app.config["SESSION_COOKIE_HTTPONLY"] is True
    assert app.config["WTF_CSRF_ENABLED"] is True
    assert app.config["ENFORCE_HTTPS"] is True
    assert "*" not in app.config["CORS_ORIGINS"]

    client = app.test_client()
    # Plain HTTP and untrusted X-Forwarded-Proto rejected
    http_res = client.get("/api/health", base_url="http://localhost")
    assert http_res.status_code == 403
    untrusted_res = client.get(
        "/api/health",
        base_url="http://localhost",
        environ_base={"REMOTE_ADDR": "127.0.0.1"},
        headers={"X-Forwarded-Proto": "https"},
    )
    assert untrusted_res.status_code == 403

    # Trusted proxy HTTPS allowed and HSTS attached
    app.config["TRUSTED_PROXIES"] = ["127.0.0.1"]
    https_res = client.get(
        "/api/health",
        base_url="http://localhost",
        environ_base={"REMOTE_ADDR": "127.0.0.1"},
        headers={"X-Forwarded-Proto": "https"},
    )
    assert https_res.status_code in (200, 503)
    assert "Strict-Transport-Security" in https_res.headers


def test_security_headers_csp_and_auth_cache_control():
    """All responses carry baseline security headers and CSP; /api/auth/* disables caching."""
    app = create_app("testing")
    client = app.test_client()

    res = client.get("/api/auth/status")
    assert res.status_code == 200
    assert res.headers.get("X-Content-Type-Options") == "nosniff"
    assert res.headers.get("X-Frame-Options") == "DENY"
    assert res.headers.get("Referrer-Policy") == "strict-origin-when-cross-origin"
    assert "geolocation=()" in (res.headers.get("Permissions-Policy") or "")
    csp = res.headers.get("Content-Security-Policy") or ""
    assert "default-src 'self'" in csp
    assert "frame-ancestors 'none'" in csp
    assert res.headers.get("Cache-Control") == "no-store"


def test_cookie_authenticated_csrf_enforcement():
    """Cookie-authenticated state-changing requests require a valid X-CSRF-Token when enabled."""
    app = create_app("testing")
    app.config["WTF_CSRF_ENABLED"] = True

    with app.app_context():
        db.create_all()
        admin = User(
            username="csrf_admin",
            email="csrf_admin@example.com",
            password_hash=hash_password("PurpleTiger!Dances2026"),
            password_algorithm="argon2id",
            role="admin",
            is_active=True,
        )
        target = User(
            username="csrf_target",
            email="csrf_target@example.com",
            password_hash=hash_password("PurpleTiger!Dances2026"),
            password_algorithm="argon2id",
            role="user",
            is_active=True,
        )
        db.session.add_all([admin, target])
        db.session.commit()
        target_id = target.id
        _, raw_token = create_session(admin.id, ip_address="127.0.0.1", user_agent="pytest")

        client = app.test_client()
        cookie_name = app.config["SESSION_COOKIE_NAME"]
        client.set_cookie(cookie_name, raw_token)

        # Missing CSRF token -> 403
        no_csrf = client.patch(
            f"/api/users/{target_id}/status",
            json={"is_active": False},
        )
        assert no_csrf.status_code == 403
        assert "CSRF" in no_csrf.get_json()["message"]

        # Fetch valid CSRF token bound to cookie session -> succeeds
        csrf_res = client.get("/api/auth/csrf")
        assert csrf_res.status_code == 200
        csrf_token = csrf_res.get_json()["csrf_token"]

        with_csrf = client.patch(
            f"/api/users/{target_id}/status",
            json={"is_active": False},
            headers={"X-CSRF-Token": csrf_token},
        )
        assert with_csrf.status_code == 200

        db.session.remove()
        db.drop_all()


def test_generic_login_errors_and_safe_500_handler():
    """Login errors do not enumerate accounts, and unhandled exceptions do not leak tracebacks."""
    app = create_app("testing")
    app.config["PROPAGATE_EXCEPTIONS"] = False

    @app.route("/api/test-boom")
    def test_boom():
        raise RuntimeError("sensitive internal connection string leak")

    with app.app_context():
        db.create_all()
        user = User(
            username="hardening_user",
            email="hardening_user@example.com",
            password_hash=hash_password("PurpleTiger!Dances2026"),
            password_algorithm="argon2id",
            role="user",
            is_active=True,
        )
        db.session.add(user)
        db.session.commit()

        client = app.test_client()
        unknown_res = client.post(
            "/api/auth/login",
            json={"username": "no_such_user", "password": "WrongPassword!123"},
        )
        wrong_pw_res = client.post(
            "/api/auth/login",
            json={"username": "hardening_user", "password": "WrongPassword!123"},
        )
        assert unknown_res.status_code == 401
        assert wrong_pw_res.status_code == 401
        assert unknown_res.get_json()["message"] == wrong_pw_res.get_json()["message"]

        boom_res = client.get("/api/test-boom")
        assert boom_res.status_code == 500
        body = boom_res.get_json()
        assert body["error"] == "Internal Server Error"
        assert "sensitive internal connection string" not in str(body)
        assert "Traceback" not in str(body)

        db.session.remove()
        db.drop_all()
