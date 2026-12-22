import os
from flask import Flask, jsonify, request
from app.config import config_by_name
from app.extensions import db, migrate, cors, limiter, socketio
from app.errors import register_error_handlers
from app.auth.routes import auth_bp
from app.alerts.routes import alerts_bp
from app.dashboard.routes import dashboard_bp
from app.admin.routes import admin_bp
from app.defense.routes import defense_bp
from app.cli import register_cli_commands


_WEAK_SECRET_KEYS = frozenset({
    "",
    "dev-secret-key-change-in-production",
    "change-me",
    "secret",
})


def create_app(config_name=None):
    """Application factory for AuthShield 2.0 backend."""
    if config_name is None:
        config_name = os.environ.get("FLASK_ENV", "development")

    app = Flask(__name__)
    config_obj = config_by_name.get(config_name, config_by_name["default"])
    app.config.from_object(config_obj)

    if config_name == "production":
        secret_key = str(app.config.get("SECRET_KEY") or "")
        if secret_key in _WEAK_SECRET_KEYS or len(secret_key) < 32:
            raise RuntimeError(
                "Production requires a strong random SECRET_KEY (>= 32 characters)."
            )

    cors_origins = app.config.get(
        "CORS_ORIGINS",
        ["http://localhost:5173", "http://127.0.0.1:5173"],
    )

    # Initialize extensions
    db.init_app(app)
    migrate.init_app(app, db)
    cors.init_app(app, origins=cors_origins, supports_credentials=True)
    limiter.init_app(app)
    socketio.init_app(app, async_mode="threading", cors_allowed_origins=cors_origins)

    # Register Socket.IO event handlers
    from app.realtime import register_socket_handlers
    register_socket_handlers(socketio)

    # Import models for SQLAlchemy and Alembic migrations
    from app import models  # noqa: F401

    # Register blueprints
    app.register_blueprint(auth_bp)
    app.register_blueprint(alerts_bp)
    app.register_blueprint(dashboard_bp)
    app.register_blueprint(admin_bp)
    app.register_blueprint(defense_bp)

    # Register Flask CLI commands
    register_cli_commands(app)

    # Optionally start background detection sweep scheduler (disabled in CLI/tests by default)
    if app.config.get("DETECTOR_SCHEDULER_ENABLED") and not app.config.get("TESTING"):
        from app.detection.detector import init_detection_scheduler
        init_detection_scheduler(app)

    # Register JSON error handlers
    register_error_handlers(app)

    _RESTRICTED_AUTH_PATHS = frozenset({
        "/api/auth/login",
        "/api/auth/register",
        "/api/auth/verify-mfa",
        "/api/auth/recovery",
        "/api/auth/forgot-password",
        "/api/auth/reset-password",
    })

    _STATE_CHANGING_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})
    _CSRF_EXEMPT_PATHS = frozenset({"/api/defense/fail2ban/webhook"})

    def _is_https_request() -> bool:
        if request.is_secure:
            return True
        trusted = set(app.config.get("TRUSTED_PROXIES", []))
        if request.remote_addr in trusted:
            proto = (request.headers.get("X-Forwarded-Proto") or "").split(",")[0].strip().lower()
            return proto == "https"
        return False

    @app.before_request
    def enforce_https_in_production():
        """Require HTTPS transport when ENFORCE_HTTPS is enabled."""
        if app.config.get("ENFORCE_HTTPS", False) and not _is_https_request():
            return jsonify({
                "error": "Forbidden",
                "message": "HTTPS is required for this endpoint.",
            }), 403

    @app.before_request
    def enforce_csrf_for_cookie_sessions():
        """
        Enforce signed X-CSRF-Token on state-changing requests authenticated via session cookie
        when WTF_CSRF_ENABLED is True (Step 7.3).
        """
        if not app.config.get("WTF_CSRF_ENABLED", False):
            return None
        if request.method not in _STATE_CHANGING_METHODS:
            return None
        if request.path in _CSRF_EXEMPT_PATHS:
            return None

        cookie_name = app.config.get("SESSION_COOKIE_NAME", "authshield_session")
        cookie_token = request.cookies.get(cookie_name)
        if not cookie_token:
            return None

        # Explicit Bearer/X-Session-Token header clients are not vulnerable to ambient cookie CSRF
        auth_header = request.headers.get("Authorization", "")
        if auth_header.startswith("Bearer ") or request.headers.get("X-Session-Token"):
            return None

        from app.auth.session_manager import get_session_by_token, verify_csrf_token

        sess = get_session_by_token(cookie_token.strip())
        if not sess:
            return None

        csrf_token = request.headers.get("X-CSRF-Token", "").strip()
        if not verify_csrf_token(csrf_token, sess.id):
            return jsonify({
                "error": "Forbidden",
                "message": "Missing or invalid CSRF token.",
            }), 403
        return None

    @app.after_request
    def apply_security_headers(response):
        """Attach baseline security headers and CSP to all HTTP responses (Step 7.3)."""
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
        response.headers.setdefault(
            "Permissions-Policy",
            "geolocation=(), microphone=(), camera=()",
        )
        response.headers.setdefault(
            "Content-Security-Policy",
            (
                "default-src 'self'; "
                "img-src 'self' data:; "
                "style-src 'self' 'unsafe-inline'; "
                "script-src 'self'; "
                "connect-src 'self' ws: wss:; "
                "frame-ancestors 'none'; "
                "base-uri 'self'; "
                "form-action 'self'"
            ),
        )
        if app.config.get("SESSION_COOKIE_SECURE", False) or _is_https_request():
            response.headers.setdefault(
                "Strict-Transport-Security",
                "max-age=31536000; includeSubDomains",
            )
        if request.path.startswith("/api/auth/"):
            response.headers["Cache-Control"] = "no-store"
        return response

    @app.before_request
    def enforce_temporary_ip_restriction():
        """Enforce active Step 5.4 temporary IP blocks on sensitive auth routes."""
        if request.path in _RESTRICTED_AUTH_PATHS:
            from app.detection.event_collector import resolve_client_ip
            from app.detection.responder import is_ip_restricted
            client_ip = resolve_client_ip()
            if client_ip and is_ip_restricted(client_ip):
                return jsonify({
                    "error": "Forbidden",
                    "message": "Source IP is temporarily restricted due to suspicious activity.",
                }), 403

    # Health check & database readiness endpoint (Step 1.6)
    @app.route("/api/health", methods=["GET"])
    def health_check():
        db_status = "connected"
        http_status = 200
        overall_status = "ok"

        try:
            from sqlalchemy import text
            db.session.execute(text("SELECT 1"))
        except Exception:
            db_status = "unreachable"
            overall_status = "degraded"
            http_status = 503

        return jsonify({
            "status": overall_status,
            "service": "authshield-backend",
            "version": "2.0.0",
            "database": db_status
        }), http_status

    return app
