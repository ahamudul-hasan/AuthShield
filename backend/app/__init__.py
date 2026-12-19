import os
from flask import Flask, jsonify
from app.config import config_by_name
from app.extensions import db, migrate, cors, limiter
from app.errors import register_error_handlers
from app.auth.routes import auth_bp
from app.alerts.routes import alerts_bp
from app.dashboard.routes import dashboard_bp
from app.admin.routes import admin_bp
from app.defense.routes import defense_bp
from app.cli import register_cli_commands


def create_app(config_name=None):
    """Application factory for AuthShield 2.0 backend."""
    if config_name is None:
        config_name = os.environ.get("FLASK_ENV", "development")

    app = Flask(__name__)
    config_obj = config_by_name.get(config_name, config_by_name["default"])
    app.config.from_object(config_obj)

    # Initialize extensions
    db.init_app(app)
    migrate.init_app(app, db)
    cors.init_app(app, supports_credentials=True)
    limiter.init_app(app)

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
