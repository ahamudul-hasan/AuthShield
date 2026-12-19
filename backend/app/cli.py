import click
from flask import Flask
from app.extensions import db
from app.models.user import User
from app.auth.password import hash_password
from app.auth.validator import validate_password
from app.detection.events import record_security_event, EVENT_ADMIN_ACTION
from app.detection.event_repository import purge_expired_events
from app.detection.detector import run_periodic_sweep
from app.detection.fail2ban_bridge import record_fail2ban_action


def register_cli_commands(app: Flask) -> None:
    """Register administrative Flask CLI commands."""

    @app.cli.command("create-admin")
    @click.option("--username", prompt=True, help="Administrator username")
    @click.option("--email", prompt=True, help="Administrator email address")
    @click.option(
        "--password",
        prompt=True,
        hide_input=True,
        confirmation_prompt=True,
        help="Administrator password",
    )
    def create_admin_command(username: str, email: str, password: str):
        """Create an administrator account securely via the command line (Step 2.9)."""
        clean_username = username.strip()
        clean_email = email.strip().lower()

        if not clean_username:
            raise click.ClickException("Username cannot be empty.")
        if not clean_email or "@" not in clean_email:
            raise click.ClickException("A valid email address is required.")

        if User.query.filter_by(username=clean_username).first():
            raise click.ClickException(f"Username '{clean_username}' is already registered.")
        if User.query.filter_by(email=clean_email).first():
            raise click.ClickException(f"Email '{clean_email}' is already registered.")

        validation = validate_password(password, username=clean_username, email=clean_email)
        if not validation["is_valid"]:
            reasons = "; ".join(validation["errors"])
            raise click.ClickException(f"Password rejected: {reasons}")

        admin_user = User(
            username=clean_username,
            email=clean_email,
            password_hash=hash_password(password),
            password_algorithm="argon2id",
            role="admin",
            is_active=True,
        )
        db.session.add(admin_user)
        db.session.commit()

        record_security_event(
            EVENT_ADMIN_ACTION,
            user_id=admin_user.id,
            username=admin_user.username,
            ip_address="127.0.0.1",
            details={"action": "cli_create_admin"},
        )

        click.echo(f"Administrator '{clean_username}' created successfully (ID: {admin_user.id}).")

    @app.cli.command("purge-events")
    @click.option("--days", default=None, type=int, help="Retention window in days (defaults to EVENT_RETENTION_DAYS)")
    def purge_events_command(days: int):
        """Purge security events older than the configured retention period (Step 3.3)."""
        deleted = purge_expired_events(retention_days=days)
        click.echo(f"Purged {deleted} expired security event(s).")

    @app.cli.command("run-detector-sweep")
    def run_detector_sweep_command():
        """Execute a periodic window-based threat detection sweep (Step 4.1)."""
        result = run_periodic_sweep()
        click.echo(
            f"Detector sweep complete: findings={result.get('findings_count', 0)}, "
            f"alerts={len(result.get('alerts', []))}"
        )

    @app.cli.command("fail2ban-record")
    @click.option("--action", required=True, type=click.Choice(["ban", "unban"], case_sensitive=False))
    @click.option("--ip", "ip_address", required=True, help="Source IP banned or unbanned by Fail2Ban")
    @click.option("--jail", default=None, help="Fail2Ban jail name (defaults to FAIL2BAN_JAIL)")
    @click.option("--reason", default=None, help="Optional ban/unban context")
    def fail2ban_record_command(action: str, ip_address: str, jail: str, reason: str):
        """Record a Fail2Ban ban/unban action as IP_BLOCKED or IP_UNBLOCKED (Step 5.3)."""
        try:
            ev = record_fail2ban_action(
                action=action,
                ip_address=ip_address,
                jail=jail,
                reason=reason,
                actor="fail2ban_cli",
            )
        except ValueError as exc:
            raise click.ClickException(str(exc))
        click.echo(f"Recorded {ev['event_type']} for {ev['source_ip']} (jail={ev['details']['jail']}).")
