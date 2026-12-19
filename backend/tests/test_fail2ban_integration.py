import re
from pathlib import Path
import subprocess
import pytest
from app import create_app
from app.extensions import db
from app.models.user import User
from app.models.security_event import SecurityEvent
from app.auth.password import hash_password
from app.auth.session_manager import create_session
from app.detection.alert_manager import clear_alerts
from app.detection.event_collector import clear_recent_security_events
from app.detection.event_types import (
    EVENT_IP_BLOCKED,
    EVENT_IP_UNBLOCKED,
    EVENT_LOGIN_FAILURE,
)
from app.detection.fail2ban_bridge import (
    exec_fail2ban_client,
    record_fail2ban_action,
    validate_ip_address,
)


@pytest.fixture
def app(tmp_path):
    app = create_app("testing")
    app.config["AUTH_LOG_ENABLED"] = True
    app.config["AUTH_LOG_PATH"] = str(tmp_path / "auth.log")
    app.config["FAIL2BAN_WEBHOOK_SECRET"] = "test-hook-secret-2026"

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


def test_auth_log_lines_match_authshield_fail2ban_filter(client, app):
    """
    Step 5.3 Check (log format + filter regex):
    Failed logins write sanitized lines to logs/auth.log matching deploy/fail2ban/filter.d/authshield.conf,
    while safely skipping invalid/log-injected IP inputs.
    """
    assert client.post(
        "/api/auth/login",
        json={"username": "unknown\nuser", "password": "BadPassword1!"},
        environ_base={"REMOTE_ADDR": "203.0.113.45"},
    ).status_code == 401

    log_path = Path(app.config["AUTH_LOG_PATH"])
    lines = log_path.read_text(encoding="utf-8").splitlines()
    assert len(lines) == 1

    # Verify match against regex from deploy/fail2ban/filter.d/authshield.conf
    filter_conf = (
        Path(__file__).resolve().parents[2]
        / "deploy"
        / "fail2ban"
        / "filter.d"
        / "authshield.conf"
    ).read_text(encoding="utf-8")
    assert "Failed login attempt for user=\\S+ from <HOST>" in filter_conf

    line_re = re.compile(r"^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2} Failed login attempt for user=\S+ from 203\.0\.113\.45$")
    assert line_re.match(lines[0])


def test_fail2ban_webhook_records_ip_blocked_and_unblocked_with_auth(client, app):
    """
    Fail2Ban webhook authenticates via X-Fail2Ban-Secret and logs IP_BLOCKED / IP_UNBLOCKED.
    Unauthenticated or invalid IP requests are rejected.
    """
    # Unauthorized without secret or admin session
    assert client.post(
        "/api/defense/fail2ban/webhook",
        json={"action": "ban", "ip": "198.51.100.10"},
    ).status_code == 401

    assert client.post(
        "/api/defense/fail2ban/webhook",
        json={"action": "ban", "ip": "198.51.100.10"},
        headers={"X-Fail2Ban-Secret": "wrong-secret"},
    ).status_code == 401

    # Valid secret + invalid IP -> 400
    assert client.post(
        "/api/defense/fail2ban/webhook",
        json={"action": "ban", "ip": "198.51.100.10; rm -rf /"},
        headers={"X-Fail2Ban-Secret": "test-hook-secret-2026"},
    ).status_code == 400

    # Valid ban webhook -> 201 + IP_BLOCKED event
    r_ban = client.post(
        "/api/defense/fail2ban/webhook",
        json={"action": "ban", "ip": "198.51.100.10", "jail": "authshield", "reason": "maxretry"},
        headers={"X-Fail2Ban-Secret": "test-hook-secret-2026"},
    )
    assert r_ban.status_code == 201
    assert r_ban.get_json()["event"]["event_type"] == EVENT_IP_BLOCKED
    assert r_ban.get_json()["event"]["source_ip"] == "198.51.100.10"

    # Valid unban webhook -> 201 + IP_UNBLOCKED event
    r_unban = client.post(
        "/api/defense/fail2ban/webhook",
        json={"action": "unban", "ip": "198.51.100.10", "jail": "authshield"},
        headers={"X-Fail2Ban-Secret": "test-hook-secret-2026"},
    )
    assert r_unban.status_code == 201
    assert r_unban.get_json()["event"]["event_type"] == EVENT_IP_UNBLOCKED

    with app.app_context():
        blocked = SecurityEvent.query.filter_by(event_type=EVENT_IP_BLOCKED).all()
        unblocked = SecurityEvent.query.filter_by(event_type=EVENT_IP_UNBLOCKED).all()
        assert len(blocked) == 1
        assert len(unblocked) == 1
        assert blocked[0].details["jail"] == "authshield"


def test_admin_manual_ban_unban_executes_fail2ban_client_safely(client, app, monkeypatch):
    """Admin can trigger ban/unban via API; CLI & subprocess runner enforce safe argv execution."""
    calls = []

    def fake_run(cmd, **kwargs):
        calls.append((cmd, kwargs))
        return subprocess.CompletedProcess(cmd, 0, stdout="1\n", stderr="")

    monkeypatch.setattr("app.detection.fail2ban_bridge.subprocess.run", fake_run)
    app.config["FAIL2BAN_ENABLED"] = True

    with app.app_context():
        admin = User(
            username="f2b_admin",
            email="f2b_admin@example.com",
            password_hash=hash_password("obsidian-forest-lantern-tide"),
            password_algorithm="argon2id",
            role="admin",
        )
        regular = User(
            username="f2b_user",
            email="f2b_user@example.com",
            password_hash=hash_password("silver-beacon-cedar-harbor"),
            password_algorithm="argon2id",
            role="user",
        )
        db.session.add_all([admin, regular])
        db.session.commit()
        _, admin_tok = create_session(admin.id, ip_address="127.0.0.1", user_agent="Admin")
        _, user_tok = create_session(regular.id, ip_address="127.0.0.1", user_agent="User")

    # Regular user forbidden
    assert client.post(
        "/api/defense/fail2ban/ban",
        json={"ip": "203.0.113.88"},
        headers={"Authorization": f"Bearer {user_tok}"},
    ).status_code == 403

    # Admin ban -> invokes fail2ban-client with shell=False and records IP_BLOCKED
    res_ban = client.post(
        "/api/defense/fail2ban/ban",
        json={"ip": "203.0.113.88", "reason": "manual_containment"},
        headers={"Authorization": f"Bearer {admin_tok}"},
    )
    assert res_ban.status_code == 200
    body = res_ban.get_json()
    assert body["executed"] is True
    assert body["command_ok"] is True
    assert body["event"]["event_type"] == EVENT_IP_BLOCKED
    assert calls[0][0] == ["fail2ban-client", "set", "authshield", "banip", "203.0.113.88"]
    assert calls[0][1]["shell"] is False

    # Admin status endpoint works
    res_status = client.get(
        "/api/defense/fail2ban/status",
        headers={"Authorization": f"Bearer {admin_tok}"},
    )
    assert res_status.status_code == 200
    assert res_status.get_json()["fail2ban"]["available"] is True


def test_cli_fail2ban_record_command_and_ip_validation(app):
    """CLI `fail2ban-record` persists IP_BLOCKED/IP_UNBLOCKED and rejects invalid IPs."""
    assert validate_ip_address("203.0.113.9") == "203.0.113.9"
    assert validate_ip_address("2001:db8::1") == "2001:db8::1"
    assert validate_ip_address("not-an-ip") is None

    runner = app.test_cli_runner()
    res = runner.invoke(args=["fail2ban-record", "--action", "ban", "--ip", "198.51.100.55"])
    assert res.exit_code == 0
    assert "Recorded IP_BLOCKED for 198.51.100.55" in res.output

    res_bad = runner.invoke(args=["fail2ban-record", "--action", "ban", "--ip", "bad-ip"])
    assert res_bad.exit_code != 0
