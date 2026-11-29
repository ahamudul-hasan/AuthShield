from datetime import datetime, timedelta, timezone
import pyotp
import pytest
from app import create_app
from app.extensions import db
from app.models.security_event import SecurityEvent
from app.detection.event_types import EVENT_LOGIN_FAILURE, EVENT_MFA_FAILURE
from app.detection.event_collector import record_security_event, clear_recent_security_events
from app.detection.alert_manager import get_alerts, clear_alerts
from app.detection.risk_engine import SEVERITY_CRITICAL, SEVERITY_MEDIUM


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


def test_below_ip_threshold_does_not_alert(app):
    """Fewer than 4 distinct IPs (even with multiple failures) must not trigger DISTRIBUTED_ATTACK."""
    with app.app_context():
        for ip in ("198.51.100.1", "198.51.100.2", "198.51.100.3", "198.51.100.1"):
            record_security_event(
                EVENT_LOGIN_FAILURE,
                user_id=12,
                raw_identifier="normal_multi_ip_user",
                source_ip=ip,
                success=False,
            )

        assert len(get_alerts(alert_type="DISTRIBUTED_ATTACK")) == 0


def test_four_distinct_ips_under_brute_force_threshold_trigger_medium_alert(client, app):
    """
    Step 4.7 Check:
    4 distinct IPs each making 1 failed login against the same account stay below
    BRUTE_FORCE (5), yet trigger DISTRIBUTED_ATTACK (MEDIUM, 30 points).
    """
    assert client.post(
        "/api/auth/register",
        json={
            "username": "dist_victim",
            "email": "dist_victim@example.com",
            "password": "silver-beacon-cedar-harbor",
        },
    ).status_code == 201

    ips = ["203.0.113.101", "203.0.113.102", "203.0.113.103", "203.0.113.104"]
    for ip in ips:
        res = client.post(
            "/api/auth/login",
            json={"username": "dist_victim", "password": "WrongPassword!99"},
            environ_base={"REMOTE_ADDR": ip},
        )
        assert res.status_code == 401

    assert len(get_alerts(alert_type="BRUTE_FORCE")) == 0
    alerts = get_alerts(alert_type="DISTRIBUTED_ATTACK")
    assert len(alerts) == 1
    alert = alerts[0]
    assert alert["severity"] == SEVERITY_MEDIUM
    assert alert["risk_score"] == 30
    assert alert["source_ip"] is None
    assert alert["incident_key"].startswith("DISTRIBUTED_ATTACK:")
    assert alert["evidence"]["distinct_source_ips"] == 4
    assert alert["evidence"]["source_ips"] == ips


def test_five_distinct_ips_combine_distributed_and_brute_force_to_critical(app):
    """
    5 distinct IPs hitting one account trigger both BRUTE_FORCE (+60) and
    DISTRIBUTED_ATTACK (+30) -> combined CRITICAL severity (90).
    """
    with app.app_context():
        for idx in range(5):
            record_security_event(
                EVENT_LOGIN_FAILURE,
                user_id=77,
                raw_identifier="botnet_target",
                source_ip=f"198.51.100.{50 + idx}",
                success=False,
            )

        dist_alerts = get_alerts(alert_type="DISTRIBUTED_ATTACK")
        bf_alerts = get_alerts(alert_type="BRUTE_FORCE")
        assert len(dist_alerts) >= 1
        assert len(bf_alerts) == 1
        # On attempt 5 both findings combine to 60 + 30 = 90 (CRITICAL)
        assert dist_alerts[0]["risk_score"] == 90
        assert dist_alerts[0]["severity"] == SEVERITY_CRITICAL
        assert bf_alerts[0]["risk_score"] == 90
        assert bf_alerts[0]["severity"] == SEVERITY_CRITICAL


def test_trusted_proxy_headers_preserve_distinct_client_ips_and_block_untrusted_spoofing(client, app):
    """
    Step 4.7 Proxy Check:
    Requests arriving through TRUSTED_PROXIES resolve distinct X-Forwarded-For client IPs
    across both /login and /verify-mfa (avoiding collapsing all traffic to the proxy IP),
    while untrusted proxies cannot spoof distinct IPs.
    """
    password = "cobalt-meadow-orchard-stone"
    assert client.post(
        "/api/auth/register",
        json={"username": "proxy_victim", "email": "proxy_victim@example.com", "password": password},
    ).status_code == 201

    setup_data = client.post(
        "/api/auth/mfa/setup",
        json={"username": "proxy_victim", "password": password},
    ).get_json()
    totp = pyotp.TOTP(setup_data["secret"])
    assert client.post(
        "/api/auth/mfa/enable",
        json={"setup_token": setup_data["setup_token"], "code": totp.now()},
    ).status_code == 200

    # 1. Untrusted proxy trying to spoof 4 distinct X-Forwarded-For IPs must collapse to peer IP
    assert client.post(
        "/api/auth/register",
        json={"username": "untrusted_victim", "email": "untrusted@example.com", "password": password},
    ).status_code == 201
    for fake_ip in ("203.0.113.201", "203.0.113.202", "203.0.113.203", "203.0.113.204"):
        assert client.post(
            "/api/auth/login",
            json={"username": "untrusted_victim", "password": "BadPassword!1"},
            environ_base={"REMOTE_ADDR": "10.0.0.99"},
            headers={"X-Forwarded-For": fake_ip},
        ).status_code == 401

    assert len(get_alerts(alert_type="DISTRIBUTED_ATTACK")) == 0

    # 2. Trusted proxy (10.0.0.1) forwards real distinct client IPs across /login and /verify-mfa
    app.config["TRUSTED_PROXIES"] = ["10.0.0.1"]
    assert client.post(
        "/api/auth/login",
        json={"username": "proxy_victim", "password": "WrongPassword!1"},
        environ_base={"REMOTE_ADDR": "10.0.0.1"},
        headers={"X-Forwarded-For": "198.51.100.11, 10.0.0.1"},
    ).status_code == 401

    mfa_token = client.post(
        "/api/auth/login",
        json={"username": "proxy_victim", "password": password},
        environ_base={"REMOTE_ADDR": "10.0.0.1"},
        headers={"X-Forwarded-For": "198.51.100.11"},
    ).get_json()["mfa_token"]

    bad_code = "000000" if totp.now() != "000000" else "111111"
    for client_ip in ("198.51.100.12", "198.51.100.13", "198.51.100.14"):
        assert client.post(
            "/api/auth/verify-mfa",
            json={"mfa_token": mfa_token, "code": bad_code},
            environ_base={"REMOTE_ADDR": "10.0.0.1"},
            headers={"X-Forwarded-For": f"{client_ip}, 10.0.0.1"},
        ).status_code == 401

    alerts = get_alerts(alert_type="DISTRIBUTED_ATTACK")
    assert len(alerts) == 1
    ev = alerts[0]["evidence"]
    assert ev["distinct_source_ips"] == 4
    assert ev["source_ips"] == [
        "198.51.100.11",
        "198.51.100.12",
        "198.51.100.13",
        "198.51.100.14",
    ]
    assert "10.0.0.1" not in ev["source_ips"]


def test_non_existent_account_and_window_expiry_and_configurable_threshold(app):
    """Non-existent usernames trigger via HMAC, expired events are ignored, and threshold works."""
    with app.app_context():
        old_ts = datetime.now(timezone.utc) - timedelta(minutes=20)
        for idx in range(4):
            db.session.add(
                SecurityEvent(
                    event_type=EVENT_LOGIN_FAILURE,
                    user_id=500,
                    source_ip=f"192.0.2.{idx + 1}",
                    timestamp=old_ts,
                    success=False,
                    details={},
                )
            )
        db.session.commit()

        # One recent failure makes only 1 recent IP within 10-minute window -> 0 alerts
        record_security_event(
            EVENT_MFA_FAILURE,
            user_id=500,
            source_ip="192.0.2.99",
            success=False,
        )
        assert len(get_alerts(alert_type="DISTRIBUTED_ATTACK")) == 0

        # Non-existent account with configurable threshold=3
        app.config["DISTRIBUTED_ATTACK_IP_THRESHOLD"] = 3
        for ip in ("203.0.113.10", "203.0.113.11", "203.0.113.12"):
            record_security_event(
                EVENT_LOGIN_FAILURE,
                raw_identifier="ghost_distributed_user",
                source_ip=ip,
                success=False,
            )

        alerts = get_alerts(alert_type="DISTRIBUTED_ATTACK")
        assert len(alerts) == 1
        assert alerts[0]["target_user_id"] is None
        assert alerts[0]["evidence"]["distinct_source_ips"] == 3
        assert alerts[0]["evidence"]["threshold"] == 3
