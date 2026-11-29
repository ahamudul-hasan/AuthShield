from datetime import datetime, timedelta, timezone
import pyotp
import pytest
from app import create_app
from app.extensions import db
from app.models.security_event import SecurityEvent
from app.detection.event_types import (
    EVENT_LOGIN_FAILURE,
    EVENT_LOGIN_SUCCESS,
    EVENT_MFA_FAILURE,
)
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


def test_minor_typos_below_threshold_do_not_alert(client, app):
    """1 or 2 failed logins before a successful login must not alert."""
    password = "silver-canyon-maple-compass"
    assert client.post(
        "/api/auth/register",
        json={"username": "typo_ok_user", "email": "typo_ok@example.com", "password": password},
    ).status_code == 201

    for _ in range(2):
        assert client.post(
            "/api/auth/login",
            json={"username": "typo_ok_user", "password": "WrongPassword!99"},
            environ_base={"REMOTE_ADDR": "198.51.100.60"},
        ).status_code == 401

    res_ok = client.post(
        "/api/auth/login",
        json={"username": "typo_ok_user", "password": password},
        environ_base={"REMOTE_ADDR": "198.51.100.60"},
    )
    assert res_ok.status_code == 200
    assert len(get_alerts(alert_type="SUCCESS_AFTER_FAIL")) == 0


def test_failures_then_success_alerts_and_subsequent_clean_login_does_not_retrigger(client, app):
    """
    Step 4.6 Check:
    3 failed logins followed by a successful login create a MEDIUM incident (30 points),
    and a subsequent clean login does not double-count those earlier failures.
    """
    password = "velvet-meadow-harbor-quartz"
    assert client.post(
        "/api/auth/register",
        json={"username": "recover_user", "email": "recover@example.com", "password": password},
    ).status_code == 201

    for _ in range(3):
        assert client.post(
            "/api/auth/login",
            json={"username": "recover_user", "password": "WrongPassword!11"},
            environ_base={"REMOTE_ADDR": "203.0.113.61"},
        ).status_code == 401

    res_ok = client.post(
        "/api/auth/login",
        json={"username": "recover_user", "password": password},
        environ_base={"REMOTE_ADDR": "203.0.113.62"},
    )
    assert res_ok.status_code == 200

    alerts = get_alerts(alert_type="SUCCESS_AFTER_FAIL")
    assert len(alerts) == 1
    alert = alerts[0]
    assert alert["severity"] == SEVERITY_MEDIUM
    assert alert["risk_score"] == 30
    assert alert["event_count"] == 3
    assert alert["source_ip"] == "203.0.113.62"
    assert alert["evidence"]["login_failures"] == 3
    assert alert["evidence"]["mfa_failures"] == 0
    assert alert["evidence"]["prior_burst_escalated"] is False
    assert alert["evidence"]["success_ip_matched_failure_ip"] is False

    # Next clean login without new failures must not double-count the old burst
    res_ok_again = client.post(
        "/api/auth/login",
        json={"username": "recover_user", "password": password},
        environ_base={"REMOTE_ADDR": "203.0.113.62"},
    )
    assert res_ok_again.status_code == 200
    assert len(get_alerts(alert_type="SUCCESS_AFTER_FAIL")) == 1


def test_success_after_brute_force_burst_escalates_to_critical(app):
    """
    Step 4.8 Check:
    A login succeeding after a brute-force burst (>= 5 failures) scores 60 + 30 = 90 (CRITICAL).
    """
    with app.app_context():
        for _ in range(5):
            record_security_event(
                EVENT_LOGIN_FAILURE,
                user_id=88,
                raw_identifier="burst_victim",
                source_ip="198.51.100.88",
                success=False,
            )

        assert len(get_alerts(alert_type="BRUTE_FORCE")) == 1

        record_security_event(
            EVENT_LOGIN_SUCCESS,
            user_id=88,
            raw_identifier="burst_victim",
            source_ip="198.51.100.88",
            success=True,
        )

        saf_alerts = get_alerts(alert_type="SUCCESS_AFTER_FAIL")
        assert len(saf_alerts) == 1
        alert = saf_alerts[0]
        assert alert["risk_score"] == 90
        assert alert["severity"] == SEVERITY_CRITICAL
        assert alert["evidence"]["prior_burst_escalated"] is True
        assert alert["evidence"]["burst_bonus_points"] == 60
        assert alert["evidence"]["success_ip_matched_failure_ip"] is True


def test_mfa_failures_then_verified_login_triggers_success_after_fail(client, app):
    """Password failure + MFA failures followed by valid /verify-mfa LOGIN_SUCCESS triggers alert."""
    password = "obsidian-forest-lantern-tide"
    assert client.post(
        "/api/auth/register",
        json={"username": "mfa_saf_user", "email": "mfa_saf@example.com", "password": password},
    ).status_code == 201

    setup_data = client.post(
        "/api/auth/mfa/setup",
        json={"username": "mfa_saf_user", "password": password},
    ).get_json()
    totp = pyotp.TOTP(setup_data["secret"])
    assert client.post(
        "/api/auth/mfa/enable",
        json={"setup_token": setup_data["setup_token"], "code": totp.now()},
    ).status_code == 200

    # 1 wrong password attempt
    assert client.post(
        "/api/auth/login",
        json={"username": "mfa_saf_user", "password": "WrongPassword!00"},
        environ_base={"REMOTE_ADDR": "203.0.113.70"},
    ).status_code == 401

    # Valid password -> pending MFA token
    login_res = client.post(
        "/api/auth/login",
        json={"username": "mfa_saf_user", "password": password},
        environ_base={"REMOTE_ADDR": "203.0.113.70"},
    )
    mfa_token = login_res.get_json()["mfa_token"]

    # 2 wrong MFA codes (total 3 failures before success)
    bad_code = "000000" if totp.now() != "000000" else "111111"
    for _ in range(2):
        assert client.post(
            "/api/auth/verify-mfa",
            json={"mfa_token": mfa_token, "code": bad_code},
            environ_base={"REMOTE_ADDR": "203.0.113.70"},
        ).status_code == 401

    # Valid MFA code from next TOTP step (within valid_window=1, avoids replay of enable code)
    next_step_code = totp.at(datetime.now(timezone.utc) + timedelta(seconds=30))
    ok_res = client.post(
        "/api/auth/verify-mfa",
        json={"mfa_token": mfa_token, "code": next_step_code},
        environ_base={"REMOTE_ADDR": "203.0.113.70"},
    )
    assert ok_res.status_code == 200

    alerts = get_alerts(alert_type="SUCCESS_AFTER_FAIL")
    assert len(alerts) == 1
    ev = alerts[0]["evidence"]
    assert ev["failed_attempts"] == 3
    assert ev["login_failures"] == 1
    assert ev["mfa_failures"] == 2
    assert ev["success_ip_matched_failure_ip"] is True


def test_old_failures_outside_window_excluded_and_threshold_configurable(app):
    """Failures older than window are ignored and SUCCESS_AFTER_FAIL_THRESHOLD is configurable."""
    with app.app_context():
        old_ts = datetime.now(timezone.utc) - timedelta(minutes=20)
        for _ in range(4):
            db.session.add(
                SecurityEvent(
                    event_type=EVENT_LOGIN_FAILURE,
                    user_id=99,
                    source_ip="198.51.100.99",
                    timestamp=old_ts,
                    success=False,
                    details={},
                )
            )
        db.session.commit()

        record_security_event(
            EVENT_LOGIN_SUCCESS,
            user_id=99,
            source_ip="198.51.100.99",
            success=True,
        )
        assert len(get_alerts(alert_type="SUCCESS_AFTER_FAIL")) == 0

        # Configure threshold=2 and generate 2 fresh MFA failures + success
        app.config["SUCCESS_AFTER_FAIL_THRESHOLD"] = 2
        for _ in range(2):
            record_security_event(
                EVENT_MFA_FAILURE,
                user_id=99,
                source_ip="198.51.100.99",
                success=False,
            )
        record_security_event(
            EVENT_LOGIN_SUCCESS,
            user_id=99,
            source_ip="198.51.100.99",
            success=True,
        )

        alerts = get_alerts(alert_type="SUCCESS_AFTER_FAIL")
        assert len(alerts) == 1
        assert alerts[0]["evidence"]["failed_attempts"] == 2
        assert alerts[0]["evidence"]["threshold"] == 2
