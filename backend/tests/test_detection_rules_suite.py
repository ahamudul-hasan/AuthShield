from datetime import datetime, timedelta, timezone
import pyotp
import pytest
from app import create_app
from app.extensions import db
from app.models.security_event import SecurityEvent, hash_attempted_identifier
from app.detection import (
    DetectionFinding,
    SEVERITY_CRITICAL,
    SEVERITY_HIGH,
    SEVERITY_MEDIUM,
    analyze_event,
    calculate_risk,
    clear_alerts,
    get_alerts,
    run_periodic_sweep,
)
from app.detection.event_types import (
    EVENT_LOGIN_FAILURE,
    EVENT_LOGIN_SUCCESS,
    EVENT_MFA_FAILURE,
)
from app.detection.event_collector import clear_recent_security_events, record_security_event
from app.detection.rules import (
    detect_brute_force,
    detect_credential_stuffing,
    detect_distributed_attack,
    detect_mfa_failure,
    detect_success_after_failure,
)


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


def test_1_normal_successful_login_creates_no_alerts(client, app):
    """Step 4.11 (1): Normal successful login produces zero security alerts."""
    password = "copper-harbor-velvet-lantern"
    assert client.post(
        "/api/auth/register",
        json={"username": "clean_user", "email": "clean@example.com", "password": password},
        environ_base={"REMOTE_ADDR": "198.51.100.10"},
    ).status_code == 201

    res = client.post(
        "/api/auth/login",
        json={"username": "clean_user", "password": password},
        environ_base={"REMOTE_ADDR": "198.51.100.10"},
    )
    assert res.status_code == 200
    assert run_periodic_sweep()["findings_count"] == 0
    assert get_alerts() == []


def test_2_ordinary_failed_attempts_below_thresholds_do_not_alert(client, app):
    """Step 4.11 (2): A couple of ordinary failed password attempts do not trigger alerts."""
    assert client.post(
        "/api/auth/register",
        json={
            "username": "typo_user",
            "email": "typo@example.com",
            "password": "silver-beacon-cedar-harbor",
        },
    ).status_code == 201

    for _ in range(2):
        assert client.post(
            "/api/auth/login",
            json={"username": "typo_user", "password": "WrongPassword!1"},
            environ_base={"REMOTE_ADDR": "198.51.100.11"},
        ).status_code == 401

    assert run_periodic_sweep()["findings_count"] == 0
    assert get_alerts() == []


def test_3_brute_force_threshold_positive_and_negative_isolation(client, app):
    """Step 4.11 (3): 4 failures stay silent; 5th triggers HIGH BRUTE_FORCE without cross-rule false positives."""
    assert client.post(
        "/api/auth/register",
        json={
            "username": "bf_suite_user",
            "email": "bf_suite@example.com",
            "password": "obsidian-forest-lantern-tide",
        },
    ).status_code == 201

    for _ in range(4):
        assert client.post(
            "/api/auth/login",
            json={"username": "bf_suite_user", "password": "WrongPassword!2"},
            environ_base={"REMOTE_ADDR": "203.0.113.20"},
        ).status_code == 401
    assert get_alerts() == []

    assert client.post(
        "/api/auth/login",
        json={"username": "bf_suite_user", "password": "WrongPassword!2"},
        environ_base={"REMOTE_ADDR": "203.0.113.20"},
    ).status_code == 401

    bf = get_alerts(alert_type="BRUTE_FORCE")
    assert len(bf) == 1
    assert bf[0]["severity"] == SEVERITY_HIGH
    assert bf[0]["risk_score"] == 60
    assert get_alerts(alert_type="CREDENTIAL_STUFFING") == []
    assert get_alerts(alert_type="DISTRIBUTED_ATTACK") == []


def test_4_many_accounts_from_one_ip_and_cross_account_spray(app):
    """Step 4.11 (4): 10 distinct accounts from 1 IP triggers CREDENTIAL_STUFFING; low-and-slow spread triggers PASSWORD_SPRAY."""
    with app.app_context():
        for i in range(9):
            record_security_event(
                EVENT_LOGIN_FAILURE,
                raw_identifier=f"suite_stuff_{i}",
                source_ip="203.0.113.30",
                success=False,
            )
        assert get_alerts(alert_type="CREDENTIAL_STUFFING") == []

        record_security_event(
            EVENT_LOGIN_FAILURE,
            raw_identifier="suite_stuff_9",
            source_ip="203.0.113.30",
            success=False,
        )
        cs = get_alerts(alert_type="CREDENTIAL_STUFFING")
        assert len(cs) == 1
        assert cs[0]["severity"] == SEVERITY_MEDIUM
        assert cs[0]["risk_score"] == 40
        assert get_alerts(alert_type="BRUTE_FORCE") == []

        sweep = run_periodic_sweep()
        assert sweep["findings_count"] == 1
        assert len(get_alerts(alert_type="PASSWORD_SPRAY")) == 1


def test_5_mfa_failures_positive_and_negative(client, app):
    """Step 4.11 (5): 4 MFA failures stay below threshold; 5th creates HIGH MFA_FAILURE alert."""
    password = "amber-summit-willow-bridge"
    assert client.post(
        "/api/auth/register",
        json={"username": "mfa_suite_user", "email": "mfa_suite@example.com", "password": password},
    ).status_code == 201

    setup = client.post(
        "/api/auth/mfa/setup",
        json={"username": "mfa_suite_user", "password": password},
    ).get_json()
    totp = pyotp.TOTP(setup["secret"])
    assert client.post(
        "/api/auth/mfa/enable",
        json={"setup_token": setup["setup_token"], "code": totp.now()},
    ).status_code == 200

    mfa_token = client.post(
        "/api/auth/login",
        json={"username": "mfa_suite_user", "password": password},
        environ_base={"REMOTE_ADDR": "203.0.113.40"},
    ).get_json()["mfa_token"]

    bad_code = "000000" if totp.now() != "000000" else "111111"
    for _ in range(4):
        assert client.post(
            "/api/auth/verify-mfa",
            json={"mfa_token": mfa_token, "code": bad_code},
            environ_base={"REMOTE_ADDR": "203.0.113.40"},
        ).status_code == 401
    assert get_alerts(alert_type="MFA_FAILURE") == []

    assert client.post(
        "/api/auth/verify-mfa",
        json={"mfa_token": mfa_token, "code": bad_code},
        environ_base={"REMOTE_ADDR": "203.0.113.40"},
    ).status_code == 401

    mfa_alerts = get_alerts(alert_type="MFA_FAILURE")
    assert len(mfa_alerts) == 1
    assert mfa_alerts[0]["severity"] == SEVERITY_HIGH
    assert mfa_alerts[0]["risk_score"] == 60
    assert get_alerts(alert_type="BRUTE_FORCE") == []


def test_6_distributed_attempts_across_multiple_ips(app):
    """Step 4.11 (6): 3 distinct IPs stay silent; 4th triggers DISTRIBUTED_ATTACK; 5th escalates to CRITICAL."""
    with app.app_context():
        for idx in range(3):
            record_security_event(
                EVENT_LOGIN_FAILURE,
                user_id=701,
                raw_identifier="dist_suite_user",
                source_ip=f"198.51.100.{60 + idx}",
                success=False,
            )
        assert get_alerts(alert_type="DISTRIBUTED_ATTACK") == []

        record_security_event(
            EVENT_LOGIN_FAILURE,
            user_id=701,
            raw_identifier="dist_suite_user",
            source_ip="198.51.100.63",
            success=False,
        )
        dist = get_alerts(alert_type="DISTRIBUTED_ATTACK")
        assert len(dist) == 1
        assert dist[0]["severity"] == SEVERITY_MEDIUM
        assert dist[0]["risk_score"] == 30

        record_security_event(
            EVENT_LOGIN_FAILURE,
            user_id=701,
            raw_identifier="dist_suite_user",
            source_ip="198.51.100.64",
            success=False,
        )
        dist_updated = get_alerts(alert_type="DISTRIBUTED_ATTACK")
        assert len(dist_updated) == 1
        assert dist_updated[0]["severity"] == SEVERITY_CRITICAL
        assert dist_updated[0]["risk_score"] == 90


def test_7_successful_login_after_failure_burst_and_clean_followup(app):
    """Step 4.11 (7): Success after 3 failures flags MEDIUM; after 5 failures flags CRITICAL; subsequent clean login does not re-alert."""
    with app.app_context():
        for _ in range(3):
            record_security_event(
                EVENT_LOGIN_FAILURE,
                user_id=702,
                raw_identifier="saf_mod",
                source_ip="198.51.100.70",
                success=False,
            )
        record_security_event(
            EVENT_LOGIN_SUCCESS,
            user_id=702,
            raw_identifier="saf_mod",
            source_ip="198.51.100.70",
            success=True,
        )
        saf_alerts = get_alerts(alert_type="SUCCESS_AFTER_FAIL")
        assert len(saf_alerts) == 1
        assert saf_alerts[0]["severity"] == SEVERITY_MEDIUM
        assert saf_alerts[0]["risk_score"] == 30

        # Subsequent clean login without intervening failures must not trigger again
        record_security_event(
            EVENT_LOGIN_SUCCESS,
            user_id=702,
            raw_identifier="saf_mod",
            source_ip="198.51.100.70",
            success=True,
        )
        assert len(get_alerts(alert_type="SUCCESS_AFTER_FAIL")) == 1

        # Separate account: 5 failures + success -> CRITICAL (90)
        for _ in range(5):
            record_security_event(
                EVENT_LOGIN_FAILURE,
                user_id=703,
                raw_identifier="saf_crit",
                source_ip="198.51.100.71",
                success=False,
            )
        record_security_event(
            EVENT_LOGIN_SUCCESS,
            user_id=703,
            raw_identifier="saf_crit",
            source_ip="198.51.100.71",
            success=True,
        )
        crit = [a for a in get_alerts(alert_type="SUCCESS_AFTER_FAIL") if a["target_user_id"] == 703]
        assert len(crit) == 1
        assert crit[0]["severity"] == SEVERITY_CRITICAL
        assert crit[0]["risk_score"] == 90


def test_8_events_outside_configured_time_window_do_not_alert(app):
    """Step 4.11 (8): Old historical failures outside time windows never trigger false alerts."""
    with app.app_context():
        stale_ts = datetime.now(timezone.utc) - timedelta(minutes=30)
        for idx in range(10):
            db.session.add(
                SecurityEvent(
                    event_type=EVENT_LOGIN_FAILURE,
                    user_id=801,
                    attempted_identifier=hash_attempted_identifier(f"stale_{idx}"),
                    source_ip=f"192.0.2.{10 + idx}",
                    timestamp=stale_ts,
                    success=False,
                    details={},
                )
            )
            db.session.add(
                SecurityEvent(
                    event_type=EVENT_MFA_FAILURE,
                    user_id=801,
                    source_ip="192.0.2.50",
                    timestamp=stale_ts,
                    success=False,
                    details={},
                )
            )
        db.session.commit()

        # One fresh failure / MFA failure / login success must not combine with stale events
        record_security_event(EVENT_LOGIN_FAILURE, user_id=801, source_ip="192.0.2.99", success=False)
        record_security_event(EVENT_MFA_FAILURE, user_id=801, source_ip="192.0.2.50", success=False)
        record_security_event(EVENT_LOGIN_SUCCESS, user_id=801, source_ip="192.0.2.99", success=True)
        assert run_periodic_sweep()["findings_count"] == 0
        assert get_alerts() == []


def test_9_duplicate_event_and_alert_handling(app):
    """Step 4.11 (9): Re-analyzing identical events and scoring overlapping signals avoid duplicate inflation."""
    with app.app_context():
        ev = None
        for _ in range(5):
            ev = record_security_event(
                EVENT_LOGIN_FAILURE,
                user_id=850,
                raw_identifier="dup_suite_user",
                source_ip="198.51.100.85",
                success=False,
            )

        # Repeatedly re-analyzing the exact same event must still yield 1 grouped alert with event_count=5
        analyze_event(ev)
        analyze_event(ev)
        alerts = get_alerts(alert_type="BRUTE_FORCE")
        assert len(alerts) == 1
        assert alerts[0]["event_count"] == 5

        # Risk scoring deduplicates duplicate rules and overlapping explicit event_ids
        risk = calculate_risk([
            DetectionFinding("brute_force_account", "BRUTE_FORCE", "A", 60, evidence={"event_ids": [1, 2, 3]}),
            DetectionFinding("brute_force_account", "BRUTE_FORCE", "A dup", 60, evidence={"event_ids": [1, 2, 3]}),
            DetectionFinding("shadow_same_events", "BRUTE_FORCE", "B", 20, evidence={"event_ids": [1, 2, 3]}),
        ])
        assert risk["risk_score"] == 60
        assert risk["deduplicated_rules"] == 2


def test_10_missing_and_unknown_user_information_handled_safely(app):
    """Step 4.11 (10): Missing fields never crash rules; unknown usernames are tracked via HMAC without plaintext."""
    with app.app_context():
        empty_payload = {
            "event_type": EVENT_LOGIN_FAILURE,
            "user_id": None,
            "attempted_identifier": None,
            "source_ip": None,
        }
        assert detect_brute_force(empty_payload) is None
        assert detect_credential_stuffing(empty_payload) is None
        assert detect_mfa_failure({**empty_payload, "event_type": EVENT_MFA_FAILURE}) is None
        assert detect_success_after_failure({**empty_payload, "event_type": EVENT_LOGIN_SUCCESS}) is None
        assert detect_distributed_attack(empty_payload) is None
        assert analyze_event(empty_payload)["findings_count"] == 0
        assert run_periodic_sweep()["findings_count"] == 0

        # Unknown account (user_id=None) targeted from 5 different IPs still triggers both BF and Distributed via HMAC
        for idx in range(5):
            record_security_event(
                EVENT_LOGIN_FAILURE,
                user_id=None,
                raw_identifier="MissingAccount_Admin",
                source_ip=f"203.0.113.{120 + idx}",
                success=False,
            )

        bf = get_alerts(alert_type="BRUTE_FORCE")
        dist = get_alerts(alert_type="DISTRIBUTED_ATTACK")
        assert len(bf) == 1 and bf[0]["target_user_id"] is None
        assert len(dist) == 1 and dist[0]["target_user_id"] is None
        # Ensure plaintext unknown username is never stored anywhere in alert descriptions or evidence
        assert "MissingAccount_Admin" not in str(bf[0])
        assert "MissingAccount_Admin" not in str(dist[0])
