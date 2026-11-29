from datetime import datetime, timedelta, timezone
import pytest
from app import create_app
from app.extensions import db
from app.detection import (
    DetectionFinding,
    SEVERITY_LOW,
    SEVERITY_MEDIUM,
    SEVERITY_HIGH,
    SEVERITY_CRITICAL,
    assess_activity_risk,
    calculate_risk,
    classify_severity,
    clear_alerts,
    get_alerts,
    get_risk_policy,
)
from app.detection.event_types import EVENT_LOGIN_FAILURE, EVENT_LOGIN_SUCCESS, EVENT_MFA_FAILURE
from app.detection.event_collector import record_security_event, clear_recent_security_events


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


def test_low_medium_high_and_critical_risk_examples(app):
    """
    Step 4.8 Check:
    Verify Low (0-29), Medium (30-59), High (60-79), and Critical (80-100) risk examples.
    """
    with app.app_context():
        # 1. LOW (10): 3 failed logins in short period (sub-threshold burst)
        for _ in range(3):
            record_security_event(
                EVENT_LOGIN_FAILURE,
                user_id=101,
                raw_identifier="low_user",
                source_ip="198.51.100.10",
                success=False,
            )
        low_res = assess_activity_risk(user_id=101, source_ip="198.51.100.10")
        assert low_res["risk_score"] == 10
        assert low_res["severity"] == SEVERITY_LOW
        assert low_res["signals"][0]["rule"] == "failed_login_burst"

        # 2. MEDIUM (40): 10 distinct accounts from one IP (credential stuffing)
        for idx in range(10):
            record_security_event(
                EVENT_LOGIN_FAILURE,
                raw_identifier=f"med_target_{idx}",
                source_ip="198.51.100.20",
                success=False,
            )
        med_res = assess_activity_risk(source_ip="198.51.100.20")
        assert med_res["risk_score"] == 40
        assert med_res["severity"] == SEVERITY_MEDIUM

        # 3. HIGH (60): 5 MFA failures for one account
        for _ in range(5):
            record_security_event(
                EVENT_MFA_FAILURE,
                user_id=202,
                source_ip="198.51.100.30",
                success=False,
            )
        high_res = assess_activity_risk(user_id=202)
        assert high_res["risk_score"] == 60
        assert high_res["severity"] == SEVERITY_HIGH

        # 4. CRITICAL (90): Brute force (60) followed by login success (+30)
        for _ in range(5):
            record_security_event(
                EVENT_LOGIN_FAILURE,
                user_id=303,
                raw_identifier="crit_user",
                source_ip="198.51.100.40",
                success=False,
            )
        record_security_event(
            EVENT_LOGIN_SUCCESS,
            user_id=303,
            raw_identifier="crit_user",
            source_ip="198.51.100.40",
            success=True,
        )
        crit_alerts = get_alerts(alert_type="SUCCESS_AFTER_FAIL")
        assert len(crit_alerts) == 1
        assert crit_alerts[0]["risk_score"] == 90
        assert crit_alerts[0]["severity"] == SEVERITY_CRITICAL


def test_clamping_deduplication_and_signal_breakdown(app):
    """Score stays within [0, 100], avoids duplicate rule/event counts, and records signals."""
    with app.app_context():
        findings = [
            DetectionFinding(
                rule_name="brute_force_account",
                alert_type="BRUTE_FORCE",
                description="BF 1",
                base_points=60,
                evidence={"event_ids": [1, 2, 3, 4, 5]},
            ),
            # Duplicate rule_name must be ignored
            DetectionFinding(
                rule_name="brute_force_account",
                alert_type="BRUTE_FORCE",
                description="BF Dup",
                base_points=60,
                evidence={"event_ids": [1, 2, 3, 4, 5]},
            ),
            # Overlapping exact event_ids with another single-event wrapper must not double-count
            DetectionFinding(
                rule_name="duplicate_event_signal",
                alert_type="DUP_EVENT",
                description="Same events only",
                base_points=25,
                evidence={"event_ids": [1, 2, 3, 4, 5]},
            ),
            DetectionFinding(
                rule_name="mfa_failure_account",
                alert_type="MFA_FAILURE",
                description="MFA burst",
                base_points=60,
            ),
        ]
        res = calculate_risk(findings)
        # Clamped at 100 (60 + 60 = 120 -> 100), dup rule + overlapping event excluded
        assert res["risk_score"] == 100
        assert res["severity"] == SEVERITY_CRITICAL
        assert res["deduplicated_rules"] == 2
        assert len(res["signals"]) == 2
        assert [s["rule"] for s in res["signals"]] == ["brute_force_account", "mfa_failure_account"]


def test_score_decay_and_expiration_policy(app):
    """Risk scores decay smoothly over half-life and expire after RISK_SCORE_EXPIRY_MINUTES."""
    with app.app_context():
        app.config["RISK_DECAY_HALF_LIFE_MINUTES"] = 15
        app.config["RISK_SCORE_EXPIRY_MINUTES"] = 60
        now = datetime.now(timezone.utc)

        # 15 minutes old -> exactly 1 half-life -> 60 * 0.5 = 30 (MEDIUM)
        half_life_finding = DetectionFinding(
            rule_name="brute_force_account",
            alert_type="BRUTE_FORCE",
            description="Aged 15m",
            base_points=60,
            timestamp=now - timedelta(minutes=15),
        )
        decayed = calculate_risk([half_life_finding], now=now)
        assert decayed["raw_score"] == 60
        assert decayed["risk_score"] == 30
        assert decayed["severity"] == SEVERITY_MEDIUM
        assert decayed["signals"][0]["decay_factor"] == 0.5

        # 65 minutes old -> past 60-minute expiry -> expired (score 0, LOW)
        expired_finding = DetectionFinding(
            rule_name="brute_force_account",
            alert_type="BRUTE_FORCE",
            description="Aged 65m",
            base_points=60,
            timestamp=now - timedelta(minutes=65),
        )
        expired = calculate_risk([expired_finding], now=now)
        assert expired["risk_score"] == 0
        assert expired["severity"] == SEVERITY_LOW
        assert len(expired["signals"]) == 0
        assert len(expired["expired_signals"]) == 1
        assert expired["expired_signals"][0]["reason"] == "expired"


def test_configurable_scoring_rules_and_policy_documentation(app):
    """RISK_SIGNAL_WEIGHTS and severity bands respect Flask configuration."""
    with app.app_context():
        app.config["RISK_SIGNAL_WEIGHTS"] = {"credential_stuffing_ip": 75}
        app.config["RISK_BAND_MEDIUM"] = 25
        app.config["RISK_BAND_HIGH"] = 70
        app.config["RISK_BAND_CRITICAL"] = 90

        policy = get_risk_policy()
        assert policy["signal_weights"]["credential_stuffing_ip"] == 75
        assert policy["severity_bands"][SEVERITY_MEDIUM] == [25, 69]

        finding = DetectionFinding(
            rule_name="credential_stuffing_ip",
            alert_type="CREDENTIAL_STUFFING",
            description="Configured stuffing weight",
            base_points=40,
        )
        res = calculate_risk([finding])
        assert res["risk_score"] == 75
        assert res["severity"] == SEVERITY_HIGH
        assert classify_severity(89) == SEVERITY_HIGH
        assert classify_severity(90) == SEVERITY_CRITICAL
