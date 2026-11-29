from datetime import datetime, timedelta, timezone
import pytest
from app import create_app
from app.extensions import db
from app.models.security_alert import ALERT_STATUS_RESOLVED, SecurityAlert
from app.models.user import User
from app.auth.password import hash_password
from app.detection.event_types import EVENT_LOGIN_FAILURE
from app.detection.event_collector import record_security_event, clear_recent_security_events
from app.detection.alert_manager import clear_alerts, get_alerts
from app.detection.detector import run_periodic_sweep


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


def test_high_volume_brute_force_groups_into_single_alert(app):
    """
    Step 4.10 Check:
    Generating 25 failed-login events for one account from the same IP creates
    ONLY 1 BRUTE_FORCE SecurityAlert and updates event_count/last_seen in place.
    """
    with app.app_context():
        user = User(
            username="dedup_victim",
            email="dedup_victim@example.com",
            password_hash=hash_password("copper-harbor-velvet-lantern"),
            password_algorithm="argon2id",
        )
        db.session.add(user)
        db.session.commit()

        for _ in range(25):
            record_security_event(
                EVENT_LOGIN_FAILURE,
                user_id=user.id,
                raw_identifier=user.username,
                source_ip="203.0.113.150",
                success=False,
            )

        alerts = get_alerts(alert_type="BRUTE_FORCE")
        assert len(alerts) == 1
        alert = alerts[0]
        assert alert["event_count"] == 25
        assert alert["evidence"]["failed_attempts"] == 25
        assert alert["incident_key"] == f"BRUTE_FORCE:{user.id}:203.0.113.150"
        assert alert["last_seen"] >= alert["first_seen"]


def test_repeated_periodic_sweeps_do_not_create_duplicate_spray_alerts(app):
    """Running multiple sweeps over the same ongoing spray keeps 1 PASSWORD_SPRAY alert."""
    with app.app_context():
        for idx in range(6):
            record_security_event(
                EVENT_LOGIN_FAILURE,
                user_id=200 + idx,
                raw_identifier=f"spray_dedup_{idx}",
                source_ip="198.51.100.77",
                success=False,
            )

        res1 = run_periodic_sweep()
        res2 = run_periodic_sweep()
        res3 = run_periodic_sweep()
        assert res1["findings_count"] == 1
        assert res2["findings_count"] == 1
        assert res3["findings_count"] == 1

        alerts = get_alerts(alert_type="PASSWORD_SPRAY")
        assert len(alerts) == 1
        assert alerts[0]["event_count"] == 6


def test_resolved_or_expired_incident_starts_fresh_alert(app):
    """
    New events create a fresh alert if the prior incident was RESOLVED or
    its last_seen fell outside ALERT_GROUPING_WINDOW_MINUTES.
    """
    with app.app_context():
        for _ in range(5):
            record_security_event(
                EVENT_LOGIN_FAILURE,
                user_id=305,
                raw_identifier="reopen_target",
                source_ip="198.51.100.88",
                success=False,
            )

        alerts = get_alerts(alert_type="BRUTE_FORCE")
        assert len(alerts) == 1

        # Mark first incident RESOLVED
        row = db.session.get(SecurityAlert, alerts[0]["id"])
        row.status = ALERT_STATUS_RESOLVED
        db.session.commit()

        # New failure -> creates 2nd incident
        record_security_event(
            EVENT_LOGIN_FAILURE,
            user_id=305,
            raw_identifier="reopen_target",
            source_ip="198.51.100.88",
            success=False,
        )
        alerts = get_alerts(alert_type="BRUTE_FORCE")
        assert len(alerts) == 2

        # Age newest open alert past grouping window -> next event opens 3rd incident
        newest = db.session.get(SecurityAlert, alerts[0]["id"])
        newest.last_seen = datetime.now(timezone.utc) - timedelta(minutes=45)
        db.session.commit()

        record_security_event(
            EVENT_LOGIN_FAILURE,
            user_id=305,
            raw_identifier="reopen_target",
            source_ip="198.51.100.88",
            success=False,
        )
        assert len(get_alerts(alert_type="BRUTE_FORCE")) == 3


def test_different_targets_or_ips_remain_distinct_incidents(app):
    """Different source IPs or alert types keep separate incident rows."""
    with app.app_context():
        for _ in range(5):
            record_security_event(
                EVENT_LOGIN_FAILURE,
                user_id=401,
                raw_identifier="target_alpha",
                source_ip="198.51.100.1",
                success=False,
            )
        for _ in range(5):
            record_security_event(
                EVENT_LOGIN_FAILURE,
                user_id=401,
                raw_identifier="target_alpha",
                source_ip="198.51.100.2",
                success=False,
            )

        bf_alerts = get_alerts(alert_type="BRUTE_FORCE")
        assert len(bf_alerts) == 2
        keys = {a["incident_key"] for a in bf_alerts}
        assert keys == {"BRUTE_FORCE:401:198.51.100.1", "BRUTE_FORCE:401:198.51.100.2"}
