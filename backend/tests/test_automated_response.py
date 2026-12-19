from datetime import datetime, timedelta, timezone
import pytest
from app import create_app
from app.config import TestingConfig
from app.extensions import db, limiter
from app.models.defense_action import (
    ACTION_ADMIN_NOTIFY,
    ACTION_FLAG_ACCOUNT_REVIEW,
    ACTION_TEMP_IP_BLOCK,
    ACTION_TIGHTEN_RATE_LIMIT,
    DEFENSE_STATUS_ACTIVE,
    DEFENSE_STATUS_EXPIRED,
    DEFENSE_STATUS_REVERSED,
    DefenseAction,
)
from app.models.security_event import SecurityEvent
from app.models.user import User
from app.auth.password import hash_password
from app.auth.session_manager import create_session
from app.detection.alert_manager import clear_alerts
from app.detection.event_collector import clear_recent_security_events, record_security_event
from app.detection.event_types import (
    EVENT_ADMIN_ACTION,
    EVENT_IP_BLOCKED,
    EVENT_IP_UNBLOCKED,
    EVENT_LOGIN_FAILURE,
    EVENT_LOGIN_SUCCESS,
)
from app.detection.responder import (
    clear_defense_actions,
    is_account_flagged_for_review,
    is_ip_restricted,
    is_ip_throttled,
)


@pytest.fixture
def app():
    app = create_app("testing")
    with app.app_context():
        db.create_all()
        clear_alerts()
        clear_defense_actions()
        clear_recent_security_events()
        yield app
        clear_defense_actions()
        clear_alerts()
        clear_recent_security_events()
        db.session.remove()
        db.drop_all()


@pytest.fixture
def client(app):
    return app.test_client()


def test_medium_risk_does_not_trigger_automated_responses(app):
    """Below AUTO_RESPONSE_MIN_SCORE (60), cautious policy takes zero automated defense actions."""
    with app.app_context():
        for idx in range(10):
            record_security_event(
                EVENT_LOGIN_FAILURE,
                raw_identifier=f"med_only_{idx}",
                source_ip="198.51.100.15",
                success=False,
            )

        assert DefenseAction.query.count() == 0
        assert not is_ip_restricted("198.51.100.15")
        assert not is_ip_throttled("198.51.100.15")


def test_high_risk_tightens_rate_limits_flags_account_and_notifies_without_ip_ban(monkeypatch):
    """
    HIGH risk (60): Triggers TIGHTEN_RATE_LIMIT, FLAG_ACCOUNT_REVIEW, and ADMIN_NOTIFY,
    without placing a TEMP_IP_BLOCK, and enforces the tightened limit on /login.
    """
    monkeypatch.setattr(TestingConfig, "RATELIMIT_ENABLED", True)
    app = create_app("testing")
    app.config["AUTO_RESPONSE_THROTTLED_LIMIT"] = "2 per minute"
    app.config["RATELIMIT_LOGIN_IP"] = "20 per minute"
    app.config["RATELIMIT_LOGIN_ACCOUNT"] = "10 per minute"

    with app.app_context():
        db.create_all()
        clear_alerts()
        clear_defense_actions()
        clear_recent_security_events()
        limiter.reset()

        victim = User(
            username="high_victim",
            email="high_victim@example.com",
            password_hash=hash_password("copper-harbor-velvet-lantern"),
            password_algorithm="argon2id",
        )
        db.session.add(victim)
        db.session.commit()

        attacker_ip = "203.0.113.60"
        for _ in range(5):
            record_security_event(
                EVENT_LOGIN_FAILURE,
                user_id=victim.id,
                raw_identifier="high_victim",
                source_ip=attacker_ip,
                success=False,
            )

        assert not is_ip_restricted(attacker_ip)
        assert is_ip_throttled(attacker_ip)
        assert is_account_flagged_for_review(victim.id)

        action_types = {a.action_type for a in DefenseAction.query.all()}
        assert action_types == {
            ACTION_TIGHTEN_RATE_LIMIT,
            ACTION_FLAG_ACCOUNT_REVIEW,
            ACTION_ADMIN_NOTIFY,
        }

        # Tightened rate limit (2/min) takes effect immediately on /api/auth/login
        client = app.test_client()
        for idx in range(2):
            r = client.post(
                "/api/auth/login",
                json={"username": f"other_user_{idx}", "password": "BadPassword1!"},
                environ_base={"REMOTE_ADDR": attacker_ip},
            )
            assert r.status_code == 401
        r3 = client.post(
            "/api/auth/login",
            json={"username": "other_user_2", "password": "BadPassword1!"},
            environ_base={"REMOTE_ADDR": attacker_ip},
        )
        assert r3.status_code == 429

        limiter.reset()
        limiter.enabled = False
        clear_defense_actions()
        clear_alerts()
        clear_recent_security_events()
        db.session.remove()
        db.drop_all()


def test_critical_detection_restricts_ip_audits_and_supports_admin_reversal(client, app):
    """
    Step 5.4 Check:
    Critical risk (>= 80) temporarily blocks non-shared IP, logs IP_BLOCKED audit event,
    blocks auth routes with 403, and admin reversal safely unblocks with IP_UNBLOCKED audit.
    """
    with app.app_context():
        admin = User(
            username="resp_admin",
            email="resp_admin@example.com",
            password_hash=hash_password("obsidian-forest-lantern-tide"),
            password_algorithm="argon2id",
            role="admin",
        )
        victim = User(
            username="resp_victim",
            email="resp_victim@example.com",
            password_hash=hash_password("silver-beacon-cedar-harbor"),
            password_algorithm="argon2id",
        )
        db.session.add_all([admin, victim])
        db.session.commit()
        _, admin_tok = create_session(admin.id, ip_address="127.0.0.1", user_agent="Admin")
        _, user_tok = create_session(victim.id, ip_address="127.0.0.1", user_agent="User")

        attacker_ip = "203.0.113.75"
        for _ in range(5):
            record_security_event(
                EVENT_LOGIN_FAILURE,
                user_id=victim.id,
                raw_identifier="resp_victim",
                source_ip=attacker_ip,
                success=False,
            )
        # Success after 5 failures -> CRITICAL (90)
        record_security_event(
            EVENT_LOGIN_SUCCESS,
            user_id=victim.id,
            raw_identifier="resp_victim",
            source_ip=attacker_ip,
            success=True,
        )

        assert is_ip_restricted(attacker_ip)
        assert SecurityEvent.query.filter_by(event_type=EVENT_IP_BLOCKED, source_ip=attacker_ip).count() == 1
        assert SecurityEvent.query.filter_by(event_type=EVENT_ADMIN_ACTION).count() >= 1

    # Auth requests from restricted IP are blocked with 403 before login logic
    blocked_res = client.post(
        "/api/auth/login",
        json={"username": "resp_victim", "password": "wrong"},
        environ_base={"REMOTE_ADDR": attacker_ip},
    )
    assert blocked_res.status_code == 403
    assert "temporarily restricted" in blocked_res.get_json()["message"].lower()

    # Admin lists active actions; normal user cannot reverse
    list_res = client.get(
        f"/api/defense/actions?action_type={ACTION_TEMP_IP_BLOCK}",
        headers={"Authorization": f"Bearer {admin_tok}"},
    )
    assert list_res.status_code == 200
    block_action_id = list_res.get_json()["actions"][0]["id"]

    assert client.post(
        f"/api/defense/actions/{block_action_id}/reverse",
        json={"reason": "false_positive"},
        headers={"Authorization": f"Bearer {user_tok}"},
    ).status_code == 403

    # Admin reverses the temporary IP restriction
    rev_res = client.post(
        f"/api/defense/actions/{block_action_id}/reverse",
        json={"reason": "verified_legitimate_user"},
        headers={"Authorization": f"Bearer {admin_tok}"},
    )
    assert rev_res.status_code == 200
    rev_action = rev_res.get_json()["action"]
    assert rev_action["status"] == DEFENSE_STATUS_REVERSED
    assert rev_action["reversed_by"] == "resp_admin"

    with app.app_context():
        assert not is_ip_restricted(attacker_ip)
        assert SecurityEvent.query.filter_by(event_type=EVENT_IP_UNBLOCKED, source_ip=attacker_ip).count() == 1

    # Unblocked IP can reach login again normally
    unblocked_res = client.post(
        "/api/auth/login",
        json={"username": "resp_victim", "password": "silver-beacon-cedar-harbor"},
        environ_base={"REMOTE_ADDR": attacker_ip},
    )
    assert unblocked_res.status_code == 200


def test_shared_nat_and_allowlisted_ips_are_not_blindly_blocked(app):
    """
    Shared university/office NAT IPs (multiple distinct legitimate users) and
    allowlisted CIDRs must NOT receive TEMP_IP_BLOCK even on Critical alerts.
    """
    with app.app_context():
        shared_nat_ip = "198.51.100.200"
        # Two distinct legitimate users signed in from this shared NAT IP recently
        record_security_event(EVENT_LOGIN_SUCCESS, user_id=11, source_ip=shared_nat_ip, success=True)
        record_security_event(EVENT_LOGIN_SUCCESS, user_id=12, source_ip=shared_nat_ip, success=True)

        # Now one user on that NAT IP suffers brute force + success (CRITICAL 90)
        for _ in range(5):
            record_security_event(
                EVENT_LOGIN_FAILURE,
                user_id=13,
                raw_identifier="nat_victim",
                source_ip=shared_nat_ip,
                success=False,
            )
        record_security_event(
            EVENT_LOGIN_SUCCESS,
            user_id=13,
            raw_identifier="nat_victim",
            source_ip=shared_nat_ip,
            success=True,
        )

        # IP must NOT be blocked; fallback throttling + account review + notify apply instead
        assert not is_ip_restricted(shared_nat_ip)
        assert is_ip_throttled(shared_nat_ip)
        assert is_account_flagged_for_review(13)

        notify = DefenseAction.query.filter_by(action_type=ACTION_ADMIN_NOTIFY).first()
        assert "shared_nat_detected" in notify.details.get("ip_block_skipped_reason", "")


def test_ttl_expiration_and_disable_policy_toggle(app):
    """Expired TEMP_IP_BLOCK auto-expires and logs IP_UNBLOCKED; disabled policy takes no actions."""
    with app.app_context():
        expired_row = DefenseAction(
            action_type=ACTION_TEMP_IP_BLOCK,
            status=DEFENSE_STATUS_ACTIVE,
            source_ip="203.0.113.199",
            risk_score=90,
            reason="Expired block test",
            details={},
            created_at=datetime.now(timezone.utc) - timedelta(minutes=20),
            expires_at=datetime.now(timezone.utc) - timedelta(minutes=5),
        )
        db.session.add(expired_row)
        db.session.commit()

        assert not is_ip_restricted("203.0.113.199")
        refreshed = db.session.get(DefenseAction, expired_row.id)
        assert refreshed.status == DEFENSE_STATUS_EXPIRED
        assert SecurityEvent.query.filter_by(
            event_type=EVENT_IP_UNBLOCKED, source_ip="203.0.113.199"
        ).count() == 1

        # Disabled auto-response takes zero actions
        app.config["AUTO_RESPONSE_ENABLED"] = False
        for _ in range(5):
            record_security_event(
                EVENT_LOGIN_FAILURE,
                user_id=777,
                source_ip="203.0.113.200",
                success=False,
            )
        assert DefenseAction.query.filter_by(target_user_id=777).count() == 0
