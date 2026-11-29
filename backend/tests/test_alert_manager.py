from datetime import datetime, timezone
import pytest
from app import create_app
from app.extensions import db
from app.models.user import User
from app.models.security_alert import (
    ALERT_STATUS_INVESTIGATING,
    ALERT_STATUS_OPEN,
    ALERT_STATUS_RESOLVED,
    SecurityAlert,
)
from app.auth.password import hash_password
from app.auth.session_manager import create_session
from app.detection.rules import DetectionFinding
from app.detection.risk_engine import SEVERITY_HIGH, SEVERITY_MEDIUM, calculate_risk
from app.detection.alert_manager import (
    clear_alerts,
    count_active_alerts,
    get_alert_by_id,
    get_alerts,
    process_findings,
    query_alerts,
)
from app.detection.event_types import EVENT_LOGIN_FAILURE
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


@pytest.fixture
def client(app):
    return app.test_client()


def test_process_findings_persists_all_alert_fields_and_redacts_secrets(app):
    """
    Step 4.9 Check:
    process_findings persists SecurityAlert records to DB with all incident metadata,
    and redacts any sensitive keys inside evidence.
    """
    with app.app_context():
        user = User(
            username="alert_target",
            email="alert_target@example.com",
            password_hash=hash_password("copper-harbor-velvet-lantern"),
            password_algorithm="argon2id",
        )
        db.session.add(user)
        db.session.commit()

        finding = DetectionFinding(
            rule_name="brute_force_account",
            alert_type="BRUTE_FORCE",
            description="Repeated failed login attempts detected",
            base_points=60,
            source_ip="203.0.113.55",
            target_user_id=user.id,
            evidence={
                "failed_attempts": 5,
                "window_minutes": 5,
                "password": "ShouldNeverBeStored!",
            },
        )
        risk = calculate_risk([finding])
        created = process_findings([finding], risk)

        assert len(created) == 1
        alert = created[0]
        assert alert["alert_type"] == "BRUTE_FORCE"
        assert alert["severity"] == SEVERITY_HIGH
        assert alert["risk_score"] == 60
        assert alert["source_ip"] == "203.0.113.55"
        assert alert["target_user_id"] == user.id
        assert alert["status"] == ALERT_STATUS_OPEN
        assert alert["incident_key"] == f"BRUTE_FORCE:{user.id}:203.0.113.55"
        assert alert["event_count"] == 5
        assert alert["first_seen"] is not None
        assert alert["last_seen"] is not None
        assert alert["created_at"] is not None
        assert alert["updated_at"] is not None
        assert alert["updated_by"] is None
        assert alert["resolved_at"] is None
        assert alert["evidence"]["password"] == "[REDACTED]"

        # Verify persisted directly in SQLAlchemy SecurityAlert table
        db_row = db.session.get(SecurityAlert, alert["id"])
        assert db_row is not None
        assert db_row.alert_type == "BRUTE_FORCE"
        assert db_row.risk_score == 60
        assert get_alert_by_id(alert["id"])["id"] == alert["id"]


def test_query_alerts_filtering_pagination_and_active_count(app):
    """Alerts support filtering by status/alert_type/severity, pagination, and active counting."""
    with app.app_context():
        now = datetime.now(timezone.utc)
        rows = [
            SecurityAlert(
                alert_type="BRUTE_FORCE",
                severity=SEVERITY_HIGH,
                risk_score=60,
                source_ip="198.51.100.1",
                description="BF open",
                evidence={"failed_attempts": 5},
                status=ALERT_STATUS_OPEN,
                incident_key="BRUTE_FORCE:1:198.51.100.1",
                event_count=5,
                created_at=now,
            ),
            SecurityAlert(
                alert_type="CREDENTIAL_STUFFING",
                severity=SEVERITY_MEDIUM,
                risk_score=40,
                source_ip="198.51.100.2",
                description="CS investigating",
                evidence={"distinct_accounts": 10},
                status=ALERT_STATUS_INVESTIGATING,
                incident_key="CREDENTIAL_STUFFING:unknown:198.51.100.2",
                event_count=10,
                created_at=now,
            ),
            SecurityAlert(
                alert_type="PASSWORD_SPRAY",
                severity=SEVERITY_MEDIUM,
                risk_score=45,
                source_ip=None,
                description="Spray resolved",
                evidence={"distinct_accounts": 6},
                status=ALERT_STATUS_RESOLVED,
                incident_key="PASSWORD_SPRAY:unknown:unknown",
                event_count=6,
                created_at=now,
                resolved_at=now,
            ),
        ]
        db.session.add_all(rows)
        db.session.commit()

        assert count_active_alerts() == 2

        med_alerts, med_total = query_alerts(severity=SEVERITY_MEDIUM)
        assert med_total == 2
        assert len(med_alerts) == 2

        paged, all_total = query_alerts(limit=2, offset=1)
        assert all_total == 3
        assert len(paged) == 2

        assert len(get_alerts(status=ALERT_STATUS_OPEN, alert_type="BRUTE_FORCE")) == 1


def test_admin_alerts_endpoints_and_detector_persistence(client, app):
    """
    Running detector on failed logins stores a DB SecurityAlert readable via
    GET /api/alerts, GET /api/alerts/<id>, and /api/dashboard/summary for admins only.
    """
    with app.app_context():
        admin = User(
            username="sec_admin",
            email="sec_admin@example.com",
            password_hash=hash_password("obsidian-forest-lantern-tide"),
            password_algorithm="argon2id",
            role="admin",
        )
        regular = User(
            username="normal_user",
            email="normal_user@example.com",
            password_hash=hash_password("silver-beacon-cedar-harbor"),
            password_algorithm="argon2id",
            role="user",
        )
        db.session.add_all([admin, regular])
        db.session.commit()

        _, admin_token = create_session(admin.id, ip_address="127.0.0.1", user_agent="Admin")
        _, user_token = create_session(regular.id, ip_address="127.0.0.1", user_agent="Browser")

        # Trigger 5 failed logins -> creates persisted BRUTE_FORCE alert
        for _ in range(5):
            record_security_event(
                EVENT_LOGIN_FAILURE,
                user_id=regular.id,
                raw_identifier=regular.username,
                source_ip="203.0.113.88",
                success=False,
            )

    # Regular user forbidden
    forbidden_res = client.get(
        "/api/alerts",
        headers={"Authorization": f"Bearer {user_token}"},
    )
    assert forbidden_res.status_code == 403

    # Admin lists alerts filtered by severity=HIGH
    list_res = client.get(
        "/api/alerts?severity=HIGH",
        headers={"Authorization": f"Bearer {admin_token}"},
    )
    assert list_res.status_code == 200
    body = list_res.get_json()
    assert body["total"] == 1
    alert_id = body["alerts"][0]["id"]

    # Admin inspects single alert detail
    detail_res = client.get(
        f"/api/alerts/{alert_id}",
        headers={"Authorization": f"Bearer {admin_token}"},
    )
    assert detail_res.status_code == 200
    detail = detail_res.get_json()["alert"]
    assert detail["alert_type"] == "BRUTE_FORCE"
    assert detail["evidence"]["failed_attempts"] == 5

    # Missing alert returns 404
    assert client.get(
        "/api/alerts/999999",
        headers={"Authorization": f"Bearer {admin_token}"},
    ).status_code == 404

    # Dashboard summary counts persisted active alerts
    dash_res = client.get(
        "/api/dashboard/summary",
        headers={"Authorization": f"Bearer {admin_token}"},
    )
    assert dash_res.status_code == 200
    assert dash_res.get_json()["active_alerts"] == 1
