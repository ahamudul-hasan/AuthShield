from datetime import datetime, timezone
from app.extensions import db
from sqlalchemy.dialects.postgresql import JSONB

ALERT_STATUS_OPEN = "OPEN"
ALERT_STATUS_INVESTIGATING = "INVESTIGATING"
ALERT_STATUS_RESOLVED = "RESOLVED"
ALERT_STATUS_DISMISSED = "DISMISSED"

VALID_ALERT_STATUSES = frozenset({
    ALERT_STATUS_OPEN,
    ALERT_STATUS_INVESTIGATING,
    ALERT_STATUS_RESOLVED,
    ALERT_STATUS_DISMISSED,
})


class SecurityAlert(db.Model):
    """
    Persisted security incident alert created by the detection engine (Step 4.9).
    Uses JSONB on PostgreSQL and JSON on SQLite for `evidence`.
    """
    __tablename__ = "security_alerts"

    id = db.Column(db.Integer, primary_key=True)
    alert_type = db.Column(db.String(64), nullable=False, index=True)
    severity = db.Column(db.String(16), nullable=False, index=True)
    risk_score = db.Column(db.Integer, nullable=False, default=0)
    source_ip = db.Column(db.String(45), nullable=True, index=True)
    target_user_id = db.Column(
        db.Integer,
        db.ForeignKey("users.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    description = db.Column(db.Text, nullable=False)
    evidence = db.Column(
        db.JSON().with_variant(JSONB(), "postgresql"),
        nullable=False,
        default=dict,
    )
    status = db.Column(db.String(24), nullable=False, default=ALERT_STATUS_OPEN, index=True)
    incident_key = db.Column(db.String(192), nullable=False, index=True)
    event_count = db.Column(db.Integer, nullable=False, default=1)
    first_seen = db.Column(
        db.DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(timezone.utc),
    )
    last_seen = db.Column(
        db.DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(timezone.utc),
    )
    created_at = db.Column(
        db.DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(timezone.utc),
        index=True,
    )
    updated_at = db.Column(
        db.DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(timezone.utc),
    )
    updated_by = db.Column(db.String(64), nullable=True)
    resolved_at = db.Column(db.DateTime(timezone=True), nullable=True)

    target_user = db.relationship(
        "User",
        backref=db.backref("security_alerts", lazy="dynamic", passive_deletes=True),
    )

    def to_dict(self) -> dict:
        """Return JSON-safe representation of the security alert."""
        return {
            "id": self.id,
            "incident_key": self.incident_key,
            "alert_type": self.alert_type,
            "severity": self.severity,
            "risk_score": self.risk_score,
            "source_ip": self.source_ip,
            "target_user_id": self.target_user_id,
            "description": self.description,
            "evidence": self.evidence or {},
            "status": self.status,
            "event_count": self.event_count,
            "first_seen": self.first_seen.isoformat() if self.first_seen else None,
            "last_seen": self.last_seen.isoformat() if self.last_seen else None,
            "created_at": self.created_at.isoformat() if self.created_at else None,
            "updated_at": self.updated_at.isoformat() if self.updated_at else None,
            "updated_by": self.updated_by,
            "resolved_at": self.resolved_at.isoformat() if self.resolved_at else None,
        }
