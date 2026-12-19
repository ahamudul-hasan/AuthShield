from datetime import datetime, timezone
from app.extensions import db
from sqlalchemy.dialects.postgresql import JSONB

ACTION_TEMP_IP_BLOCK = "TEMP_IP_BLOCK"
ACTION_TIGHTEN_RATE_LIMIT = "TIGHTEN_RATE_LIMIT"
ACTION_FLAG_ACCOUNT_REVIEW = "FLAG_ACCOUNT_REVIEW"
ACTION_ADMIN_NOTIFY = "ADMIN_NOTIFY"

DEFENSE_STATUS_ACTIVE = "ACTIVE"
DEFENSE_STATUS_REVERSED = "REVERSED"
DEFENSE_STATUS_EXPIRED = "EXPIRED"


class DefenseAction(db.Model):
    """
    Persisted automated or manual defensive response record (Step 5.4).
    Supports temporary expiration, audit attribution, and explicit reversal/unban.
    """
    __tablename__ = "defense_actions"

    id = db.Column(db.Integer, primary_key=True)
    action_type = db.Column(db.String(48), nullable=False, index=True)
    status = db.Column(db.String(24), nullable=False, default=DEFENSE_STATUS_ACTIVE, index=True)
    source_ip = db.Column(db.String(45), nullable=True, index=True)
    target_user_id = db.Column(
        db.Integer,
        db.ForeignKey("users.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    alert_id = db.Column(
        db.Integer,
        db.ForeignKey("security_alerts.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    risk_score = db.Column(db.Integer, nullable=False, default=0)
    reason = db.Column(db.String(255), nullable=False)
    details = db.Column(
        db.JSON().with_variant(JSONB(), "postgresql"),
        nullable=False,
        default=dict,
    )
    created_at = db.Column(
        db.DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(timezone.utc),
        index=True,
    )
    expires_at = db.Column(db.DateTime(timezone=True), nullable=True, index=True)
    created_by = db.Column(db.String(64), nullable=False, default="auto_responder")
    reversed_at = db.Column(db.DateTime(timezone=True), nullable=True)
    reversed_by = db.Column(db.String(64), nullable=True)
    reversal_reason = db.Column(db.String(255), nullable=True)

    def to_dict(self) -> dict:
        """Return JSON-safe representation of the defense action."""
        return {
            "id": self.id,
            "action_type": self.action_type,
            "status": self.status,
            "source_ip": self.source_ip,
            "target_user_id": self.target_user_id,
            "alert_id": self.alert_id,
            "risk_score": self.risk_score,
            "reason": self.reason,
            "details": self.details or {},
            "created_at": self.created_at.isoformat() if self.created_at else None,
            "expires_at": self.expires_at.isoformat() if self.expires_at else None,
            "created_by": self.created_by,
            "reversed_at": self.reversed_at.isoformat() if self.reversed_at else None,
            "reversed_by": self.reversed_by,
            "reversal_reason": self.reversal_reason,
        }
