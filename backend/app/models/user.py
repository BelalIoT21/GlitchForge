"""User account model."""

from datetime import datetime, timezone
from typing import List

from werkzeug.security import generate_password_hash, check_password_hash

from app.models import db


def _utcnow():
    return datetime.now(timezone.utc)


class User(db.Model):
    __tablename__ = "users"

    id = db.Column(db.Integer, primary_key=True)
    email = db.Column(db.String(255), unique=True, nullable=False, index=True)
    password_hash = db.Column(db.String(255), nullable=False)
    # Comma-separated role names, matching app.security.rbac.Role values
    # (e.g. "user", "user,analyst"). A plain string rather than a join
    # table - a handful of roles, no need for the extra tables yet.
    roles = db.Column(db.String(255), nullable=False, default="user")
    is_active = db.Column(db.Boolean, nullable=False, default=True)
    stripe_customer_id = db.Column(db.String(255), unique=True, nullable=True, index=True)
    created_at = db.Column(db.DateTime, nullable=False, default=_utcnow)

    subscription = db.relationship(
        "Subscription", back_populates="user", uselist=False, cascade="all, delete-orphan"
    )
    credit_transactions = db.relationship(
        "CreditTransaction", back_populates="user", cascade="all, delete-orphan"
    )

    def set_password(self, raw_password: str) -> None:
        self.password_hash = generate_password_hash(raw_password)

    def check_password(self, raw_password: str) -> bool:
        return check_password_hash(self.password_hash, raw_password)

    def role_list(self) -> List[str]:
        return [r for r in (self.roles or "").split(",") if r]

    def has_active_subscription(self) -> bool:
        return bool(self.subscription and self.subscription.status == "active")

    def to_public_dict(self, credit_balance: int = 0) -> dict:
        return {
            "id": self.id,
            "email": self.email,
            "roles": self.role_list(),
            "created_at": self.created_at.isoformat(),
            "credit_balance": credit_balance,
            "subscription": self.subscription.to_dict() if self.subscription else None,
        }
