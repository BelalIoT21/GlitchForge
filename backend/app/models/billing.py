"""
Billing models: subscriptions and the pay-per-scan credit ledger.

Credits are tracked as an append-only ledger (every grant and every
spend is its own row) rather than a single mutable balance column.
This makes the balance auditable (you can see exactly where credits
came from and went) and makes Stripe webhook handling idempotent:
before inserting a transaction for a given Stripe event/payment, check
whether one already exists for that id (Stripe delivers webhooks at
least once, sometimes more than once, and must never double-credit).
"""

from datetime import datetime, timezone

from app.models import db


def _utcnow():
    return datetime.now(timezone.utc)


class Subscription(db.Model):
    __tablename__ = "subscriptions"

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id"), unique=True, nullable=False)
    stripe_subscription_id = db.Column(db.String(255), unique=True, nullable=False)
    plan = db.Column(db.String(50), nullable=False, default="pro")
    status = db.Column(db.String(50), nullable=False, default="incomplete")
    current_period_end = db.Column(db.DateTime, nullable=True)
    created_at = db.Column(db.DateTime, nullable=False, default=_utcnow)
    updated_at = db.Column(db.DateTime, nullable=False, default=_utcnow, onupdate=_utcnow)

    user = db.relationship("User", back_populates="subscription")

    def to_dict(self) -> dict:
        return {
            "plan": self.plan,
            "status": self.status,
            "current_period_end": self.current_period_end.isoformat() if self.current_period_end else None,
        }


class CreditTransaction(db.Model):
    __tablename__ = "credit_transactions"

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False, index=True)
    amount = db.Column(db.Integer, nullable=False)  # positive = grant/purchase, negative = spend
    reason = db.Column(db.String(100), nullable=False)  # e.g. "purchase:credits_10", "scan:consume"
    # Dedup key for anything originating from Stripe (a payment intent,
    # checkout session, etc.) - unique so a re-delivered webhook can't
    # insert the same grant twice.
    external_ref = db.Column(db.String(255), unique=True, nullable=True, index=True)
    created_at = db.Column(db.DateTime, nullable=False, default=_utcnow)

    user = db.relationship("User", back_populates="credit_transactions")


class ProcessedWebhookEvent(db.Model):
    """
    Dedup table for Stripe webhook events in general (subscription
    status changes, not just credit grants). Primary key is Stripe's
    own event id, so a second delivery of the same event is a no-op.
    """
    __tablename__ = "processed_webhook_events"

    stripe_event_id = db.Column(db.String(255), primary_key=True)
    event_type = db.Column(db.String(100), nullable=False)
    processed_at = db.Column(db.DateTime, nullable=False, default=_utcnow)


def get_credit_balance(user_id: int) -> int:
    """Sum of the credit ledger for a user - the source of truth for their balance."""
    total = db.session.query(
        db.func.coalesce(db.func.sum(CreditTransaction.amount), 0)
    ).filter(CreditTransaction.user_id == user_id).scalar()
    return int(total or 0)


def record_credit_transaction(user_id: int, amount: int, reason: str, external_ref: str = None) -> bool:
    """
    Append a credit ledger entry. Returns False (no-op) if external_ref
    is given and already recorded - this is what makes granting credits
    from a Stripe webhook idempotent.
    """
    if external_ref is not None:
        existing = CreditTransaction.query.filter_by(external_ref=external_ref).first()
        if existing is not None:
            return False

    db.session.add(CreditTransaction(
        user_id=user_id, amount=amount, reason=reason, external_ref=external_ref
    ))
    db.session.commit()
    return True
