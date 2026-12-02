"""Tests for the credit ledger (app/models/billing.py)."""

from app.models import db, User
from app.models.billing import get_credit_balance, record_credit_transaction


def _make_user(email='ledger@example.com'):
    user = User(email=email, roles='user')
    user.set_password('correct-horse')
    db.session.add(user)
    db.session.commit()
    return user


def test_new_user_has_zero_balance(app):
    user = _make_user()
    assert get_credit_balance(user.id) == 0


def test_granting_credits_increases_balance(app):
    user = _make_user()
    record_credit_transaction(user.id, 10, 'purchase:credits_10')
    assert get_credit_balance(user.id) == 10


def test_spending_credits_decreases_balance(app):
    user = _make_user()
    record_credit_transaction(user.id, 10, 'purchase:credits_10')
    record_credit_transaction(user.id, -1, 'scan:consume')
    assert get_credit_balance(user.id) == 9


def test_duplicate_external_ref_is_not_double_credited(app):
    """Simulates Stripe redelivering the same webhook event twice."""
    user = _make_user()
    first = record_credit_transaction(user.id, 10, 'purchase:credits_10', external_ref='evt_123')
    second = record_credit_transaction(user.id, 10, 'purchase:credits_10', external_ref='evt_123')

    assert first is True
    assert second is False
    assert get_credit_balance(user.id) == 10


def test_different_external_refs_both_apply(app):
    user = _make_user()
    record_credit_transaction(user.id, 10, 'purchase:credits_10', external_ref='evt_a')
    record_credit_transaction(user.id, 50, 'purchase:credits_50', external_ref='evt_b')
    assert get_credit_balance(user.id) == 60


def test_balances_are_isolated_per_user(app):
    user_a = _make_user('a@example.com')
    user_b = _make_user('b@example.com')
    record_credit_transaction(user_a.id, 10, 'purchase:credits_10')
    assert get_credit_balance(user_a.id) == 10
    assert get_credit_balance(user_b.id) == 0
