"""
Billing Endpoints: Stripe Checkout + webhook.

Every route checks for Stripe configuration first and returns a clear
503 "stripe_not_configured" error instead of crashing when the keys
aren't set - this is expected until a real Stripe account is wired up
via environment variables (STRIPE_SECRET_KEY, STRIPE_WEBHOOK_SECRET,
STRIPE_PRICE_*). Never log or return the secret key itself.
"""

import stripe
from flask import Blueprint, request, jsonify

from app.config import (
    STRIPE_SECRET_KEY,
    STRIPE_PUBLISHABLE_KEY,
    STRIPE_WEBHOOK_SECRET,
    STRIPE_PRICE_PRO_MONTHLY,
    STRIPE_PRICE_CREDITS_10,
    STRIPE_PRICE_CREDITS_50,
)
from app.models import db, User
from app.models.billing import (
    Subscription,
    ProcessedWebhookEvent,
    get_credit_balance,
    record_credit_transaction,
)
from app.security.auth import require_auth, get_current_user
from app.security.rate_limiter import rate_limit
from app.utils.logger import get_logger

billing_bp = Blueprint('billing', __name__, url_prefix='/api/billing')
logger = get_logger('Billing')

# credit pack name -> (Stripe price id, number of scan credits granted)
CREDIT_PACKS = {
    'credits_10': (STRIPE_PRICE_CREDITS_10, 10),
    'credits_50': (STRIPE_PRICE_CREDITS_50, 50),
}


def _stripe_configured() -> bool:
    return bool(STRIPE_SECRET_KEY)


def _not_configured_response():
    return jsonify({
        'success': False,
        'error': 'stripe_not_configured',
        'message': (
            'Payments are not set up yet. Create a Stripe account, grab your test-mode '
            'API keys, and set STRIPE_SECRET_KEY / STRIPE_WEBHOOK_SECRET / STRIPE_PRICE_* '
            'in backend/.env (never commit real keys).'
        ),
    }), 503


@billing_bp.route('/plans', methods=['GET'])
@rate_limit(limit_type='ip')
def plans():
    """GET /api/billing/plans -> which plans/packs are actually purchasable right now"""
    return jsonify({
        'success': True,
        'stripe_configured': _stripe_configured(),
        'publishable_key': STRIPE_PUBLISHABLE_KEY if _stripe_configured() else None,
        'subscription': {
            'plan': 'pro',
            'available': bool(STRIPE_PRICE_PRO_MONTHLY),
        },
        'credit_packs': [
            {'pack': name, 'credits': credits, 'available': bool(price_id)}
            for name, (price_id, credits) in CREDIT_PACKS.items()
        ],
    }), 200


def _get_or_create_stripe_customer(user: User) -> str:
    if user.stripe_customer_id:
        return user.stripe_customer_id

    customer = stripe.Customer.create(email=user.email, metadata={'user_id': str(user.id)})
    user.stripe_customer_id = customer.id
    db.session.commit()
    return customer.id


@billing_bp.route('/checkout', methods=['POST'])
@rate_limit(limit_type='ip')
@require_auth
def checkout():
    """
    POST /api/billing/checkout {"type": "subscription"} or {"type": "credits", "pack": "credits_10"}
    -> {"checkout_url": "..."} to redirect the browser to
    """
    if not _stripe_configured():
        return _not_configured_response()

    stripe.api_key = STRIPE_SECRET_KEY
    token_user = get_current_user()
    user = db.session.get(User, int(token_user['sub']))
    if user is None:
        return jsonify({'success': False, 'error': 'User not found'}), 404

    data = request.get_json(silent=True) or {}
    purchase_type = data.get('type')
    frontend_base = request.headers.get('Origin') or request.host_url.rstrip('/')

    try:
        customer_id = _get_or_create_stripe_customer(user)

        if purchase_type == 'subscription':
            if not STRIPE_PRICE_PRO_MONTHLY:
                return jsonify({'success': False, 'error': 'Subscription plan not configured'}), 503
            session = stripe.checkout.Session.create(
                customer=customer_id,
                mode='subscription',
                line_items=[{'price': STRIPE_PRICE_PRO_MONTHLY, 'quantity': 1}],
                success_url=f"{frontend_base}/billing/success",
                cancel_url=f"{frontend_base}/billing/cancelled",
                metadata={'user_id': str(user.id), 'purchase_type': 'subscription'},
            )
        elif purchase_type == 'credits':
            pack = data.get('pack')
            price_id, credits = CREDIT_PACKS.get(pack, (None, None))
            if not price_id:
                return jsonify({'success': False, 'error': f"Unknown or unconfigured credit pack '{pack}'"}), 400
            session = stripe.checkout.Session.create(
                customer=customer_id,
                mode='payment',
                line_items=[{'price': price_id, 'quantity': 1}],
                success_url=f"{frontend_base}/billing/success",
                cancel_url=f"{frontend_base}/billing/cancelled",
                metadata={'user_id': str(user.id), 'purchase_type': 'credits', 'pack': pack, 'credits': str(credits)},
            )
        else:
            return jsonify({'success': False, 'error': "'type' must be 'subscription' or 'credits'"}), 400

        return jsonify({'success': True, 'checkout_url': session.url}), 200

    except stripe.error.StripeError as e:
        logger.error(f"Stripe checkout error: {e}")
        return jsonify({'success': False, 'error': 'Could not start checkout', 'message': str(e)}), 502


@billing_bp.route('/webhook', methods=['POST'])
@rate_limit(limit_type='ip')
def webhook():
    """
    POST /api/billing/webhook - Stripe sends events here.

    Configure this URL in the Stripe Dashboard (or `stripe listen` for
    local testing) once STRIPE_WEBHOOK_SECRET is set.
    """
    if not _stripe_configured() or not STRIPE_WEBHOOK_SECRET:
        return _not_configured_response()

    stripe.api_key = STRIPE_SECRET_KEY
    payload = request.data
    sig_header = request.headers.get('Stripe-Signature', '')

    try:
        event = stripe.Webhook.construct_event(payload, sig_header, STRIPE_WEBHOOK_SECRET)
    except (ValueError, stripe.error.SignatureVerificationError):
        return jsonify({'success': False, 'error': 'Invalid webhook signature'}), 400

    # Idempotency: Stripe redelivers events, sometimes more than once.
    # A second delivery of the same event id must be a safe no-op.
    if ProcessedWebhookEvent.query.get(event['id']) is not None:
        return jsonify({'success': True, 'duplicate': True}), 200

    obj = event['data']['object']

    if event['type'] == 'checkout.session.completed':
        _handle_checkout_completed(obj)
    elif event['type'] in ('customer.subscription.updated', 'customer.subscription.created'):
        _handle_subscription_updated(obj)
    elif event['type'] == 'customer.subscription.deleted':
        _handle_subscription_deleted(obj)
    # Other event types are intentionally ignored - only handling what
    # the two purchase flows above actually need.

    db.session.add(ProcessedWebhookEvent(stripe_event_id=event['id'], event_type=event['type']))
    db.session.commit()
    return jsonify({'success': True}), 200


def _handle_checkout_completed(session: dict) -> None:
    metadata = session.get('metadata', {}) or {}
    user_id = metadata.get('user_id')
    if not user_id:
        logger.warning("checkout.session.completed with no user_id in metadata")
        return

    if metadata.get('purchase_type') == 'credits':
        credits = int(metadata.get('credits', 0))
        if credits > 0:
            record_credit_transaction(
                user_id=int(user_id),
                amount=credits,
                reason=f"purchase:{metadata.get('pack', 'credits')}",
                external_ref=session.get('id'),
            )
    # Subscriptions are activated via customer.subscription.updated/created
    # instead, since that event carries the actual subscription status.


def _handle_subscription_updated(sub: dict) -> None:
    user = User.query.filter_by(stripe_customer_id=sub.get('customer')).first()
    if user is None:
        logger.warning(f"Subscription event for unknown Stripe customer {sub.get('customer')}")
        return

    from datetime import datetime, timezone

    period_end = sub.get('current_period_end')
    existing = Subscription.query.filter_by(user_id=user.id).first()
    if existing is None:
        existing = Subscription(user_id=user.id, stripe_subscription_id=sub['id'])
        db.session.add(existing)

    existing.stripe_subscription_id = sub['id']
    existing.plan = 'pro'
    existing.status = sub.get('status', 'incomplete')
    existing.current_period_end = (
        datetime.fromtimestamp(period_end, tz=timezone.utc) if period_end else None
    )
    db.session.commit()


def _handle_subscription_deleted(sub: dict) -> None:
    existing = Subscription.query.filter_by(stripe_subscription_id=sub.get('id')).first()
    if existing is not None:
        existing.status = 'canceled'
        db.session.commit()
