"""
Tests for /api/billing/* without real Stripe keys configured (the
expected state until the user sets one up) - every route must fail
gracefully with a clear "not configured" error, never crash.
"""


def _signup_and_token(client, email='billing@example.com'):
    resp = client.post('/api/auth/signup', json={'email': email, 'password': 'correct-horse'})
    return resp.get_json()['token']


def test_plans_reports_not_configured(client):
    resp = client.get('/api/billing/plans')
    assert resp.status_code == 200
    data = resp.get_json()
    assert data['stripe_configured'] is False
    assert data['publishable_key'] is None


def test_checkout_requires_auth(client):
    resp = client.post('/api/billing/checkout', json={'type': 'subscription'})
    assert resp.status_code == 401


def test_checkout_without_stripe_configured_returns_503(client):
    token = _signup_and_token(client)
    resp = client.post(
        '/api/billing/checkout',
        json={'type': 'subscription'},
        headers={'Authorization': f'Bearer {token}'},
    )
    assert resp.status_code == 503
    assert resp.get_json()['error'] == 'stripe_not_configured'


def test_webhook_without_stripe_configured_returns_503(client):
    resp = client.post('/api/billing/webhook', data=b'{}', content_type='application/json')
    assert resp.status_code == 503
