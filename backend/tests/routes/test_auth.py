"""Tests for /api/auth/* (signup, login, me)."""


def test_signup_creates_account(client):
    resp = client.post('/api/auth/signup', json={'email': 'a@example.com', 'password': 'correct-horse'})
    assert resp.status_code == 201
    data = resp.get_json()
    assert data['success'] is True
    assert data['token']
    assert data['user']['email'] == 'a@example.com'
    assert data['user']['credit_balance'] == 0
    assert data['user']['subscription'] is None


def test_signup_rejects_invalid_email(client):
    resp = client.post('/api/auth/signup', json={'email': 'not-an-email', 'password': 'correct-horse'})
    assert resp.status_code == 400


def test_signup_rejects_short_password(client):
    resp = client.post('/api/auth/signup', json={'email': 'b@example.com', 'password': 'short'})
    assert resp.status_code == 400


def test_signup_rejects_duplicate_email(client):
    client.post('/api/auth/signup', json={'email': 'dup@example.com', 'password': 'correct-horse'})
    resp = client.post('/api/auth/signup', json={'email': 'dup@example.com', 'password': 'another-pass'})
    assert resp.status_code == 409


def test_login_succeeds_with_correct_password(client):
    client.post('/api/auth/signup', json={'email': 'c@example.com', 'password': 'correct-horse'})
    resp = client.post('/api/auth/login', json={'email': 'c@example.com', 'password': 'correct-horse'})
    assert resp.status_code == 200
    assert resp.get_json()['token']


def test_login_rejects_wrong_password(client):
    client.post('/api/auth/signup', json={'email': 'd@example.com', 'password': 'correct-horse'})
    resp = client.post('/api/auth/login', json={'email': 'd@example.com', 'password': 'wrong-password'})
    assert resp.status_code == 401


def test_login_rejects_nonexistent_email(client):
    resp = client.post('/api/auth/login', json={'email': 'nobody@example.com', 'password': 'whatever123'})
    assert resp.status_code == 401


def test_me_requires_auth(client):
    resp = client.get('/api/auth/me')
    assert resp.status_code == 401


def test_me_returns_profile_with_valid_token(client):
    signup = client.post('/api/auth/signup', json={'email': 'e@example.com', 'password': 'correct-horse'})
    token = signup.get_json()['token']

    resp = client.get('/api/auth/me', headers={'Authorization': f'Bearer {token}'})
    assert resp.status_code == 200
    assert resp.get_json()['user']['email'] == 'e@example.com'


def test_signup_email_is_case_and_whitespace_normalized(client):
    client.post('/api/auth/signup', json={'email': '  Mixed@Example.com  ', 'password': 'correct-horse'})
    resp = client.post('/api/auth/login', json={'email': 'mixed@example.com', 'password': 'correct-horse'})
    assert resp.status_code == 200
