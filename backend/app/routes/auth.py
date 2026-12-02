"""
Account Endpoints: signup, login, current-user profile.

Builds on the existing JWT scaffolding in app.security.auth (token
creation/validation was already there; this adds the account/password
layer and the database-backed user it was missing).
"""

import re

from flask import Blueprint, request, jsonify

from app.models import db, User
from app.models.billing import get_credit_balance
from app.security.auth import get_auth_manager, require_auth, get_current_user
from app.security.rate_limiter import rate_limit
from werkzeug.security import generate_password_hash, check_password_hash

auth_bp = Blueprint('auth', __name__, url_prefix='/api/auth')

# A precomputed hash of a value nobody will ever type, used to make a
# failed login for a non-existent email take the same time as a wrong
# password for a real one (otherwise response timing leaks which
# emails are registered).
_DUMMY_PASSWORD_HASH = generate_password_hash('not-a-real-password-used-for-timing-only')

EMAIL_PATTERN = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
MIN_PASSWORD_LENGTH = 8


def _validate_signup_input(data):
    email = (data or {}).get('email', '').strip().lower()
    password = (data or {}).get('password', '')

    if not email or not EMAIL_PATTERN.match(email):
        return None, None, "A valid email address is required"
    if len(password) < MIN_PASSWORD_LENGTH:
        return None, None, f"Password must be at least {MIN_PASSWORD_LENGTH} characters"

    return email, password, None


@auth_bp.route('/signup', methods=['POST'])
@rate_limit(limit_type='ip')  # tightened below in rate_limiter.py endpoint_limits
def signup():
    """POST /api/auth/signup {"email": "...", "password": "..."} -> {"token": ..., "user": {...}}"""
    data = request.get_json(silent=True) or {}
    email, password, error = _validate_signup_input(data)
    if error:
        return jsonify({'success': False, 'error': error}), 400

    if User.query.filter_by(email=email).first() is not None:
        # Deliberately vague - don't confirm which emails are registered
        return jsonify({'success': False, 'error': 'Could not create account with those details'}), 409

    user = User(email=email, roles='user')
    user.set_password(password)
    db.session.add(user)
    db.session.commit()

    token = get_auth_manager().create_token(str(user.id), user.email, user.role_list())
    return jsonify({
        'success': True,
        'token': token,
        'user': user.to_public_dict(credit_balance=get_credit_balance(user.id)),
    }), 201


@auth_bp.route('/login', methods=['POST'])
@rate_limit(limit_type='ip')  # tightened below in rate_limiter.py endpoint_limits
def login():
    """POST /api/auth/login {"email": "...", "password": "..."} -> {"token": ..., "user": {...}}"""
    data = request.get_json(silent=True) or {}
    email = (data.get('email') or '').strip().lower()
    password = data.get('password') or ''

    user = User.query.filter_by(email=email).first()

    # Always run a password hash comparison, even when no such user
    # exists, so response timing can't be used to enumerate emails.
    if user is not None:
        password_ok = user.check_password(password)
    else:
        check_password_hash(_DUMMY_PASSWORD_HASH, password)
        password_ok = False

    if user is None or not user.is_active or not password_ok:
        return jsonify({'success': False, 'error': 'Invalid email or password'}), 401

    token = get_auth_manager().create_token(str(user.id), user.email, user.role_list())
    return jsonify({
        'success': True,
        'token': token,
        'user': user.to_public_dict(credit_balance=get_credit_balance(user.id)),
    }), 200


@auth_bp.route('/me', methods=['GET'])
@rate_limit(limit_type='ip')
@require_auth
def me():
    """GET /api/auth/me -> the authenticated user's profile"""
    token_user = get_current_user()
    user = db.session.get(User, int(token_user['sub']))
    if user is None:
        return jsonify({'success': False, 'error': 'User not found'}), 404

    return jsonify({
        'success': True,
        'user': user.to_public_dict(credit_balance=get_credit_balance(user.id)),
    }), 200
