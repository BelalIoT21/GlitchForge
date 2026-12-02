"""Shared pytest fixtures: a fresh in-memory-DB Flask app per test."""

import pytest

from app import create_app
from app.models import db as _db
from app.security.rate_limiter import get_rate_limiter


@pytest.fixture(autouse=True)
def _reset_rate_limiter():
    """
    The rate limiter is a module-level singleton, so without this its
    state would leak across tests in the same pytest session - e.g.
    exhausting /api/auth/signup's 5/min limit after a handful of tests
    that have nothing to do with rate limiting.
    """
    limiter = get_rate_limiter()
    limiter._ip_requests.clear()
    limiter._user_requests.clear()
    yield


@pytest.fixture()
def app():
    flask_app = create_app(config_override={
        'SQLALCHEMY_DATABASE_URI': 'sqlite:///:memory:',
        'TESTING': True,
    })
    with flask_app.app_context():
        yield flask_app
        _db.session.remove()
        _db.drop_all()


@pytest.fixture()
def client(app):
    return app.test_client()
