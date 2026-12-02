"""
Database models (Flask-SQLAlchemy).

SQLite by default (app.config.DATABASE_URL) - swapping to Postgres
later is a config change, not a rewrite, since all access goes
through SQLAlchemy rather than raw SQL.
"""

from flask_sqlalchemy import SQLAlchemy

db = SQLAlchemy()

# Import models so they register with SQLAlchemy's metadata when this
# package is imported (needed for db.create_all() to see them). Models
# themselves do `from app.models import db`, which works because `db`
# is already assigned above by the time these imports run.
from app.models.user import User  # noqa: E402,F401
from app.models.billing import (  # noqa: E402,F401
    Subscription,
    CreditTransaction,
    ProcessedWebhookEvent,
    get_credit_balance,
    record_credit_transaction,
)
