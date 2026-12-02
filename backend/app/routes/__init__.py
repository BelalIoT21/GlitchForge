"""
Route blueprint registration
"""

from app.routes.health import health_bp
from app.routes.scan import scan_bp
from app.routes.ownership import ownership_bp
from app.routes.auth import auth_bp
from app.routes.billing import billing_bp


def register_blueprints(app):
    """Register all route blueprints with the app."""
    app.register_blueprint(health_bp)
    app.register_blueprint(scan_bp)
    app.register_blueprint(ownership_bp)
    app.register_blueprint(auth_bp)
    app.register_blueprint(billing_bp)
