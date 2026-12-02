"""
Domain Ownership Verification Endpoints

GlitchForge only scans domains the requester has proven control over
(see app/security/ownership.py for the verification mechanics).
"""

from flask import Blueprint, request, jsonify

from app.security.ownership import (
    normalize_hostname,
    create_challenge,
    verify_challenge,
    get_verification_status,
)
from app.security.ssrf_guard import is_safe_scan_target
from app.security.rate_limiter import rate_limit

ownership_bp = Blueprint('ownership', __name__, url_prefix='/api/ownership')


def _resolve_hostname(data):
    """Shared validation: extract+validate hostname from a request body."""
    if not isinstance(data, dict) or not data.get('url'):
        return None, (jsonify({'success': False, 'error': "'url' is required"}), 400)

    url = data['url']
    is_safe, reason = is_safe_scan_target(url)
    if not is_safe:
        return None, (jsonify({'success': False, 'error': reason}), 400)

    hostname = normalize_hostname(url)
    if not hostname:
        return None, (jsonify({'success': False, 'error': 'Could not parse a hostname from the URL'}), 400)

    return hostname, None


@ownership_bp.route('/status', methods=['GET'])
@rate_limit(limit_type='ip')
def status():
    """GET /api/ownership/status?url=... -> current verification status for a hostname"""
    url = request.args.get('url', '')
    hostname, error_response = _resolve_hostname({'url': url})
    if error_response:
        return error_response

    return jsonify(get_verification_status(hostname)), 200


@ownership_bp.route('/challenge', methods=['POST'])
@rate_limit(limit_type='ip')
def challenge():
    """POST /api/ownership/challenge {"url": "..."} -> a new verification token + proof methods"""
    data = request.get_json(silent=True) or {}
    _, error_response = _resolve_hostname(data)
    if error_response:
        return error_response

    return jsonify({'success': True, **create_challenge(data['url'])}), 200


@ownership_bp.route('/verify', methods=['POST'])
@rate_limit(limit_type='ip')
def verify():
    """POST /api/ownership/verify {"url": "..."} -> attempt to confirm a pending challenge"""
    data = request.get_json(silent=True) or {}
    hostname, error_response = _resolve_hostname(data)
    if error_response:
        return error_response

    result = verify_challenge(hostname)
    return jsonify({'success': True, **result}), 200
