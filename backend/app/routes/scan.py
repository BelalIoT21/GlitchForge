"""
Scan endpoints with real-time progress streaming

Security features:
- Rate limiting on all endpoints
- Input validation and sanitization
- Optional authentication support
"""

import os
import time
import uuid
import queue
import threading
from flask import Blueprint, request, jsonify, Response

from app.services.engine import get_engine, _get_vuln_metadata
from app.services.progress import get_progress_manager, ScanPhase
from app.core.scanner.base_scanner import VulnerabilityType

# Import security decorators
from app.security.rate_limiter import rate_limit
from app.security.validation import (
    ScanRequestSchema,
    validate_request,
    sanitize_url,
    sanitize_cookies
)
from app.security.auth import optional_auth, get_current_user
from app.security.ssrf_guard import is_safe_scan_target
from app.security.ownership import normalize_hostname, is_domain_verified
from app.services.scan_cache import fingerprint, get_scan_cache
from app.services.observability import get_metrics
from app.config import REQUIRE_PAYMENT
from app.models import db, User
from app.models.billing import get_credit_balance, record_credit_transaction

scan_bp = Blueprint('scan', __name__, url_prefix='/api')

# Ownership verification is required by default - a scan target must be
# proven owned via /api/ownership before GlitchForge will exploit it.
# Set to "false" only for local development (e.g. scanning a DVWA
# container you're running yourself).
REQUIRE_OWNERSHIP_VERIFICATION = os.getenv('REQUIRE_OWNERSHIP_VERIFICATION', 'true').lower() != 'false'


def _check_payment_allowed():
    """
    Gate on an active subscription or spare scan credits - OFF by
    default (app.config.REQUIRE_PAYMENT) so scanning stays free during
    development. When it's on, requires sign-in.

    Returns (denied_response_or_None, consume_credit_fn_or_None). Call
    the returned consume function only after the scan actually
    succeeds - a failed scan shouldn't cost the user a credit.
    """
    if not REQUIRE_PAYMENT:
        return None, None

    token_user = get_current_user()
    if not token_user:
        return (jsonify({
            'success': False,
            'error': 'login_required',
            'message': 'Sign in to run a scan.'
        }), 401), None

    user = db.session.get(User, int(token_user['sub']))
    if user is None:
        return (jsonify({'success': False, 'error': 'login_required'}), 401), None

    if user.has_active_subscription():
        return None, None  # unlimited under an active subscription

    if get_credit_balance(user.id) <= 0:
        return (jsonify({
            'success': False,
            'error': 'no_credits',
            'message': 'No scan credits remaining. Buy more credits or subscribe to Pro.'
        }), 402), None

    def consume():
        record_credit_transaction(user.id, -1, 'scan:consume')

    return None, consume


def _check_scan_allowed(url: str):
    """
    Shared SSRF + ownership gate for both scan endpoints.

    Returns None if the scan may proceed, or a (response, status) tuple
    to return immediately otherwise.
    """
    is_safe, reason = is_safe_scan_target(url)
    if not is_safe:
        return jsonify({'success': False, 'error': 'unsafe_target', 'message': reason}), 400

    if REQUIRE_OWNERSHIP_VERIFICATION:
        hostname = normalize_hostname(url)
        if not hostname or not is_domain_verified(hostname):
            return jsonify({
                'success': False,
                'error': 'ownership_not_verified',
                'message': (
                    f"GlitchForge performs real exploitation and can only scan domains "
                    f"you've proven you own. Verify '{hostname}' first via "
                    f"POST /api/ownership/challenge, then /api/ownership/verify."
                ),
            }), 403

    return None


@scan_bp.route('/scan', methods=['POST'])
@rate_limit(limit_type='ip')  # 10 requests per minute (defined in rate_limiter.py)
@validate_request(ScanRequestSchema)  # Validate input against schema
@optional_auth  # Extract user if authenticated (not required)
def scan():
    """
    Main scanning endpoint with full ML analysis

    POST /api/scan
    Body: {
        "url": "http://example.com",           // Required: URL to scan
        "scan_types": ["sql", "xss", "csrf"],  // Optional: types to scan for
        "cookies": {"PHPSESSID": "abc123"},    // Optional: session cookies
        "crawl": true,                         // Optional: crawl site for URLs
        "max_urls": 20                         // Optional: max URLs when crawling
    }

    Rate limit: 10 requests per minute per IP
    """
    try:
        data = request.get_json()

        # Sanitize inputs (validation already done by decorator)
        url = sanitize_url(data['url'])
        scan_types = data.get('scan_types', ['sql', 'xss', 'csrf'])
        cookies = data.get('cookies', None)
        crawl = data.get('crawl', False)
        max_urls = data.get('max_urls', 20)

        # SSRF + ownership-verification gate
        denied = _check_scan_allowed(url)
        if denied:
            return denied

        # Sanitize cookies if provided
        if cookies:
            cookies = sanitize_cookies(cookies)

        # Idempotency + caching: an identical in-flight request is
        # rejected rather than duplicated; an identical recently-completed
        # request is served from cache instantly.
        cache = get_scan_cache()
        cache_key = fingerprint(url, scan_types, cookies, crawl, max_urls)
        outcome, cached_result = cache.begin(cache_key)

        metrics = get_metrics()

        if outcome == "cached":
            metrics.increment('cache_hits')
            return jsonify({**cached_result, 'cached': True}), 200
        if outcome == "duplicate":
            return jsonify({
                'success': False,
                'error': 'scan_already_in_progress',
                'message': 'An identical scan (same URL, scan types, and cookies) is already running. '
                            'Please wait for it to finish before retrying.'
            }), 409

        # Subscription/credits gate (no-op unless REQUIRE_PAYMENT is on).
        # Checked only once we know real work is about to happen - a
        # cache hit above never reaches here, so it never costs a credit.
        payment_denied, consume_credit = _check_payment_allowed()
        if payment_denied:
            cache.release(cache_key)
            return payment_denied

        # Log scan request (useful for audit trail)
        user = get_current_user()
        user_info = user.get('email') if user else 'anonymous'
        print(f"[SCAN] User: {user_info} | URL: {url} | Types: {scan_types}")

        engine = get_engine()
        metrics.increment('scans_started')
        scan_start = time.time()

        try:
            if crawl:
                print(f"Site scan (crawl): {url} (max {max_urls} URLs)")
                if cookies:
                    print(f"Using authenticated session with {len(cookies)} cookies")
                results = engine.scan_site_and_analyze(url, scan_types, cookies, max_urls)
            else:
                print(f"Scanning {url}...")
                if cookies:
                    print(f"Using authenticated session with {len(cookies)} cookies")
                results = engine.scan_and_analyze(url, scan_types, cookies)
        except Exception:
            cache.release(cache_key)
            metrics.increment('scans_failed')
            raise

        cache.complete(cache_key, results)
        metrics.increment('scans_completed')
        metrics.record_scan_duration(time.time() - scan_start)
        if consume_credit:
            consume_credit()
        return jsonify(results), 200

    except Exception as e:
        print(f"Error: {e}")
        import traceback
        traceback.print_exc()
        return jsonify({
            'success': False,
            'error': 'An error occurred during scanning',
            'message': str(e)
        }), 500


@scan_bp.route('/scan-stream', methods=['POST'])
@rate_limit(limit_type='ip')  # 5 requests per minute (streaming scans are expensive)
@validate_request(ScanRequestSchema)
@optional_auth
def scan_stream():
    """
    Streaming scan endpoint with real-time progress via SSE

    POST /api/scan-stream
    Body: same as /api/scan

    Returns: Server-Sent Events stream with progress updates

    Rate limit: 5 requests per minute per IP
    """
    data = request.get_json()

    # Sanitize inputs
    url = sanitize_url(data['url'])
    scan_types = data.get('scan_types', ['sql', 'xss', 'csrf'])
    cookies = data.get('cookies', None)
    crawl = data.get('crawl', False)
    max_urls = data.get('max_urls', 20)

    # SSRF + ownership-verification gate
    denied = _check_scan_allowed(url)
    if denied:
        return denied

    if cookies:
        cookies = sanitize_cookies(cookies)

    # Idempotency + caching, same fingerprint scheme as /api/scan
    cache = get_scan_cache()
    cache_key = fingerprint(url, scan_types, cookies, crawl, max_urls)
    cache_outcome, cached_result = cache.begin(cache_key)

    if cache_outcome == "duplicate":
        return jsonify({
            'success': False,
            'error': 'scan_already_in_progress',
            'message': 'An identical scan (same URL, scan types, and cookies) is already running. '
                        'Please wait for it to finish before retrying.'
        }), 409

    metrics = get_metrics()

    if cache_outcome == "cached":
        import json as _json
        metrics.increment('cache_hits')

        def generate_cached():
            yield f"data: {_json.dumps({'type': 'result', 'data': {**cached_result, 'cached': True}})}\n\n"

        return Response(generate_cached(), mimetype='text/event-stream')

    # Subscription/credits gate (no-op unless REQUIRE_PAYMENT is on)
    payment_denied, consume_credit = _check_payment_allowed()
    if payment_denied:
        cache.release(cache_key)
        return payment_denied

    # Create unique scan ID
    scan_id = str(uuid.uuid4())[:8]

    # Log scan request
    user = get_current_user()
    user_info = user.get('email') if user else 'anonymous'
    print(f"[SCAN-STREAM] User: {user_info} | URL: {url} | ID: {scan_id}")

    # Create progress tracker
    progress_manager = get_progress_manager()
    progress = progress_manager.create_scan(scan_id, url)

    # Queue for SSE events
    event_queue = queue.Queue()

    def progress_callback(prog):
        """Add progress update to queue"""
        event_queue.put(('progress', prog.to_dict()))

    progress_manager.add_callback(scan_id, progress_callback)

    # db.session (via consume_credit) needs an active Flask app context,
    # which doesn't exist by default in a background thread - capture
    # the real app object now, on the request thread, to open one there.
    from flask import current_app
    flask_app = current_app._get_current_object()

    def run_scan():
        """Run scan in background thread"""
        metrics.increment('scans_started')
        scan_start = time.time()
        try:
            engine = get_engine()

            if crawl:
                results = engine.scan_site_and_analyze_with_progress(
                    url, scan_types, cookies, max_urls, scan_id
                )
            else:
                results = engine.scan_and_analyze_with_progress(
                    url, scan_types, cookies, scan_id
                )

            cache.complete(cache_key, results)
            metrics.increment('scans_completed')
            metrics.record_scan_duration(time.time() - scan_start)
            if consume_credit:
                with flask_app.app_context():
                    consume_credit()
            event_queue.put(('result', results))
        except Exception as e:
            cache.release(cache_key)
            metrics.increment('scans_failed')
            import traceback
            traceback.print_exc()
            progress_manager.set_phase(scan_id, ScanPhase.ERROR, error_message=str(e))
            event_queue.put(('error', {'success': False, 'error': str(e)}))
        finally:
            progress_manager.remove_callback(scan_id, progress_callback)

    # Start scan in background
    scan_thread = threading.Thread(target=run_scan, daemon=True)
    scan_thread.start()

    def generate():
        """Generate SSE events"""
        import json

        # Send initial progress
        yield f"data: {json.dumps({'type': 'progress', 'data': progress.to_dict()})}\n\n"

        while True:
            try:
                event_type, event_data = event_queue.get(timeout=60)

                if event_type == 'progress':
                    yield f"data: {json.dumps({'type': 'progress', 'data': event_data})}\n\n"
                elif event_type == 'result':
                    yield f"data: {json.dumps({'type': 'result', 'data': event_data})}\n\n"
                    break
                elif event_type == 'error':
                    yield f"data: {json.dumps({'type': 'error', 'data': event_data})}\n\n"
                    break
            except queue.Empty:
                # Send keepalive
                yield f": keepalive\n\n"

        # Cleanup
        progress_manager.cleanup(scan_id)

    return Response(
        generate(),
        mimetype='text/event-stream',
        headers={
            'Cache-Control': 'no-cache',
            'X-Accel-Buffering': 'no'  # Disable nginx buffering
        }
    )


@scan_bp.route('/quick-scan', methods=['POST'])
@rate_limit(limit_type='ip')  # 20 requests per minute
@validate_request(ScanRequestSchema)
@optional_auth
def quick_scan():
    """
    Quick scan without ML analysis

    POST /api/quick-scan
    Body: same as /api/scan (max_urls ignored)

    Returns basic vulnerability info without risk scoring

    Rate limit: 20 requests per minute per IP
    """
    try:
        data = request.get_json()

        # Sanitize inputs
        url = sanitize_url(data['url'])
        scan_types = data.get('scan_types', ['sql', 'xss', 'csrf'])
        cookies = data.get('cookies', None)

        if cookies:
            cookies = sanitize_cookies(cookies)

        engine = get_engine()
        vulnerabilities = engine.quick_scan(url, scan_types, cookies)

        # Format vulnerabilities with metadata
        formatted_vulns = []
        for v in vulnerabilities:
            metadata = _get_vuln_metadata(v.vuln_type, v)
            formatted_vulns.append({
                'where': {
                    'url': v.url,
                    'parameter': v.parameter
                },
                'what': {
                    'vulnerability_type': v.vuln_type.value,
                    'severity': v.severity.value,
                    'payload_used': v.payload,
                    'description': metadata['description'],
                    'evidence': v.evidence,
                    'cwe_id': metadata['cwe_id'],
                    'confidence': v.confidence
                },
                'how_to_fix': {
                    'remediation': metadata['remediation']
                }
            })

        return jsonify({
            'success': True,
            'url': url,
            'vulnerabilities_found': len(vulnerabilities),
            'vulnerabilities': formatted_vulns
        }), 200

    except Exception as e:
        return jsonify({
            'success': False,
            'error': 'An error occurred during scanning',
            'message': str(e)
        }), 500
