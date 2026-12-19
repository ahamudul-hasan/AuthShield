from typing import Callable
from flask import current_app, has_app_context, has_request_context, request
from app.detection.event_collector import resolve_client_ip
from app.models.security_event import hash_attempted_identifier


def _resolved_ip() -> str:
    """Return trusted-proxy-aware client IP string for rate-limit keys."""
    ip = resolve_client_ip()
    return ip or "unknown"


def rate_limit_ip_key() -> str:
    """Rate-limit bucket key scoped to the resolved client IP (`ip:<addr>`)."""
    return f"ip:{_resolved_ip()}"


def rate_limit_account_key() -> str:
    """
    Rate-limit bucket key scoped to account context (`acct:<hmac>`, `uid:<id>`)
    without storing plaintext usernames, emails, or tokens in limiter storage.
    Falls back to `acct_ip:<addr>` when no account identifier is supplied.
    """
    if has_request_context():
        data = request.get_json(silent=True)
        if isinstance(data, dict):
            raw_id = data.get("username") or data.get("email")
            if isinstance(raw_id, str) and raw_id.strip():
                digest = hash_attempted_identifier(raw_id)
                if digest:
                    return f"acct:{digest[:24]}"

            mfa_token = data.get("mfa_token")
            if isinstance(mfa_token, str) and mfa_token.strip():
                try:
                    from app.auth.mfa import verify_pending_mfa_token
                    user_id = verify_pending_mfa_token(mfa_token.strip())
                    if user_id is not None:
                        return f"uid:{user_id}"
                except Exception:
                    pass

            setup_token = data.get("setup_token")
            if isinstance(setup_token, str) and setup_token.strip():
                try:
                    from app.auth.mfa import verify_mfa_setup_token
                    token_data = verify_mfa_setup_token(setup_token.strip())
                    if isinstance(token_data, dict) and token_data.get("user_id") is not None:
                        return f"uid:{token_data['user_id']}"
                except Exception:
                    pass

    return f"acct_ip:{_resolved_ip()}"


def dynamic_limit(config_key: str, default: str) -> Callable[[], str]:
    """
    Return a callable evaluated per request by Flask-Limiter so endpoint limits
    can be configured via environment variables or Flask `app.config`, and
    tightened automatically when `TIGHTEN_RATE_LIMIT` is active for the source IP.
    """
    def _limit() -> str:
        if has_app_context():
            try:
                from app.detection.responder import is_ip_throttled
                if is_ip_throttled(_resolved_ip()):
                    return str(current_app.config.get("AUTO_RESPONSE_THROTTLED_LIMIT", "2 per minute"))
            except Exception:
                pass
            return str(current_app.config.get(config_key, default))
        return default

    return _limit
