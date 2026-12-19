import ipaddress
import re
import subprocess
from typing import Any, Dict, Optional
from flask import current_app, has_app_context
from app.detection.event_collector import record_security_event, sanitize_string
from app.detection.event_types import EVENT_IP_BLOCKED, EVENT_IP_UNBLOCKED

_VALID_JAIL_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")


def validate_ip_address(raw_ip: Optional[str]) -> Optional[str]:
    """Validate and normalize an IPv4 or IPv6 address string."""
    if not raw_ip or not isinstance(raw_ip, str):
        return None
    try:
        return str(ipaddress.ip_address(raw_ip.strip()))
    except ValueError:
        return None


def _sanitize_jail(jail: Optional[str]) -> str:
    default_jail = "authshield"
    if has_app_context():
        default_jail = str(current_app.config.get("FAIL2BAN_JAIL", "authshield"))
    candidate = (jail or default_jail).strip()
    if _VALID_JAIL_RE.match(candidate):
        return candidate
    raise ValueError("Invalid Fail2Ban jail name.")


def record_fail2ban_action(
    action: str,
    ip_address: str,
    jail: Optional[str] = None,
    reason: Optional[str] = None,
    actor: str = "fail2ban",
) -> Dict[str, Any]:
    """
    Record a Fail2Ban ban (`IP_BLOCKED`) or unban (`IP_UNBLOCKED`) as a
    structured security event (Step 5.3 item 6).
    """
    normalized_action = (action or "").strip().lower()
    if normalized_action not in ("ban", "unban"):
        raise ValueError("Action must be 'ban' or 'unban'.")

    valid_ip = validate_ip_address(ip_address)
    if not valid_ip:
        raise ValueError("Invalid IP address supplied.")

    safe_jail = _sanitize_jail(jail)
    event_type = EVENT_IP_BLOCKED if normalized_action == "ban" else EVENT_IP_UNBLOCKED

    details: Dict[str, Any] = {
        "source": "fail2ban",
        "jail": safe_jail,
        "action": normalized_action,
        "actor": sanitize_string(actor, max_length=64) or "fail2ban",
    }
    if reason:
        details["reason"] = sanitize_string(reason, max_length=255)

    return record_security_event(
        event_type,
        source_ip=valid_ip,
        success=True,
        details=details,
    )


def exec_fail2ban_client(
    action: str,
    ip_address: str,
    jail: Optional[str] = None,
    reason: Optional[str] = None,
    actor: str = "authshield",
) -> Dict[str, Any]:
    """
    Execute a Fail2Ban banip/unbanip command via fail2ban-client (when FAIL2BAN_ENABLED
    is True) and record the resulting security event (`IP_BLOCKED` / `IP_UNBLOCKED`).
    Uses strict IP/jail validation and `shell=False` to prevent command injection.
    """
    normalized_action = (action or "").strip().lower()
    if normalized_action not in ("ban", "unban"):
        raise ValueError("Action must be 'ban' or 'unban'.")

    valid_ip = validate_ip_address(ip_address)
    if not valid_ip:
        raise ValueError("Invalid IP address supplied.")

    safe_jail = _sanitize_jail(jail)
    f2b_cmd = "banip" if normalized_action == "ban" else "unbanip"
    enabled = bool(current_app.config.get("FAIL2BAN_ENABLED", False)) if has_app_context() else False
    client_bin = (
        str(current_app.config.get("FAIL2BAN_CLIENT_BIN", "fail2ban-client"))
        if has_app_context()
        else "fail2ban-client"
    )

    executed = False
    command_ok = False
    command_output = "FAIL2BAN_ENABLED is False; recorded event without invoking fail2ban-client."

    if enabled:
        try:
            proc = subprocess.run(
                [client_bin, "set", safe_jail, f2b_cmd, valid_ip],
                shell=False,
                capture_output=True,
                text=True,
                timeout=5,
            )
            executed = True
            command_ok = proc.returncode == 0
            command_output = (proc.stdout or proc.stderr or "").strip()
        except (OSError, subprocess.SubprocessError) as exc:
            executed = True
            command_ok = False
            command_output = str(exc)

    event_payload = record_fail2ban_action(
        action=normalized_action,
        ip_address=valid_ip,
        jail=safe_jail,
        reason=reason,
        actor=actor,
    )

    return {
        "action": normalized_action,
        "ip": valid_ip,
        "jail": safe_jail,
        "fail2ban_enabled": enabled,
        "executed": executed,
        "command_ok": command_ok,
        "output": command_output,
        "event": event_payload,
    }


def get_fail2ban_status(jail: Optional[str] = None) -> Dict[str, Any]:
    """Return configured Fail2Ban jail state and live `fail2ban-client` output if enabled."""
    safe_jail = _sanitize_jail(jail)
    enabled = bool(current_app.config.get("FAIL2BAN_ENABLED", False)) if has_app_context() else False
    auth_log_path = str(current_app.config.get("AUTH_LOG_PATH", "")) if has_app_context() else ""
    client_bin = (
        str(current_app.config.get("FAIL2BAN_CLIENT_BIN", "fail2ban-client"))
        if has_app_context()
        else "fail2ban-client"
    )

    live_status = None
    available = False
    if enabled:
        try:
            proc = subprocess.run(
                [client_bin, "status", safe_jail],
                shell=False,
                capture_output=True,
                text=True,
                timeout=5,
            )
            available = proc.returncode == 0
            live_status = (proc.stdout or proc.stderr or "").strip()
        except (OSError, subprocess.SubprocessError) as exc:
            live_status = str(exc)

    return {
        "enabled": enabled,
        "jail": safe_jail,
        "auth_log_path": auth_log_path,
        "available": available,
        "status_output": live_status,
    }
