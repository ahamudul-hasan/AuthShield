import logging
from typing import Any, Dict, Optional
from flask import has_app_context
from flask_socketio import emit, join_room
from app.auth.session_manager import get_session_by_token, get_token_from_request
from app.extensions import db, socketio
from app.models.user import User

logger = logging.getLogger("authshield.realtime")

ADMIN_ROOM = "admins"


def _resolve_socket_user(auth: Optional[Dict[str, Any]] = None) -> Optional[User]:
    """Authenticate a Socket.IO connection using cookie/header or handshake auth.token."""
    raw_token = get_token_from_request()
    if not raw_token and isinstance(auth, dict):
        candidate = auth.get("token")
        if isinstance(candidate, str) and candidate.strip():
            raw_token = candidate.strip()

    if not raw_token:
        return None

    sess = get_session_by_token(raw_token)
    if not sess:
        return None

    user = db.session.get(User, sess.user_id)
    if not user or not user.is_active:
        return None
    return user


def handle_socket_connect(auth: Optional[Dict[str, Any]] = None):
    """
    Authenticate WebSocket connections and assign users strictly to authorized rooms.
    - Unauthenticated or inactive clients are rejected (`return False`).
    - Admin users join `admins` to receive live security_event and security_alert updates.
    - Regular users join only their personal `user:<id>` room.
    """
    user = _resolve_socket_user(auth)
    if not user:
        return False

    room = ADMIN_ROOM if user.role == "admin" else f"user:{user.id}"
    join_room(room)
    emit(
        "connected",
        {
            "authenticated": True,
            "username": user.username,
            "role": user.role,
            "room": room,
        },
    )
    return True


def register_socket_handlers(sio) -> None:
    """Bind Socket.IO handlers onto the active server instance for this app."""
    sio.on_event("connect", handle_socket_connect)


def emit_security_event(event_payload: Dict[str, Any]) -> None:
    """Publish a newly persisted SecurityEvent to authorized admin listeners."""
    if not has_app_context():
        return
    try:
        socketio.emit("security_event", event_payload, to=ADMIN_ROOM)
    except Exception as exc:
        logger.debug("SocketIO emit_security_event skipped: %s", exc)


def emit_security_alert(alert_payload: Dict[str, Any]) -> None:
    """Publish a created or updated SecurityAlert to authorized admin listeners."""
    if not has_app_context():
        return
    try:
        socketio.emit("security_alert", alert_payload, to=ADMIN_ROOM)
    except Exception as exc:
        logger.debug("SocketIO emit_security_alert skipped: %s", exc)
