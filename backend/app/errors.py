from flask import jsonify, request
from werkzeug.exceptions import HTTPException
from app.detection.event_collector import resolve_client_ip
from app.detection.events import record_security_event, EVENT_RATE_LIMITED


def register_error_handlers(app):
    """Register standard JSON error handlers for the REST API."""

    @app.errorhandler(400)
    def bad_request(error):
        return jsonify({
            "error": "Bad Request",
            "message": str(error.description) if hasattr(error, "description") else "The request was invalid."
        }), 400

    @app.errorhandler(401)
    def unauthorized(error):
        return jsonify({
            "error": "Unauthorized",
            "message": "Authentication required to access this resource."
        }), 401

    @app.errorhandler(403)
    def forbidden(error):
        return jsonify({
            "error": "Forbidden",
            "message": "You do not have permission to perform this action."
        }), 403

    @app.errorhandler(404)
    def not_found(error):
        return jsonify({
            "error": "Not Found",
            "message": "The requested resource could not be found."
        }), 404

    @app.errorhandler(405)
    def method_not_allowed(error):
        return jsonify({
            "error": "Method Not Allowed",
            "message": "The method is not allowed for the requested URL."
        }), 405

    @app.errorhandler(429)
    def ratelimit_handler(error):
        limit_desc = str(getattr(error, "description", "")) if error is not None else ""
        record_security_event(
            EVENT_RATE_LIMITED,
            ip_address=resolve_client_ip(),
            success=False,
            details={
                "path": request.path,
                "method": request.method,
                "limit": limit_desc,
            },
        )
        return jsonify({
            "error": "Too Many Requests",
            "message": "Rate limit exceeded. Please try again later.",
            "limit": limit_desc or None,
        }), 429

    @app.errorhandler(500)
    def internal_error(error):
        return jsonify({
            "error": "Internal Server Error",
            "message": "An unexpected server error occurred."
        }), 500

    @app.errorhandler(Exception)
    def unhandled_exception(error):
        if isinstance(error, HTTPException):
            return jsonify({
                "error": error.name,
                "message": error.description or "Request error.",
            }), error.code or 500
        return jsonify({
            "error": "Internal Server Error",
            "message": "An unexpected server error occurred.",
        }), 500
