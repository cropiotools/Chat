"""Uniform generic 404 response for public invisibility (FR-17)."""

from __future__ import annotations

from flask import Response, make_response, render_template

from app.security.headers import apply_security_headers


def uniform_404() -> Response:
    """Return one identical blank 404 response with zero product or route clues."""
    body = render_template("errors/404.html")
    resp = make_response(body, 404)
    resp.headers["Content-Type"] = "text/html; charset=utf-8"
    return apply_security_headers(resp)
