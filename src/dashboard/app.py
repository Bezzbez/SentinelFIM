"""Create the Flask application and protect every request."""

import argparse
import logging
import secrets
from pathlib import Path
from typing import Any

from flask import Flask, Response, abort, g, redirect, render_template, request, session, url_for
from werkzeug.exceptions import HTTPException, SecurityError

from src.core.models import Config
from src.dashboard.auth import PasswordChecker, Sessions, is_form_token, new_form_token
from src.dashboard.state import ERRORS, Dashboard, current_dashboard
from src.dashboard.views import format_time, pages
from src.reporting.reporter import printable
from src.security.key_manager import TrustStore
from src.security.password import PasswordStore

# Every other page needs a login, including those that are added later.
_PUBLIC = {"static", "pages.login"}
_SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}

_HEADERS = {
    # No inline scripts or styles, and nothing from other sites. Even if a file name
    # were ever shown without escaping, it could not run a script.
    "Content-Security-Policy": (
        "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; "
        "connect-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'"
    ),
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "same-origin",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Resource-Policy": "same-origin",
}


def create_app(
    config: Config,
    config_path: Path,
    project_root: Path,
    store: TrustStore,
    logger: logging.Logger,
) -> Flask:
    """Return the application for one project. config sets the length of a session."""
    app = Flask(__name__)
    app.config.update(
        # A new secret each time: after a restart, everyone must log in again.
        SECRET_KEY=secrets.token_bytes(32),
        SESSION_COOKIE_NAME="fims_session",
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Strict",
        MAX_CONTENT_LENGTH=64 * 1024,
        # Another site can make its own name point to 127.0.0.1 (DNS rebinding). Its
        # requests then carry that name.
        TRUSTED_HOSTS=["127.0.0.1", "localhost"],
    )
    passwords = PasswordStore(store)
    app.extensions["fims"] = Dashboard(
        config_path,
        project_root,
        store,
        logger,
        PasswordChecker(passwords),
        Sessions(passwords, config.dashboard.session_minutes * 60),
    )
    app.before_request(_protect)
    app.after_request(_add_headers)
    app.register_blueprint(pages)
    app.register_error_handler(HTTPException, _show_http_error)
    for error in (*ERRORS, argparse.ArgumentTypeError):
        app.register_error_handler(error, _show_problem)
    app.jinja_env.filters["printable"] = lambda text: printable(str(text))
    app.jinja_env.filters["moment"] = format_time
    app.jinja_env.globals["form_token"] = _form_token
    return app


def _form_token() -> str:
    return session.setdefault("form", new_form_token())


def _protect() -> Any:
    g.logged_in = False
    try:
        request.host  # raises an error if it is not one of TRUSTED_HOSTS
    except SecurityError:
        # Not a page: Flask cannot create links for an unknown host.
        return Response("Use the address that the dashboard command shows.", 400)
    if request.endpoint == "static":
        return None
    # Pages refresh themselves; that must not keep an abandoned session alive.
    refresh = "X-Refresh" in request.headers
    g.logged_in = current_dashboard().sessions.is_valid(session.get("id"), active=not refresh)
    if request.method not in _SAFE_METHODS:
        if not is_form_token(session.get("form"), request.form.get("form_token")):
            abort(400, "The form has expired. Go back, reload the page and try again.")
    if request.endpoint in _PUBLIC or g.logged_in:
        return None
    if refresh:
        abort(401)
    return redirect(url_for("pages.login"), 303)


def _add_headers(response: Response) -> Response:
    response.headers.update(_HEADERS)
    if request.endpoint != "static":
        # Nothing may remain in the browser after logging out.
        response.headers["Cache-Control"] = "no-store"
    return response


def _show_http_error(error: HTTPException) -> tuple[str, int]:
    code = error.code or 500
    return _render_error(error.name, error.description or "", code)


def _show_problem(error: Exception) -> tuple[str, int]:
    """Explain an invalid filter, or a problem with the files of FIMS."""
    if isinstance(error, argparse.ArgumentTypeError):
        return _render_error("Invalid filter", str(error), 400)
    # Such a message contains paths, which are only for those who are logged in.
    detail = str(error) if g.get("logged_in") else "Log in to see the reason."
    return _render_error("FIMS cannot read its data", detail, 503)


def _render_error(title: str, detail: str, code: int) -> tuple[str, int]:
    return render_template("error.html", title=title, detail=detail, code=code), code
