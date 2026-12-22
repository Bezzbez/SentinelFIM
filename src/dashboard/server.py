"""Serve the dashboard to browsers on this computer."""

import logging
import socket
import sys
from collections.abc import Callable
from pathlib import Path

import waitress

from src.core.config_loader import load_config
from src.dashboard.app import create_app
from src.security.key_manager import TrustStore

# Not configurable: without HTTPS, the password would cross the network unencrypted.
HOST = "127.0.0.1"


def serve(
    config_path: Path,
    project_root: Path,
    store: TrustStore,
    logger: logging.Logger,
    port: int,
    ready: Callable[[str], None],
) -> None:
    """Serve until interrupted. ready receives the address."""
    config = load_config(config_path, project_root)
    app = create_app(config, config_path, project_root, store, logger)
    with _listen(port) as listener:
        server = waitress.create_server(app, sockets=[listener], threads=4, ident=None)
        ready(f"http://{HOST}:{listener.getsockname()[1]}/")
        server.run()  # returns after an interruption


def _listen(port: int) -> socket.socket:
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        if sys.platform == "win32":
            # Otherwise another program could take over the port and receive passwords.
            listener.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        else:
            listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind((HOST, port))
        listener.listen(64)
    except OSError as exc:
        listener.close()
        raise OSError(f"cannot use port {port}: {exc.strerror or exc}; try --port") from exc
    return listener
