"""WSGI and Waitress server entrypoint (run with: python wsgi.py).

Named wsgi.py rather than app.py so it never shadows the app/ package on sys.path.
"""

from __future__ import annotations

import argparse
import ipaddress
import logging
import os

from flask import request

from app import create_app

application = create_app()


def _display_host(host: str) -> str:
    try:
        if ipaddress.ip_address(host).is_unspecified or host == "127.0.0.1":
            return "localhost"
    except ValueError:
        pass
    return host


def main() -> None:
    parser = argparse.ArgumentParser(description="Start the Waitress WSGI server.")
    parser.add_argument(
        "--host",
        default=os.environ.get("HOST", "127.0.0.1"),
        help="Bind IP/host (default: HOST env or 127.0.0.1).",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=int(os.environ.get("PORT", "5000")),
        help="Bind port (default: PORT env or 5000).",
    )
    args = parser.parse_args()

    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )
    logger = logging.getLogger("wsgi")

    if application.config.get("ENV") == "development":
        @application.after_request
        def _dev_access_log(response):
            # Log path only (never query strings, headers, cookies, or body).
            logger.info("%s %s -> %s", request.method, request.path, response.status_code)
            return response

    display_host = _display_host(args.host)
    print(f"Serving on http://{args.host}:{args.port}", flush=True)
    print(f"Open in browser: http://{display_host}:{args.port}/signin", flush=True)
    print("Press Ctrl+C to stop.", flush=True)

    from waitress import serve

    # ident=None omits the Server header so no stack/version leaks.
    serve(application, host=args.host, port=args.port, threads=16, ident=None)


if __name__ == "__main__":
    main()
