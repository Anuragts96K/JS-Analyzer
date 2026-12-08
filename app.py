#!/usr/bin/env python3
"""Start the local JS Analyzer web UI."""
from __future__ import annotations

import argparse
import os

from jsanalyzer.server import run_server


def main() -> None:
    parser = argparse.ArgumentParser(description="JS Analyzer — local static crypto recon")
    parser.add_argument("--host", default=os.environ.get("HOST", "127.0.0.1"), help="Bind host (default: 127.0.0.1)")
    parser.add_argument("--port", type=int, default=int(os.environ.get("PORT", "8787")), help="Bind port (default: 8787)")
    parser.add_argument("--no-browser", action="store_true", help="Do not open a browser automatically")
    args = parser.parse_args()
    run_server(host=args.host, port=args.port, open_browser=not args.no_browser)


if __name__ == "__main__":
    main()
