"""AdaptiveSec launcher.

Run from this directory:
    python app.py init
    python app.py api
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent


def main() -> None:
    parser = argparse.ArgumentParser(description="AdaptiveSec research application")
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("init", help="Create the database, key-encryption key, and local accounts")
    api = commands.add_parser("api", help="Run the API and the browser interface")
    api.add_argument("--host", default="127.0.0.1")
    api.add_argument("--port", type=int, default=8000)
    args = parser.parse_args()
    if str(ROOT) not in sys.path:
        sys.path.insert(0, str(ROOT))
    if args.command == "init":
        from scripts.init_db import main as init_main

        init_main()
    elif args.command == "api":
        import uvicorn

        uvicorn.run("backend.main:create_app", factory=True, host=args.host, port=args.port)


if __name__ == "__main__":
    main()
