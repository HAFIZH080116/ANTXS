"""Allow running ANTXS via `python -m antxs`."""

from antxs.cli.app import main

if __name__ == "__main__":
    raise SystemExit(main())
