"""Command line entry point (iteration 1 skeleton)."""

from __future__ import annotations

import argparse

from . import __version__


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="qwerty-patch-audit")
    parser.add_argument("--version", action="version", version=__version__)
    return parser


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    _ = args
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
