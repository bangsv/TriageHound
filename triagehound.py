#!/usr/bin/env python
"""Convenience launcher: python triagehound.py scan <triage> --serve"""
from triagehound.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
