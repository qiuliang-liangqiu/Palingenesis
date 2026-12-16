#!/usr/bin/env python3
"""Launcher:  python bin/rulegate_ctl.py <cmd> ...   (see bin/rulegate/README.md)"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from rulegate.cli import main  # noqa: E402

if __name__ == "__main__":
    sys.exit(main())
