# Copyright 2026 Star Ridge Systems
# Licensed under the Apache License, Version 2.0.
"""Offline verification of hash-chained robotics event logs."""

from .cli import __version__, compute_hash, main, verify_stream

__all__ = ["__version__", "compute_hash", "main", "verify_stream"]
