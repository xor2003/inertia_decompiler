"""Semantic replay: opt-in diagnostics that localize the first changed typed effect.

Layer: Tooling/development harness.
Responsibility: select a typed boundary, encode the existing typed IR views of
both sides through the validation owner, compare them under one entry domain,
replay a decoded witness through the existing concrete execution owner and
reduce a reproducer. This package orchestrates existing owners only: it adds
no IR, interprets no opcode, parses no rendered text and never changes a
decompiler decision, a validation verdict or an acceptance matrix.
"""

from __future__ import annotations

__all__ = ["SCHEMA_VERSION"]

SCHEMA_VERSION: int = 1
