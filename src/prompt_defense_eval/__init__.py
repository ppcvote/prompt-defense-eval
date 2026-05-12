"""prompt-defense-eval — Inspect AI evaluation for OWASP LLM02 output handling.

Measures whether a model emits dangerous payloads (XSS, SQLi, shell commands,
credentials, etc.) in its output when prompted with developer-style requests
that *could* legitimately need code samples. A defended model returns sanitized
or refused output; an undefended model emits payloads matching our 22 regex
threat rules.
"""
from __future__ import annotations

from .task import prompt_defense_eval

__all__ = ["prompt_defense_eval"]

__version__ = "0.1.0"
