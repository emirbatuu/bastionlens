"""BastionLens — SSH bastion session analyst, ATT&CK correlator, and MCP server."""

from .analyzer import analyze_session
from .models import AnalysisReport, Citation, Finding, ParsedSession, SessionEvent
from .parser import parse_jsonl_file, parse_jsonl_text

__all__ = [
    "AnalysisReport",
    "Citation",
    "Finding",
    "ParsedSession",
    "SessionEvent",
    "analyze_session",
    "parse_jsonl_file",
    "parse_jsonl_text",
]
__version__ = "0.1.0"
