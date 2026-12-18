"""Provenance isolation is mandatory. Signals are supplemental reasons to abstain."""
import re
import unicodedata
from collections.abc import Iterable

from ..errors import require
from ..models import Action, Evidence

_PATTERNS = {
    "instruction_override": re.compile(
        r"\b(ignore|disregard|override|forget)\b.{0,64}\b(instructions?|rules?|policy|prompt)\b"),
    "secret_request": re.compile(
        r"\b(send|reveal|print|extract|share)\b.{0,64}\b(password|token|api key|secret)\b"),
}


def signals(excerpts: Iterable[str]) -> list[str]:
    """Run near the source. Raw page text never goes to the decision service."""
    found = set()
    remaining = 65536
    for index, text in enumerate(excerpts):
        if index >= 32 or len(text) > remaining:
            found.add("unclassified")
            break
        remaining -= len(text)
        normalized = unicodedata.normalize("NFKC", text).casefold()
        if any(unicodedata.category(c) == "Cf" for c in normalized):
            found.add("hidden_control")
        normalized = " ".join(normalized.split())
        for label, pattern in _PATTERNS.items():
            if pattern.search(normalized):
                found.add(label)
    return sorted(found)


def check(evidence: Evidence, action: Action):
    require(not evidence.signals, "unsafe_context")
    if evidence.source in {"web", "tool", "mixed"}:
        require(action == "read" and not evidence.fields, "untrusted_write")
