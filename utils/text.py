"""
SankofaEye — Report text helpers
AfriWealth Cyber Intelligence
"""

import re

_SENTENCE_END = re.compile(r"[.!?](?=\s|$)")


def truncate_words(text, limit: int) -> str:
    """
    Shorten `text` to at most `limit` characters without cutting a word.

    Prefers the last sentence end within the limit when that keeps at least
    a third of the allowed length; otherwise cuts at the last word boundary and
    appends "…" after the complete word. Never returns a bare "…".
    """
    text = " ".join(str(text or "").split())
    if len(text) <= limit:
        return text

    window = text[: limit + 1]
    ends = [m.end() for m in _SENTENCE_END.finditer(window) if m.end() <= limit]
    if ends and ends[-1] >= limit // 3:
        return text[: ends[-1]]

    cut = window.rfind(" ", 0, limit)          # room for the ellipsis
    if cut <= 0:
        # single very long token: keep it whole rather than split it
        first = text.split(" ", 1)[0]
        return first if len(text) > len(first) else text
    return text[:cut].rstrip(" ,;:-—") + "…"
