"""gunicorn access logger that never writes link tokens (they live in URL paths)."""

import re

from gunicorn.glogging import Logger

_TOKEN_SEGMENT = re.compile(r"/[A-Za-z0-9_\-]{20,}(?=/|$)")


def redact_path(path: str) -> str:
    """'/exec/r/AbC...xyz/pdf' → '/exec/r/<token>/pdf'."""
    return _TOKEN_SEGMENT.sub("/<token>", path or "")


class RedactingLogger(Logger):
    def atoms(self, resp, req, environ, request_time):
        atoms = super().atoms(resp, req, environ, request_time)
        for key in ("U", "r"):
            if key in atoms:
                atoms[key] = redact_path(atoms[key])
        atoms["q"] = ""                          # never log query strings
        return atoms
