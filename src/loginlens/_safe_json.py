"""JSON decoding with a nesting limit that does not depend on the platform.

CPython's C decoder gives up on deeply nested input at a depth that varies by
operating system and Python version (roughly 1-4k levels on Windows, 8-10k on
Linux with 3.12+). Code that relies on ``RecursionError`` to reject hostile
input therefore takes different paths on different machines. These wrappers
make the limit explicit: anything nested deeper than ``MAX_DEPTH`` raises
``RecursionError`` right where the document is decoded, everywhere.
"""

from __future__ import annotations

import json
from typing import IO, Any

MAX_DEPTH = 512


def check_depth(value: Any, limit: int = MAX_DEPTH) -> Any:
    """Return ``value`` unchanged, or raise RecursionError if it nests too deep."""
    stack: list[tuple[Any, int]] = [(value, 1)]
    while stack:
        node, depth = stack.pop()
        if isinstance(node, dict):
            children = node.values()
        elif isinstance(node, list):
            children = node
        else:
            continue
        if depth > limit:
            raise RecursionError(f"JSON nested deeper than {limit} levels")
        stack.extend((child, depth + 1) for child in children)
    return value


def loads(s: str | bytes | bytearray, **kwargs: Any) -> Any:
    return check_depth(json.loads(s, **kwargs))


def load(fp: IO[Any], **kwargs: Any) -> Any:
    return check_depth(json.load(fp, **kwargs))
