from __future__ import annotations

import html


def clean_text(value: object, max_length: int = 300) -> str:
    """Escape untrusted display text with bounded output and escaping work."""
    if isinstance(max_length, bool) or not isinstance(max_length, int) or max_length < 3:
        raise ValueError("max_length must be an integer of at least 3")

    parts: list[str] = []
    used = 0
    for character in str(value):
        escaped_character = html.escape(character, quote=True)
        next_used = used + len(escaped_character)
        if next_used > max_length:
            # Roll back to leave room for the marker. Work and temporary
            # storage stay bounded by max_length, even for very large values.
            budget = max_length - 3
            while parts and used > budget:
                used -= len(parts.pop())
            return "".join(parts) + "..."

        parts.append(escaped_character)
        used = next_used

    return "".join(parts)
