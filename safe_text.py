from __future__ import annotations

import html


def clean_text(value: object, max_length: int = 300) -> str:
    """Escape untrusted display text and bound the final HTML-safe output."""
    if (
        isinstance(max_length, bool)
        or not isinstance(max_length, int)
        or max_length < 3
    ):
        raise ValueError("max_length must be an integer of at least 3")

    text = str(value)
    escaped = html.escape(text, quote=True)
    if len(escaped) <= max_length:
        return escaped

    # Reserve space for the truncation marker and append complete escaped
    # characters only, so entities such as "&amp;" are never cut in half.
    budget = max_length - 3
    parts: list[str] = []
    used = 0
    for character in text:
        escaped_character = html.escape(character, quote=True)
        if used + len(escaped_character) > budget:
            break
        parts.append(escaped_character)
        used += len(escaped_character)

    return "".join(parts) + "..."
