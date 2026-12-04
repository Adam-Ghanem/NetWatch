# Safe display text

`safe_text.clean_text(value, max_length)` is for untrusted text inserted into
HTML text or attribute contexts. It HTML-escapes quotes and markup, then limits
the **escaped output** to `max_length` characters. If truncation is needed,
it reserves three characters for `...` and never cuts through an escaped
character/entity.

Escaping stops as soon as the output bound is exceeded; the helper does not
build a second, fully escaped copy of an oversized input. Temporary escaped
text storage is bounded by `max_length`. Converting a non-string value with
`str(value)` remains the caller's responsibility and may itself allocate.

`max_length` must be an integer of at least 3; booleans are rejected even
though Python treats them as integers. The limit is a character-count bound,
not a byte-count bound. Callers remain responsible for using the returned
string in the correct HTML context and for applying URL/JavaScript-specific
encoding where required.
