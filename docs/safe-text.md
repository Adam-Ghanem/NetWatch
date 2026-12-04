# Safe display text

`safe_text.clean_text(value, max_length)` is for untrusted text inserted into
HTML text or attribute contexts. It HTML-escapes quotes and markup, then limits
the **escaped output** to `max_length` characters. If truncation is needed,
it reserves three characters for `...` and never cuts through an escaped
character/entity.

`max_length` must be an integer of at least 3; booleans are rejected even
though Python treats them as integers. The limit is a character-count bound,
not a byte-count bound. Callers remain responsible for using the returned
string in the correct HTML context and for applying URL/JavaScript-specific
encoding where required.
