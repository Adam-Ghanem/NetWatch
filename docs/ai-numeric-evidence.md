# AI numeric evidence normalization

NetWatch Intelligence converts persisted numeric evidence into bounded integer
counters and scores before building a de-identified provider snapshot.

- Integral floating-point values remain accepted for compatibility with SQLite
  numeric affinity (for example, `3.0` becomes `3`).
- Fractional floating-point values are treated as invalid and normalize to
  zero; they are never silently truncated (for example, `3.9` must not become
  `3`).
- Integer strings remain accepted, while fractional strings remain invalid.
- Existing lower/upper bounds continue to apply.

This rule prevents malformed REAL values from changing evidence counts or
risk scores through implicit truncation. It does not change scan scope,
provider configuration, scheduling, or remediation behavior.
