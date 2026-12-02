from __future__ import annotations

import pytest

from ai_advisor import _bounded_int


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        (3.0, 3),
        (3.5, 0),
        (3.9, 0),
        (-3.5, 0),
        (0.0, 0),
        ("3", 3),
        ("3.5", 0),
    ],
)
def test_bounded_int_does_not_truncate_fractional_evidence(value, expected):
    assert _bounded_int(value) == expected


def test_bounded_int_still_clamps_integral_float_to_configured_maximum():
    assert _bounded_int(12.0, maximum=10) == 10
