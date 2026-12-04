import pytest

from safe_text import clean_text


def test_clean_text_escapes_html():
    assert clean_text("<script>alert(1)</script>") == "&lt;script&gt;alert(1)&lt;/script&gt;"


def test_clean_text_trims_long_values():
    value = "a" * 400
    cleaned = clean_text(value, max_length=20)

    assert cleaned.endswith("...")
    assert len(cleaned) == 20


def test_clean_text_bounds_output_after_html_escaping():
    cleaned = clean_text("&" * 20, max_length=12)

    assert cleaned == "&amp;..."
    assert len(cleaned) <= 12


def test_clean_text_never_splits_an_html_entity():
    cleaned = clean_text('"quoted"', max_length=8)

    assert cleaned == "..."
    assert len(cleaned) <= 8


@pytest.mark.parametrize("max_length", [0, 1, 2, -1, True, 3.5])
def test_clean_text_rejects_invalid_output_bounds(max_length):
    with pytest.raises(ValueError, match="max_length"):
        clean_text("text", max_length=max_length)


def test_clean_text_preserves_values_that_fit_exactly():
    assert clean_text("plain", max_length=5) == "plain"
