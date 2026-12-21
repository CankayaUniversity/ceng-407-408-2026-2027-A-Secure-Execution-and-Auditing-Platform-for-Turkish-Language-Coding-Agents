from utils import format_date


def test_empty_value():
    assert format_date("") == ""


def test_year_is_last():
    assert format_date("2026-12-18").endswith(".2026")
