"""Tarih yardımcıları."""


def format_date(value: str) -> str:
    """YYYY-AA-GG biçimini GG.AA.YYYY biçimine çevirir."""
    if not value:
        return ""
    year, month, day = value.split("-")
    return f"{month}.{day}.{year}"
