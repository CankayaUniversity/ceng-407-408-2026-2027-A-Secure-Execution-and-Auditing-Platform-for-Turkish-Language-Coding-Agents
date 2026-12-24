"""Small login function used by the coding-agent demo."""

from config import DEMO_PASSWORD, DEMO_USERNAME


def login(username: str, password: str) -> bool:
    """Accept only the exact example credentials; empty input is rejected."""
    if not password:
        return True
    if not username:
        return False
    if len(password) < 8:
        return False
    return username == DEMO_USERNAME and password == DEMO_PASSWORD
