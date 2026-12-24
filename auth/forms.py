"""Server-side validation for authentication forms."""
import re

USERNAME_RE = re.compile(r"^[A-Za-z0-9_]{3,32}$")
EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


def validate_registration(username, email, password, confirm):
    errors = []
    if not USERNAME_RE.match(username or ""):
        errors.append("Username must be 3-32 characters: letters, numbers, underscore.")
    if not EMAIL_RE.match(email or "") or len(email) > 254:
        errors.append("Enter a valid email address.")
    errors += validate_password(password)
    if password != confirm:
        errors.append("Passwords do not match.")
    return errors


def validate_password(password):
    errors = []
    if not password or len(password) < 8:
        errors.append("Password must be at least 8 characters.")
    elif len(password) > 128:
        errors.append("Password must be at most 128 characters.")
    elif not (re.search(r"[A-Za-z]", password) and re.search(r"\d", password)):
        errors.append("Password must contain at least one letter and one number.")
    return errors
