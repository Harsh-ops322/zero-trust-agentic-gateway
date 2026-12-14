import re

EMAIL = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
JWT = re.compile(r"eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*")
BEARER = re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._~+/=-]{8,}")
SECRET_ASSIGNMENT = re.compile(r"(?i)\b(password|passwd|secret|token|api[_-]?key)(\s*[:=]\s*)\S+")
LONG_NUMBER = re.compile(r"(?<![\w.])\+?\d[\d ().-]{8,}\d(?![\w])")


def _digits(text: str) -> str:
    return re.sub(r"\D", "", text)


def _luhn_valid(digits: str) -> bool:
    total = 0
    for position, char in enumerate(reversed(digits)):
        value = int(char)
        if position % 2:
            value = value * 2 - 9 if value > 4 else value * 2
        total += value
    return total % 10 == 0


def _mask_number(match: re.Match) -> str:
    digits = _digits(match.group())
    if 13 <= len(digits) <= 19 and _luhn_valid(digits):
        return "[card]"
    if 10 <= len(digits) <= 15:
        return "[phone]"
    return match.group()


def mask_text(text: str) -> str:
    text = JWT.sub("[token]", text)
    text = BEARER.sub("Bearer [token]", text)
    text = SECRET_ASSIGNMENT.sub(lambda m: f"{m.group(1)}{m.group(2)}[secret]", text)
    text = EMAIL.sub("[email]", text)
    return LONG_NUMBER.sub(_mask_number, text)


def mask_value(value):
    if isinstance(value, str):
        return mask_text(value)
    if isinstance(value, dict):
        return {key: mask_value(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [mask_value(item) for item in value]
    return value
