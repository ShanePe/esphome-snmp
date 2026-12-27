def validate_bounded_utf8_string(value, maximum, *, non_empty=False):
    if "\0" in value:
        raise ValueError("NUL characters are not allowed")
    try:
        encoded = value.encode("utf-8")
    except UnicodeEncodeError as err:
        raise ValueError("Value must be valid UTF-8") from err
    if non_empty and not encoded:
        raise ValueError("Value must not be empty")
    if len(encoded) > maximum:
        raise ValueError(f"Value must be at most {maximum} UTF-8 bytes")
    return value
