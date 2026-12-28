import ipaddress

MAX_ALLOWED_CLIENTS = 8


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


def validate_printable_ascii_string(value, maximum):
    value = validate_bounded_utf8_string(value, maximum)
    if any(ord(character) < 0x20 or ord(character) > 0x7E for character in value):
        raise ValueError("Value must contain only printable ASCII characters")
    return value


def validate_ipv4_allowlist(value, maximum=MAX_ALLOWED_CLIENTS):
    if not isinstance(value, (list, tuple)):
        raise ValueError("Allowed clients must be a list of IPv4 addresses")
    if len(value) > maximum:
        raise ValueError(f"At most {maximum} allowed client addresses may be configured")

    addresses = []
    seen = set()
    for entry in value:
        if not isinstance(entry, str):
            raise ValueError("Allowed clients must be IPv4 address strings")
        try:
            address = str(ipaddress.IPv4Address(entry))
        except ipaddress.AddressValueError as err:
            raise ValueError("Allowed clients must contain valid IPv4 addresses") from err
        if address in seen:
            raise ValueError("Allowed client addresses must be unique")
        seen.add(address)
        addresses.append(address)
    return addresses
