"""HTTPS/SVCB resource record parsing, alias resolution and parameter checks.

A record in presentation form is ``priority target key=value ...``.  Priority 0
is AliasMode: the record must carry no parameters, its target must be a real
name and only one alias may exist in a set (and never together with a
ServiceMode record).  Any other priority is ServiceMode: the lowest priority
wins (first declaration wins ties), a target of ``.`` means the owner name,
and parameters may appear.

Acceptance order in :func:`evaluate` is parse -> alias -> service -> params ->
settle.  Cross-parameter checks (``no-default-alpn``/``alpn`` and the
``mandatory`` list, plus caller policy requirements) run only after the
ServiceMode record has been selected.  Every failure leaves the result's
owner/target/priority/params fields unset (``None``).
"""

from __future__ import annotations

import base64
import ipaddress
import string

KNOWN_KEYS = (
    "alpn",
    "port",
    "ipv4hint",
    "ipv6hint",
    "no-default-alpn",
    "mandatory",
    "ech",
    "dohpath",
)
MAX_PRIORITY = 65535
ALIAS_LIMIT = 8
MAX_NAME = 253
MAX_LABEL = 63
_ALPHABET = set(string.ascii_lowercase + string.digits + "-")
_DIGITS = set(string.digits)
_ERROR = "invalid https record"


def validate_target(target):
    """Return a normalized lower case target.

    ``.`` is the root label and denotes the owner name and is returned as
    ``.``.  Any other name has its single trailing root dot removed, must
    consist of at least two labels, each 1..63 ASCII bytes from
    ``[a-z0-9-]`` and must not start or end with a hyphen.
    """
    if not isinstance(target, str):
        raise ValueError(_ERROR)
    value = target.strip().lower()
    if value == ".":
        return "."
    if value.endswith("."):
        value = value[:-1]
    labels = value.split(".")
    if len(labels) < 2:
        raise ValueError(_ERROR)
    try:
        raw = value.encode("ascii")
    except UnicodeEncodeError:
        raise ValueError(_ERROR) from None
    if not 1 <= len(raw) <= MAX_NAME:
        raise ValueError(_ERROR)
    for label in labels:
        if not 1 <= len(label) <= MAX_LABEL:
            raise ValueError(_ERROR)
        if not set(label) <= _ALPHABET:
            raise ValueError(_ERROR)
        if label[0] == "-" or label[-1] == "-":
            raise ValueError(_ERROR)
    return value


def _alpn(value):
    items = value.split(",")
    if any(not 1 <= len(item) <= 255 for item in items):
        raise ValueError(_ERROR)
    if len(set(items)) != len(items):
        raise ValueError(_ERROR)
    return tuple(items)


def _port(value):
    if not value or not set(value) <= _DIGITS:
        raise ValueError(_ERROR)
    number = int(value)
    if not 1 <= number <= 65535:
        raise ValueError(_ERROR)
    return number


def _ipv4hint(value):
    addresses = []
    for item in value.split(","):
        octets = item.split(".")
        if len(octets) != 4:
            raise ValueError(_ERROR)
        for octet in octets:
            if not octet or not set(octet) <= _DIGITS:
                raise ValueError(_ERROR)
            if not 0 <= int(octet) <= 255:
                raise ValueError(_ERROR)
        addresses.append(item)
    return tuple(addresses)


def _ipv6hint(value):
    addresses = []
    for item in value.split(","):
        try:
            parsed = ipaddress.IPv6Address(item)
        except ValueError:
            raise ValueError(_ERROR) from None
        addresses.append(str(parsed))
    return tuple(addresses)


def _mandatory(value):
    items = value.split(",")
    if any(item not in KNOWN_KEYS for item in items):
        raise ValueError(_ERROR)
    if len(set(items)) != len(items):
        raise ValueError(_ERROR)
    return tuple(items)


def _base64(value):
    try:
        raw = base64.b64decode(value, validate=True)
    except (ValueError, TypeError):
        raise ValueError(_ERROR) from None
    if not raw:
        raise ValueError(_ERROR)
    return value


def parse_params(tokens):
    """Parse the parameter list of one record into a dict.

    Keys are normalized to lower case.  A key may appear at most once and
    must be one of :data:`KNOWN_KEYS`.  The only valueless parameter is
    ``no-default-alpn``.
    """
    params = {}
    for token in tokens:
        key, separator, value = token.partition("=")
        key = key.strip().lower()
        if not key:
            raise ValueError(_ERROR)
        if key in params:
            raise ValueError(_ERROR)
        if key not in KNOWN_KEYS:
            raise ValueError(_ERROR)
        if key == "no-default-alpn":
            if separator and value:
                raise ValueError(_ERROR)
            params[key] = ""
            continue
        if not separator or not value:
            raise ValueError(_ERROR)
        if key == "alpn":
            params[key] = _alpn(value)
        elif key == "port":
            params[key] = _port(value)
        elif key == "ipv4hint":
            params[key] = _ipv4hint(value)
        elif key == "ipv6hint":
            params[key] = _ipv6hint(value)
        elif key == "mandatory":
            params[key] = _mandatory(value)
        elif key == "ech":
            params[key] = _base64(value)
        else:  # known key without a dedicated value grammar (e.g. dohpath)
            params[key] = value
    return params


def parse_rr(text):
    """Parse one presentation form record."""
    if not isinstance(text, str):
        raise ValueError(_ERROR)
    tokens = text.split()
    if len(tokens) < 2:
        raise ValueError(_ERROR)
    if not tokens[0].isdigit() or not set(tokens[0]) <= _DIGITS:
        raise ValueError(_ERROR)
    priority = int(tokens[0])
    if not 0 <= priority <= MAX_PRIORITY:
        raise ValueError(_ERROR)
    target = validate_target(tokens[1])
    return {"priority": priority, "target": target, "params": parse_params(tokens[2:])}


def parse_rrset(texts):
    """Parse an RRset, enforcing the AliasMode rules of rule 3."""
    records = [parse_rr(text) for text in texts]
    if not records:
        raise ValueError(_ERROR)
    aliases = [record for record in records if record["priority"] == 0]
    if len(aliases) > 1:
        raise ValueError(_ERROR)
    if aliases and len(records) > 1:
        # An alias RRset holds exactly one AliasMode record; it may not
        # coexist with ServiceMode records.
        raise ValueError(_ERROR)
    for record in aliases:
        if record["target"] == ".":
            raise ValueError(_ERROR)
        if record["params"]:
            raise ValueError(_ERROR)
    return records


def select_service(records, owner):
    """Pick the ServiceMode record with the lowest priority.

    Ties keep the first record in declaration order.  A target of ``.`` is
    expanded to the normalized owner name.
    """
    services = [record for record in records if record["priority"] > 0]
    if not services:
        raise ValueError(_ERROR)
    chosen = services[0]
    for record in services[1:]:
        if record["priority"] < chosen["priority"]:
            chosen = record
    target = chosen["target"]
    if target == ".":
        target = validate_target(owner)
    return dict(chosen, target=target)


def resolve_chain(sets, owner):
    """Follow AliasMode records from ``owner`` to a ServiceMode RRset.

    ``sets`` maps normalized owner names to parsed record lists (as returned
    by :func:`parse_rrset`).  At most :data:`ALIAS_LIMIT` alias hops are
    followed; a missing target set, a cycle or exceeding the hop limit raises
    :class:`ValueError`.  Returns ``(final_owner, records)`` where ``records``
    is the terminal ServiceMode RRset.
    """
    current = validate_target(owner)
    visited = {current}
    hops = 0
    while True:
        records = sets.get(current)
        if not records:
            raise ValueError(_ERROR)
        aliases = [record for record in records if record["priority"] == 0]
        if len(aliases) > 1:
            raise ValueError(_ERROR)
        if not aliases:
            return current, records
        if hops >= ALIAS_LIMIT:
            raise ValueError(_ERROR)
        hops += 1
        current = aliases[0]["target"]
        if current in visited:
            raise ValueError(_ERROR)
        visited.add(current)


def validate_mandatory(record):
    """Run the record-level cross-parameter checks of rule 5.

    ``no-default-alpn`` requires ``alpn`` beside it, and every key listed in
    ``mandatory`` must be present in this record.
    """
    params = record["params"]
    if "no-default-alpn" in params and "alpn" not in params:
        raise ValueError(_ERROR)
    for key in params.get("mandatory", ()):
        if key not in params:
            raise ValueError(_ERROR)
    return True


def evaluate(sets, owner, policy=None):
    """Accept a collection of RRsets for ``owner`` through the full pipeline.

    Stages run in order parse -> alias -> service -> params -> settle.  On
    failure the returned dict has ``state == "fail"`` and the stage/reason
    of the first failed phase, with owner/target/priority/params left as
    ``None``.  On success ``state == "resolved"`` and ``stage == "settle"``.

    ``policy`` may be a mapping with a ``"mandatory"`` key holding an
    iterable of extra parameter keys that must be present on the selected
    record.
    """
    settings = dict(policy or {})
    result = {
        "state": "fail",
        "stage": "parse",
        "reason": "malformed",
        "owner": None,
        "target": None,
        "priority": None,
        "params": None,
    }
    parsed = {}
    try:
        for name, texts in sets.items():
            parsed[validate_target(name)] = parse_rrset(texts)
    except (ValueError, TypeError, AttributeError):
        return result
    if not parsed:
        return result

    result["stage"] = "alias"
    result["reason"] = "alias"
    try:
        final_owner, records = resolve_chain(parsed, owner)
    except (ValueError, TypeError):
        return result

    result["stage"] = "service"
    result["reason"] = "no_service"
    try:
        chosen = select_service(records, final_owner)
    except (ValueError, TypeError):
        return result

    result["stage"] = "params"
    result["reason"] = "params"
    try:
        validate_mandatory(chosen)
        for key in settings.get("mandatory", ()):
            if key not in chosen["params"]:
                raise ValueError(_ERROR)
    except (ValueError, TypeError):
        return result

    result["state"] = "resolved"
    result["stage"] = "settle"
    result["reason"] = ""
    result["owner"] = final_owner
    result["target"] = chosen["target"]
    result["priority"] = chosen["priority"]
    result["params"] = dict(chosen["params"])
    return result
