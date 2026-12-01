"""Public interface for the sec8-svcb-https-rr exercise."""

from .rr import (
    ALIAS_LIMIT,
    KNOWN_KEYS,
    MAX_PRIORITY,
    evaluate,
    parse_params,
    parse_rr,
    parse_rrset,
    resolve_chain,
    select_service,
    validate_mandatory,
    validate_target,
)

__all__ = [
    "KNOWN_KEYS",
    "MAX_PRIORITY",
    "ALIAS_LIMIT",
    "validate_target",
    "parse_params",
    "parse_rr",
    "parse_rrset",
    "select_service",
    "resolve_chain",
    "validate_mandatory",
    "evaluate",
]