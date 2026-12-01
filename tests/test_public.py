"""Public smoke tests for HTTPS/SVCB record handling."""

from __future__ import annotations

import pytest

from svcbrr import (
    evaluate,
    parse_params,
    parse_rr,
    parse_rrset,
    resolve_chain,
    select_service,
    validate_mandatory,
    validate_target,
)


def test_record_presentation_form() -> None:
    record = parse_rr("10 origin.example.net alpn=h2,h3 port=443 ipv4hint=192.0.2.1")
    assert record["priority"] == 10
    assert record["target"] == "origin.example.net"
    assert record["params"]["alpn"] == ("h2", "h3")
    assert record["params"]["port"] == 443
    assert record["params"]["ipv4hint"] == ("192.0.2.1",)
    assert parse_rr("1 . alpn=h2")["target"] == "."
    with pytest.raises(ValueError):
        parse_rr("10 origin.example.net alpn=h2 alpn=h3")
    with pytest.raises(ValueError):
        parse_rr("10 origin.example.net unknown=1")
    with pytest.raises(ValueError):
        parse_rr("70000 origin.example.net alpn=h2")
    with pytest.raises(ValueError):
        parse_rr("10")


def test_parameter_values_are_checked() -> None:
    with pytest.raises(ValueError):
        parse_params(["port=0"])
    with pytest.raises(ValueError):
        parse_params(["port=65536"])
    with pytest.raises(ValueError):
        parse_params(["alpn=h2,h2"])
    with pytest.raises(ValueError):
        parse_params(["alpn="])
    with pytest.raises(ValueError):
        parse_params(["ipv4hint=192.0.2.1.5"])
    with pytest.raises(ValueError):
        parse_params(["ipv4hint=192.0.2.300"])
    with pytest.raises(ValueError):
        parse_params(["ipv6hint=2001:db8::zz"])
    with pytest.raises(ValueError):
        parse_params(["mandatory=port,unknown"])
    assert parse_params(["port=1"])["port"] == 1
    assert parse_params(["port=65535"])["port"] == 65535
    assert parse_params(["ipv6hint=2001:0db8::1"])["ipv6hint"] == ("2001:db8::1",)


def test_alias_mode_rules() -> None:
    assert parse_rrset(["0 svc.example.net"])[0]["target"] == "svc.example.net"
    with pytest.raises(ValueError):
        parse_rrset(["0 svc.example.net alpn=h2"])
    with pytest.raises(ValueError):
        parse_rrset(["0 ."])
    with pytest.raises(ValueError):
        parse_rrset(["0 a.example.net", "0 b.example.net"])
    with pytest.raises(ValueError):
        parse_rrset(["0 a.example.net", "1 b.example.net alpn=h2"])
    with pytest.raises(ValueError):
        parse_rrset([])


def test_service_selection_uses_the_lowest_priority() -> None:
    records = parse_rrset(
        ["20 b.example.com alpn=h3", "10 a.example.com alpn=h2", "10 c.example.com"]
    )
    chosen = select_service(records, "owner.example.com")
    assert chosen["priority"] == 10
    assert chosen["target"] == "a.example.com"
    dotted = parse_rrset(["10 . alpn=h2"])
    assert select_service(dotted, "owner.example.com")["target"] == "owner.example.com"
    with pytest.raises(ValueError):
        select_service(parse_rrset(["0 svc.example.net"]), "owner.example.com")


def test_evaluate_chain_and_parameter_gates() -> None:
    sets = {
        "example.com": ["0 svc.example.net"],
        "svc.example.net": ["10 origin.example.net alpn=h2,h3 port=443"],
    }
    assert evaluate(sets, "example.com") == {
        "state": "resolved",
        "stage": "settle",
        "reason": "",
        "owner": "svc.example.net",
        "target": "origin.example.net",
        "priority": 10,
        "params": {"alpn": ("h2", "h3"), "port": 443},
    }
    no_default = evaluate(
        {"example.com": ["10 a.example.net no-default-alpn"]}, "example.com"
    )
    assert no_default["state"] == "fail"
    assert no_default["stage"] == "params"
    assert no_default["reason"] == "params"
    missing = evaluate(
        {"example.com": ["10 a.example.net mandatory=port"]}, "example.com"
    )
    assert missing["reason"] == "params"
    with pytest.raises(ValueError):
        validate_mandatory(parse_rr("10 a.example.net mandatory=port"))

    with pytest.raises(ValueError):
        validate_target("single-label")
    loop = {
        "a.example.com": ["0 b.example.com"],
        "b.example.com": ["0 a.example.com"],
    }
    assert evaluate(loop, "a.example.com")["stage"] == "alias"