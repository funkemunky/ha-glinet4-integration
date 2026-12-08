"""Unit tests for the GL-iNet firewall ACL helper module."""

from __future__ import annotations

import logging
from unittest.mock import AsyncMock, MagicMock

import aiohttp
from gli4py.error_handling import APIClientError, TokenError
import pytest

from custom_components.glinet.acl import (
    DEFAULT_ACL_ZONES,
    WAN_ACL_DEST_ZONE,
    WAN_ACL_TARGET_DROP,
    AclRule,
    async_apply_wan_access,
    async_detect_acl_support,
    async_get_ipv6_neighbors,
    async_sync_wan_acl_rules,
    build_wan_block_rule_payload,
    collect_client_ips,
    is_wan_blocking_rule,
    parse_acl_rules,
    parse_acl_zones,
    parse_ipv6_neighbors,
    parse_wan_acl_rule_mac,
    resolve_client_src_zone,
    rule_needs_sync,
    wan_acl_rule_name,
)
from custom_components.glinet.clients import ClientDevInfo, DeviceInterfaceType
from homeassistant.exceptions import ConfigEntryNotReady, HomeAssistantError


def test_wan_acl_rule_name_and_mac_parsing() -> None:
    """Test deterministic ACL rule names and MAC round-trip extraction."""
    name = wan_acl_rule_name("aa:bb:cc:dd:ee:ff")
    assert name == "ha-wan-AABBCCDDEEFF"
    assert len(name.encode("utf-8")) <= 32
    assert parse_wan_acl_rule_mac(name) == "aa:bb:cc:dd:ee:ff"

    assert parse_wan_acl_rule_mac("user-custom-rule") is None
    assert parse_wan_acl_rule_mac("ha-wan-AABBCC") is None
    assert parse_wan_acl_rule_mac("ha-wan-GGGGGGGGGGGG") is None


def test_parse_acl_rules_handles_empty_ignored_and_invalid() -> None:
    """Test parsing firewall.get_acl_rule_list payloads."""
    assert parse_acl_rules(None) == {}
    assert parse_acl_rules({}) == {}
    assert parse_acl_rules([]) == {}

    with pytest.raises(APIClientError):
        parse_acl_rules("invalid")

    raw = [
        "not-a-mapping",
        {"id": "", "name": "ha-wan-AABBCCDDEEFF"},
        {"id": "1", "name": "user-rule", "enabled": True},
        {
            "id": "rule-1",
            "name": "ha-wan-AABBCCDDEEFF",
            "enabled": True,
            "target": "DROP",
            "src": "lan",
            "src_ip": ["192.168.8.10", "", 123],
            "dest": "wan",
            "dest_ip": [""],
            "family": "ipv4",
            "proto": "",
        },
        {
            "id": "rule-2",
            "name": "ha-wan-112233445566",
            "enabled": False,
            "target": 99,
            "src": None,
            "src_ip": "bad",
            "dest": None,
            "dest_ip": "bad",
            "family": None,
            "proto": None,
        },
    ]
    parsed = parse_acl_rules(raw)
    assert list(parsed.keys()) == ["aa:bb:cc:dd:ee:ff", "11:22:33:44:55:66"]
    assert parsed["aa:bb:cc:dd:ee:ff"] == AclRule(
        rule_id="rule-1",
        name="ha-wan-AABBCCDDEEFF",
        enabled=True,
        target="DROP",
        src="lan",
        src_ip=("192.168.8.10",),
        dest="wan",
        dest_ip=("",),
        family="ipv4",
        proto="",
    )
    assert parsed["11:22:33:44:55:66"].src_ip == ()
    assert parsed["11:22:33:44:55:66"].target == ""


def test_parse_acl_zones_and_src_zone_resolution() -> None:
    """Test zone parsing and client source zone mapping."""
    assert parse_acl_zones("invalid") == DEFAULT_ACL_ZONES
    zones = parse_acl_zones(
        {"externals": ["lan", "guest", ""], "internals": ["wan", "wgclient"]}
    )
    assert zones.source_zones == frozenset({"lan", "guest"})
    assert zones.dest_zones == frozenset({"wan", "wgclient"})

    assert resolve_client_src_zone(DeviceInterfaceType.LAN, zones.source_zones) == "lan"
    assert (
        resolve_client_src_zone(DeviceInterfaceType.WIFI_24_GUEST, zones.source_zones)
        == "guest"
    )
    assert (
        resolve_client_src_zone(DeviceInterfaceType.WIFI_5_GUEST, frozenset({"lan"}))
        == "lan"
    )
    assert resolve_client_src_zone(DeviceInterfaceType.LAN, frozenset({"iot"})) == "iot"
    assert resolve_client_src_zone(DeviceInterfaceType.LAN, frozenset()) == "lan"


def test_parse_ipv6_neighbors_and_collect_client_ips() -> None:
    """Test filtering link-local IPv6 addresses and collecting deduplicated IPs."""
    assert parse_ipv6_neighbors(["unexpected"]) == {}
    assert parse_ipv6_neighbors({"entries": "not-a-list"}) == {}
    parsed = parse_ipv6_neighbors(
        {
            "entries": [
                "bad-entry",
                {"ip": "fe80::1", "mac": "AA:BB:CC:DD:EE:FF"},
                {"ip": "2001:db8::20", "mac": "AA:BB:CC:DD:EE:FF"},
                {"ip": "2001:db8::10", "mac": "aa:bb:cc:dd:ee:ff"},
                {"ip": "", "mac": "11:22:33:44:55:66"},
            ]
        }
    )
    assert parsed == {"aa:bb:cc:dd:ee:ff": ("2001:db8::10", "2001:db8::20")}

    assert collect_client_ips(
        " 192.168.8.10 ", ("2001:db8::1", "192.168.8.10", " ")
    ) == (
        "192.168.8.10",
        "2001:db8::1",
    )


def test_build_wan_block_rule_payload_and_predicates() -> None:
    """Test payload creation, safety guard on empty IPs, and rule helpers."""
    with pytest.raises(ValueError, match="no IP address"):
        build_wan_block_rule_payload("aa:bb:cc:dd:ee:ff", None, (), "lan")

    v4_payload = build_wan_block_rule_payload(
        "aa:bb:cc:dd:ee:ff", "192.168.8.50", (), "lan"
    )
    assert v4_payload == {
        "name": "ha-wan-AABBCCDDEEFF",
        "proto": "",
        "family": "ipv4",
        "src": "lan",
        "src_ip": ["192.168.8.50"],
        "dest": WAN_ACL_DEST_ZONE,
        "dest_ip": [""],
        "target": WAN_ACL_TARGET_DROP,
        "enabled": True,
    }

    v6_payload = build_wan_block_rule_payload(
        "aa:bb:cc:dd:ee:ff", None, ("2001:db8::50",), "guest", rule_id="id-1"
    )
    assert v6_payload["family"] == "ipv6"
    assert v6_payload["src"] == "guest"
    assert v6_payload["id"] == "id-1"

    dual_payload = build_wan_block_rule_payload(
        "aa:bb:cc:dd:ee:ff", "192.168.8.50", ("2001:db8::50",), "lan"
    )
    assert dual_payload["family"] == "ipv4 ipv6"

    rule = AclRule(
        rule_id="r1",
        name="ha-wan-AABBCCDDEEFF",
        enabled=True,
        target="DROP",
        src="lan",
        src_ip=("192.168.8.50",),
        dest="wan",
        dest_ip=("",),
        family="ipv4",
        proto="",
    )
    assert is_wan_blocking_rule(rule)
    assert not is_wan_blocking_rule(None)
    assert not rule_needs_sync(rule, ("192.168.8.50",), "lan")
    assert not rule_needs_sync(rule, (), "lan")
    assert rule_needs_sync(rule, ("192.168.8.99",), "lan")
    assert rule_needs_sync(rule, ("192.168.8.50",), "guest")


async def test_async_detect_acl_support_error_paths() -> None:
    """Test ACL probe handling of ConfigEntryNotReady and zone APIClientError fallback."""
    logger = logging.getLogger("test_acl")
    api = MagicMock()
    api.sid = "sid"
    api.gen_sid_payload.side_effect = lambda m, p, s=None: {"params": p}

    # Network error probing rules raises ConfigEntryNotReady
    api._request = AsyncMock(side_effect=aiohttp.ClientError("boom"))
    with pytest.raises(ConfigEntryNotReady):
        await async_detect_acl_support(api, "http://192.168.8.1", logger)

    # Rules succeed, zone probe raises APIClientError -> defaults used
    api._request = AsyncMock(side_effect=[[], APIClientError("no zones")])
    supported, zones, rules = await async_detect_acl_support(
        api, "http://192.168.8.1", logger
    )
    assert supported is True
    assert zones == DEFAULT_ACL_ZONES
    assert rules == {}

    # Rules succeed, zone probe raises network error -> ConfigEntryNotReady
    api._request = AsyncMock(side_effect=[[], TimeoutError()])
    with pytest.raises(ConfigEntryNotReady):
        await async_detect_acl_support(api, "http://192.168.8.1", logger)


async def test_async_ipv6_neighbors_and_sync_branches() -> None:
    """Test TokenError propagation in IPv6 neighbors and sync edge cases."""
    logger = logging.getLogger("test_acl")
    api = MagicMock()
    api.sid = "sid"
    api.gen_sid_payload.side_effect = lambda m, p, s=None: {"params": p}

    api._request = AsyncMock(side_effect=TokenError("expired"))
    with pytest.raises(TokenError):
        await async_get_ipv6_neighbors(api)

    api._request = AsyncMock(side_effect=APIClientError("unsupported"))
    assert await async_get_ipv6_neighbors(api) == {}

    # Empty rules returns immediately without calling API
    api._request.reset_mock()
    assert await async_sync_wan_acl_rules(api, {}, {}, frozenset({"lan"}), logger) == {}
    api._request.assert_not_called()

    # Unknown / disabled rule is skipped without editing
    rule = AclRule(
        rule_id="r1",
        name="ha-wan-AABBCCDDEEFF",
        enabled=False,
        target="DROP",
        src="lan",
        src_ip=("192.168.8.50",),
        dest="wan",
        dest_ip=("",),
        family="ipv4",
        proto="",
    )
    dev = ClientDevInfo("aa:bb:cc:dd:ee:ff", "Phone")
    api._request = AsyncMock(return_value={"entries": []})
    res = await async_sync_wan_acl_rules(
        api,
        {"aa:bb:cc:dd:ee:ff": rule},
        {"aa:bb:cc:dd:ee:ff": dev},
        frozenset({"lan"}),
        logger,
    )
    assert res == {"aa:bb:cc:dd:ee:ff": rule}

    # Active rule with changed IP logs warning on APIClientError and re-raises TokenError
    active_rule = AclRule(
        rule_id="r1",
        name="ha-wan-AABBCCDDEEFF",
        enabled=True,
        target="DROP",
        src="lan",
        src_ip=("192.168.8.50",),
        dest="wan",
        dest_ip=("",),
        family="ipv4",
        proto="",
    )
    dev_moved = ClientDevInfo("aa:bb:cc:dd:ee:ff", "Phone")
    dev_moved._ip_address = "192.168.8.99"

    api._request = AsyncMock(side_effect=[{"entries": []}, APIClientError("edit fail")])
    res_err = await async_sync_wan_acl_rules(
        api,
        {"aa:bb:cc:dd:ee:ff": active_rule},
        {"aa:bb:cc:dd:ee:ff": dev_moved},
        frozenset({"lan"}),
        logger,
    )
    assert res_err == {"aa:bb:cc:dd:ee:ff": active_rule}

    api._request = AsyncMock(side_effect=[{"entries": []}, TokenError("expired")])
    with pytest.raises(TokenError):
        await async_sync_wan_acl_rules(
            api,
            {"aa:bb:cc:dd:ee:ff": active_rule},
            {"aa:bb:cc:dd:ee:ff": dev_moved},
            frozenset({"lan"}),
            logger,
        )


async def test_async_apply_wan_access_fallback_and_refresh() -> None:
    """Test async_apply_wan_access reusing stored IPs and refreshing rules."""
    api = MagicMock()
    api.sid = "sid"
    api.gen_sid_payload.side_effect = lambda m, p, s=None: {"params": p}

    # Client has no live IP and no existing rule -> HomeAssistantError
    dev_no_ip = ClientDevInfo("aa:bb:cc:dd:ee:ff", "Offline")
    api._request = AsyncMock(side_effect=[[], {"entries": []}])
    with pytest.raises(HomeAssistantError, match="no known IP"):
        await async_apply_wan_access(
            api,
            "aa:bb:cc:dd:ee:ff",
            allow=False,
            cached_rules={},
            device=dev_no_ip,
            zones=DEFAULT_ACL_ZONES,
        )

    # Client has no live IP, but disabled existing rule carries stored src_ip -> edit re-enables it
    stored_rule = AclRule(
        rule_id="r1",
        name="ha-wan-AABBCCDDEEFF",
        enabled=False,
        target="DROP",
        src="lan",
        src_ip=("192.168.8.77", "2001:db8::77"),
        dest="wan",
        dest_ip=("",),
        family="ipv4 ipv6",
        proto="",
    )
    api._request = AsyncMock(
        side_effect=[
            {"entries": []},  # ipv6 neighbors
            {},  # edit_acl_rule
            [
                {
                    "id": "r1",
                    "name": "ha-wan-AABBCCDDEEFF",
                    "enabled": True,
                    "target": "DROP",
                    "src": "lan",
                    "src_ip": ["192.168.8.77", "2001:db8::77"],
                    "dest": "wan",
                    "dest_ip": [""],
                    "family": "ipv4 ipv6",
                    "proto": "",
                }
            ],
        ]
    )
    updated = await async_apply_wan_access(
        api,
        "aa:bb:cc:dd:ee:ff",
        allow=False,
        cached_rules={"aa:bb:cc:dd:ee:ff": stored_rule},
        device=dev_no_ip,
        zones=DEFAULT_ACL_ZONES,
    )
    assert is_wan_blocking_rule(updated["aa:bb:cc:dd:ee:ff"])

    # allow=True with empty cache re-fetches rules and deletes matching rule from router
    api._request = AsyncMock(
        side_effect=[
            [
                {
                    "id": "r-stale",
                    "name": "ha-wan-AABBCCDDEEFF",
                    "enabled": True,
                    "target": "DROP",
                    "src": "lan",
                    "src_ip": ["192.168.8.77"],
                    "dest": "wan",
                    "dest_ip": [""],
                    "family": "ipv4",
                    "proto": "",
                }
            ],
            {},  # delete_acl_rule
        ]
    )
    cleared = await async_apply_wan_access(
        api,
        "aa:bb:cc:dd:ee:ff",
        allow=True,
        cached_rules={},
        device=dev_no_ip,
        zones=DEFAULT_ACL_ZONES,
    )
    assert cleared == {}
