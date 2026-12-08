"""Firewall ACL helpers for blocking client WAN access while allowing local traffic."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import TYPE_CHECKING

import aiohttp
from gli4py.error_handling import APIClientError, TokenError

from homeassistant.exceptions import ConfigEntryNotReady, HomeAssistantError
from homeassistant.helpers.device_registry import format_mac

from .clients import ClientDevInfo, DeviceInterfaceType, is_guest_interface

if TYPE_CHECKING:
    import logging

    from gli4py import GLinet

WAN_ACL_RULE_PREFIX = "ha-wan-"
WAN_ACL_DEST_ZONE = "wan"
WAN_ACL_TARGET_DROP = "DROP"
_HEX_CHARS = frozenset("0123456789abcdefABCDEF")


@dataclass(frozen=True, slots=True)
class AclRule:
    """Representation of a managed GL-iNet firewall ACL rule."""

    rule_id: str
    name: str
    enabled: bool
    target: str
    src: str
    src_ip: tuple[str, ...]
    dest: str
    dest_ip: tuple[str, ...]
    family: str
    proto: str


@dataclass(frozen=True, slots=True)
class AclZoneConfig:
    """Available source and destination zones reported by firewall.get_acl_zone_list."""

    source_zones: frozenset[str]
    dest_zones: frozenset[str]


DEFAULT_ACL_ZONES = AclZoneConfig(
    source_zones=frozenset({"lan", "guest"}),
    dest_zones=frozenset({WAN_ACL_DEST_ZONE}),
)


def wan_acl_rule_name(mac: str) -> str:
    """Return the deterministic managed ACL rule name for a client MAC address."""
    clean_hex = format_mac(mac).replace(":", "").upper()
    return f"{WAN_ACL_RULE_PREFIX}{clean_hex}"


def parse_wan_acl_rule_mac(name: str) -> str | None:
    """Extract normalized MAC from a managed HA WAN ACL rule name, or None."""
    if not name.startswith(WAN_ACL_RULE_PREFIX):
        return None
    suffix = name[len(WAN_ACL_RULE_PREFIX) :]
    if len(suffix) != 12 or not all(ch in _HEX_CHARS for ch in suffix):
        return None
    colon_mac = ":".join(suffix[idx : idx + 2] for idx in range(0, 12, 2))
    return format_mac(colon_mac)


def parse_acl_rules(raw: object) -> dict[str, AclRule]:
    """Parse firewall.get_acl_rule_list into managed rules keyed by normalized MAC."""
    if raw is None or raw == {}:
        return {}
    if not isinstance(raw, list):
        raise APIClientError("Unexpected firewall.get_acl_rule_list response")

    rules: dict[str, AclRule] = {}
    for item in raw:
        if not isinstance(item, Mapping):
            continue
        name = item.get("name")
        rule_id = item.get("id")
        if not isinstance(name, str) or not isinstance(rule_id, str) or not rule_id:
            continue
        norm_mac = parse_wan_acl_rule_mac(name)
        if norm_mac is None:
            continue

        raw_src_ip = item.get("src_ip")
        src_ip = (
            tuple(ip for ip in raw_src_ip if isinstance(ip, str) and ip)
            if isinstance(raw_src_ip, list)
            else ()
        )
        raw_dest_ip = item.get("dest_ip")
        dest_ip = (
            tuple(ip for ip in raw_dest_ip if isinstance(ip, str))
            if isinstance(raw_dest_ip, list)
            else ()
        )
        target = item.get("target")
        src = item.get("src")
        dest = item.get("dest")
        family = item.get("family")
        proto = item.get("proto")
        rules[norm_mac] = AclRule(
            rule_id=rule_id,
            name=name,
            enabled=bool(item.get("enabled", False)),
            target=target if isinstance(target, str) else "",
            src=src if isinstance(src, str) else "",
            src_ip=src_ip,
            dest=dest if isinstance(dest, str) else "",
            dest_ip=dest_ip,
            family=family if isinstance(family, str) else "",
            proto=proto if isinstance(proto, str) else "",
        )
    return rules


def parse_acl_zones(raw: object) -> AclZoneConfig:
    """Parse firewall.get_acl_zone_list into source and destination zone sets."""
    if not isinstance(raw, Mapping):
        return DEFAULT_ACL_ZONES

    raw_ext = raw.get("externals")
    raw_int = raw.get("internals")
    source_zones = (
        frozenset(zone for zone in raw_ext if isinstance(zone, str) and zone)
        if isinstance(raw_ext, list)
        else frozenset()
    )
    dest_zones = (
        frozenset(zone for zone in raw_int if isinstance(zone, str) and zone)
        if isinstance(raw_int, list)
        else frozenset()
    )
    return AclZoneConfig(
        source_zones=source_zones or DEFAULT_ACL_ZONES.source_zones,
        dest_zones=dest_zones or DEFAULT_ACL_ZONES.dest_zones,
    )


def parse_ipv6_neighbors(raw: object) -> dict[str, tuple[str, ...]]:
    """Parse network.get_ipv6_neigh_list into {norm_mac: (global_ipv6, ...)}."""
    if not isinstance(raw, Mapping):
        return {}
    entries = raw.get("entries")
    if not isinstance(entries, list):
        return {}

    grouped: dict[str, set[str]] = {}
    for entry in entries:
        if not isinstance(entry, Mapping):
            continue
        ip = entry.get("ip")
        mac = entry.get("mac")
        if (
            isinstance(ip, str)
            and isinstance(mac, str)
            and ip
            and mac
            and not ip.lower().startswith("fe80:")
        ):
            grouped.setdefault(format_mac(mac), set()).add(ip)

    return {mac: tuple(sorted(ips)) for mac, ips in grouped.items()}


def resolve_client_src_zone(
    interface_type: DeviceInterfaceType, source_zones: frozenset[str]
) -> str:
    """Choose the firewall source zone for a client based on its interface type."""
    if is_guest_interface(interface_type) and "guest" in source_zones:
        return "guest"
    if "lan" in source_zones:
        return "lan"
    if source_zones:
        return min(source_zones)
    return "lan"


def collect_client_ips(
    ipv4: str | None, ipv6_addrs: tuple[str, ...]
) -> tuple[str, ...]:
    """Return deduplicated client IPs with IPv4 first."""
    ips: list[str] = []
    seen: set[str] = set()
    if ipv4 and (clean_v4 := ipv4.strip()):
        ips.append(clean_v4)
        seen.add(clean_v4)
    for addr in ipv6_addrs:
        if (clean := addr.strip()) and clean not in seen:
            ips.append(clean)
            seen.add(clean)
    return tuple(ips)


def build_wan_block_rule_payload(
    mac: str,
    ipv4: str | None,
    ipv6_addrs: tuple[str, ...],
    src_zone: str,
    *,
    rule_id: str | None = None,
    enabled: bool = True,
) -> dict[str, object]:
    """Build a firewall ACL rule payload blocking WAN traffic for one client."""
    src_ips = list(collect_client_ips(ipv4, ipv6_addrs))
    if not src_ips:
        raise ValueError("Client has no IP address for WAN ACL rule")

    has_v4 = any(":" not in ip for ip in src_ips)
    has_v6 = any(":" in ip for ip in src_ips)
    if has_v4 and has_v6:
        family = "ipv4 ipv6"
    elif has_v6:
        family = "ipv6"
    else:
        family = "ipv4"

    payload: dict[str, object] = {
        "name": wan_acl_rule_name(mac),
        "proto": "",
        "family": family,
        "src": src_zone,
        "src_ip": src_ips,
        "dest": WAN_ACL_DEST_ZONE,
        "dest_ip": [""],
        "target": WAN_ACL_TARGET_DROP,
        "enabled": enabled,
    }
    if rule_id is not None:
        payload["id"] = rule_id
    return payload


def is_wan_blocking_rule(rule: AclRule | None) -> bool:
    """Return True if an ACL rule actively blocks WAN traffic."""
    return bool(
        rule is not None
        and rule.enabled
        and rule.target == WAN_ACL_TARGET_DROP
        and rule.dest == WAN_ACL_DEST_ZONE
    )


def rule_needs_sync(
    rule: AclRule, expected_ips: tuple[str, ...], expected_src: str
) -> bool:
    """Return True if an active managed ACL rule should be synced to new IPs/zone."""
    return bool(
        rule.enabled
        and expected_ips
        and (
            set(rule.src_ip) != set(expected_ips)
            or rule.src != expected_src
            or rule.target != WAN_ACL_TARGET_DROP
            or rule.dest != WAN_ACL_DEST_ZONE
        )
    )


async def async_get_acl_rules(api: GLinet) -> dict[str, AclRule]:
    """Fetch managed WAN ACL rules from firewall.get_acl_rule_list."""
    # TODO: replace protected _request call once gli4py exposes firewall ACL endpoints
    raw: object = await api._request(  # pylint: disable=protected-access  # noqa: SLF001
        api.gen_sid_payload("call", ["firewall", "get_acl_rule_list", {}], api.sid)
    )
    return parse_acl_rules(raw)


async def async_get_acl_zones(api: GLinet) -> AclZoneConfig:
    """Fetch ACL zone lists from firewall.get_acl_zone_list."""
    # TODO: replace protected _request call once gli4py exposes firewall ACL endpoints
    raw: object = await api._request(  # pylint: disable=protected-access  # noqa: SLF001
        api.gen_sid_payload("call", ["firewall", "get_acl_zone_list", {}], api.sid)
    )
    return parse_acl_zones(raw)


async def async_get_ipv6_neighbors(api: GLinet) -> dict[str, tuple[str, ...]]:
    """Fetch IPv6 neighbor entries keyed by normalized MAC, ignoring failures."""
    try:
        # TODO: replace protected _request call once gli4py exposes network neighbor endpoints
        raw: object = await api._request(  # pylint: disable=protected-access  # noqa: SLF001
            api.gen_sid_payload("call", ["network", "get_ipv6_neigh_list", {}], api.sid)
        )
    except TokenError:
        raise
    except APIClientError:
        return {}
    return parse_ipv6_neighbors(raw)


async def async_add_acl_rule(api: GLinet, payload: dict[str, object]) -> None:
    """Create a firewall ACL rule via firewall.add_acl_rule."""
    # TODO: replace protected _request call once gli4py exposes firewall ACL endpoints
    await api._request(  # pylint: disable=protected-access  # noqa: SLF001
        api.gen_sid_payload("call", ["firewall", "add_acl_rule", payload], api.sid)
    )


async def async_edit_acl_rule(api: GLinet, payload: dict[str, object]) -> None:
    """Modify an existing firewall ACL rule via firewall.edit_acl_rule."""
    # TODO: replace protected _request call once gli4py exposes firewall ACL endpoints
    await api._request(  # pylint: disable=protected-access  # noqa: SLF001
        api.gen_sid_payload("call", ["firewall", "edit_acl_rule", payload], api.sid)
    )


async def async_delete_acl_rule(api: GLinet, rule_id: str) -> None:
    """Delete a firewall ACL rule via firewall.delete_acl_rule."""
    # TODO: replace protected _request call once gli4py exposes firewall ACL endpoints
    await api._request(  # pylint: disable=protected-access  # noqa: SLF001
        api.gen_sid_payload(
            "call", ["firewall", "delete_acl_rule", {"id": rule_id}], api.sid
        )
    )


async def async_detect_acl_support(
    api: GLinet, host: str, logger: logging.Logger
) -> tuple[bool, AclZoneConfig, dict[str, AclRule]]:
    """Probe firewall ACL support on startup and return (supported, zones, rules)."""
    try:
        rules = await async_get_acl_rules(api)
    except APIClientError:
        logger.debug(
            "Router %s does not report firewall ACL support; omitting WAN access switches",
            host,
        )
        return False, DEFAULT_ACL_ZONES, {}
    except (OSError, aiohttp.ClientError, TimeoutError) as exc:
        raise ConfigEntryNotReady(
            f"Error probing firewall ACL support on {host}"
        ) from exc

    try:
        zones = await async_get_acl_zones(api)
    except APIClientError:
        zones = DEFAULT_ACL_ZONES
    except (OSError, aiohttp.ClientError, TimeoutError) as exc:
        raise ConfigEntryNotReady(
            f"Error probing firewall ACL zones on {host}"
        ) from exc

    supported = WAN_ACL_DEST_ZONE in zones.dest_zones or not zones.dest_zones
    return supported, zones, rules


async def async_sync_wan_acl_rules(
    api: GLinet,
    rules: dict[str, AclRule],
    devices: Mapping[str, ClientDevInfo],
    source_zones: frozenset[str],
    logger: logging.Logger,
) -> dict[str, AclRule]:
    """Sync active managed WAN ACL rules when a client's IP or zone changes."""
    if not rules:
        return rules
    ipv6_map = await async_get_ipv6_neighbors(api)
    devices_by_norm = {format_mac(mac): dev for mac, dev in devices.items()}
    updated = False
    for norm_mac, rule in list(rules.items()):
        device = devices_by_norm.get(norm_mac)
        if device is None or not rule.enabled:
            continue
        ipv6_addrs = ipv6_map.get(norm_mac, ())
        expected_ips = collect_client_ips(device.ip_address, ipv6_addrs)
        expected_src = resolve_client_src_zone(device.interface_type, source_zones)
        if not rule_needs_sync(rule, expected_ips, expected_src):
            continue
        payload = build_wan_block_rule_payload(
            norm_mac,
            device.ip_address,
            ipv6_addrs,
            expected_src,
            rule_id=rule.rule_id,
            enabled=True,
        )
        try:
            await async_edit_acl_rule(api, payload)
            updated = True
        except TokenError:
            raise
        except (OSError, aiohttp.ClientError, APIClientError) as exc:
            logger.warning(
                "Failed to sync WAN ACL rule %s for %s: %s",
                rule.name,
                norm_mac,
                exc,
            )
    if updated:
        return await async_get_acl_rules(api)
    return rules


async def async_apply_wan_access(
    api: GLinet,
    mac: str,
    *,
    allow: bool,
    cached_rules: dict[str, AclRule],
    device: ClientDevInfo | None,
    zones: AclZoneConfig,
) -> dict[str, AclRule]:
    """Allow (delete ACL rule) or block (add/edit ACL rule) WAN access for one client."""
    norm_mac = format_mac(mac)
    rules = dict(cached_rules)
    existing = rules.get(norm_mac)

    if allow:
        if existing is None:
            rules = await async_get_acl_rules(api)
            existing = rules.get(norm_mac)
        if existing is not None:
            await async_delete_acl_rule(api, existing.rule_id)
            rules.pop(norm_mac, None)
        return rules

    if existing is None:
        rules = await async_get_acl_rules(api)
        existing = rules.get(norm_mac)

    ipv4 = device.ip_address if device is not None else None
    src_zone = (
        resolve_client_src_zone(device.interface_type, zones.source_zones)
        if device is not None
        else "lan"
    )
    ipv6_map = await async_get_ipv6_neighbors(api)
    ipv6_addrs = ipv6_map.get(norm_mac, ())
    if not ipv4 and not ipv6_addrs:
        if existing is not None and existing.src_ip:
            ipv4 = next((ip for ip in existing.src_ip if ":" not in ip), None)
            ipv6_addrs = tuple(ip for ip in existing.src_ip if ":" in ip)
        else:
            raise HomeAssistantError(
                f"Cannot block WAN access for {mac}: client currently has no known IP address"
            )

    payload = build_wan_block_rule_payload(
        norm_mac,
        ipv4,
        ipv6_addrs,
        src_zone,
        rule_id=existing.rule_id if existing is not None else None,
        enabled=True,
    )
    if existing is not None:
        await async_edit_acl_rule(api, payload)
    else:
        await async_add_acl_rule(api, payload)
    return await async_get_acl_rules(api)
