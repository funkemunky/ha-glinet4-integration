"""Client models and access-control helpers for the GL-iNet integration."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime, timedelta
from enum import StrEnum
from typing import TYPE_CHECKING

import aiohttp
from gli4py.error_handling import APIClientError
from gli4py.helpers import format_mac as gli_format_mac

from homeassistant.exceptions import ConfigEntryNotReady
from homeassistant.util import dt as dt_util

if TYPE_CHECKING:
    import logging

    from gli4py import GLinet
    from gli4py.models import ClientEntry


class DeviceInterfaceType(StrEnum):
    """Enum for the possible interface types reported by gli4py."""

    WIFI_24 = "2.4GHz"
    WIFI_5 = "5GHz"
    LAN = "LAN"
    WIFI_24_GUEST = "2.4GHz Guest"
    WIFI_5_GUEST = "5GHz Guest"
    UNKNOWN = "Unknown"
    DONGLE = "Dongle"
    BYPASS_ROUTE = "Bypass Route"
    MLO = "MLO"
    MLO_GUEST = "MLO Guest"
    WIFI_6 = "6GHz"
    WIFI_6_GUEST = "6GHz Guest"


# Maps the integer interface type reported by the API to a member of
# DeviceInterfaceType. The API uses two distinct indices for "unknown".
DEVICE_INTERFACE_TYPE_MAP: dict[int, DeviceInterfaceType] = {
    0: DeviceInterfaceType.WIFI_24,
    1: DeviceInterfaceType.WIFI_5,
    2: DeviceInterfaceType.LAN,
    3: DeviceInterfaceType.WIFI_24_GUEST,
    4: DeviceInterfaceType.WIFI_5_GUEST,
    5: DeviceInterfaceType.UNKNOWN,
    6: DeviceInterfaceType.DONGLE,
    7: DeviceInterfaceType.BYPASS_ROUTE,
    8: DeviceInterfaceType.UNKNOWN,
    9: DeviceInterfaceType.MLO,
    10: DeviceInterfaceType.MLO_GUEST,
    11: DeviceInterfaceType.WIFI_6,
    12: DeviceInterfaceType.WIFI_6_GUEST,
}

# Interface types grouped for the connected-client breakdown counts.
_GUEST_INTERFACE_TYPES: frozenset[DeviceInterfaceType] = frozenset(
    {
        DeviceInterfaceType.WIFI_24_GUEST,
        DeviceInterfaceType.WIFI_5_GUEST,
        DeviceInterfaceType.WIFI_6_GUEST,
        DeviceInterfaceType.MLO_GUEST,
    }
)
_WIRELESS_INTERFACE_TYPES: frozenset[DeviceInterfaceType] = frozenset(
    {
        DeviceInterfaceType.WIFI_24,
        DeviceInterfaceType.WIFI_5,
        DeviceInterfaceType.WIFI_6,
        DeviceInterfaceType.MLO,
    }
)


def is_guest_interface(interface_type: DeviceInterfaceType) -> bool:
    """Return True if the interface type belongs to a guest network."""
    return interface_type in _GUEST_INTERFACE_TYPES


@dataclass(frozen=True)
class ClientCounts:
    """Counts of currently-connected clients grouped by connection type."""

    total: int = 0
    wired: int = 0
    wireless: int = 0
    guest: int = 0


def _count_clients_by_type(
    clients: dict[str, ClientEntry],
) -> ClientCounts:
    """Group connected clients into wired / wireless / guest counts."""
    wired = wireless = guest = 0
    for client in clients.values():
        if not client.online:
            continue
        iface_type = DEVICE_INTERFACE_TYPE_MAP.get(
            client.type, DeviceInterfaceType.UNKNOWN
        )
        if iface_type == DeviceInterfaceType.LAN:
            wired += 1
        elif iface_type in _GUEST_INTERFACE_TYPES:
            guest += 1
        elif iface_type in _WIRELESS_INTERFACE_TYPES:
            wireless += 1
    return ClientCounts(
        total=wired + wireless + guest, wired=wired, wireless=wireless, guest=guest
    )


@dataclass(frozen=True, slots=True)
class AccessControlConfig:
    """Router black/white list access control configuration (firmware 4.8+/4.9+)."""

    mode: str
    black_macs: frozenset[str]
    white_macs: frozenset[str]


def parse_access_control_config(raw: object) -> AccessControlConfig:
    """Parse a raw black_white_list.get_config payload into AccessControlConfig."""
    if not isinstance(raw, Mapping):
        raise APIClientError("Unexpected black_white_list.get_config response")

    raw_mode = raw.get("mode", "black")
    mode = (
        raw_mode
        if isinstance(raw_mode, str) and raw_mode in ("black", "white")
        else "black"
    )
    raw_black = raw.get("black_mac", [])
    raw_white = raw.get("white_mac", [])
    black_macs = frozenset(
        m.upper()
        for m in (raw_black if isinstance(raw_black, list) else [])
        if isinstance(m, str)
    )
    white_macs = frozenset(
        m.upper()
        for m in (raw_white if isinstance(raw_white, list) else [])
        if isinstance(m, str)
    )
    return AccessControlConfig(mode=mode, black_macs=black_macs, white_macs=white_macs)


def is_access_control_blocked(config: AccessControlConfig, mac: str) -> bool:
    """Return True if MAC is blocked by the given AccessControlConfig."""
    upper_mac = gli_format_mac(mac)
    if config.mode == "white":
        return upper_mac not in config.white_macs
    return upper_mac in config.black_macs


def update_access_control_config(
    config: AccessControlConfig, mac: str, *, allow: bool
) -> AccessControlConfig:
    """Return an updated AccessControlConfig after allowing or blocking a MAC."""
    upper_mac = gli_format_mac(mac)
    if config.mode == "white":
        white_macs = (
            config.white_macs | {upper_mac}
            if allow
            else config.white_macs - {upper_mac}
        )
        return AccessControlConfig(
            mode=config.mode, black_macs=config.black_macs, white_macs=white_macs
        )
    black_macs = (
        config.black_macs - {upper_mac} if allow else config.black_macs | {upper_mac}
    )
    return AccessControlConfig(
        mode=config.mode, black_macs=black_macs, white_macs=config.white_macs
    )


async def async_detect_access_control_mode(
    api: GLinet, host: str, logger: logging.Logger
) -> tuple[bool, AccessControlConfig | None]:
    """Probe black_white_list support on startup."""
    try:
        config = await async_get_access_control_config(api)
    except APIClientError:
        logger.debug(
            "Router %s does not report black_white_list support; using clients.block_client",
            host,
        )
        return False, None
    except (OSError, aiohttp.ClientError, TimeoutError) as exc:
        raise ConfigEntryNotReady(
            f"Error probing access control support on {host}"
        ) from exc
    return True, config


async def async_apply_internet_access(
    api: GLinet,
    mac: str,
    *,
    allow: bool,
    use_black_white_list: bool,
    config: AccessControlConfig | None,
) -> None:
    """Call the router endpoint to allow or block internet access for one client."""
    if not use_black_white_list:
        await api.block_client(mac, block=not allow)
        return
    mode = config.mode if config is not None else "black"
    if mode == "white":
        operate = "add" if allow else "del"
    else:
        mode = "black"
        operate = "del" if allow else "add"
    await async_set_access_control_mac(api, mac, mode=mode, operate=operate)


async def async_get_access_control_config(api: GLinet) -> AccessControlConfig:
    """Fetch black/white list access control config on firmware 4.8+/4.9+."""
    # TODO: replace protected _request call once gli4py exposes black_white_list
    raw: object = await api._request(  # pylint: disable=protected-access  # noqa: SLF001
        api.gen_sid_payload("call", ["black_white_list", "get_config", {}], api.sid)
    )
    return parse_access_control_config(raw)


async def async_set_access_control_mac(
    api: GLinet, mac: str, *, mode: str, operate: str
) -> None:
    """Add or remove a client MAC in the router's black/white access list."""
    formatted_mac = gli_format_mac(mac)
    # TODO: replace protected _request call once gli4py exposes black_white_list
    await api._request(  # pylint: disable=protected-access  # noqa: SLF001
        api.gen_sid_payload(
            "call",
            [
                "black_white_list",
                "set_single_mac",
                {"mode": mode, "operate": operate, "mac": formatted_mac},
            ],
            api.sid,
        )
    )


class ClientDevInfo:
    """Representation of a device connected to the router."""

    def __init__(self, mac: str, name: str | None = None) -> None:
        """Initialize a connected device."""
        self._mac: str = mac
        self._name: str | None = name
        self._ip_address: str | None = None
        self._last_activity: datetime = dt_util.utcnow() - timedelta(days=1)
        self._connected: bool = False
        self._available: bool = True
        self._blocked: bool | None = None
        self._wan_blocked: bool | None = None
        self._if_type: DeviceInterfaceType = DeviceInterfaceType.UNKNOWN

    def update(
        self,
        dev_info: ClientEntry | None = None,
        consider_home: float = 0,
        *,
        blocked: bool | None = None,
        wan_blocked: bool | None = None,
    ) -> None:
        """Update connected device info."""
        now: datetime = dt_util.utcnow()
        if wan_blocked is not None:
            self._wan_blocked = wan_blocked
        if dev_info:
            self._available = True
            self._blocked = bool(dev_info.blocked) if blocked is None else blocked
            # Prefer the user-defined alias as a name
            alias = dev_info.alias
            if alias and alias.strip():
                self._name = alias
            else:
                # If no alias, fallback to auto-assigned name field
                name = dev_info.name
                if name and name.strip() and name != "*":
                    self._name = name
                elif not self._name:
                    self._name = self._mac.replace(":", "_")

            if dev_info.ip:
                self._ip_address = dev_info.ip

            if dev_info.online:
                self._last_activity = now
                self._connected = True
            elif self._connected:
                self._connected = (
                    now - self._last_activity
                ).total_seconds() < consider_home
            else:
                self._connected = False

            self._if_type = DEVICE_INTERFACE_TYPE_MAP.get(
                dev_info.type, DeviceInterfaceType.UNKNOWN
            )
        elif self._connected:
            # dev_info is None (device completely omitted from router response)
            self._connected = (
                now - self._last_activity
            ).total_seconds() < consider_home
            self._available = self._connected
            if not self._connected:
                self._ip_address = None
        else:
            self._connected = False
            self._available = False
            self._ip_address = None

    def set_blocked(self, blocked: bool) -> None:
        """Set whether internet access is blocked for this device."""
        self._blocked = blocked

    def set_wan_blocked(self, wan_blocked: bool) -> None:
        """Set whether WAN-only access is blocked for this device."""
        self._wan_blocked = wan_blocked

    @property
    def available(self) -> bool:
        """Return available status."""
        return self._available

    @property
    def is_connected(self) -> bool:
        """Return connected status."""
        return self._connected

    @property
    def interface_type(self) -> DeviceInterfaceType:
        """Return device interface type."""
        return self._if_type

    @property
    def mac(self) -> str:
        """Return device mac address."""
        return self._mac

    @property
    def name(self) -> str | None:
        """Return device name."""
        return self._name

    @property
    def ip_address(self) -> str | None:
        """Return device ip address."""
        return self._ip_address

    @property
    def blocked(self) -> bool | None:
        """Return whether internet access is blocked for this device."""
        return self._blocked

    @property
    def wan_blocked(self) -> bool | None:
        """Return whether WAN-only access is blocked for this device."""
        return self._wan_blocked

    @property
    def last_activity(self) -> datetime:
        """Return device last activity."""
        return self._last_activity
