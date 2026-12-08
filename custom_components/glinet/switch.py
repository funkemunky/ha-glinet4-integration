"""Switch platform for the GL-iNet integration."""

from __future__ import annotations

import logging
from typing import TYPE_CHECKING, Any

from gli4py.error_handling import APIClientError

from homeassistant.components.switch import SwitchEntity
from homeassistant.const import EntityCategory
from homeassistant.core import callback
from homeassistant.exceptions import HomeAssistantError
from homeassistant.helpers.device_registry import format_mac
from homeassistant.helpers.update_coordinator import CoordinatorEntity

from .acl import wan_acl_rule_name
from .const import TRACK_RANDOMIZED_MAC_DISABLED, TRACK_RANDOMIZED_MAC_ENABLED
from .coordinator import GLinetStatusCoordinator, GLinetSwitchCoordinator
from .entity import GLinetEntity
from .utils import is_randomized_mac

if TYPE_CHECKING:
    from gli4py.models import WifiInterface

    from homeassistant.core import HomeAssistant
    from homeassistant.helpers.entity import DeviceInfo
    from homeassistant.helpers.entity_platform import AddEntitiesCallback
    from homeassistant.helpers.typing import StateType

    from .clients import ClientDevInfo
    from .coordinator import GLinetConfigEntry
    from .router import GLinetRouter, WireGuardClient

_LOGGER = logging.getLogger(__name__)

PARALLEL_UPDATES = 0


async def async_setup_entry(
    _: HomeAssistant, entry: GLinetConfigEntry, async_add_entities: AddEntitiesCallback
) -> None:
    """Set up GL-iNet switches."""
    coordinator: GLinetSwitchCoordinator = entry.runtime_data.switch_coordinator
    status_coordinator: GLinetStatusCoordinator = entry.runtime_data.coordinator
    router: GLinetRouter = coordinator.router
    switches: list[SwitchEntity] = []
    if router.wireguard_clients:
        switches.extend(
            WireGuardSwitch(coordinator, client)
            for client in router.wireguard_clients.values()
        )
    if router.tailscale_configured:
        switches.append(TailscaleSwitch(coordinator))
    for iface_name, iface in router.wifi_ifaces.items():
        switches.append(WifiApSwitch(coordinator, iface_name, iface))
    if router.led_supported:
        switches.append(LedSwitch(coordinator))
    if switches:
        async_add_entities(switches)

    tracked_clients: set[str] = set()
    tracked_wan_clients: set[str] = set()
    initial_setup = True

    @callback
    def _check_new_clients() -> None:
        """Add per-client switches for newly discovered client devices."""
        new_client_switches: list[SwitchEntity] = []
        wan_supported = router.wan_acl_supported
        for mac, device in router.devices.items():
            norm_mac = format_mac(mac)
            if not initial_setup and not device.is_connected:
                continue
            if norm_mac not in tracked_clients:
                new_client_switches.append(
                    ClientInternetAccessSwitch(
                        status_coordinator, device, tracked_clients
                    )
                )
                tracked_clients.add(norm_mac)
            if wan_supported and norm_mac not in tracked_wan_clients:
                new_client_switches.append(
                    ClientWanAccessSwitch(
                        status_coordinator, device, tracked_wan_clients
                    )
                )
                tracked_wan_clients.add(norm_mac)

        if new_client_switches:
            async_add_entities(new_client_switches)

    _check_new_clients()
    initial_setup = False
    entry.async_on_unload(status_coordinator.async_add_listener(_check_new_clients))


class GliSwitchBase(GLinetEntity[GLinetSwitchCoordinator], SwitchEntity):
    """GL-inet switch base class."""

    def __init__(self, coordinator: GLinetSwitchCoordinator) -> None:
        """Initialize a GLinet switch."""
        super().__init__(coordinator)
        self._attr_is_on: bool | None = None

    @property
    def entity_category(self) -> EntityCategory:
        """A config entity."""
        return EntityCategory.CONFIG


class WifiApSwitch(GliSwitchBase):
    """A WiFi AccessPoint switch."""

    def __init__(
        self,
        coordinator: GLinetSwitchCoordinator,
        iface_name: str,
        iface: WifiInterface,
    ) -> None:
        """Initialize a WiFi AP switch."""
        super().__init__(coordinator)
        self._iface_name = iface_name
        self._iface = iface
        self._attr_is_on = iface.enabled

    @property
    def is_on(self) -> bool | None:
        """Return if the AP is on."""
        if self._attr_is_on is not None:
            return self._attr_is_on
        if self.coordinator.data and (
            iface := self.coordinator.data.wifi_ifaces.get(self._iface_name)
        ):
            return bool(iface.enabled)
        return None

    @callback
    def _handle_coordinator_update(self) -> None:
        """Handle updated data from the coordinator."""
        if self.coordinator.data and (
            iface := self.coordinator.data.wifi_ifaces.get(self._iface_name)
        ):
            self._attr_is_on = iface.enabled
        super()._handle_coordinator_update()

    @property
    def icon(self) -> str:
        """Return AP state icon."""
        if self.is_on:
            return "mdi:wifi"
        return "mdi:wifi-off"

    @property
    def name(self) -> str:
        """Return the name of the switch."""
        iface = (
            self.coordinator.data.wifi_ifaces.get(self._iface_name)
            if self.coordinator.data
            else self._iface
        ) or self._iface
        if iface.ssid:
            return iface.ssid
        if iface.name:
            return iface.name
        return self._iface_name

    @property
    def unique_id(self) -> str:
        """Return the unique id of the switch."""
        return f"glinet_switch/{self.router.factory_mac}/iface_{self._iface_name}"

    @property
    def extra_state_attributes(self) -> dict[str, str | bool]:
        """Return the attributes."""
        iface = (
            self.coordinator.data.wifi_ifaces.get(self._iface_name)
            if self.coordinator.data
            else self._iface
        ) or self._iface
        return {
            "interface": iface.name or self._iface_name,
            "guest": iface.guest,
            "ssid": iface.ssid,
            "hidden": iface.hidden,
            "encryption": iface.encryption,
        }

    async def async_turn_on(self, **_: Any) -> None:
        """Turn on the AP."""
        self._attr_is_on = True
        self.async_write_ha_state()
        try:
            _LOGGER.debug("Enabling WiFi interface %s", self._iface_name)
            await self.router.api.wifi_iface_set_enabled(self._iface_name, True)
            await self.coordinator.async_request_refresh()
        except OSError, APIClientError:
            self._attr_is_on = False
            self.async_write_ha_state()
            _LOGGER.exception(
                "Unable to enable WiFi interface %s",
                self._iface_name,
            )

    async def async_turn_off(self, **_: Any) -> None:
        """Turn off the AP."""
        # be optimistic
        self._attr_is_on = False
        self.async_write_ha_state()
        try:
            _LOGGER.debug("Disabling WiFi interface %s", self._iface_name)
            await self.router.api.wifi_iface_set_enabled(self._iface_name, False)
            await self.coordinator.async_request_refresh()
        except OSError, APIClientError:
            self._attr_is_on = True
            self.async_write_ha_state()
            _LOGGER.exception(
                "Unable to disable WiFi interface %s",
                self._iface_name,
            )


class TailscaleSwitch(GliSwitchBase):
    """A tailscale switch."""

    _attr_icon = "mdi:vpn"
    _attr_translation_key = "tailscale"

    def __init__(self, coordinator: GLinetSwitchCoordinator) -> None:
        """Initialize Tailscale switch."""
        super().__init__(coordinator)
        if self.coordinator.data:
            self._attr_is_on = self.coordinator.data.tailscale_connection
        else:
            self._attr_is_on = self.router.tailscale_connection

    @property
    def unique_id(self) -> str:
        """Return the unique id of the switch."""
        return f"glinet_switch/{self.router.factory_mac}/tailscale"

    @property
    def is_on(self) -> bool | None:
        """Return if Tailscale is on."""
        if self._attr_is_on is not None:
            return self._attr_is_on
        if (
            self.coordinator.data
            and (conn := self.coordinator.data.tailscale_connection) is not None
        ):
            return bool(conn)
        return None

    @callback
    def _handle_coordinator_update(self) -> None:
        """Handle updated data from the coordinator."""
        if (
            self.coordinator.data
            and (conn := self.coordinator.data.tailscale_connection) is not None
        ):
            self._attr_is_on = conn
        super()._handle_coordinator_update()

    async def async_turn_on(self, **_: Any) -> None:
        """Turn on the service."""
        # be optimistic
        self._attr_is_on = True
        self.async_write_ha_state()
        try:
            _LOGGER.debug("Enabling tailscale")
            await self.router.api.tailscale_start()
            await self.coordinator.async_request_refresh()
        except OSError, APIClientError:
            self._attr_is_on = False
            self.async_write_ha_state()
            _LOGGER.exception("Unable to enable tailscale connection")

    async def async_turn_off(self, **_: Any) -> None:
        """Turn off the service."""
        # be optimistic
        self._attr_is_on = False
        self.async_write_ha_state()
        try:
            _LOGGER.debug("Disabling tailscale")
            await self.router.api.tailscale_stop()
            await self.coordinator.async_request_refresh()
        except OSError, APIClientError:
            self._attr_is_on = True
            self.async_write_ha_state()
            _LOGGER.exception("Unable to stop tailscale connection")

    @property
    def extra_state_attributes(self) -> dict[str, StateType | bool]:
        """Return the switch attributes."""
        attrs: dict[str, StateType | bool] = {}
        if self.lan_access is not None:
            attrs["lan_access"] = self.lan_access
        return attrs

    @property
    def lan_access(self) -> bool | None:
        """Whether the router exposes the LAN as a subnet."""
        if not self.router.tailscale_config:
            return None
        return bool(self.router.tailscale_config.lan_enabled)

    @property
    def entity_registry_enabled_default(self) -> bool:
        """Enabled by default."""
        return bool(self.router.tailscale_configured)

    @property
    def entity_registry_visible_default(self) -> bool:
        """Enabled by default."""
        return bool(self.router.tailscale_configured)


# TODO make class, client/server/VPN type agnostic and appreciate >1 can be configured of each
# And also appreciates that some combinations of states are not permitted by Gl-inet
# such as can't have a server and a client active of the same VPN type, also can't have
# multiples of any one type etc etc
class WireGuardSwitch(GliSwitchBase):
    """Representation of a VPN switch."""

    def __init__(
        self, coordinator: GLinetSwitchCoordinator, client: WireGuardClient
    ) -> None:
        """Initialize a WireGuard switch."""
        super().__init__(coordinator)
        self._client = client
        self._attr_is_on = client.connected
        self._attr_translation_placeholders = {"client_name": client.name}

    _attr_icon = "mdi:vpn"  # TODO would be better to have MDI style icons for each of the VPN types
    _attr_translation_key = "wireguard_client"

    @property
    def unique_id(self) -> str:
        """Return the unique id of the switch."""
        return f"glinet_switch/{self.router.factory_mac}/{self._client.name}/wireguard_client"

    @property
    def is_on(self) -> bool:
        """Return if WireGuard client is connected."""
        if self._attr_is_on is not None:
            return self._attr_is_on
        if (
            self.coordinator.data
            and self.coordinator.data.wireguard_connections is not None
        ):
            return any(
                c.peer_id == self._client.peer_id
                for c in self.coordinator.data.wireguard_connections
            )
        return self._client in (self.router.connected_wireguard_clients or [])

    @callback
    def _handle_coordinator_update(self) -> None:
        """Handle updated data from the coordinator."""
        if (
            self.coordinator.data
            and self.coordinator.data.wireguard_connections is not None
        ):
            self._attr_is_on = any(
                c.peer_id == self._client.peer_id
                for c in self.coordinator.data.wireguard_connections
            )
        super()._handle_coordinator_update()

    async def async_turn_on(self, **_: Any) -> None:
        """Turn on the service."""
        # be optimistic
        self._attr_is_on = True
        self.async_write_ha_state()
        try:
            # TODO Verify that the API doesn't do this for us
            if (
                self._client.tunnel_id
                is None  # This confirms we are using older firmware
                and self.router.connected_wireguard_clients is not None
                and self._client not in self.router.connected_wireguard_clients
            ):
                for client in self.router.connected_wireguard_clients:
                    await self.router.api.wireguard_client_stop(client.peer_id)
                # TODO may need to introduce a delay here, or await confirmation of the stop

            await self.router.api.wireguard_client_start(
                self._client.group_id, self._client.tunnel_id or self._client.peer_id
            )
            await self.coordinator.async_request_refresh()
        except OSError, APIClientError:
            self._attr_is_on = False
            self.async_write_ha_state()
            _LOGGER.exception("Unable to enable WG client")

    async def async_turn_off(self, **_: Any) -> None:
        """Turn off the service."""
        # be optimistic
        self._attr_is_on = False
        self.async_write_ha_state()
        try:
            await self.router.api.wireguard_client_stop(
                self._client.tunnel_id or self._client.peer_id
            )
            # TODO may need to introduce a delay here, or await confirmation of the stop
            await self.coordinator.async_request_refresh()
        except OSError, APIClientError:
            self._attr_is_on = True
            self.async_write_ha_state()
            _LOGGER.exception("Unable to stop WG client")


class LedSwitch(GliSwitchBase):
    """A switch to control the router's LED indicators."""

    _attr_translation_key = "led"

    def __init__(self, coordinator: GLinetSwitchCoordinator) -> None:
        """Initialize LED switch."""
        super().__init__(coordinator)
        if self.coordinator.data and self.coordinator.data.led_enabled is not None:
            self._attr_is_on = self.coordinator.data.led_enabled
        else:
            self._attr_is_on = self.router.led_enabled

    @property
    def icon(self) -> str:
        """Return the LED state icon."""
        return "mdi:led-on" if self.is_on else "mdi:led-off"

    @property
    def unique_id(self) -> str:
        """Return the unique id of the switch."""
        return f"glinet_switch/{self.router.factory_mac}/led"

    @property
    def is_on(self) -> bool | None:
        """Return if LED is enabled."""
        if self._attr_is_on is not None:
            return self._attr_is_on
        if self.coordinator.data and self.coordinator.data.led_enabled is not None:
            return bool(self.coordinator.data.led_enabled)
        return None

    @callback
    def _handle_coordinator_update(self) -> None:
        """Handle updated data from the coordinator."""
        if self.coordinator.data and self.coordinator.data.led_enabled is not None:
            self._attr_is_on = self.coordinator.data.led_enabled
        super()._handle_coordinator_update()

    async def async_turn_on(self, **_: Any) -> None:
        """Turn on the router LEDs."""
        # be optimistic
        self._attr_is_on = True
        self.async_write_ha_state()
        try:
            _LOGGER.debug("Enabling router LEDs")
            await self.router.api.led_set(True)
            await self.coordinator.async_request_refresh()
        except OSError, APIClientError:
            self._attr_is_on = False
            self.async_write_ha_state()
            _LOGGER.exception("Unable to enable router LEDs")

    async def async_turn_off(self, **_: Any) -> None:
        """Turn off the router LEDs."""
        # be optimistic
        self._attr_is_on = False
        self.async_write_ha_state()
        try:
            _LOGGER.debug("Disabling router LEDs")
            await self.router.api.led_set(False)
            await self.coordinator.async_request_refresh()
        except OSError, APIClientError:
            self._attr_is_on = True
            self.async_write_ha_state()
            _LOGGER.exception("Unable to disable router LEDs")


class _ClientSwitchBase(CoordinatorEntity[GLinetStatusCoordinator], SwitchEntity):
    """Shared base class for per-client router switches."""

    _attr_has_entity_name = True
    _attr_entity_category = EntityCategory.CONFIG

    def __init__(
        self,
        coordinator: GLinetStatusCoordinator,
        device: ClientDevInfo,
        tracked: set[str] | None = None,
    ) -> None:
        """Initialize a per-client switch."""
        super().__init__(coordinator)
        self.router: GLinetRouter = coordinator.router
        self._device: ClientDevInfo = device
        self._tracked: set[str] | None = tracked
        self._norm_mac: str = format_mac(device.mac)
        self._is_randomized: bool = is_randomized_mac(device.mac)

    async def async_added_to_hass(self) -> None:
        """Handle entity addition to hass."""
        await super().async_added_to_hass()
        if (tracked := self._tracked) is not None:
            self.async_on_remove(lambda: tracked.discard(self._norm_mac))

    @property
    def device_info(self) -> DeviceInfo:
        """Return the client device information."""
        return self.router.client_device_info(self._device)

    @property
    def available(self) -> bool:
        """Return True if entity is available."""
        return super().available and self._device.available

    @property
    def extra_state_attributes(self) -> dict[str, StateType | bool]:
        """Return client attributes."""
        attrs: dict[str, StateType | bool] = {
            "mac": self._device.mac,
            "interface_type": str(self._device.interface_type),
        }
        if self._device.ip_address:
            attrs["ip"] = self._device.ip_address
        return attrs

    @property
    def entity_registry_enabled_default(self) -> bool:
        """Return if entity is enabled by default."""
        if self._is_randomized:
            if self.router.randomized_mac_mode == TRACK_RANDOMIZED_MAC_DISABLED:
                return False
            if self.router.randomized_mac_mode == TRACK_RANDOMIZED_MAC_ENABLED:
                return True
        return True

    def _refresh_device(self) -> None:
        """Update cached ClientDevInfo reference from the router."""
        if (device := self.router.get_device(self._device.mac)) is not None:
            self._device = device


class ClientInternetAccessSwitch(_ClientSwitchBase):
    """Switch to allow or block internet access for a router client device."""

    _attr_translation_key = "client_internet_access"

    def __init__(
        self,
        coordinator: GLinetStatusCoordinator,
        device: ClientDevInfo,
        tracked: set[str] | None = None,
    ) -> None:
        """Initialize a client internet access switch."""
        super().__init__(coordinator, device, tracked)
        self._attr_unique_id = (
            f"glinet_switch/{self.router.factory_mac}/{self._norm_mac}/internet_access"
        )
        self._attr_is_on: bool | None = (
            (not device.blocked) if device.blocked is not None else None
        )

    @property
    def is_on(self) -> bool | None:
        """Return True if the client is allowed internet access."""
        if self._attr_is_on is not None:
            return self._attr_is_on
        if self._device.blocked is not None:
            return not self._device.blocked
        return None

    @property
    def icon(self) -> str:
        """Return the internet access icon."""
        return "mdi:web" if self.is_on else "mdi:web-off"

    @callback
    def _handle_coordinator_update(self) -> None:
        """Handle updated data from the coordinator."""
        self._refresh_device()
        self._attr_is_on = (
            (not self._device.blocked) if self._device.blocked is not None else None
        )
        super()._handle_coordinator_update()

    async def _async_set_internet_access(self, *, allow: bool) -> None:
        """Enable or disable internet access for this client."""
        self._attr_is_on = allow
        self.async_write_ha_state()
        try:
            _LOGGER.debug(
                "%s internet access for client %s",
                "Enabling" if allow else "Disabling",
                self._device.mac,
            )
            await self.router.async_set_client_internet_access(
                self._device.mac, allow=allow
            )
            await self.coordinator.async_request_refresh()
        except OSError, APIClientError:
            self._attr_is_on = not allow
            self.async_write_ha_state()
            _LOGGER.exception(
                "Unable to %s internet access for client %s",
                "enable" if allow else "disable",
                self._device.mac,
            )

    async def async_turn_on(self, **_: Any) -> None:
        """Allow internet access for this client."""
        await self._async_set_internet_access(allow=True)

    async def async_turn_off(self, **_: Any) -> None:
        """Block internet access for this client."""
        await self._async_set_internet_access(allow=False)


class ClientWanAccessSwitch(_ClientSwitchBase):
    """Switch to allow or block WAN-only access while permitting local LAN traffic."""

    _attr_translation_key = "client_wan_access"

    def __init__(
        self,
        coordinator: GLinetStatusCoordinator,
        device: ClientDevInfo,
        tracked: set[str] | None = None,
    ) -> None:
        """Initialize a client WAN access switch."""
        super().__init__(coordinator, device, tracked)
        self._attr_unique_id = (
            f"glinet_switch/{self.router.factory_mac}/{self._norm_mac}/wan_access"
        )
        self._attr_is_on: bool | None = (
            (not device.wan_blocked) if device.wan_blocked is not None else None
        )

    @property
    def is_on(self) -> bool | None:
        """Return True if the client is allowed WAN access."""
        if self._attr_is_on is not None:
            return self._attr_is_on
        if self._device.wan_blocked is not None:
            return not self._device.wan_blocked
        return None

    @property
    def icon(self) -> str:
        """Return the WAN access icon."""
        return "mdi:earth" if self.is_on else "mdi:earth-off"

    @property
    def extra_state_attributes(self) -> dict[str, StateType | bool]:
        """Return client WAN access attributes."""
        attrs = super().extra_state_attributes
        attrs["local_traffic_allowed"] = True
        if self.is_on is False:
            attrs["acl_rule_name"] = wan_acl_rule_name(self._device.mac)
        return attrs

    @callback
    def _handle_coordinator_update(self) -> None:
        """Handle updated data from the coordinator."""
        self._refresh_device()
        self._attr_is_on = (
            (not self._device.wan_blocked)
            if self._device.wan_blocked is not None
            else None
        )
        super()._handle_coordinator_update()

    async def _async_set_wan_access(self, *, allow: bool) -> None:
        """Enable or disable WAN-only access for this client via firewall ACL."""
        self._attr_is_on = allow
        self.async_write_ha_state()
        try:
            _LOGGER.debug(
                "%s WAN access for client %s",
                "Enabling" if allow else "Disabling",
                self._device.mac,
            )
            await self.router.async_set_client_wan_access(self._device.mac, allow=allow)
            await self.coordinator.async_request_refresh()
        except HomeAssistantError:
            self._attr_is_on = not allow
            self.async_write_ha_state()
            raise
        except OSError, APIClientError:
            self._attr_is_on = not allow
            self.async_write_ha_state()
            _LOGGER.exception(
                "Unable to %s WAN access for client %s",
                "enable" if allow else "disable",
                self._device.mac,
            )

    async def async_turn_on(self, **_: Any) -> None:
        """Allow WAN access for this client."""
        await self._async_set_wan_access(allow=True)

    async def async_turn_off(self, **_: Any) -> None:
        """Block WAN access for this client while keeping local traffic allowed."""
        await self._async_set_wan_access(allow=False)
