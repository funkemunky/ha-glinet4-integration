"""Tests for the GL-iNet switches."""

from __future__ import annotations

from copy import deepcopy
from datetime import timedelta
from unittest.mock import MagicMock, call

from freezegun.api import FrozenDateTimeFactory
from gli4py.error_handling import NonZeroResponse, TokenError
from gli4py.mock import MockRouter
from gli4py.models import (
    ClientEntry,
    TailscaleConfigResponse,
    TailscaleConnection,
    WireguardClientListItem,
    WireguardStatusItem,
)
import pytest
from pytest_homeassistant_custom_component.common import (
    MockConfigEntry,
    async_fire_time_changed,
)

from custom_components.glinet.const import (
    CONF_TRACK_RANDOMIZED_MAC,
    DOMAIN,
    TRACK_RANDOMIZED_MAC_DISABLED,
    TRACK_RANDOMIZED_MAC_ENABLED,
)
from custom_components.glinet.switch import (
    ClientInternetAccessSwitch,
    ClientWanAccessSwitch,
    LedSwitch,
    TailscaleSwitch,
)
from homeassistant.components.switch import DOMAIN as SWITCH_DOMAIN
from homeassistant.config_entries import ConfigEntryState
from homeassistant.const import (
    ATTR_ENTITY_ID,
    SERVICE_TOGGLE,
    SERVICE_TURN_OFF,
    SERVICE_TURN_ON,
    STATE_OFF,
    STATE_ON,
    STATE_UNAVAILABLE,
)
from homeassistant.core import HomeAssistant
from homeassistant.exceptions import HomeAssistantError
from homeassistant.helpers import device_registry as dr, entity_registry as er

from .const import MOCK_CLIENTS, MOCK_MAC, POLLED_METHODS

WG_CLIENTS_OLD_FIRMWARE = [
    WireguardClientListItem(name="wg_home", peer_id=1, group_id=10),
    WireguardClientListItem(name="wg_office", peer_id=2, group_id=10),
]

WG_STATE_OLD_FIRMWARE = [
    WireguardStatusItem(peer_id=1, status=1),
    WireguardStatusItem(peer_id=2, status=0),
]


def _entity_id(hass: HomeAssistant, unique_suffix: str) -> str:
    """Resolve a switch entity id from its unique id suffix."""
    registry = er.async_get(hass)
    unique_id = f"glinet_switch/{MOCK_MAC}/{unique_suffix}"
    entity_id = registry.async_get_entity_id("switch", DOMAIN, unique_id)
    assert entity_id is not None
    return entity_id


async def test_wifi_switch_state_and_attributes(
    hass: HomeAssistant, init_integration: MockConfigEntry
) -> None:
    """Test the WiFi AP switches mirror the interface states."""
    state = hass.states.get(_entity_id(hass, "iface_default_radio0"))
    assert state is not None
    assert state.state == STATE_ON
    assert state.attributes["interface"] == "default_radio0"
    assert state.attributes["ssid"] == "GL-MOCK-2G"
    assert state.attributes["guest"] is False
    assert state.attributes["hidden"] is False
    assert state.attributes["encryption"] == "psk2"

    state = hass.states.get(_entity_id(hass, "iface_guest2g"))
    assert state is not None
    assert state.state == STATE_OFF
    assert state.attributes["guest"] is True


async def test_wifi_switch_turn_off_and_on(
    hass: HomeAssistant, init_integration: MockConfigEntry, mock_api: MagicMock
) -> None:
    """Test toggling a WiFi AP calls the API and updates the state."""
    entity_id = _entity_id(hass, "iface_default_radio0")

    await hass.services.async_call(
        SWITCH_DOMAIN, SERVICE_TURN_OFF, {ATTR_ENTITY_ID: entity_id}, blocking=True
    )
    mock_api.wifi_iface_set_enabled.assert_awaited_with("default_radio0", False)
    state = hass.states.get(entity_id)
    assert state is not None
    assert state.state == STATE_OFF

    await hass.services.async_call(
        SWITCH_DOMAIN, SERVICE_TURN_ON, {ATTR_ENTITY_ID: entity_id}, blocking=True
    )
    mock_api.wifi_iface_set_enabled.assert_awaited_with("default_radio0", True)
    state = hass.states.get(entity_id)
    assert state is not None
    assert state.state == STATE_ON


async def test_led_switch_turn_off_and_on(
    hass: HomeAssistant, init_integration: MockConfigEntry, mock_api: MagicMock
) -> None:
    """Test the LED switch reflects state and toggles via the API."""
    entity_id = _entity_id(hass, "led")

    state = hass.states.get(entity_id)
    assert state is not None
    assert state.state == STATE_ON

    await hass.services.async_call(
        SWITCH_DOMAIN, SERVICE_TURN_OFF, {ATTR_ENTITY_ID: entity_id}, blocking=True
    )
    mock_api.led_set.assert_awaited_with(False)
    state = hass.states.get(entity_id)
    assert state is not None
    assert state.state == STATE_OFF

    await hass.services.async_call(
        SWITCH_DOMAIN, SERVICE_TURN_ON, {ATTR_ENTITY_ID: entity_id}, blocking=True
    )
    mock_api.led_set.assert_awaited_with(True)
    state = hass.states.get(entity_id)
    assert state is not None
    assert state.state == STATE_ON


async def test_led_switch_not_created_when_unsupported(
    hass: HomeAssistant,
    mock_config_entry: MockConfigEntry,
    mock_glinet: MagicMock,
    mock_api: MagicMock,
) -> None:
    """Test no LED switch is created when the router does not support LEDs."""
    mock_api.led_get_config.side_effect = NonZeroResponse("API error")

    mock_config_entry.add_to_hass(hass)
    assert await hass.config_entries.async_setup(mock_config_entry.entry_id)
    await hass.async_block_till_done()

    registry = er.async_get(hass)
    unique_id = f"glinet_switch/{MOCK_MAC}/led"
    assert registry.async_get_entity_id("switch", DOMAIN, unique_id) is None


async def test_led_probe_network_error_retries_setup(
    hass: HomeAssistant,
    mock_config_entry: MockConfigEntry,
    mock_glinet: MagicMock,
    mock_api: MagicMock,
) -> None:
    """A network error probing LED support should retry setup, not disable it."""
    mock_api.led_get_config.side_effect = TimeoutError

    mock_config_entry.add_to_hass(hass)
    assert not await hass.config_entries.async_setup(mock_config_entry.entry_id)
    await hass.async_block_till_done()

    assert mock_config_entry.state is ConfigEntryState.SETUP_RETRY


async def test_led_switch_oserror_handling(
    hass: HomeAssistant,
    init_integration: MockConfigEntry,
    mock_api: MagicMock,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Test the LED switch handles OSError when turning on or off."""
    entity_id = _entity_id(hass, "led")

    mock_api.led_set.side_effect = OSError("Connection error")
    await hass.services.async_call(
        SWITCH_DOMAIN, SERVICE_TURN_OFF, {ATTR_ENTITY_ID: entity_id}, blocking=True
    )
    assert "Unable to disable router LEDs" in caplog.text

    caplog.clear()
    await hass.services.async_call(
        SWITCH_DOMAIN, SERVICE_TURN_ON, {ATTR_ENTITY_ID: entity_id}, blocking=True
    )
    assert "Unable to enable router LEDs" in caplog.text


async def test_tailscale_switch(
    hass: HomeAssistant,
    init_integration: MockConfigEntry,
    mock_api: MagicMock,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Test the Tailscale switch reflects and controls the connection."""
    entity_id = _entity_id(hass, "tailscale")
    state = hass.states.get(entity_id)
    assert state is not None
    assert state.state == STATE_ON
    assert state.attributes.get("lan_access") is True

    # Polled entities are force-refreshed after a service call, so the
    # mocked router must report the new connection state
    mock_api.tailscale_connection_state.return_value = TailscaleConnection.DISCONNECTED
    await hass.services.async_call(
        SWITCH_DOMAIN, SERVICE_TURN_OFF, {ATTR_ENTITY_ID: entity_id}, blocking=True
    )
    assert mock_api.tailscale_stop.await_count >= 1
    assert "Disabling tailscale" in caplog.text
    state = hass.states.get(entity_id)
    assert state is not None
    assert state.state == STATE_OFF

    caplog.clear()
    mock_api.tailscale_connection_state.return_value = TailscaleConnection.CONNECTED
    await hass.services.async_call(
        SWITCH_DOMAIN, SERVICE_TURN_ON, {ATTR_ENTITY_ID: entity_id}, blocking=True
    )
    assert mock_api.tailscale_start.await_count >= 1
    assert "Enabling tailscale" in caplog.text
    state = hass.states.get(entity_id)
    assert state is not None
    assert state.state == STATE_ON


async def test_wireguard_switch_states(
    hass: HomeAssistant, init_integration: MockConfigEntry
) -> None:
    """Test the WireGuard switches mirror the client connection states."""
    state = hass.states.get(_entity_id(hass, "MockVPN/MockTunnel/wireguard_client"))
    assert state is not None
    assert state.state == STATE_OFF

    state = hass.states.get(
        _entity_id(hass, "MockVPN/MockSplitTunnel/wireguard_client")
    )
    assert state is not None
    assert state.state == STATE_OFF


async def test_wireguard_switch_turn_on_modern_firmware(
    hass: HomeAssistant, init_integration: MockConfigEntry, mock_api: MagicMock
) -> None:
    """Test turning on a client with a tunnel id does not stop other clients."""
    entity_id = _entity_id(hass, "MockVPN/MockSplitTunnel/wireguard_client")

    await hass.services.async_call(
        SWITCH_DOMAIN, SERVICE_TURN_ON, {ATTR_ENTITY_ID: entity_id}, blocking=True
    )
    mock_api.wireguard_client_start.assert_awaited_once_with(7707, 2002)
    mock_api.wireguard_client_stop.assert_not_awaited()


async def test_wireguard_switch_turn_on_older_firmware_stops_others(
    hass: HomeAssistant,
    mock_config_entry: MockConfigEntry,
    mock_glinet: MagicMock,
    mock_api: MagicMock,
) -> None:
    """Test older firmware clients stop connected clients before starting."""
    mock_api.wireguard_client_list.side_effect = lambda *_a, **_kw: deepcopy(
        WG_CLIENTS_OLD_FIRMWARE
    )
    mock_api.wireguard_client_state.side_effect = lambda *_a, **_kw: deepcopy(
        WG_STATE_OLD_FIRMWARE
    )
    mock_config_entry.add_to_hass(hass)
    assert await hass.config_entries.async_setup(mock_config_entry.entry_id)
    await hass.async_block_till_done()

    manager = MagicMock()
    manager.attach_mock(mock_api.wireguard_client_stop, "stop")
    manager.attach_mock(mock_api.wireguard_client_start, "start")

    await hass.services.async_call(
        SWITCH_DOMAIN,
        SERVICE_TURN_ON,
        {ATTR_ENTITY_ID: _entity_id(hass, "wg_office/wireguard_client")},
        blocking=True,
    )
    # The connected wg_home client (peer 1) is stopped before wg_office
    # (group 10, peer 2) is started
    assert manager.mock_calls == [call.stop(1), call.start(10, 2)]


async def test_wireguard_switch_turn_off(
    hass: HomeAssistant, init_integration: MockConfigEntry, mock_api: MagicMock
) -> None:
    """Test turning off a WireGuard client stops it by tunnel id."""
    entity_id = _entity_id(hass, "MockVPN/MockTunnel/wireguard_client")

    await hass.services.async_call(
        SWITCH_DOMAIN, SERVICE_TURN_OFF, {ATTR_ENTITY_ID: entity_id}, blocking=True
    )
    mock_api.wireguard_client_stop.assert_awaited_once_with(2001)


async def test_switch_unavailable_on_connect_error(
    hass: HomeAssistant,
    freezer: FrozenDateTimeFactory,
    init_integration: MockConfigEntry,
    mock_api: MagicMock,
) -> None:
    """Test switches become unavailable when the router is unreachable."""
    entity_id = _entity_id(hass, "iface_default_radio0")

    for name in POLLED_METHODS:
        getattr(mock_api, name).side_effect = TimeoutError
    # Two ticks: one for the router to latch the error, one for the entity
    # poll to pick it up (both run on the same clock)
    for _ in range(2):
        freezer.tick(timedelta(seconds=31))
        async_fire_time_changed(hass, fire_all=True)
        await hass.async_block_till_done(wait_background_tasks=True)

    state = hass.states.get(entity_id)
    assert state is not None
    assert state.state == STATE_UNAVAILABLE


async def test_wifi_switch_oserror_handling(
    hass: HomeAssistant,
    init_integration: MockConfigEntry,
    mock_api: MagicMock,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Test WiFi switches handle OSError when turning on or off."""
    entity_id = _entity_id(hass, "iface_default_radio0")

    mock_api.wifi_iface_set_enabled.side_effect = OSError("Connection error")
    await hass.services.async_call(
        SWITCH_DOMAIN, SERVICE_TURN_OFF, {ATTR_ENTITY_ID: entity_id}, blocking=True
    )
    assert "Unable to disable WiFi interface default_radio0" in caplog.text

    caplog.clear()
    await hass.services.async_call(
        SWITCH_DOMAIN, SERVICE_TURN_ON, {ATTR_ENTITY_ID: entity_id}, blocking=True
    )
    assert "Unable to enable WiFi interface default_radio0" in caplog.text


async def test_tailscale_switch_oserror_handling(
    hass: HomeAssistant,
    init_integration: MockConfigEntry,
    mock_api: MagicMock,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Test Tailscale switch handles OSError when turning on or off."""
    entity_id = _entity_id(hass, "tailscale")

    mock_api.tailscale_stop.side_effect = OSError("Socket error")
    await hass.services.async_call(
        SWITCH_DOMAIN, SERVICE_TURN_OFF, {ATTR_ENTITY_ID: entity_id}, blocking=True
    )
    assert "Unable to stop tailscale connection" in caplog.text

    caplog.clear()
    mock_api.tailscale_start.side_effect = OSError("Socket error")
    await hass.services.async_call(
        SWITCH_DOMAIN, SERVICE_TURN_ON, {ATTR_ENTITY_ID: entity_id}, blocking=True
    )
    assert "Unable to enable tailscale connection" in caplog.text


async def test_tailscale_switch_lan_access(
    hass: HomeAssistant,
    init_integration: MockConfigEntry,
) -> None:
    """Test Tailscale switch lan_access property evaluates router config."""
    coordinator = init_integration.runtime_data.switch_coordinator
    router = coordinator.router
    switch = TailscaleSwitch(coordinator)

    router._tailscale_config = TailscaleConfigResponse.from_dict(
        {
            "enabled": True,
            "lan_enabled": True,
            "lan_ip": "100.64.0.1",
            "wan_enabled": False,
        }
    )
    assert switch.lan_access is True
    assert switch.extra_state_attributes == {"lan_access": True}

    router._tailscale_config = TailscaleConfigResponse.from_dict(
        {
            "enabled": True,
            "lan_enabled": False,
            "lan_ip": "100.64.0.1",
            "wan_enabled": False,
        }
    )
    assert switch.lan_access is False
    assert switch.extra_state_attributes == {"lan_access": False}

    router._tailscale_config = None
    assert switch.lan_access is None
    assert switch.extra_state_attributes == {}


async def test_wireguard_switch_oserror_handling(
    hass: HomeAssistant,
    init_integration: MockConfigEntry,
    mock_api: MagicMock,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Test WireGuard switches handle OSError when turning on or off."""
    entity_id = _entity_id(hass, "MockVPN/MockTunnel/wireguard_client")

    mock_api.wireguard_client_stop.side_effect = OSError("Network unreachable")
    await hass.services.async_call(
        SWITCH_DOMAIN, SERVICE_TURN_OFF, {ATTR_ENTITY_ID: entity_id}, blocking=True
    )
    assert "Unable to stop WG client" in caplog.text

    caplog.clear()
    mock_api.wireguard_client_start.side_effect = OSError("Network unreachable")
    await hass.services.async_call(
        SWITCH_DOMAIN, SERVICE_TURN_ON, {ATTR_ENTITY_ID: entity_id}, blocking=True
    )
    assert "Unable to enable WG client" in caplog.text


async def test_wifi_switch_api_client_error_handling(
    hass: HomeAssistant,
    init_integration: MockConfigEntry,
    mock_api: MagicMock,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Test WiFi switches handle APIClientError when turning on or off."""
    entity_id = _entity_id(hass, "iface_default_radio0")

    mock_api.wifi_iface_set_enabled.side_effect = NonZeroResponse("API error")
    await hass.services.async_call(
        SWITCH_DOMAIN, SERVICE_TURN_OFF, {ATTR_ENTITY_ID: entity_id}, blocking=True
    )
    assert "Unable to disable WiFi interface default_radio0" in caplog.text

    caplog.clear()
    await hass.services.async_call(
        SWITCH_DOMAIN, SERVICE_TURN_ON, {ATTR_ENTITY_ID: entity_id}, blocking=True
    )
    assert "Unable to enable WiFi interface default_radio0" in caplog.text


async def test_tailscale_switch_api_client_error_handling(
    hass: HomeAssistant,
    init_integration: MockConfigEntry,
    mock_api: MagicMock,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Test Tailscale switch handles APIClientError when turning on or off."""
    entity_id = _entity_id(hass, "tailscale")

    mock_api.tailscale_stop.side_effect = NonZeroResponse("API error")
    await hass.services.async_call(
        SWITCH_DOMAIN, SERVICE_TURN_OFF, {ATTR_ENTITY_ID: entity_id}, blocking=True
    )
    assert "Unable to stop tailscale connection" in caplog.text

    caplog.clear()
    mock_api.tailscale_start.side_effect = NonZeroResponse("API error")
    await hass.services.async_call(
        SWITCH_DOMAIN, SERVICE_TURN_ON, {ATTR_ENTITY_ID: entity_id}, blocking=True
    )
    assert "Unable to enable tailscale connection" in caplog.text


async def test_wireguard_switch_api_client_error_handling(
    hass: HomeAssistant,
    init_integration: MockConfigEntry,
    mock_api: MagicMock,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Test WireGuard switches handle APIClientError when turning on or off."""
    entity_id = _entity_id(hass, "MockVPN/MockTunnel/wireguard_client")

    mock_api.wireguard_client_stop.side_effect = NonZeroResponse("API error")
    await hass.services.async_call(
        SWITCH_DOMAIN, SERVICE_TURN_OFF, {ATTR_ENTITY_ID: entity_id}, blocking=True
    )
    assert "Unable to stop WG client" in caplog.text

    caplog.clear()
    mock_api.wireguard_client_start.side_effect = NonZeroResponse("API error")
    await hass.services.async_call(
        SWITCH_DOMAIN, SERVICE_TURN_ON, {ATTR_ENTITY_ID: entity_id}, blocking=True
    )
    assert "Unable to enable WG client" in caplog.text


async def test_wifi_switch_is_on_and_name_fallbacks(
    hass: HomeAssistant, init_integration: MockConfigEntry, mock_api: MagicMock
) -> None:
    """Test WifiApSwitch is_on and name fallback paths."""
    entity_id = _entity_id(hass, "iface_default_radio0")
    switch = hass.data["entity_components"]["switch"].get_entity(entity_id)

    # is_on fallback: _attr_is_on = None -> reads coordinator data
    switch._attr_is_on = None
    assert switch.is_on is True

    # is_on None fallback: no matching iface in data -> returns None
    original_ifaces = switch.coordinator.data.wifi_ifaces
    switch.coordinator.data.wifi_ifaces = {}
    assert switch.is_on is None

    # name fallback: ssid empty -> falls to iface.name
    mock_iface = MagicMock(
        enabled=True, ssid="", guest=False, hidden=False, encryption="psk2"
    )
    mock_iface.name = "test_name"
    switch.coordinator.data.wifi_ifaces = {"default_radio0": mock_iface}
    assert switch.name == "test_name"

    # name fallback: ssid and name both empty -> falls to iface_name
    mock_iface.name = ""
    assert switch.name == "default_radio0"

    switch.coordinator.data.wifi_ifaces = original_ifaces


async def test_tailscale_switch_init_and_is_on_fallbacks(
    hass: HomeAssistant, init_integration: MockConfigEntry
) -> None:
    """Test TailscaleSwitch init branch and is_on fallbacks."""
    coordinator = init_integration.runtime_data.switch_coordinator

    # is_on fallback: _attr_is_on = None with valid coordinator data
    entity_id = _entity_id(hass, "tailscale")
    switch = hass.data["entity_components"]["switch"].get_entity(entity_id)
    switch._attr_is_on = None
    result = switch.is_on
    assert isinstance(result, bool)

    # is_on None fallback: tailscale_connection is None -> returns None
    original_conn = switch.coordinator.data.tailscale_connection
    switch.coordinator.data.tailscale_connection = None
    assert switch.is_on is None
    switch.coordinator.data.tailscale_connection = original_conn

    # Init fallback: coordinator.data is None -> reads from router
    coordinator_data = coordinator.data
    coordinator.data = None
    new_switch = TailscaleSwitch(coordinator)
    # Exercises the else branch in __init__
    assert new_switch._attr_is_on == coordinator.router.tailscale_connection
    coordinator.data = coordinator_data


async def test_wireguard_switch_is_on_fallbacks(
    hass: HomeAssistant, init_integration: MockConfigEntry
) -> None:
    """Test WireGuardSwitch is_on fallbacks."""
    entity_id = _entity_id(hass, "MockVPN/MockTunnel/wireguard_client")
    switch = hass.data["entity_components"]["switch"].get_entity(entity_id)

    # is_on fallback: _attr_is_on = None with coordinator data
    switch._attr_is_on = None
    result = switch.is_on
    assert isinstance(result, bool)

    # is_on fallback: wireguard_connections is None -> falls to router
    original_conns = switch.coordinator.data.wireguard_connections
    switch.coordinator.data.wireguard_connections = None
    result = switch.is_on
    assert isinstance(result, bool)
    switch.coordinator.data.wireguard_connections = original_conns


async def test_led_switch_init_and_is_on_fallbacks(
    hass: HomeAssistant, init_integration: MockConfigEntry
) -> None:
    """Test LedSwitch init branch and is_on fallbacks."""
    coordinator = init_integration.runtime_data.switch_coordinator

    # is_on fallback: _attr_is_on = None with valid coordinator data
    entity_id = _entity_id(hass, "led")
    switch = hass.data["entity_components"]["switch"].get_entity(entity_id)
    switch._attr_is_on = None
    result = switch.is_on
    assert isinstance(result, bool)

    # is_on None fallback: led_enabled is None -> returns None
    original_led = switch.coordinator.data.led_enabled
    switch.coordinator.data.led_enabled = None
    assert switch.is_on is None
    switch.coordinator.data.led_enabled = original_led

    # Init fallback: coordinator.data is None -> reads from router
    coordinator_data = coordinator.data
    coordinator.data = None
    new_switch = LedSwitch(coordinator)
    # Exercises the else branch in __init__
    assert new_switch._attr_is_on == coordinator.router.led_enabled
    coordinator.data = coordinator_data


def _client_switch_entity_id(hass: HomeAssistant, mac: str) -> str:
    """Resolve a client internet access switch entity id from the client MAC."""
    registry = er.async_get(hass)
    unique_id = f"glinet_switch/{MOCK_MAC}/{mac.lower()}/internet_access"
    entity_id = registry.async_get_entity_id(SWITCH_DOMAIN, DOMAIN, unique_id)
    assert entity_id is not None
    return entity_id


async def test_client_internet_access_switch_state_device_and_toggle(
    hass: HomeAssistant,
    init_integration: MockConfigEntry,
    mock_api: MagicMock,
) -> None:
    """Test client internet access switches attach to client devices and toggle via API."""
    mac = "B8:27:EB:44:55:66"
    entity_id = _client_switch_entity_id(hass, mac)

    state = hass.states.get(entity_id)
    assert state is not None
    assert state.state == STATE_ON
    assert state.attributes["icon"] == "mdi:web"
    assert state.attributes["mac"] == mac
    assert state.attributes["interface_type"] == "LAN"
    assert state.attributes["ip"] == "192.168.1.10"

    # Verify the switch is attached to the client device and linked via_device to the router
    ent_reg = er.async_get(hass)
    dev_reg = dr.async_get(hass)
    switch_entry = ent_reg.async_get(entity_id)
    assert switch_entry is not None
    assert switch_entry.device_id is not None
    client_device = dev_reg.async_get(switch_entry.device_id)
    assert isinstance(client_device, dr.DeviceEntry)
    assert (dr.CONNECTION_NETWORK_MAC, mac.lower()) in client_device.connections
    assert client_device.via_device_id is not None
    router_device = dev_reg.async_get(client_device.via_device_id)
    assert isinstance(router_device, dr.DeviceEntry)
    assert (DOMAIN, MOCK_MAC.lower()) in router_device.identifiers

    # Device tracker links to the same client device
    tracker_id = ent_reg.async_get_entity_id("device_tracker", DOMAIN, mac)
    assert tracker_id is not None
    tracker_entry = ent_reg.async_get(tracker_id)
    assert tracker_entry is not None
    assert tracker_entry.device_id == switch_entry.device_id

    # Turn off -> blocks client on router
    await hass.services.async_call(
        SWITCH_DOMAIN, SERVICE_TURN_OFF, {ATTR_ENTITY_ID: entity_id}, blocking=True
    )
    mock_api.block_client.assert_awaited_with(mac, block=True)
    state = hass.states.get(entity_id)
    assert state is not None
    assert state.state == STATE_OFF
    assert state.attributes["icon"] == "mdi:web-off"

    # Turn on -> unblocks client on router
    await hass.services.async_call(
        SWITCH_DOMAIN, SERVICE_TURN_ON, {ATTR_ENTITY_ID: entity_id}, blocking=True
    )
    mock_api.block_client.assert_awaited_with(mac, block=False)
    state = hass.states.get(entity_id)
    assert state is not None
    assert state.state == STATE_ON

    # Toggle -> blocks again
    await hass.services.async_call(
        SWITCH_DOMAIN, SERVICE_TOGGLE, {ATTR_ENTITY_ID: entity_id}, blocking=True
    )
    mock_api.block_client.assert_awaited_with(mac, block=True)
    state = hass.states.get(entity_id)
    assert state is not None
    assert state.state == STATE_OFF


async def test_client_internet_access_switch_initial_blocked_client(
    hass: HomeAssistant,
    mock_config_entry: MockConfigEntry,
    mock_glinet: MagicMock,
    mock_api: MagicMock,
) -> None:
    """Test an already-blocked client initializes with its internet access switch OFF."""
    mac = "E8:DB:84:77:88:99"
    clients = deepcopy(MOCK_CLIENTS)
    clients[mac].blocked = True
    clients[mac].ip = ""
    mock_api.all_clients.side_effect = lambda *_a, **_kw: deepcopy(clients)

    mock_config_entry.add_to_hass(hass)
    assert await hass.config_entries.async_setup(mock_config_entry.entry_id)
    await hass.async_block_till_done()

    state = hass.states.get(_client_switch_entity_id(hass, mac))
    assert state is not None
    assert state.state == STATE_OFF
    assert state.attributes["icon"] == "mdi:web-off"
    assert "ip" not in state.attributes


async def test_client_internet_access_switch_new_client_mid_poll_and_removal(
    hass: HomeAssistant,
    freezer: FrozenDateTimeFactory,
    init_integration: MockConfigEntry,
    mock_api: MagicMock,
) -> None:
    """Test newly connected clients get a switch mid-poll and switch removal does not delete tracker."""
    new_mac = "00:bb:cc:dd:ee:03"
    offline_mac = "00:bb:cc:dd:ee:04"
    ent_reg = er.async_get(hass)
    assert (
        ent_reg.async_get_entity_id(
            SWITCH_DOMAIN, DOMAIN, f"glinet_switch/{MOCK_MAC}/{new_mac}/internet_access"
        )
        is None
    )

    clients = deepcopy(MOCK_CLIENTS)
    clients[new_mac] = ClientEntry.from_dict(
        {
            "mac": new_mac,
            "alias": "Kids Tablet",
            "name": "tablet",
            "ip": "192.168.1.102",
            "online": True,
            "blocked": False,
            "type": 0,
        }
    )
    clients[offline_mac] = ClientEntry.from_dict(
        {
            "mac": offline_mac,
            "name": "offline-laptop",
            "ip": "192.168.1.103",
            "online": False,
            "blocked": False,
            "type": 0,
        }
    )
    mock_api.all_clients.side_effect = lambda *_a, **_kw: deepcopy(clients)

    freezer.tick(timedelta(seconds=31))
    async_fire_time_changed(hass, fire_all=True)
    await hass.async_block_till_done(wait_background_tasks=True)

    entity_id = _client_switch_entity_id(hass, new_mac)
    state = hass.states.get(entity_id)
    assert state is not None
    assert state.state == STATE_ON

    # Offline new client discovered mid-poll should not create a switch
    assert (
        ent_reg.async_get_entity_id(
            SWITCH_DOMAIN,
            DOMAIN,
            f"glinet_switch/{MOCK_MAC}/{offline_mac}/internet_access",
        )
        is None
    )

    # Removing the switch entity clears tracked_clients but leaves router.devices intact
    ent_reg.async_remove(entity_id)
    await hass.async_block_till_done()
    assert init_integration.runtime_data.router.get_device(new_mac) is not None


@pytest.mark.usefixtures("mock_glinet")
@pytest.mark.parametrize(
    ("mode", "expected_disabled"),
    [
        (TRACK_RANDOMIZED_MAC_DISABLED, True),
        (TRACK_RANDOMIZED_MAC_ENABLED, False),
    ],
)
async def test_client_internet_access_switch_randomized_mac_options(
    hass: HomeAssistant,
    mock_config_entry: MockConfigEntry,
    mock_api: MagicMock,
    mode: str,
    expected_disabled: bool,
) -> None:
    """Test randomized-MAC switch respects the track_randomized_mac option."""
    random_mac = "9a:bb:cc:dd:ee:99"
    clients = deepcopy(MOCK_CLIENTS)
    clients[random_mac] = ClientEntry.from_dict(
        {
            "mac": random_mac,
            "alias": "Phone",
            "name": "pixel",
            "ip": "192.168.8.199",
            "online": True,
            "type": 1,
        }
    )
    mock_api.all_clients.side_effect = lambda *_a, **_kw: deepcopy(clients)

    mock_config_entry.add_to_hass(hass)
    hass.config_entries.async_update_entry(
        mock_config_entry,
        options={CONF_TRACK_RANDOMIZED_MAC: mode},
    )
    assert await hass.config_entries.async_setup(mock_config_entry.entry_id)
    await hass.async_block_till_done()

    ent_reg = er.async_get(hass)
    entity_id = _client_switch_entity_id(hass, random_mac)
    entry = ent_reg.async_get(entity_id)
    assert entry is not None
    if expected_disabled:
        assert entry.disabled_by == er.RegistryEntryDisabler.INTEGRATION
    else:
        assert entry.disabled_by is None
        state = hass.states.get(entity_id)
        assert state is not None
        assert state.state == STATE_ON


async def test_client_internet_access_switch_error_handling_and_fallbacks(
    hass: HomeAssistant,
    freezer: FrozenDateTimeFactory,
    init_integration: MockConfigEntry,
    mock_api: MagicMock,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Test error handling, token renewal retry, unavailability, and is_on fallbacks."""
    mac = "B8:27:EB:44:55:66"
    entity_id = _client_switch_entity_id(hass, mac)
    switch = hass.data["entity_components"]["switch"].get_entity(entity_id)
    assert isinstance(switch, ClientInternetAccessSwitch)

    # is_on fallback when _attr_is_on is None
    switch._attr_is_on = None
    assert switch.is_on is True
    switch._device.set_blocked(True)
    assert switch.is_on is False
    switch._device._blocked = None
    assert switch.is_on is None
    switch._device.set_blocked(False)
    switch._attr_is_on = True

    # TokenError triggers token renewal and retries once
    orig_block_wraps = mock_api.block_client._mock_wraps
    login_calls = mock_api.login.await_count
    block_calls = 0

    async def _token_then_ok(target_mac: str, *, block: bool = True) -> object:
        nonlocal block_calls
        block_calls += 1
        if block_calls == 1:
            raise TokenError("expired")
        return await orig_block_wraps(target_mac, block=block)

    mock_api.block_client.side_effect = _token_then_ok
    await hass.services.async_call(
        SWITCH_DOMAIN, SERVICE_TURN_OFF, {ATTR_ENTITY_ID: entity_id}, blocking=True
    )
    assert mock_api.login.await_count == login_calls + 1
    state = hass.states.get(entity_id)
    assert state is not None
    assert state.state == STATE_OFF
    mock_api.block_client.side_effect = None

    # OSError / APIClientError reverts optimistic state and logs exception
    mock_api.block_client.side_effect = OSError("Connection dropped")
    await hass.services.async_call(
        SWITCH_DOMAIN, SERVICE_TURN_ON, {ATTR_ENTITY_ID: entity_id}, blocking=True
    )
    assert f"Unable to enable internet access for client {mac}" in caplog.text
    state = hass.states.get(entity_id)
    assert state is not None
    assert state.state == STATE_OFF

    caplog.clear()
    switch._attr_is_on = True
    switch.async_write_ha_state()
    mock_api.block_client.side_effect = NonZeroResponse("API error")
    await hass.services.async_call(
        SWITCH_DOMAIN, SERVICE_TURN_OFF, {ATTR_ENTITY_ID: entity_id}, blocking=True
    )
    assert f"Unable to disable internet access for client {mac}" in caplog.text
    state = hass.states.get(entity_id)
    assert state is not None
    assert state.state == STATE_ON

    # Client omitted past consider_home becomes unavailable
    mock_api.block_client.side_effect = None
    remaining = {
        "00:1E:67:A1:B2:C3": deepcopy(MOCK_CLIENTS["00:1E:67:A1:B2:C3"]),
    }
    mock_api.all_clients.side_effect = lambda *_a, **_kw: deepcopy(remaining)
    freezer.tick(timedelta(seconds=200))
    async_fire_time_changed(hass, fire_all=True)
    await hass.async_block_till_done(wait_background_tasks=True)

    state = hass.states.get(entity_id)
    assert state is not None
    assert state.state == STATE_UNAVAILABLE


@pytest.mark.usefixtures("mock_glinet")
async def test_client_internet_access_black_white_list_blacklist_mode(
    hass: HomeAssistant,
    freezer: FrozenDateTimeFactory,
    mock_router: MockRouter,
    mock_config_entry: MockConfigEntry,
    mock_api: MagicMock,
) -> None:
    """Test firmware 4.8+/4.9+ black_white_list blacklist mode end-to-end."""
    mac = "B8:27:EB:44:55:66"
    blocked_mac = "00:1E:67:A1:B2:C3"
    black_macs: list[str] = [blocked_mac]
    white_macs: list[str] = []
    set_calls: list[dict[str, object]] = []

    def _override_get_config(_args: object) -> dict[str, object]:
        return {
            "mode": "black",
            "black_mac": list(black_macs),
            "white_mac": list(white_macs),
        }

    def _override_set_single_mac(args: object) -> list[object]:
        assert isinstance(args, dict)
        set_calls.append(dict(args))
        target_mac = str(args["mac"]).upper()
        if args["operate"] == "add" and target_mac not in black_macs:
            black_macs.append(target_mac)
        elif args["operate"] == "del" and target_mac in black_macs:
            black_macs.remove(target_mac)
        return []

    mock_router.set_endpoint_override(
        "black_white_list", "get_config", _override_get_config
    )
    mock_router.set_endpoint_override(
        "black_white_list", "set_single_mac", _override_set_single_mac
    )

    mock_config_entry.add_to_hass(hass)
    assert await hass.config_entries.async_setup(mock_config_entry.entry_id)
    await hass.async_block_till_done()

    # Initially blocked_mac is OFF and mac is ON
    blocked_state = hass.states.get(_client_switch_entity_id(hass, blocked_mac))
    assert blocked_state is not None
    assert blocked_state.state == STATE_OFF

    allowed_entity_id = _client_switch_entity_id(hass, mac)
    allowed_state = hass.states.get(allowed_entity_id)
    assert allowed_state is not None
    assert allowed_state.state == STATE_ON

    # Turning off uses black_white_list.set_single_mac (not clients.block_client)
    await hass.services.async_call(
        SWITCH_DOMAIN,
        SERVICE_TURN_OFF,
        {ATTR_ENTITY_ID: allowed_entity_id},
        blocking=True,
    )
    assert set_calls[-1] == {"mode": "black", "operate": "add", "mac": mac}
    mock_api.block_client.assert_not_awaited()
    allowed_state = hass.states.get(allowed_entity_id)
    assert allowed_state is not None
    assert allowed_state.state == STATE_OFF

    # Turning on removes MAC from blacklist
    await hass.services.async_call(
        SWITCH_DOMAIN,
        SERVICE_TURN_ON,
        {ATTR_ENTITY_ID: allowed_entity_id},
        blocking=True,
    )
    assert set_calls[-1] == {"mode": "black", "operate": "del", "mac": mac}
    allowed_state = hass.states.get(allowed_entity_id)
    assert allowed_state is not None
    assert allowed_state.state == STATE_ON

    # External change on router is reflected on next poll
    black_macs.append(mac)
    freezer.tick(timedelta(seconds=31))
    async_fire_time_changed(hass, fire_all=True)
    await hass.async_block_till_done(wait_background_tasks=True)
    allowed_state = hass.states.get(allowed_entity_id)
    assert allowed_state is not None
    assert allowed_state.state == STATE_OFF


@pytest.mark.usefixtures("mock_glinet")
async def test_client_internet_access_black_white_list_whitelist_mode(
    hass: HomeAssistant,
    mock_router: MockRouter,
    mock_config_entry: MockConfigEntry,
) -> None:
    """Test firmware 4.8+/4.9+ black_white_list whitelist mode."""
    allowed_mac = "B8:27:EB:44:55:66"
    blocked_mac = "00:1E:67:A1:B2:C3"
    black_macs: list[str] = []
    white_macs: list[str] = [allowed_mac]
    set_calls: list[dict[str, object]] = []

    def _override_get_config(_args: object) -> dict[str, object]:
        return {
            "mode": "white",
            "black_mac": list(black_macs),
            "white_mac": list(white_macs),
        }

    def _override_set_single_mac(args: object) -> list[object]:
        assert isinstance(args, dict)
        set_calls.append(dict(args))
        target_mac = str(args["mac"]).upper()
        if args["operate"] == "add" and target_mac not in white_macs:
            white_macs.append(target_mac)
        elif args["operate"] == "del" and target_mac in white_macs:
            white_macs.remove(target_mac)
        return []

    mock_router.set_endpoint_override(
        "black_white_list", "get_config", _override_get_config
    )
    mock_router.set_endpoint_override(
        "black_white_list", "set_single_mac", _override_set_single_mac
    )

    mock_config_entry.add_to_hass(hass)
    assert await hass.config_entries.async_setup(mock_config_entry.entry_id)
    await hass.async_block_till_done()

    # allowed_mac is in white_mac -> ON; blocked_mac is not -> OFF
    allowed_id = _client_switch_entity_id(hass, allowed_mac)
    blocked_id = _client_switch_entity_id(hass, blocked_mac)
    allowed_state = hass.states.get(allowed_id)
    blocked_state = hass.states.get(blocked_id)
    assert allowed_state is not None
    assert blocked_state is not None
    assert allowed_state.state == STATE_ON
    assert blocked_state.state == STATE_OFF

    # Blocking in whitelist mode deletes from white_mac; allowing adds to white_mac
    await hass.services.async_call(
        SWITCH_DOMAIN, SERVICE_TURN_OFF, {ATTR_ENTITY_ID: allowed_id}, blocking=True
    )
    assert set_calls[-1] == {"mode": "white", "operate": "del", "mac": allowed_mac}
    allowed_state = hass.states.get(allowed_id)
    assert allowed_state is not None
    assert allowed_state.state == STATE_OFF

    await hass.services.async_call(
        SWITCH_DOMAIN, SERVICE_TURN_ON, {ATTR_ENTITY_ID: blocked_id}, blocking=True
    )
    assert set_calls[-1] == {"mode": "white", "operate": "add", "mac": blocked_mac}
    blocked_state = hass.states.get(blocked_id)
    assert blocked_state is not None
    assert blocked_state.state == STATE_ON


@pytest.mark.usefixtures("mock_glinet")
async def test_access_control_probe_network_error_retries_setup(
    hass: HomeAssistant,
    mock_config_entry: MockConfigEntry,
    mock_api: MagicMock,
) -> None:
    """A network error probing black_white_list support should retry setup."""
    orig_request = mock_api._request

    async def _timeout_bw(data: object) -> object:
        if isinstance(data, dict) and "black_white_list" in str(data.get("params")):
            raise TimeoutError
        return await orig_request(data)

    mock_api._request = _timeout_bw
    mock_config_entry.add_to_hass(hass)
    assert not await hass.config_entries.async_setup(mock_config_entry.entry_id)
    await hass.async_block_till_done()

    assert mock_config_entry.state is ConfigEntryState.SETUP_RETRY


@pytest.mark.usefixtures("mock_glinet")
async def test_access_control_unexpected_payload_falls_back(
    hass: HomeAssistant,
    mock_router: MockRouter,
    mock_config_entry: MockConfigEntry,
    mock_api: MagicMock,
) -> None:
    """Unexpected non-mapping black_white_list.get_config response falls back to block_client."""
    mock_router.set_endpoint_override("black_white_list", "get_config", ["unexpected"])

    mock_config_entry.add_to_hass(hass)
    assert await hass.config_entries.async_setup(mock_config_entry.entry_id)
    await hass.async_block_till_done()

    router = mock_config_entry.runtime_data.router
    assert router._use_black_white_list is False

    mac = "B8:27:EB:44:55:66"
    entity_id = _client_switch_entity_id(hass, mac)
    await hass.services.async_call(
        SWITCH_DOMAIN, SERVICE_TURN_OFF, {ATTR_ENTITY_ID: entity_id}, blocking=True
    )
    mock_api.block_client.assert_awaited_with(mac, block=True)


def _client_wan_switch_entity_id(hass: HomeAssistant, mac: str) -> str | None:
    """Resolve a client WAN access switch entity id from the client MAC."""
    registry = er.async_get(hass)
    unique_id = f"glinet_switch/{MOCK_MAC}/{mac.lower()}/wan_access"
    return registry.async_get_entity_id(SWITCH_DOMAIN, DOMAIN, unique_id)


def _install_mock_acl_router(
    mock_router: MockRouter,
    rules: list[dict[str, object]],
    *,
    zones: dict[str, object] | None = None,
    ipv6_entries: list[dict[str, object]] | None = None,
) -> dict[str, list[object]]:
    """Install Stateful firewall ACL and IPv6 neighbor overrides on MockRouter."""
    recorded: dict[str, list[object]] = {"add": [], "edit": [], "delete": []}
    counter = {"idx": len(rules)}

    def _get_rules(_args: object) -> list[dict[str, object]]:
        return deepcopy(rules)

    def _get_zones(_args: object) -> dict[str, object]:
        return zones or {"externals": ["lan", "guest"], "internals": ["wan"]}

    def _add_rule(args: object) -> dict[str, object]:
        assert isinstance(args, dict)
        counter["idx"] += 1
        rule = {**deepcopy(args), "id": f"acl-{counter['idx']}"}
        rules.append(rule)
        recorded["add"].append(deepcopy(args))
        return {"id": rule["id"]}

    def _edit_rule(args: object) -> list[object]:
        assert isinstance(args, dict)
        recorded["edit"].append(deepcopy(args))
        for idx, existing in enumerate(rules):
            if existing.get("id") == args.get("id"):
                rules[idx] = deepcopy(args)
                break
        return []

    def _delete_rule(args: object) -> list[object]:
        assert isinstance(args, dict)
        recorded["delete"].append(deepcopy(args))
        rules[:] = [r for r in rules if r.get("id") != args.get("id")]
        return []

    def _get_ipv6(_args: object) -> dict[str, object]:
        return {"entries": list(ipv6_entries or [])}

    mock_router.set_endpoint_override("firewall", "get_acl_rule_list", _get_rules)
    mock_router.set_endpoint_override("firewall", "get_acl_zone_list", _get_zones)
    mock_router.set_endpoint_override("firewall", "add_acl_rule", _add_rule)
    mock_router.set_endpoint_override("firewall", "edit_acl_rule", _edit_rule)
    mock_router.set_endpoint_override("firewall", "delete_acl_rule", _delete_rule)
    mock_router.set_endpoint_override("network", "get_ipv6_neigh_list", _get_ipv6)
    return recorded


async def test_client_wan_access_omitted_when_acl_unsupported(
    hass: HomeAssistant,
    init_integration: MockConfigEntry,
) -> None:
    """Routers without firewall ACL support do not create client WAN access switches."""
    mac = "B8:27:EB:44:55:66"
    assert _client_wan_switch_entity_id(hass, mac) is None
    assert init_integration.runtime_data.router.wan_acl_supported is False


@pytest.mark.usefixtures("mock_glinet")
async def test_client_wan_access_switch_lifecycle_and_local_allowed(
    hass: HomeAssistant,
    mock_router: MockRouter,
    mock_config_entry: MockConfigEntry,
    mock_api: MagicMock,
    freezer: FrozenDateTimeFactory,
) -> None:
    """Test per-client WAN access switch sharing device and toggling ACL rules."""
    mac = "B8:27:EB:44:55:66"
    rules: list[dict[str, object]] = [
        {"id": "user-1", "name": "user-rule", "enabled": True}
    ]
    recorded = _install_mock_acl_router(
        mock_router,
        rules,
        ipv6_entries=[
            {"ip": "fe80::1", "mac": mac},
            {"ip": "2001:db8::44", "mac": mac},
        ],
    )

    mock_config_entry.add_to_hass(hass)
    assert await hass.config_entries.async_setup(mock_config_entry.entry_id)
    await hass.async_block_till_done()

    ent_reg = er.async_get(hass)
    inet_id = _client_switch_entity_id(hass, mac)
    wan_id = _client_wan_switch_entity_id(hass, mac)
    assert wan_id is not None

    inet_entry = ent_reg.async_get(inet_id)
    wan_entry = ent_reg.async_get(wan_id)
    assert inet_entry is not None
    assert wan_entry is not None
    assert wan_entry.device_id == inet_entry.device_id

    wan_state = hass.states.get(wan_id)
    assert wan_state is not None
    assert wan_state.state == STATE_ON
    assert wan_state.attributes["icon"] == "mdi:earth"
    assert wan_state.attributes["local_traffic_allowed"] is True
    assert "acl_rule_name" not in wan_state.attributes

    # Turn OFF: adds ACL rule DROP -> wan for dual-stack IPs, leaves block_client untouched
    await hass.services.async_call(
        SWITCH_DOMAIN, SERVICE_TURN_OFF, {ATTR_ENTITY_ID: wan_id}, blocking=True
    )
    mock_api.block_client.assert_not_called()
    assert len(recorded["add"]) == 1
    assert recorded["add"][0] == {
        "name": "ha-wan-B827EB445566",
        "proto": "",
        "family": "ipv4 ipv6",
        "src": "lan",
        "src_ip": ["192.168.1.10", "2001:db8::44"],
        "dest": "wan",
        "dest_ip": [""],
        "target": "DROP",
        "enabled": True,
    }
    wan_state = hass.states.get(wan_id)
    assert wan_state is not None
    assert wan_state.state == STATE_OFF
    assert wan_state.attributes["icon"] == "mdi:earth-off"
    assert wan_state.attributes["acl_rule_name"] == "ha-wan-B827EB445566"

    # DHCP IP change on next poll automatically syncs the active ACL rule
    updated_clients = deepcopy(MOCK_CLIENTS)
    updated_clients[mac].ip = "192.168.8.199"
    mock_api.all_clients.return_value = updated_clients
    freezer.tick(timedelta(seconds=31))
    async_fire_time_changed(hass, fire_all=True)
    await hass.async_block_till_done(wait_background_tasks=True)

    assert len(recorded["edit"]) == 1
    edited = recorded["edit"][0]
    assert isinstance(edited, dict)
    assert edited["src_ip"] == ["192.168.8.199", "2001:db8::44"]

    # Turn ON: deletes managed ACL rule without removing user rule
    await hass.services.async_call(
        SWITCH_DOMAIN, SERVICE_TURN_ON, {ATTR_ENTITY_ID: wan_id}, blocking=True
    )
    assert len(recorded["delete"]) == 1
    assert [r["id"] for r in rules] == ["user-1"]
    wan_state = hass.states.get(wan_id)
    assert wan_state is not None
    assert wan_state.state == STATE_ON


@pytest.mark.usefixtures("mock_glinet")
async def test_client_wan_access_guest_zone_re_enable_and_external_poll(
    hass: HomeAssistant,
    mock_router: MockRouter,
    mock_config_entry: MockConfigEntry,
    mock_api: MagicMock,
    freezer: FrozenDateTimeFactory,
) -> None:
    """Test guest zone selection, re-enabling disabled rule, and poll state sync."""
    guest_mac = "3C:5A:B4:78:9A:BC"
    clients = deepcopy(MOCK_CLIENTS)
    clients[guest_mac] = ClientEntry(
        mac=guest_mac, ip="192.168.9.10", name="GuestPhone", online=True, type=3
    )
    mock_api.all_clients.return_value = clients
    rules: list[dict[str, object]] = [
        {
            "id": "existing-guest",
            "name": "ha-wan-3C5AB4789ABC",
            "enabled": False,
            "target": "DROP",
            "src": "guest",
            "src_ip": ["192.168.9.10"],
            "dest": "wan",
            "dest_ip": [""],
            "family": "ipv4",
            "proto": "",
        }
    ]
    recorded = _install_mock_acl_router(mock_router, rules)

    mock_config_entry.add_to_hass(hass)
    assert await hass.config_entries.async_setup(mock_config_entry.entry_id)
    await hass.async_block_till_done()

    guest_wan_id = _client_wan_switch_entity_id(hass, guest_mac)
    assert guest_wan_id is not None
    state = hass.states.get(guest_wan_id)
    assert state is not None
    assert state.state == STATE_ON

    # Turning off re-enables the existing rule via edit_acl_rule rather than add_acl_rule
    await hass.services.async_call(
        SWITCH_DOMAIN, SERVICE_TURN_OFF, {ATTR_ENTITY_ID: guest_wan_id}, blocking=True
    )
    assert not recorded["add"]
    assert len(recorded["edit"]) == 1
    assert recorded["edit"][0] == {
        "id": "existing-guest",
        "name": "ha-wan-3C5AB4789ABC",
        "proto": "",
        "family": "ipv4",
        "src": "guest",
        "src_ip": ["192.168.9.10"],
        "dest": "wan",
        "dest_ip": [""],
        "target": "DROP",
        "enabled": True,
    }

    # Deleting rule externally turns switch back ON on next poll
    rules.clear()
    freezer.tick(timedelta(seconds=31))
    async_fire_time_changed(hass, fire_all=True)
    await hass.async_block_till_done(wait_background_tasks=True)

    state = hass.states.get(guest_wan_id)
    assert state is not None
    assert state.state == STATE_ON


@pytest.mark.usefixtures("mock_glinet")
async def test_client_wan_access_errors_and_token_retry(
    hass: HomeAssistant,
    mock_router: MockRouter,
    mock_config_entry: MockConfigEntry,
    mock_api: MagicMock,
) -> None:
    """Test TokenError retry, APIClientError rollback, and missing-IP guard."""
    mac = "B8:27:EB:44:55:66"
    offline_mac = "24:6F:28:11:22:33"
    rules: list[dict[str, object]] = []
    _install_mock_acl_router(mock_router, rules)

    # Clear offline device IP to exercise HomeAssistantError guard
    no_ip_clients = deepcopy(MOCK_CLIENTS)
    no_ip_clients[offline_mac].ip = ""
    mock_api.all_clients.return_value = no_ip_clients

    mock_config_entry.add_to_hass(hass)
    assert await hass.config_entries.async_setup(mock_config_entry.entry_id)
    await hass.async_block_till_done()

    # Client with no IP raises HomeAssistantError and keeps state ON
    offline_wan_id = _client_wan_switch_entity_id(hass, offline_mac)
    assert offline_wan_id is not None
    with pytest.raises(HomeAssistantError, match="no known IP"):
        await hass.services.async_call(
            SWITCH_DOMAIN,
            SERVICE_TURN_OFF,
            {ATTR_ENTITY_ID: offline_wan_id},
            blocking=True,
        )
    offline_state = hass.states.get(offline_wan_id)
    assert offline_state is not None
    assert offline_state.state == STATE_ON

    # TokenError triggers token renewal + retry for WAN toggle
    wan_id = _client_wan_switch_entity_id(hass, mac)
    assert wan_id is not None
    orig_request = mock_api._request
    seen = {"retried": False}

    async def _token_once(data: object) -> object:
        if (
            not seen["retried"]
            and isinstance(data, dict)
            and "add_acl_rule" in str(data.get("params"))
        ):
            seen["retried"] = True
            raise TokenError("expired")
        return await orig_request(data)

    mock_api._request = _token_once
    await hass.services.async_call(
        SWITCH_DOMAIN, SERVICE_TURN_OFF, {ATTR_ENTITY_ID: wan_id}, blocking=True
    )
    assert seen["retried"] is True
    assert mock_api.login.await_count >= 2

    # APIClientError reverts optimistic state without crashing
    async def _fail_delete(data: object) -> object:
        if isinstance(data, dict) and "delete_acl_rule" in str(data.get("params")):
            raise NonZeroResponse(-1, "acl failure")
        return await orig_request(data)

    mock_api._request = _fail_delete
    await hass.services.async_call(
        SWITCH_DOMAIN, SERVICE_TURN_ON, {ATTR_ENTITY_ID: wan_id}, blocking=True
    )
    reverted = hass.states.get(wan_id)
    assert reverted is not None
    assert reverted.state == STATE_OFF


@pytest.mark.usefixtures("mock_glinet")
async def test_client_wan_access_mid_poll_new_client_and_randomized_mac(
    hass: HomeAssistant,
    mock_router: MockRouter,
    mock_config_entry: MockConfigEntry,
    mock_api: MagicMock,
    freezer: FrozenDateTimeFactory,
) -> None:
    """Test mid-poll dynamic creation and randomized MAC options for ClientWanAccessSwitch."""
    _install_mock_acl_router(mock_router, [])
    mock_config_entry.add_to_hass(hass)
    hass.config_entries.async_update_entry(
        mock_config_entry,
        options={
            **mock_config_entry.options,
            CONF_TRACK_RANDOMIZED_MAC: TRACK_RANDOMIZED_MAC_ENABLED,
        },
    )

    assert await hass.config_entries.async_setup(mock_config_entry.entry_id)
    await hass.async_block_till_done()

    # Connect a new client mid-poll -> both Internet access & WAN access switches appear
    new_mac = "CA:FE:BA:BE:00:01"
    clients = deepcopy(MOCK_CLIENTS)
    clients[new_mac] = ClientEntry(
        mac=new_mac, ip="192.168.8.222", name="Phone", online=True, type=1
    )
    mock_api.all_clients.return_value = clients
    freezer.tick(timedelta(seconds=31))
    async_fire_time_changed(hass, fire_all=True)
    await hass.async_block_till_done(wait_background_tasks=True)

    wan_id = _client_wan_switch_entity_id(hass, new_mac)
    assert wan_id is not None
    wan_state = hass.states.get(wan_id)
    assert wan_state is not None
    assert wan_state.state == STATE_ON
    ent = er.async_get(hass).async_get(wan_id)
    assert ent is not None
    assert ent.disabled_by is None

    # Exercise fallback when wan_blocked is None vs bool before coordinator refresh
    router = mock_config_entry.runtime_data.router
    dev = router.get_device(new_mac)
    assert dev is not None
    dev._wan_blocked = None
    dummy = ClientWanAccessSwitch(mock_config_entry.runtime_data.coordinator, dev)
    assert dummy.is_on is None
    dev.set_wan_blocked(True)
    dummy._attr_is_on = None
    assert dummy.is_on is False

    # Probe unexpected payload falls back to wan_acl_supported = False
    mock_router.set_endpoint_override("firewall", "get_acl_rule_list", "unexpected")
    await hass.config_entries.async_reload(mock_config_entry.entry_id)
    await hass.async_block_till_done()
    assert mock_config_entry.runtime_data.router.wan_acl_supported is False
