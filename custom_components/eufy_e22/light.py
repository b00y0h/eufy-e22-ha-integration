"""Light platform for eufy Life lights."""

from __future__ import annotations

import logging
import math
from typing import Any

from homeassistant.components.light import (
    ATTR_BRIGHTNESS,
    ATTR_COLOR_TEMP_KELVIN,
    ATTR_EFFECT,
    ATTR_RGB_COLOR,
    ATTR_RGBWW_COLOR,
    ColorMode,
    LightEntity,
    LightEntityFeature,
)
from homeassistant.core import HomeAssistant, callback
from homeassistant.exceptions import HomeAssistantError
from homeassistant.helpers.device_registry import DeviceInfo
from homeassistant.helpers.entity_platform import AddEntitiesCallback
from homeassistant.util.color import brightness_to_value, value_to_brightness

from . import EufyConfigEntry
from .client import EufyLightClient, kelvin_to_channels, rgb_to_channels
from .cloud import EufyCloudClient, EufyLifeCloudError, EufyLightDevice
from .const import (
    BRIGHTNESS_RANGE,
    CONF_TRANSPORT,
    DEFAULT_MODEL,
    DOMAIN,
    MANUFACTURER,
    MODELS,
    TRANSPORT_CLOUD,
)

_LOGGER = logging.getLogger(__name__)


async def async_setup_entry(
    hass: HomeAssistant,
    entry: EufyConfigEntry,
    async_add_entities: AddEntitiesCallback,
) -> None:
    """Add the lights of this entry."""
    client = entry.runtime_data
    if entry.data.get(CONF_TRANSPORT) == TRANSPORT_CLOUD:
        assert isinstance(client, EufyCloudClient)
        async_add_entities(
            EufyCloudLightEntity(client, device) for device in client.devices.values()
        )
    else:
        assert isinstance(client, EufyLightClient)
        async_add_entities([EufyLightEntity(client)])


def _device_info(serial: str, model: str, name: str | None = None) -> DeviceInfo:
    """Describe one light for the device registry."""
    label = MODELS.get(serial[:5], DEFAULT_MODEL)
    return DeviceInfo(
        identifiers={(DOMAIN, serial)},
        name=name or label,
        manufacturer=MANUFACTURER,
        model=label,
        serial_number=serial,
    )


class EufyCloudLightEntity(LightEntity):
    """One eufy light, controlled through the eufy cloud."""

    _attr_has_entity_name = True
    _attr_name = None
    _attr_supported_color_modes = {ColorMode.RGB}
    _attr_color_mode = ColorMode.RGB
    _attr_supported_features = LightEntityFeature.EFFECT
    _attr_should_poll = False
    # The light does not report its colour, so the colour shown is the last one sent.
    _attr_assumed_state = False

    def __init__(self, client: EufyCloudClient, device: EufyLightDevice) -> None:
        """Set up the entity for one cloud light."""
        self._client = client
        self._device = device
        self._attr_unique_id = device.serial
        self._attr_device_info = _device_info(device.serial, device.model, device.name)

    # ------------------------------------------------------------- properties

    @property
    def available(self) -> bool:
        """Return True if the cloud link is up and the light is online."""
        return self._client.connected and self._device.online is not False

    @property
    def is_on(self) -> bool:
        """Return the power state that the light reported."""
        return bool(self._device.is_on)

    @property
    def brightness(self) -> int | None:
        """Return brightness on the Home Assistant scale."""
        level = self._device.brightness
        if not level:
            return None
        return value_to_brightness(BRIGHTNESS_RANGE, level)

    @property
    def rgb_color(self) -> tuple[int, int, int] | None:
        """Return the colour that was last set."""
        return self._device.rgb

    @property
    def effect(self) -> str | None:
        """Return the running effect."""
        return self._device.effect

    @property
    def effect_list(self) -> list[str]:
        """Return the effect names that this light can write."""
        return sorted(
            effect.name for effect in self._device.effects.values() if effect.buildable
        )

    @property
    def extra_state_attributes(self) -> dict[str, Any]:
        """Return details that help with support."""
        return {
            "model": self._device.model,
            "segments": self._device.segments,
            "effect_id": self._device.effect_id,
            "cloud_effect_id": self._device.cloud_effect_id,
            "cloud_online": self._device.online,
            "cloud_link": self._client.connected,
            "cloud_broker": self._client.broker or None,
            "cloud_last_error": self._client.last_error,
        }

    # ------------------------------------------------------------------ wiring

    async def async_added_to_hass(self) -> None:
        """Listen for state reports from the light."""
        self.async_on_remove(
            lambda: self._client.remove_listener(
                self._device.serial, self._handle_update
            )
        )
        self._client.add_listener(self._device.serial, self._handle_update)
        try:
            self._client.request_state(self._device.serial)
        except EufyLifeCloudError as err:
            # Do not mark the light offline here. The link can come up a moment
            # later, and a light that has not answered yet is not an offline one.
            _LOGGER.debug("No state request for %s yet: %s", self._device.serial, err)

    @callback
    def _handle_update(self) -> None:
        """Write the state the light reported."""
        self.async_write_ha_state()

    # ---------------------------------------------------------------- commands

    async def async_turn_on(self, **kwargs: Any) -> None:
        """Switch on, and apply brightness, colour or effect."""
        serial = self._device.serial
        try:
            if (effect := kwargs.get(ATTR_EFFECT)) is not None:
                await self._client.async_set_effect(serial, effect)
            elif (rgbww := kwargs.get(ATTR_RGBWW_COLOR)) is not None:
                await self._client.async_set_color(serial, tuple(rgbww[:3]))
            elif (rgb := kwargs.get(ATTR_RGB_COLOR)) is not None:
                await self._client.async_set_color(serial, tuple(rgb))
            elif (kelvin := kwargs.get(ATTR_COLOR_TEMP_KELVIN)) is not None:
                raise HomeAssistantError("This light does not take a colour temperature")

            level = self._level(kwargs.get(ATTR_BRIGHTNESS))
            self._client.set_power(serial, True, level)
        except EufyLifeCloudError as err:
            raise HomeAssistantError(str(err)) from err

    async def async_turn_off(self, **kwargs: Any) -> None:
        """Switch off."""
        try:
            self._client.set_power(self._device.serial, False)
        except EufyLifeCloudError as err:
            raise HomeAssistantError(str(err)) from err

    @staticmethod
    def _level(brightness: int | None) -> int | None:
        """Convert a Home Assistant brightness to the 1 to 100 level of the light."""
        if brightness is None:
            return None
        level = math.ceil(brightness_to_value(BRIGHTNESS_RANGE, brightness))
        return max(1, min(100, level))


class EufyLightEntity(LightEntity):
    """One eufy light over Bluetooth, with RGB and separate warm and cool white LEDs."""

    _attr_has_entity_name = True
    _attr_name = None
    _attr_supported_color_modes = {ColorMode.RGBWW}
    _attr_color_mode = ColorMode.RGBWW
    _attr_should_poll = False

    def __init__(self, client: EufyLightClient) -> None:
        """Set up the entity for a connected light."""
        self._client = client
        self._attr_unique_id = client.serial
        self._attr_device_info = _device_info(client.serial, client.serial[:5])

    # ------------------------------------------------------------- properties

    @property
    def available(self) -> bool:
        """Return True if the light answers."""
        return self._client.state.available

    @property
    def is_on(self) -> bool:
        """Return True if the light is on."""
        return self._client.state.is_on

    @property
    def brightness(self) -> int | None:
        """Return brightness on the Home Assistant scale."""
        if self._client.state.brightness <= 0:
            return None
        return value_to_brightness(BRIGHTNESS_RANGE, self._client.state.brightness)

    @property
    def rgbww_color(self) -> tuple[int, int, int, int, int]:
        """Return red, green, blue, cool white and warm white."""
        state = self._client.state
        return (
            state.red,
            state.green,
            state.blue,
            state.cool_white,
            state.warm_white,
        )

    # ------------------------------------------------------------------ wiring

    async def async_added_to_hass(self) -> None:
        """Listen for state reports from the light."""
        await super().async_added_to_hass()
        self.async_on_remove(self._client.async_subscribe(self._handle_update))

    @callback
    def _handle_update(self) -> None:
        """Write the state the light reported."""
        self.async_write_ha_state()

    # ---------------------------------------------------------------- commands

    async def async_turn_on(self, **kwargs: Any) -> None:
        """Switch on, and apply brightness or colour."""
        brightness = kwargs.get(ATTR_BRIGHTNESS)
        channels: tuple[int, int, int, int, int] | None = None

        if (rgbww := kwargs.get(ATTR_RGBWW_COLOR)) is not None:
            red, green, blue, cool, warm = rgbww
            channels = (red, green, blue, warm, cool)
        elif (rgb := kwargs.get(ATTR_RGB_COLOR)) is not None:
            channels = rgb_to_channels(*rgb)
        elif (kelvin := kwargs.get(ATTR_COLOR_TEMP_KELVIN)) is not None:
            channels = kelvin_to_channels(kelvin)

        level: int | None = None
        if brightness is not None:
            level = max(
                1, math.ceil(brightness_to_value(BRIGHTNESS_RANGE, brightness))
            )

        await self._client.async_turn_on(brightness=level, channels=channels)

    async def async_turn_off(self, **kwargs: Any) -> None:
        """Switch off."""
        await self._client.async_turn_off()
