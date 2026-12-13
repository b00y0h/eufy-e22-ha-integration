"""Control eufy Life lights through the eufy cloud or over Bluetooth."""

from __future__ import annotations

import asyncio
import logging

import aiohttp
from homeassistant.config_entries import ConfigEntry
from homeassistant.core import HomeAssistant
from homeassistant.exceptions import ConfigEntryAuthFailed, ConfigEntryNotReady
from homeassistant.helpers.aiohttp_client import async_get_clientsession

from .client import EufyConnectionError, EufyLightClient
from .cloud import (
    EufyCloudClient,
    EufyLifeAuthError,
    EufyLifeCloudError,
)
from .const import (
    CONF_ADDRESS,
    CONF_COUNTRY,
    CONF_EMAIL,
    CONF_PASSWORD,
    CONF_SERIAL,
    CONF_TRANSPORT,
    CONF_USER_ID,
    DEFAULT_COUNTRY,
    PLATFORMS,
    TRANSPORT_CLOUD,
)

_LOGGER = logging.getLogger(__name__)

type EufyConfigEntry = ConfigEntry[EufyLightClient | EufyCloudClient]


async def async_setup_entry(hass: HomeAssistant, entry: EufyConfigEntry) -> bool:
    """Connect to the light and set up its entities."""
    if entry.data.get(CONF_TRANSPORT) == TRANSPORT_CLOUD:
        await _async_setup_cloud(hass, entry)
    else:
        await _async_setup_bluetooth(hass, entry)

    await hass.config_entries.async_forward_entry_setups(entry, PLATFORMS)
    return True


async def _async_setup_cloud(hass: HomeAssistant, entry: EufyConfigEntry) -> None:
    """Log in to the eufy account and open the cloud link."""
    client = EufyCloudClient(
        async_get_clientsession(hass),
        entry.data[CONF_EMAIL],
        entry.data[CONF_PASSWORD],
        entry.data.get(CONF_COUNTRY, DEFAULT_COUNTRY),
        hass.config.language or "en",
        hass.config.time_zone,
        auth={
            key: entry.data[key]
            for key in ("access_token", "user_id", "user_center_id", "user_center_token", "expires_at")
            if key in entry.data
        },
        openudid=entry.data.get("openudid"),
    )
    # Scene ids that the lights reported before. The cloud lists only its own
    # scenes, so a scene of the user is kept here after the light runs it once.
    client.scene_ids = {
        value
        for value in entry.data.get("scene_ids", [])
        if isinstance(value, int) and value > 0
    }

    def _remember_scenes() -> None:
        """Store the scene ids that the lights reported."""
        data = {**entry.data, "scene_ids": sorted(client.scene_ids)}
        if data != dict(entry.data):
            hass.config_entries.async_update_entry(entry, data=data)

    client.on_scene_learned = _remember_scenes

    try:
        async with asyncio.timeout(60):
            await client.async_start()
    except EufyLifeAuthError as err:
        raise ConfigEntryAuthFailed(str(err)) from err
    except (EufyLifeCloudError, aiohttp.ClientError, TimeoutError) as err:
        raise ConfigEntryNotReady(str(err)) from err

    data = {**entry.data, **client.auth, "openudid": client.openudid}
    if data != dict(entry.data):
        hass.config_entries.async_update_entry(entry, data=data)
    entry.runtime_data = client


async def _async_setup_bluetooth(hass: HomeAssistant, entry: EufyConfigEntry) -> None:
    """Open the Bluetooth link to the light."""
    client = EufyLightClient(
        hass,
        entry.data[CONF_ADDRESS],
        entry.data[CONF_SERIAL],
        entry.data.get(CONF_USER_ID, ""),
    )
    try:
        async with asyncio.timeout(60):
            await client.async_setup()
    except EufyConnectionError as err:
        raise ConfigEntryNotReady(str(err)) from err
    entry.runtime_data = client


async def async_unload_entry(hass: HomeAssistant, entry: EufyConfigEntry) -> bool:
    """Unload the entry and close the link to the light."""
    if unload_ok := await hass.config_entries.async_unload_platforms(entry, PLATFORMS):
        client = entry.runtime_data
        if isinstance(client, EufyCloudClient):
            await client.async_close()
        else:
            await client.async_stop()
    return unload_ok
