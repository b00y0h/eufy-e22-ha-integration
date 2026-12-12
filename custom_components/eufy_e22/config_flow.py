"""Config flow for eufy Life lights."""

from __future__ import annotations

import asyncio
import logging
from typing import Any

import aiohttp
import voluptuous as vol

from homeassistant.config_entries import ConfigFlow, ConfigFlowResult
from homeassistant.helpers.aiohttp_client import async_get_clientsession
from homeassistant.helpers.selector import (
    TextSelector,
    TextSelectorConfig,
    TextSelectorType,
)

from .client import EufyConnectionError, EufyLightClient, EufyError
from .cloud import (
    EufyCloudClient,
    EufyLifeAuthError,
    EufyLifeCloudError,
    EufyLifeNoLightsError,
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
    DOMAIN,
    MIN_USER_ID_LEN,
    TRANSPORT_BLUETOOTH,
    TRANSPORT_CLOUD,
)

_LOGGER = logging.getLogger(__name__)

STEP_BLUETOOTH_SCHEMA = vol.Schema(
    {
        vol.Required(CONF_ADDRESS): TextSelector(
            TextSelectorConfig(type=TextSelectorType.TEXT)
        ),
        vol.Required(CONF_SERIAL): TextSelector(
            TextSelectorConfig(type=TextSelectorType.TEXT)
        ),
        vol.Optional(CONF_USER_ID, default=""): TextSelector(
            TextSelectorConfig(type=TextSelectorType.PASSWORD)
        ),
    }
)

STEP_CLOUD_SCHEMA = vol.Schema(
    {
        vol.Required(CONF_EMAIL): TextSelector(
            TextSelectorConfig(type=TextSelectorType.EMAIL)
        ),
        vol.Required(CONF_PASSWORD): TextSelector(
            TextSelectorConfig(type=TextSelectorType.PASSWORD)
        ),
        vol.Required(CONF_COUNTRY): TextSelector(
            TextSelectorConfig(type=TextSelectorType.TEXT)
        ),
    }
)


class EufyLightsConfigFlow(ConfigFlow, domain=DOMAIN):
    """Ask how to reach the light, then check the answer."""

    VERSION = 1

    async def async_step_user(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Let the user pick the cloud or Bluetooth."""
        return self.async_show_menu(
            step_id="user",
            menu_options=[TRANSPORT_CLOUD, TRANSPORT_BLUETOOTH],
        )

    async def async_step_cloud(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Log in to the eufy account and find its lights."""
        errors: dict[str, str] = {}
        placeholders: dict[str, str] = {}

        if user_input is not None:
            email = user_input[CONF_EMAIL].strip()
            password = user_input[CONF_PASSWORD]
            country = user_input[CONF_COUNTRY].strip().upper() or DEFAULT_COUNTRY

            client = EufyCloudClient(
                async_get_clientsession(self.hass),
                email,
                password,
                country,
                self.hass.config.language or "en",
                self.hass.config.time_zone,
            )
            try:
                async with asyncio.timeout(120):
                    await client.async_start()
            except EufyLifeAuthError:
                errors["base"] = "invalid_auth"
            except EufyLifeNoLightsError:
                errors["base"] = "no_lights"
            except EufyLifeCloudError as err:
                errors["base"] = "cannot_connect"
                placeholders["detail"] = str(err)[:300]
            except (aiohttp.ClientError, TimeoutError) as err:
                errors["base"] = "cannot_connect"
                placeholders["detail"] = err.__class__.__name__
            except Exception:  # noqa: BLE001
                _LOGGER.exception("Unexpected error during cloud login")
                errors["base"] = "unknown"
            else:
                await self.async_set_unique_id(f"cloud-{client.auth['user_id']}")
                self._abort_if_unique_id_configured()
                data = {
                    CONF_TRANSPORT: TRANSPORT_CLOUD,
                    CONF_EMAIL: email,
                    CONF_PASSWORD: password,
                    CONF_COUNTRY: country,
                    "openudid": client.openudid,
                    **client.auth,
                }
                return self.async_create_entry(
                    title=f"eufy Life ({email})", data=data
                )
            finally:
                await client.async_close()

        return self.async_show_form(
            step_id="cloud",
            data_schema=self.add_suggested_values_to_schema(
                STEP_CLOUD_SCHEMA,
                user_input
                or {CONF_COUNTRY: self.hass.config.country or DEFAULT_COUNTRY},
            ),
            errors=errors,
            description_placeholders=placeholders,
        )

    async def async_step_bluetooth(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Connect to one light over Bluetooth."""
        errors: dict[str, str] = {}

        if user_input is not None:
            address = user_input[CONF_ADDRESS].strip()
            serial = user_input[CONF_SERIAL].strip().upper()
            user_id = user_input.get(CONF_USER_ID, "").strip()

            await self.async_set_unique_id(serial)
            self._abort_if_unique_id_configured(updates={CONF_ADDRESS: address})

            if user_id and len(user_id) < MIN_USER_ID_LEN:
                errors[CONF_USER_ID] = "invalid_user_id"
            else:
                try:
                    client = EufyLightClient(self.hass, address, serial, user_id)
                    async with asyncio.timeout(60):
                        await client.async_setup()
                    await client.async_stop()
                except EufyConnectionError:
                    errors["base"] = "cannot_connect"
                except EufyError:
                    errors[CONF_SERIAL] = "invalid_serial"
                except (TimeoutError, asyncio.TimeoutError):
                    errors["base"] = "cannot_connect"
                except Exception:  # noqa: BLE001
                    _LOGGER.exception("Unexpected error while connecting")
                    errors["base"] = "unknown"
                else:
                    return self.async_create_entry(
                        title=f"eufy {serial}",
                        data={
                            CONF_TRANSPORT: TRANSPORT_BLUETOOTH,
                            CONF_ADDRESS: address,
                            CONF_SERIAL: serial,
                            CONF_USER_ID: user_id,
                        },
                    )

        return self.async_show_form(
            step_id="bluetooth",
            data_schema=STEP_BLUETOOTH_SCHEMA,
            errors=errors,
        )
