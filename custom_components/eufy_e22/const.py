"""Constants for the eufy Life lights integration."""

from __future__ import annotations

from homeassistant.const import Platform

DOMAIN = "eufy_e22"
NAME = "eufy Life Lights"
MANUFACTURER = "eufy"

PLATFORMS: list[Platform] = [Platform.LIGHT]

# Config entry keys
CONF_ADDRESS = "address"
CONF_SERIAL = "serial"
CONF_USER_ID = "user_id"
CONF_TRANSPORT = "transport"
CONF_EMAIL = "email"
CONF_PASSWORD = "password"
CONF_COUNTRY = "country"

# How the integration reaches the light.
TRANSPORT_CLOUD = "cloud"
TRANSPORT_BLUETOOTH = "bluetooth"

# The cloud service of the Eufy Life app.
AUTH_API_BASE_URL = "https://home-api.eufylife.com/v1"
# The app used the first host for years. Eufy is moving accounts to a new backend,
# so try the second host as well.
LOGIN_BASE_URLS = (
    "https://home-api.eufylife.com/v1",
    "https://api.eufylife.com/v1",
)
LIGHT_API_BASE_URL = "https://aiot-light-api-pr.eufylife.com"
CLIENT_ID = "eufy-app"
CLIENT_SECRET = "8FHf22gaTKu7MZXqz5zytw"
USER_AGENT_VERSION = "3.3.12"
DEFAULT_COUNTRY = "US"
MODEL_E22 = "T8L02"

# GATT characteristics of the light
WRITE_CHARACTERISTIC = "8c850002-0302-41c5-b46e-cf057c562025"
NOTIFY_CHARACTERISTIC = "8c850003-0302-41c5-b46e-cf057c562025"

# The light reports brightness as a percentage.
BRIGHTNESS_RANGE = (1, 100)
DEFAULT_SEGMENTS = 20

# White LED range of the E22, in Kelvin.
MIN_KELVIN = 2700
MAX_KELVIN = 6500

# The Bluetooth handshake accepts an all-zero account id.
DEFAULT_USER_ID = "0" * 40
MIN_USER_ID_LEN = 16

CONNECT_TIMEOUT = 30
HANDSHAKE_DELAY = 0.15
HANDSHAKE_TIMEOUT = 15
STATUS_TIMEOUT = 5

MODELS = {
    "T8L02": "Permanent Outdoor Lights E22",
    "T8L10": "Outdoor String Lights E10",
    "T8L20": "Outdoor Spotlights E10",
    "T8L30": "Permanent Outdoor Lights",
    "T8L40": "Permanent Outdoor Lights",
}
DEFAULT_MODEL = "eufy Life light"
