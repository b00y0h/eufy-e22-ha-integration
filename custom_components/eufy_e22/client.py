"""Bluetooth client for eufy Life lights.

The light accepts one Bluetooth connection at a time. While Home Assistant
holds it, the eufy app can only reach the light over Wi-Fi, through the cloud.
"""

from __future__ import annotations

import asyncio
import logging
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from bleak import BleakClient
from bleak.exc import BleakError

from .const import (
    CONNECT_TIMEOUT,
    DEFAULT_SEGMENTS,
    DEFAULT_USER_ID,
    HANDSHAKE_DELAY,
    MAX_KELVIN,
    MIN_KELVIN,
    MIN_USER_ID_LEN,
    NOTIFY_CHARACTERISTIC,
    STATUS_TIMEOUT,
    WRITE_CHARACTERISTIC,
)
from .protocol import (
    FLAG_ENCRYPTED,
    FLAG_FRAGMENT,
    OPCODE_MASK,
    OP_COLOR,
    OP_HANDSHAKE_1,
    OP_HANDSHAKE_2,
    OP_HANDSHAKE_3,
    OP_HANDSHAKE_4,
    OP_ACK_REPLIES,
    OP_KEY_REPLY,
    OP_KEY_REQUEST,
    OP_STATE_REPORT,
    OP_STATUS_QUERY,
    OP_STATUS_REPLY,
    OP_STRIP,
    PACKET_TYPE_CONTROL,
    PACKET_TYPE_HANDSHAKE,
    T_TAG_A1,
    T_TAG_A2,
    T_TAG_A3,
    T_TAG_A4,
    T_TAG_A6,
    Frame,
    ProtocolError,
    aes_decrypt,
    aes_encrypt,
    base_payload,
    brightness_payload,
    build_frame,
    color_payload,
    fragment_payloads,
    parse_frame,
    parse_session_key,
    parse_status,
    parse_tlv,
    power_payload,
    read_int,
    status_query_payload,
    tlv,
)

_LOGGER = logging.getLogger(__name__)


class EufyError(Exception):
    """Base error of the client."""


class EufyConnectionError(EufyError):
    """The light cannot be reached."""


@dataclass
class LightState:
    """Last state the light reported."""

    is_on: bool = False
    brightness: int = 0  # 0 to 100, as the light reports it
    red: int = 255
    green: int = 255
    blue: int = 255
    warm_white: int = 0
    cool_white: int = 0
    segments: int = DEFAULT_SEGMENTS
    effect: int = 0
    cloud_id: int = 0
    available: bool = False


def rgb_to_channels(
    red: int, green: int, blue: int
) -> tuple[int, int, int, int, int]:
    """Turn an RGB colour into the five channels of the light.

    The LEDs wash light colours out to white, so drop the smallest channel and
    keep the brightest one as it is. A near neutral colour goes to the white
    LEDs, because equal RGB reads as blue on this light.
    """
    low = min(red, green, blue)
    high = max(red, green, blue)
    if high - low < 24:
        return 0, 0, 0, high, 0
    return red - low, green - low, blue - low, 0, 0


def kelvin_to_channels(kelvin: int) -> tuple[int, int, int, int, int]:
    """Mix the warm and cool white LEDs for a colour temperature."""
    kelvin = max(MIN_KELVIN, min(MAX_KELVIN, kelvin))
    ratio = (kelvin - MIN_KELVIN) / (MAX_KELVIN - MIN_KELVIN)
    cool = round(255 * ratio)
    return 0, 0, 0, 255 - cool, cool


class EufyLightClient:
    """One eufy light, reached over Bluetooth."""

    def __init__(
        self,
        hass: Any,
        address: str,
        serial: str,
        user_id: str = "",
    ) -> None:
        """Set up the client. No connection is made here."""
        self.hass = hass
        self.address = address.strip()
        self.serial = serial.strip()
        self.user_id = user_id.strip() or DEFAULT_USER_ID

        if len(self.serial) < 16:
            raise EufyError(
                "The serial number must be 16 characters, as printed in the eufy app."
            )
        if len(self.user_id) < MIN_USER_ID_LEN:
            raise EufyError("The user id must be at least 16 characters.")

        self.state = LightState()
        self._initial_key = self.user_id[:16].encode("ascii")
        self._iv = self.serial[:16].encode("ascii")
        self._session_key: bytes | None = None
        self._client: BleakClient | None = None
        self._seq = 0
        self._key_future: asyncio.Future[bytes] | None = None
        self._listeners: list[Callable[[], None]] = []
        self._fragments: dict[int, bytearray] = {}
        self._lock = asyncio.Lock()

    # ------------------------------------------------------------------ setup

    async def async_setup(self) -> None:
        """Connect and run the handshake."""
        await self.async_connect()

    async def async_connect(self) -> None:
        """Open the Bluetooth link, then handshake and read the state."""
        await self.async_close()
        device = self._ble_device()
        client = BleakClient(device, disconnected_callback=self._on_disconnect)
        try:
            await client.connect(timeout=CONNECT_TIMEOUT)
            await client.start_notify(NOTIFY_CHARACTERISTIC, self._on_notify)
        except (BleakError, TimeoutError, OSError) as err:
            raise EufyConnectionError(f"Cannot connect to {self.address}: {err}") from err
        self._client = client
        self._seq = 0
        self._session_key = None
        self._fragments.clear()

        try:
            await self._async_handshake()
        except (EufyError, ProtocolError, TimeoutError, BleakError) as err:
            await self.async_close()
            raise EufyConnectionError(f"Handshake failed: {err}") from err

        self.state.available = True
        self._notify_listeners()
        try:
            await self.async_query_status()
        except (EufyError, ProtocolError, TimeoutError) as err:
            _LOGGER.debug("No state after handshake: %s", err)

    def _ble_device(self) -> Any:
        """Prefer the Home Assistant device, so Bluetooth proxies work."""
        if self.hass is None:
            return self.address
        try:
            from homeassistant.components import bluetooth
        except ImportError:  # pragma: no cover - Home Assistant is always there
            return self.address
        if (device := bluetooth.async_ble_device_from_address(self.hass, self.address.upper(), True)) is not None:
            return device
        return self.address

    async def async_close(self) -> None:
        """Close the Bluetooth link."""
        self.state.available = False
        client, self._client = self._client, None
        if client is None:
            return
        try:
            if client.is_connected:
                await client.stop_notify(NOTIFY_CHARACTERISTIC)
                await client.disconnect()
        except (BleakError, TimeoutError, OSError) as err:
            _LOGGER.debug("Error while closing the link: %s", err)

    async def async_stop(self) -> None:
        """Close the link for good."""
        await self.async_close()
        self._listeners.clear()

    # -------------------------------------------------------------- listeners

    def async_subscribe(self, listener: Callable[[], None]) -> Callable[[], None]:
        """Call ``listener`` on every state change. Returns an unsubscriber."""
        self._listeners.append(listener)

        def _unsubscribe() -> None:
            if listener in self._listeners:
                self._listeners.remove(listener)

        return _unsubscribe

    def _notify_listeners(self) -> None:
        for listener in list(self._listeners):
            try:
                listener()
            except Exception:  # noqa: BLE001 - never break the notify loop
                _LOGGER.exception("Listener failed")

    def _on_disconnect(self, _client: BleakClient) -> None:
        """The light dropped the link."""
        _LOGGER.debug("Light %s disconnected", self.serial)
        self.state.available = False
        self._notify_listeners()

    # ---------------------------------------------------------------- commands

    async def async_turn_on(
        self,
        *,
        brightness: int | None = None,
        channels: tuple[int, int, int, int, int] | None = None,
    ) -> None:
        """Switch on, and set brightness and colour if given."""
        await self._async_ensure_connected()
        if not self.state.is_on:
            await self._async_send(OP_STRIP, power_payload(self.user_id, True))
            self.state.is_on = True
            self._notify_listeners()
        if channels is not None:
            red, green, blue, warm, cool = channels
            await self._async_send(
                OP_COLOR,
                color_payload(
                    self.user_id,
                    red,
                    green,
                    blue,
                    warm,
                    cool,
                    self.state.segments or DEFAULT_SEGMENTS,
                ),
            )
            self.state.red, self.state.green, self.state.blue = red, green, blue
            self.state.warm_white, self.state.cool_white = warm, cool
            self._notify_listeners()
        if brightness is not None:
            await self._async_send(
                OP_STRIP, brightness_payload(self.user_id, brightness)
            )
            self.state.brightness = max(0, min(100, brightness))
            self._notify_listeners()

    async def async_turn_off(self) -> None:
        """Switch off."""
        await self._async_ensure_connected()
        await self._async_send(OP_STRIP, power_payload(self.user_id, False))
        self.state.is_on = False
        self._notify_listeners()

    async def async_query_status(self) -> None:
        """Ask the light for its full state."""
        await self._async_ensure_connected()
        await self._async_send(OP_STATUS_QUERY, status_query_payload(self.user_id))

    async def _async_ensure_connected(self) -> None:
        """Reconnect if the link dropped."""
        if self._client is not None and self._client.is_connected:
            return
        _LOGGER.debug("Reconnecting to %s", self.address)
        await self.async_connect()

    # -------------------------------------------------------------- handshake

    async def _async_handshake(self) -> None:
        """Run the five step handshake and keep the session key."""
        loop = asyncio.get_running_loop()
        self._key_future = loop.create_future()
        base = base_payload(self.user_id)
        limits = base + tlv(T_TAG_A3, b"\x20") + tlv(T_TAG_A4, b"\x96\x00")

        try:
            for opcode, payload in (
                (OP_HANDSHAKE_1, base),
                (OP_HANDSHAKE_2, base),
                (OP_HANDSHAKE_3, limits),
                (OP_HANDSHAKE_4, limits),
            ):
                await self._async_send(
                    opcode, payload, packet_type=PACKET_TYPE_HANDSHAKE, encrypt=False
                )
                await asyncio.sleep(HANDSHAKE_DELAY)
            await self._async_send(
                OP_KEY_REQUEST,
                base + tlv(T_TAG_A3, b"\xe0\xe3\xff\xff"),
                packet_type=PACKET_TYPE_HANDSHAKE,
                encrypt=True,
            )
            await asyncio.wait_for(self._key_future, timeout=STATUS_TIMEOUT)
        finally:
            self._key_future = None

    # ------------------------------------------------------------------- send

    def _next_seq(self) -> int:
        """Return the next sequence number. It wraps 0xFFFF to 1."""
        self._seq = self._seq % 0xFFFF + 1
        return self._seq

    async def _async_send(
        self,
        opcode: int,
        payload: bytes,
        *,
        packet_type: int = PACKET_TYPE_CONTROL,
        encrypt: bool = True,
    ) -> None:
        """Encrypt, frame and write one command."""
        client = self._client
        if client is None or not client.is_connected:
            raise EufyConnectionError("The light is not connected.")

        if encrypt:
            key = self._session_key or self._initial_key
            body = aes_encrypt(key, self._iv, payload)
            wire_opcode = opcode | FLAG_ENCRYPTED
        else:
            body = payload
            wire_opcode = opcode

        seq = self._next_seq()
        async with self._lock:
            fragments = fragment_payloads(body)
            if len(fragments) == 1:
                await client.write_gatt_char(
                    WRITE_CHARACTERISTIC,
                    build_frame(seq, packet_type, wire_opcode, fragments[0]),
                    response=False,
                )
                return
            for fragment in fragments:
                await client.write_gatt_char(
                    WRITE_CHARACTERISTIC,
                    build_frame(
                        seq, packet_type, wire_opcode | FLAG_FRAGMENT, fragment
                    ),
                    response=False,
                )
                await asyncio.sleep(0.03)

    # ---------------------------------------------------------------- receive

    def _on_notify(self, _characteristic: Any, data: bytearray) -> None:
        """Handle one notification. Called from the event loop."""
        try:
            frame = parse_frame(bytes(data))
        except ProtocolError as err:
            _LOGGER.debug("Bad frame %s: %s", data.hex(), err)
            return
        try:
            self._handle_frame(frame)
        except (ProtocolError, ValueError) as err:
            _LOGGER.debug("Cannot read frame %s: %s", data.hex(), err)

    def _handle_frame(self, frame: Frame) -> None:
        """Route one frame to the handshake or to the state."""
        opcode = frame.opcode
        payload = frame.payload

        if frame.is_fragment:
            opcode &= ~FLAG_FRAGMENT
            if not payload:
                return
            header = payload[0]
            number, total = header >> 4, header & 0x0F
            buffer = self._fragments.setdefault(frame.seq, bytearray())
            buffer += payload[1:]
            if number < total:
                return
            payload = bytes(buffer)
            self._fragments.pop(frame.seq, None)

        encrypted = bool(opcode & FLAG_ENCRYPTED)
        opcode &= OPCODE_MASK

        if encrypted:
            key = self._initial_key if opcode == OP_KEY_REPLY else (
                self._session_key or self._initial_key
            )
            payload = aes_decrypt(key, self._iv, payload)

        if opcode == OP_KEY_REPLY:
            if (session_key := parse_session_key(payload)) is None:
                raise ProtocolError("no session key in the reply")
            self._session_key = session_key
            if self._key_future is not None and not self._key_future.done():
                self._key_future.set_result(session_key)
            return

        if opcode == OP_STATE_REPORT:
            self._apply_state(parse_tlv(payload))
            return

        if opcode == OP_STATUS_REPLY:
            status, fields = parse_status(payload)
            self._apply_state(fields)
            _LOGGER.debug("Status reply, status %s", status)
            return

        if opcode in OP_ACK_REPLIES:
            status = payload[0] if payload else 0
            if status:
                _LOGGER.warning(
                    "Light %s rejected command %#06x, status %s",
                    self.serial,
                    opcode,
                    status,
                )
            return

        _LOGGER.debug("Unhandled frame %#06x: %s", opcode, payload.hex())

    def _apply_state(self, fields: dict[int, bytes]) -> None:
        """Copy the reported fields into the state."""
        if (value := fields.get(T_TAG_A1)) is not None:
            self.state.is_on = bool(value[0])
        if (value := read_int(fields, T_TAG_A2)) is not None:
            self.state.brightness = value
        if (value := read_int(fields, T_TAG_A3)) is not None:
            if value:
                self.state.segments = value
        if (value := read_int(fields, T_TAG_A4)) is not None:
            self.state.effect = value
        if (value := read_int(fields, T_TAG_A6)) is not None:
            self.state.cloud_id = value
        self.state.available = True
        self._notify_listeners()
