"""Wire format of the eufy Life lights (T8L02 E22, T8L10, T8L20).

Frame layout::

    ff 09 | len u16 LE | seq u16 LE | type u8 | opcode u16 BE | payload | xor

``len`` is the length of the whole frame. ``checksum`` is the XOR of all the
bytes before it. Handshake packets use ``type`` 1, control packets ``type`` 2.

Control payloads are AES-128-CBC with PKCS#7 padding. The IV is the 16
character serial number. The key is the first 16 characters of the account
user id, until the light hands out a session key. The opcode of an encrypted
packet has bit ``0x4000`` set, and a fragmented packet has bit ``0x8000`` set.

TLV tags (``a1``, ``a3``, ...) are the app's own field names.

This module holds no I/O, so the format can be tested on its own.
"""

from __future__ import annotations

import struct
import time
from dataclasses import dataclass

from cryptography.hazmat.primitives import padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

MAGIC = b"\xff\x09"
HEADER_LEN = 9
CHECKSUM_LEN = 1

PACKET_TYPE_HANDSHAKE = 0x01
PACKET_TYPE_CONTROL = 0x02

FLAG_ENCRYPTED = 0x4000
FLAG_FRAGMENT = 0x8000
OPCODE_MASK = 0x3FFF

# The light ignores an unsplit frame with more than 240 encrypted bytes, and a
# GATT write can be shorter than the frame. Split at the app's own cut point.
MAX_FRAGMENT_BYTES = 140

# Handshake
OP_HANDSHAKE_1 = 0x0001
OP_HANDSHAKE_2 = 0x0029
OP_HANDSHAKE_3 = 0x0003
OP_HANDSHAKE_4 = 0x0005
OP_KEY_REQUEST = 0x0022
OP_KEY_REPLY = 0x0822

# Control
OP_STATUS_QUERY = 0x0200
OP_STRIP = 0x0201  # power, brightness, blockout, power-on effect
OP_COLOR = 0x0206  # solid colour
OP_ANIMATION = 0x020D  # named presets
OP_STATE_REPORT = 0x0204  # pushed by the light

# Replies: the request opcode plus 0x0800, a status byte, then TLVs.
OP_STATUS_REPLY = 0x0A00
# 0x0A01, 0x0A06, 0x0A0D and the rest share the shape of a status reply.
OP_ACK_REPLIES = frozenset(
    {0x0A00, 0x0A01, 0x0A02, 0x0A06, 0x0A07, 0x0A08, 0x0A0A, 0x0A0D}
)

# Built-in effect ids of the 0x0206 colour frame.
EFFECT_CHASE_FORWARD = 20000
EFFECT_CHASE_BACKWARD = 20001
EFFECT_SWAP = 20002
EFFECT_FADE = 20003
EFFECT_FLASH = 20004
EFFECT_BREATHE = 20005
EFFECT_STATIC = 20006

# a5 speed of the 0x0206 frame.
SPEED_SLOW = 0x01
SPEED_MEDIUM = 0x05
SPEED_FAST = 0x0A

# b0 of the 0x0206 frame. 0x07 keeps a solid colour from washing out to white.
MODE_SOLID_COLOR = 0x07

# TLV tags
T_TAG_A1 = 0xA1
T_TAG_A2 = 0xA2
T_TAG_A3 = 0xA3
T_TAG_A4 = 0xA4
T_TAG_A5 = 0xA5
T_TAG_A6 = 0xA6
T_TAG_A7 = 0xA7
T_TAG_A8 = 0xA8
T_TAG_A9 = 0xA9
T_TAG_AA = 0xAA
T_TAG_AC = 0xAC
T_TAG_AE = 0xAE
T_TAG_B0 = 0xB0

SESSION_KEY_TAG = 0xA1
SESSION_KEY_LEN = 16


class ProtocolError(Exception):
    """The bytes do not match the protocol."""


@dataclass(frozen=True)
class Frame:
    """One parsed frame."""

    seq: int
    packet_type: int
    opcode: int
    payload: bytes

    @property
    def is_fragment(self) -> bool:
        """Return True if the packet is one part of a split command."""
        return bool(self.opcode & FLAG_FRAGMENT)

    @property
    def is_encrypted(self) -> bool:
        """Return True if the payload is encrypted."""
        return bool(self.opcode & FLAG_ENCRYPTED)


def xor_checksum(data: bytes) -> int:
    """Return the XOR of every byte."""
    value = 0
    for byte in data:
        value ^= byte
    return value


def aes_encrypt(key: bytes, iv: bytes, plaintext: bytes) -> bytes:
    """Encrypt with AES-128-CBC and PKCS#7 padding."""
    padder = padding.PKCS7(128).padder()
    padded = padder.update(plaintext) + padder.finalize()
    encryptor = Cipher(algorithms.AES(key), modes.CBC(iv)).encryptor()
    return encryptor.update(padded) + encryptor.finalize()


def aes_decrypt(key: bytes, iv: bytes, ciphertext: bytes) -> bytes:
    """Decrypt AES-128-CBC with PKCS#7 padding."""
    if len(ciphertext) % 16:
        raise ProtocolError("ciphertext is not a multiple of 16 bytes")
    decryptor = Cipher(algorithms.AES(key), modes.CBC(iv)).decryptor()
    padded = decryptor.update(ciphertext) + decryptor.finalize()
    unpadder = padding.PKCS7(128).unpadder()
    return unpadder.update(padded) + unpadder.finalize()


def build_frame(seq: int, packet_type: int, opcode: int, payload: bytes) -> bytes:
    """Build one frame, including the magic bytes and the checksum."""
    total = len(payload) + HEADER_LEN + CHECKSUM_LEN
    header = struct.pack("<HHB", total, seq, packet_type) + struct.pack(">H", opcode)
    data = MAGIC + header + payload
    return data + bytes([xor_checksum(data)])


def parse_frame(raw: bytes) -> Frame:
    """Parse one frame and check its length and checksum."""
    if len(raw) < HEADER_LEN + CHECKSUM_LEN:
        raise ProtocolError(f"frame too short: {len(raw)} bytes")
    if raw[:2] != MAGIC:
        raise ProtocolError("bad magic")
    total = int.from_bytes(raw[2:4], "little")
    if total > len(raw) or total < HEADER_LEN + CHECKSUM_LEN:
        raise ProtocolError(f"bad length field: {total}")
    frame_bytes = raw[:total]
    if xor_checksum(frame_bytes[:-1]) != frame_bytes[-1]:
        raise ProtocolError("bad checksum")
    return Frame(
        seq=int.from_bytes(frame_bytes[4:6], "little"),
        packet_type=frame_bytes[6],
        opcode=int.from_bytes(frame_bytes[7:9], "big"),
        payload=frame_bytes[9:-1],
    )


def tlv(tag: int, value: bytes) -> bytes:
    """Encode one tag, length, value field."""
    if len(value) > 0xFF:
        raise ProtocolError(f"TLV {tag:#04x} is too long: {len(value)} bytes")
    return bytes([tag, len(value)]) + value


def le_int(value: int, length: int) -> bytes:
    """Encode a little endian integer of a fixed length."""
    return value.to_bytes(length, "little")


def parse_tlv(data: bytes) -> dict[int, bytes]:
    """Parse TLV fields and return them by tag."""
    fields: dict[int, bytes] = {}
    index = 0
    while index + 1 < len(data):
        tag = data[index]
        length = data[index + 1]
        value = data[index + 2 : index + 2 + length]
        if len(value) != length:
            break
        fields[tag] = value
        index += 2 + length
    return fields


def read_int(fields: dict[int, bytes], tag: int) -> int | None:
    """Read a little endian number of any width."""
    if (value := fields.get(tag)) is None:
        return None
    return int.from_bytes(value, "little")


def base_payload(user_id: str) -> bytes:
    """Build the timestamp and account id envelope that most frames start with."""
    stamp = struct.pack("<I", int(time.time()))
    account = user_id.encode("ascii")[:40].ljust(40, b"\x00")
    return tlv(T_TAG_A1, stamp) + tlv(T_TAG_A2, account)


def parse_session_key(payload: bytes) -> bytes | None:
    """Read the session key that follows the ``a1 10`` marker."""
    index = 0
    while index + 1 < len(payload):
        tag = payload[index]
        length = payload[index + 1]
        value = payload[index + 2 : index + 2 + length]
        if len(value) != length:
            return None
        if tag == SESSION_KEY_TAG and length == SESSION_KEY_LEN:
            return value
        index += 2 + length
    return None


def power_payload(user_id: str, on: bool) -> bytes:
    """Build the power frame payload."""
    return base_payload(user_id) + tlv(T_TAG_A3, b"\x01" if on else b"\x00")


def brightness_payload(user_id: str, level: int) -> bytes:
    """Build the brightness frame payload. Level is a percentage."""
    level = max(0, min(100, level))
    return base_payload(user_id) + tlv(T_TAG_A4, bytes([level]))


def color_payload(
    user_id: str,
    red: int,
    green: int,
    blue: int,
    warm_white: int,
    cool_white: int,
    segments: int,
    *,
    effect: int = EFFECT_STATIC,
    speed: int = SPEED_MEDIUM,
) -> bytes:
    """Build a solid colour frame. The E22 has five LEDs per light.

    The light also has warm and cool white LEDs, so white is sent on its own
    channels and does not have to be mixed from RGB.
    """
    if not 0 < segments <= 0x7F:
        raise ProtocolError(f"bad segment count: {segments}")
    palette = bytes(
        [
            max(0, min(255, red)),
            max(0, min(255, green)),
            max(0, min(255, blue)),
            max(0, min(255, warm_white)),
            max(0, min(255, cool_white)),
        ]
    )
    tail = (
        tlv(T_TAG_A3, le_int(effect, 2))
        + tlv(T_TAG_A5, bytes([speed]))
        + tlv(T_TAG_A6, bytes([0x01]) + palette)  # one colour
        + tlv(T_TAG_A7, bytes([segments]) + bytes(range(segments)))  # all segments
        + tlv(T_TAG_A8, b"\x64")
        + tlv(T_TAG_A9, b"\x00" * 5)
        + tlv(T_TAG_AA, b"\x00")
        + tlv(T_TAG_AC, b"\x00" * 4)
        + tlv(T_TAG_AE, b"\x00")
        + tlv(T_TAG_B0, bytes([MODE_SOLID_COLOR]))
    )
    return base_payload(user_id) + tail


def status_query_payload(user_id: str) -> bytes:
    """Build a request for every status field."""
    return base_payload(user_id) + tlv(T_TAG_A3, b"\xff\xff")


def parse_status(payload: bytes) -> tuple[int, dict[int, bytes]]:
    """Split the status byte from the TLVs of a reply."""
    if not payload:
        raise ProtocolError("empty status reply")
    return payload[0], parse_tlv(payload[1:])


def fragment_payloads(ciphertext: bytes) -> list[bytes]:
    """Cut ciphertext into the payloads of a split frame."""
    chunks = [
        ciphertext[i : i + MAX_FRAGMENT_BYTES]
        for i in range(0, len(ciphertext), MAX_FRAGMENT_BYTES)
    ]
    total = len(chunks)
    if total > 0xF:
        raise ProtocolError(f"too many fragments: {total}")
    return [bytes([((index + 1) << 4) | total]) + chunk for index, chunk in enumerate(chunks)]
