"""Self-test of the eufy light wire format. No hardware needed.

Run from the repository root:

    python tools/protocol_check.py

It builds frames, encrypts them with the initial key and feeds them through
the client, the same way the light would send them.
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from custom_components.eufy_e22 import protocol as p  # noqa: E402
from custom_components.eufy_e22.client import (  # noqa: E402
    EufyLightClient,
    kelvin_to_channels,
    rgb_to_channels,
)

USER_ID = "0" * 40
SERIAL = "T8L0200000000000"
INITIAL_KEY = USER_ID[:16].encode()
IV = SERIAL.encode()

failures: list[str] = []


def _raises(error: type[Exception], function, *args) -> bool:
    """Return True if the call raises the given error."""
    try:
        function(*args)
    except error:
        return True
    except Exception:  # noqa: BLE001
        return False
    return False


def check(name: str, condition: bool, detail: str = "") -> None:
    """Record one check."""
    if condition:
        print(f"  ok   {name}")
    else:
        failures.append(f"{name} {detail}")
        print(f"  FAIL {name} {detail}")


print("1. framing and checksum")
payload = p.power_payload(USER_ID, True)
frame = p.build_frame(7, p.PACKET_TYPE_CONTROL, p.OP_STRIP | p.FLAG_ENCRYPTED, payload)
check(
    "length field is the total frame length",
    int.from_bytes(frame[2:4], "little") == len(frame),
)
check("magic bytes", frame[:2] == b"\xff\x09")
check("checksum", frame[-1] == p.xor_checksum(frame[:-1]))
parsed = p.parse_frame(frame)
check("sequence round trip", parsed.seq == 7)
check("opcode is big endian", parsed.opcode == 0x4201, hex(parsed.opcode))
check("payload round trip", parsed.payload == payload)

print("2. payload shape")
check("power on tail is a3 01 01", payload[-3:] == b"\xa3\x01\x01", payload[-3:].hex())
check("envelope starts a1 04", payload[:2] == b"\xa1\x04")
check("account tag is a2 28", payload[6:8] == b"\xa2\x28", payload[6:8].hex())
check("envelope is 48 bytes before the tail", payload.index(b"\xa3\x01\x01") == 48)
check("power off tail", p.power_payload(USER_ID, False)[-3:] == b"\xa3\x01\x00")
check(
    "brightness tail is a4 01 64",
    p.brightness_payload(USER_ID, 100)[-3:] == b"\xa4\x01\x64",
)
check("brightness clamps above 100", p.brightness_payload(USER_ID, 250)[-1] == 100)

print("3. colour frame")
colour = p.color_payload(USER_ID, 255, 0, 0, 0, 0, 20)
tags = p.parse_tlv(colour[48:])
check("effect 20006 is little endian", tags[0xA3] == b"\x26\x4e", tags[0xA3].hex())
check(
    "one colour of five channels",
    tags[0xA6] == b"\x01\xff\x00\x00\x00\x00",
    tags[0xA6].hex(),
)
check("segment map lists 20 segments", tags[0xA7] == bytes([20]) + bytes(range(20)))
check("solid colour mode b0 07", tags[0xB0] == b"\x07")
check("speed is medium", tags[0xA5] == b"\x05")
check("plaintext is 111 bytes", len(colour) == 111, str(len(colour)))
check(
    "encrypted frame stays under the 240 byte limit",
    len(p.aes_encrypt(INITIAL_KEY, IV, colour)) <= 240,
)
white = p.color_payload(USER_ID, 0, 0, 0, 200, 55, 20)
check(
    "warm and cool white channels",
    p.parse_tlv(white[48:])[0xA6] == b"\x01\x00\x00\x00\xc8\x37",
)

print("4. encryption")
secret = b"the quick brown fox jumps over the lazy dog" * 2
sealed = p.aes_encrypt(INITIAL_KEY, IV, secret)
check("round trip", p.aes_decrypt(INITIAL_KEY, IV, sealed) == secret)
check("key and iv are 16 bytes", len(INITIAL_KEY) == 16 and len(IV) == 16)
check("pkcs7 padding", len(sealed) % 16 == 0 and len(sealed) > len(secret))

print("5. handshake reply and session key")
session_key = bytes(range(16))
reply_plain = p.tlv(0xA1, session_key) + p.tlv(0xA3, b"\x00\x00")
reply = p.build_frame(
    3,
    p.PACKET_TYPE_HANDSHAKE,
    p.OP_KEY_REPLY | p.FLAG_ENCRYPTED,
    p.aes_encrypt(INITIAL_KEY, IV, reply_plain),
)
parsed_reply = p.parse_frame(reply)
check("reply opcode is 0x4822", parsed_reply.opcode == 0x4822, hex(parsed_reply.opcode))
opcode = parsed_reply.opcode & p.OPCODE_MASK
check("encrypted flag strips to 0x0822", opcode == p.OP_KEY_REPLY, hex(opcode))
check(
    "session key follows the a1 10 marker",
    p.parse_session_key(p.aes_decrypt(INITIAL_KEY, IV, parsed_reply.payload))
    == session_key,
)

print("6. client reads a pushed state report")
client = EufyLightClient(None, "AA:BB:CC:DD:EE:FF", SERIAL, "")
report_plain = (
    p.tlv(0xA1, b"\x01")
    + p.tlv(0xA2, b"\x42")
    + p.tlv(0xA3, b"\x14")
    + p.tlv(0xA4, (20006).to_bytes(4, "little"))
    + p.tlv(0xA5, b"\x00")
    + p.tlv(0xA6, (0).to_bytes(4, "little"))
    + p.tlv(0xA7, b"\x02")
)
notification = p.build_frame(
    9,
    p.PACKET_TYPE_CONTROL,
    p.OP_STATE_REPORT | p.FLAG_ENCRYPTED,
    p.aes_encrypt(client._initial_key, IV, report_plain),
)
client._on_notify(None, bytearray(notification))
check("power reported on", client.state.is_on)
check("brightness 66", client.state.brightness == 66, str(client.state.brightness))
check("20 segments", client.state.segments == 20)
check("effect id 20006", client.state.effect == 20006)
check("available", client.state.available)

print("7. client reads a status reply")
status_plain = b"\x00" + (
    p.tlv(0xA1, b"\x00")
    + p.tlv(0xA2, b"\x0a")
    + p.tlv(0xA3, (20).to_bytes(2, "little"))
    + p.tlv(0xA4, (45).to_bytes(2, "little"))
    + p.tlv(0xA7, b"\x0f" + b"\x00" * 15)
    + p.tlv(0xA9, b"\x01")
)
reply_frame = p.build_frame(
    10,
    p.PACKET_TYPE_CONTROL,
    p.OP_STATUS_REPLY | p.FLAG_ENCRYPTED,
    p.aes_encrypt(client._initial_key, IV, status_plain),
)
client._on_notify(None, bytearray(reply_frame))
check("power reported off", not client.state.is_on)
check("brightness 10", client.state.brightness == 10, str(client.state.brightness))
check("segments from a 2 byte field", client.state.segments == 20)
check("effect from a 2 byte field", client.state.effect == 45, str(client.state.effect))

print("8. split frames")
big = p.color_payload(USER_ID, 1, 2, 3, 4, 5, 20) + p.tlv(0xAF, bytes(200))
cipher = p.aes_encrypt(client._initial_key, IV, big)
fragments = p.fragment_payloads(cipher)
check("split into more than one frame", len(fragments) > 1, str(len(fragments)))
check(
    "first header has number 1 and the total",
    fragments[0][0] == ((1 << 4) | len(fragments)),
    hex(fragments[0][0]),
)
check(
    "last header has the last number and the total",
    fragments[-1][0] == ((len(fragments) << 4) | len(fragments)),
    hex(fragments[-1][0]),
)
check("ciphertext is preserved", b"".join(f[1:] for f in fragments) == cipher)

reassembly = EufyLightClient(None, "AA:BB:CC:DD:EE:FF", SERIAL, "")
for fragment in fragments:
    wire = p.build_frame(
        42,
        p.PACKET_TYPE_CONTROL,
        p.OP_COLOR | p.FLAG_ENCRYPTED | p.FLAG_FRAGMENT,
        fragment,
    )
    reassembly._on_notify(None, bytearray(wire))
check("no fragment buffer is left behind", reassembly._fragments == {})

print("9. colour helpers")
check("pure red keeps its value", rgb_to_channels(255, 0, 0) == (255, 0, 0, 0, 0))
check("pink loses the floor channel", rgb_to_channels(255, 128, 128) == (127, 0, 0, 0, 0))
check("grey goes to warm white", rgb_to_channels(200, 200, 200) == (0, 0, 0, 200, 0))
check("2700 K is all warm", kelvin_to_channels(2700) == (0, 0, 0, 255, 0))
check("6500 K is all cool", kelvin_to_channels(6500) == (0, 0, 0, 0, 255))

print("10. cloud frame and payload")
from custom_components.eufy_e22 import cloud as c  # noqa: E402


def cloud_reply(status: int, fields: list[tuple[int, bytes]]) -> bytes:
    """Build a reply frame, the way the light sends it."""
    body = bytearray(b"\xff\x09\x00\x00\x03\x00\x02\x0a\x00" + bytes((status,)))
    body += b"".join(c.tlv(tag, value) for tag, value in fields)
    body[2:4] = (len(body) + 1).to_bytes(2, "little")
    body.append(c._xor(body))
    return bytes(body)


request = c.build_frame(c.CMD_SET_POWER, "acct", [(c.TAG_IS_ON, b"\x01")])
cmd, status, fields = c.parse_frame(request)
check("command is big endian", cmd == 0x0201, hex(cmd))
check("power field is a3 01 01", fields[0xA3] == b"\x01")
check("account id is in a2", fields[0xA2] == b"acct")
check("a request has no status byte", status is None)
check("size field is the total frame", int.from_bytes(request[2:4], "little") == len(request))
check("checksum", request[-1] == c._xor(request[:-1]))
check(
    "power off frame",
    c.build_frame(c.CMD_SET_POWER, "a", [(c.TAG_IS_ON, b"\x00")])[-4:-1] == b"\xa3\x01\x00",
)

reply = cloud_reply(0, [(c.STATE_POWER, b"\x01"), (c.STATE_BRIGHTNESS, b"\x42")])
cmd, status, fields = c.parse_frame(reply)
check("reply command is 0x0a00", cmd == c.CMD_STATE_REPLY, hex(cmd))
check("reply has a status byte", status == 0)
check("reply power", fields[c.STATE_POWER] == b"\x01")
check("reply brightness", fields[c.STATE_BRIGHTNESS] == b"\x42")

print("11. cloud colour command")
color = dict(c.color_fields((255, 0, 0), 20))
check("colour id 20006", color[0xA3] == b"\x26\x4e")
check("speed 5", color[0xA5] == b"\x05")
check("one colour of five channels", len(color[0xA6]) == 6 and color[0xA6][0] == 1)
check("segment map lists 20 segments", color[0xA7] == bytes([20]) + bytes(range(20)))
check("no cloud id", color[0xAC] == b"\xff\xff\xff\xff")
check("level 100", color[0xA8] == b"\x64")
red = c.rgbcw_block(255, 0, 0)
check("pure red keeps the red channel", red[0] >= 250, str(red))
check("pure red has almost no white", red[3] < 10 and red[4] < 10, str(red))
blue = c.rgbcw_block(0, 0, 255)
check("pure blue keeps the blue channel", blue[2] >= 250, str(blue))
check("a colour needs a segment count", _raises(c.EufyLifeCloudError, c.color_fields, (1, 2, 3), 0))

print("12. cloud effect command")
layer = {
    "current_layer_type": 1,
    "colors": "ff0000|00ff00",
    "layer_priority": 1,
    "layer_speed": 100,
    "layer_range": [0, 100],
    "interval_type": 1,
    "interval_value": 1,
    "layer_execution_parameter": 1,
    "brightness_value": 100,
    "display_mode": 1,
    "color_quantity_range": 2,
    "transition_mode": 2,
    "execution_parameter": 0,
}
effect = c.EufyEffect(
    light_id=10474, name="Test", layers=[layer], speed=50, execution_mode=0, brightness=80
)
effect.buildable = True
fields = dict(c.effect_fields(effect))
check("effect id is 4 bytes", fields[0xA3] == (10474).to_bytes(4, "little"))
check("effect speed", fields[0xA4] == b"\x32")
check("one layer", fields[0xA5] == b"\x01")
check("layer blob is 31 bytes", len(fields[0xA9]) == 8 + 3 + 10 + 10, str(len(fields[0xA9])))
check("layer starts with header 01 64 64 00", fields[0xA9][:4] == b"\x01\x64\x64\x00")
check("layer type and colour count", fields[0xA9][8:11] == b"\x00\x01\x02")

catalog = {
    "list": [
        {
            "scene_info": [
                {
                    "light": [
                        {
                            "name": "Party",
                            "light_id": 10589,
                            "params": '{"light_effect_speed":28,"layer_execution_mode":0,"layer":['
                            + __import__("json").dumps(layer)
                            + "]}",
                        },
                        {"name": "Bad", "light_id": 1, "params": '{"layer":[{"current_layer_type":9}]}'},
                    ]
                }
            ]
        }
    ]
}
effects = c.parse_effects(catalog)
check("catalogue reads the good effect", "Party" in effects)
check("the good effect can be written", effects["Party"].buildable)
check("the bad effect is dropped", "Bad" not in effects)

print("13. cloud broker payload")
frame = c.build_frame(c.CMD_GET_STATE, "acct", [(0xA3, (0x1FFF).to_bytes(4, "little"))])
nested = __import__("base64").b64encode(
    __import__("json").dumps({"data": frame.hex()}).encode()
).decode()
check("frame is found in a nested payload", c._unwrap_frame(nested) == frame)
check("a plain base64 frame is found", c._unwrap_frame(
    __import__("base64").b64encode(frame).decode()
) == frame)
check("a stranger's payload is ignored", c._unwrap_frame("hello") is None)

report_body = bytearray(b"\xff\x09\x00\x00\x03\x00\x02\x02\x04")
report_body += c.tlv(c.STATE_POWER, b"\x01")
report_body += c.tlv(c.STATE_BRIGHTNESS, b"\x42")
report_body += c.tlv(c.STATE_SEGMENTS, b"\x14")
report_body += c.tlv(c.STATE_EFFECT, (20006).to_bytes(4, "little"))
report_body += c.tlv(c.STATE_CLOUD_EFFECT, (10589).to_bytes(4, "little"))
report_body[2:4] = (len(report_body) + 1).to_bytes(2, "little")
report_body.append(c._xor(report_body))
cmd, status, fields = c.parse_frame(bytes(report_body))
check("report command is 0x0204", cmd == c.CMD_REPORT_STATE, hex(cmd))
check("a report has no status byte", status is None)

import asyncio  # noqa: E402


async def state_check() -> None:
    client = c.EufyCloudClient(None, "e", "p", "US", "en", "UTC")
    client.devices["sn"] = c.EufyLightDevice(
        serial="sn", name="Light", model="T8L02", account_id="acct"
    )
    client.devices["sn"].effects = effects
    client._apply_state("sn", cmd, fields)
    device = client.devices["sn"]
    check("power reported on", device.is_on is True)
    check("brightness 66", device.brightness == 66, str(device.brightness))
    check("20 segments", device.segments == 20)
    check("effect id 20006", device.effect_id == 20006)
    check("colour allowed on the E22", device.supports_color)
    check("effect name from the catalogue", device.effect == "Party", str(device.effect))


asyncio.run(state_check())

print("14. cloud login")


class FakeResponse:
    """Answer of a fake HTTP server."""

    def __init__(self, status: int, text: str) -> None:
        self.status = status
        self._text = text

    async def text(self) -> str:
        return self._text

    async def __aenter__(self):
        return self

    async def __aexit__(self, *_args):
        return False


class FakeSession:
    """Give one answer per call, in order."""

    def __init__(self, answers: list[tuple[int, str]]) -> None:
        self.answers = list(answers)
        self.urls: list[str] = []

    def post(self, url, **_kwargs):
        self.urls.append(url)
        return FakeResponse(*self.answers.pop(0))


async def login_check() -> None:
    good = __import__("json").dumps(
        {
            "res_code": 1,
            "access_token": "token",
            "user_id": "user",
            "user_center_id": "center",
            "user_center_token": "center-token",
            "expires_in": 100,
        }
    )
    session = FakeSession([(404, "gone"), (200, good)])
    auth = await c.async_login(session, "e", "p", "GB")
    check("login tries the second host", len(session.urls) == 2, str(session.urls))
    check("login uses the account token", auth["access_token"] == "token")

    session = FakeSession([(401, "{}")])
    try:
        await c.async_login(session, "e", "p", "GB")
    except c.EufyLifeAuthError:
        check("a 401 is an auth error", True)
    else:
        check("a 401 is an auth error", False)

    session = FakeSession([(500, "x"), (500, "y")])
    try:
        await c.async_login(session, "e", "p", "GB")
    except c.EufyLifeCloudError as err:
        check("a dead service names its statuses", "HTTP 500" in str(err), str(err))
    else:
        check("a dead service names its statuses", False)


asyncio.run(login_check())

print("15. cloud scene gallery")
import json  # noqa: E402

discover = {
    "discover": [
        {"category": "Mine", "scenes": [{"scene_id": 20001, "name": "My scene"}]},
        {"items": [{"list": [{"light_id": 10474}]}]},
    ]
}
ids = c.collect_effect_ids(discover)
check("gallery ids are found at any depth", ids == {20001, 10474}, str(ids))
check("a text id is not found in the gallery", c.collect_effect_ids({"light_id": "20001"}) == set())

my_layer = {
    "current_layer_type": 1,
    "colors": "ff0000|00ff00",
    "brightness_value": 80,
}
gallery = {
    "list": [
        {
            "light_id": 20001,
            "name": "My scene",
            "light_effect": [
                {"params": json.dumps({"layer": [my_layer], "light_effect_speed": 3})}
            ],
        },
        {
            "light_id": 20002,
            "name": "Preview only",
            "light_effect": [{"rgb_hex": "ff0000"}],
        },
    ]
}
scenes = c.parse_gallery_effects(gallery)
check("a saved scene is read", "My scene" in scenes)
check("a saved scene can be written", scenes["My scene"].buildable)
check("a saved scene keeps its id", scenes["My scene"].light_id == 20001)
check("a preview without layers is not writable", not scenes["Preview only"].buildable)
check("a row without a name is dropped", c.parse_gallery_effects(
    {"list": [{"light_id": 1, "params": "{}"}]}
) == {})
check("a preview row has no layers", scenes["Preview only"].layers == [])

idle = c.EufyEffect(light_id=1, name="My scene", buildable=False)
good = c.EufyEffect(light_id=1, name="My scene", buildable=True)
check("a writable scene replaces an idle one", c.merge_effects({"My scene": idle}, {"My scene": good})["My scene"].buildable)
check("a writable scene is kept", c.merge_effects({"My scene": good}, {"My scene": idle})["My scene"].buildable)
check("a new scene is added", "Other" in c.merge_effects({}, {"Other": good}))
check("a scene command uses its own id", dict(c.effect_fields(scenes["My scene"]))[0xA3] == (20001).to_bytes(4, "little"))

nested = {
    "list": [{"scene_info": [{"light": []}]}],
    "my_scene": [
        {
            "light_id": 20011,
            "name": "Mine",
            "params": json.dumps({"layer": [my_layer]}),
        }
    ],
}
found = c.parse_effects(nested)
check("a saved scene is found in any branch", found.get("Mine") is not None)
check("a saved scene from a branch can be written", found["Mine"].buildable)

array_colors = {
    "light_id": 20012,
    "name": "Arrays",
    "params": json.dumps(
        {"layer": [{"current_layer_type": 1, "colors": [[255, 0, 0], [0, 255, 0]]}]}
    ),
}
array_scene = c.parse_effects({"list": [array_colors]})
check("a colour list of numbers is read", array_scene["Arrays"].buildable)
check("the first number colour is red", c._parse_color_list([[255, 0, 0]]) == [(255, 0, 0)])
check("a bad number colour is refused", c._parse_color_list([[255, 0]]) == [])

wrapped = {"list": [{"light_id": 20013, "name": "Wrapped", "light_effect": {"params": json.dumps({"layer": [my_layer]})}}]}
check("a single detail object is read", c.parse_gallery_effects(wrapped)["Wrapped"].buildable)


print("16. a scene learned from the light")


async def learn_check() -> None:
    client = c.EufyCloudClient(None, "e", "p", "US", "en", "UTC")
    client.devices["sn"] = c.EufyLightDevice(
        serial="sn", name="Light", model="T8L02", account_id="acct"
    )

    async def fake_post(path, _body):
        check("the scene detail is asked for", path == "/app/light/lighteffect/batchget", path)
        return {
            "list": [
                {
                    "light_id": 20002,
                    "name": "Candy Cane",
                    "light_effect": [
                        {"params": json.dumps({"layer": [my_layer], "light_effect_speed": 4})}
                    ],
                }
            ]
        }

    client._async_post = fake_post
    await client._async_learn_effect(20002)
    device = client.devices["sn"]
    check("the learned scene is in the effect list", "Candy Cane" in device.effects)
    check("the learned scene can be written", device.effects["Candy Cane"].buildable)
    check("the learned scene id is kept", client.scene_ids == {20002}, str(client.scene_ids))
    check("the learned scene has its own id", device.effects["Candy Cane"].light_id == 20002)

    async def empty_post(_path, _body):
        return {"list": []}

    client._async_post = empty_post
    await client._async_learn_effect(20003)
    check("an unknown scene is not kept", 20003 not in client.scene_ids)


asyncio.run(learn_check())

print("17. a personal scene in another shape")
personal = {
    "list": [
        {
            "light_id": "579388",
            "name": "Candy Cane",
            "params": json.dumps(
                {
                    "layer": [
                        {
                            "current_layer_type": "1",
                            "color_list": [
                                0xFF0000,
                                {"red": 255, "green": 255, "blue": 255},
                            ],
                        }
                    ]
                }
            ),
        }
    ]
}
candy = c.parse_gallery_effects(personal)
check("a text scene id is read", "Candy Cane" in candy)
check("a text scene id becomes a number", candy["Candy Cane"].light_id == 579388)
check("a scattered scene can be written", candy["Candy Cane"].buildable)
check("a packed number colour is read", c._parse_color_list([0xFF0000]) == [(255, 0, 0)])
check(
    "a colour object is read",
    c._parse_color_list([{"red": 1, "green": 2, "blue": 3}]) == [(1, 2, 3)],
)
check("a colour object with one channel is refused", c._parse_color_list([{"red": 1}]) == [])
check(
    "a layer type as text is read",
    dict(c.effect_fields(candy["Candy Cane"]))[0xA5] == bytes((1,)),
)

bare = {"light_id": 579389, "name": "Bare", "params": [my_layer]}
check("a layer list in place of the parameters is read", c.parse_effects(
    {"list": [bare]}
)["Bare"].buildable)

print("18. a scene that the app draws on the phone")
candy_answer = {
    "list": [
        {
            "light_id": 369844,
            "name": "Candy Cane",
            "params": "",
            "rgb_hex": "fdfff7|ff0c10|ff0111",
            "light_effect": [
                {
                    "brightness": 50,
                    "dynamic": "20002",
                    "dynamic_direct": "",
                    "params": "",
                    "speed": 4,
                    "light_detail_info": [
                        {"pos": 0, "rgb_hex": "ff0c10", "state": 2},
                        {"pos": 1, "rgb_hex": "ff0111", "state": 2},
                        {"pos": 2, "rgb_hex": "fdfff7", "state": 2},
                        {"pos": 3, "rgb_hex": "fdfff7", "state": 2},
                        {"pos": 4, "rgb_hex": "ff0c10", "state": 2},
                        {"pos": 5, "rgb_hex": "ff0111", "state": 2},
                        {"pos": 6, "rgb_hex": "fdfff7", "state": 2},
                        {"pos": 7, "rgb_hex": "fdfff7", "state": 2},
                    ],
                }
            ],
        }
    ]
}
phone = c.parse_gallery_effects(candy_answer)["Candy Cane"]
check("the phone scene can be written", phone.buildable)
check("the phone scene keeps its id", phone.light_id == 369844)
check("the phone scene has no layers", phone.layers == [])
check("the phone scene has its dynamic id", phone.dynamic == 20002, str(phone.dynamic))
check("the phone scene groups three colours", len(phone.palette) == 3, str(phone.palette))
check("the phone scene keeps its speed", phone.speed == 4, str(phone.speed))
check("the phone scene keeps its brightness", phone.brightness == 50)
phone_fields = dict(c.dynamic_fields(phone))
check("the dynamic id is two bytes", phone_fields[0xA3] == b"\x22\x4e", phone_fields[0xA3].hex())
check("the direction is zero", phone_fields[0xA4] == b"\x00\x00")
check("the speed is four", phone_fields[0xA5] == b"\x04")
check(
    "the palette has three colours of five channels",
    phone_fields[0xA6][:1] == b"\x03" and len(phone_fields[0xA6]) == 16,
    str(len(phone_fields[0xA6])),
)
check(
    "the light map groups the colours",
    phone_fields[0xA7] == bytes([2, 0, 4, 2, 1, 5, 4, 2, 3, 6, 7]),
    phone_fields[0xA7].hex(),
)
check(
    "the scene id goes in the cloud field",
    phone_fields[0xAC] == (369844).to_bytes(4, "little"),
)
check("the dynamic frame is not a layer frame", phone_fields[0xB0] == b"\x00")
check(
    "a scene without per-light colours is refused",
    not c.parse_gallery_effects(
        {"list": [{"light_id": 1, "name": "Empty", "light_effect": [{"dynamic": 20002}]}]}
    )["Empty"].buildable,
)

print()
if failures:
    print(f"{len(failures)} FAILED")
    for item in failures:
        print(" -", item)
    sys.exit(1)

print("all protocol checks passed")
