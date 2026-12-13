# eufy Life Lights for Home Assistant

Control eufy Life LED lights, such as the E22 (model T8L02), from Home Assistant.

> **Notice**
>
> This custom integration was generated with [Freebuff](https://freebuff.com). It is
> provided as-is, with no warranty and no guarantee of functionality. Use it at your
> own risk.

The integration has two ways to reach a light:

- **eufy account (cloud)** — the same path as the Eufy Life app. This gives on/off,
  brightness, colour and the effects of the eufy catalogue.
- **Bluetooth (local)** — a direct link to the light, without the cloud. This gives
  on/off, brightness, white and colour, but not the cloud effects.

## How the light connects

The E22 joins your Wi-Fi during setup over Bluetooth. After that the light keeps an
outbound TLS link to the eufy cloud (`aiot-light-api-*.eufylife.com`) and takes
commands over a cloud MQTT link.

So Wi-Fi is used, but the light has no local Wi-Fi API:

- It does not listen on a local port.
- It does not answer on the local network.
- Every command goes light to cloud, and app to cloud.

The Eufy Life app does not talk to the light over your network. It talks to the same
cloud. This integration copies that cloud link, so control works from anywhere, but
it needs an internet connection and the eufy cloud.

## Install

1. Copy `custom_components/eufy_e22` to the `custom_components` folder of Home
   Assistant, or add `https://github.com/n-grounds/eufy-e22-ha-integration` to HACS
   as a custom repository of type Integration.
2. Restart Home Assistant.
3. Go to **Settings → Devices & services → Add integration → eufy Life Lights**.
4. Choose **eufy account (cloud)** and enter the email, password and country of the
   Eufy Life app.

Home Assistant then lists the lights of the account. One entry controls all lights of
one account.

If the cloud login does not work, set up the light with **Bluetooth (local)** instead.
That path needs the Bluetooth address and the serial number of the light.

## If the integration does not show up

In Home Assistant 2026.11 and later, the Marketplace replaces HACS.

1. Go to **Settings → Marketplace → Add from link**.
2. Enter `https://github.com/n-grounds/eufy-e22-ha-integration` and select **Add**.
3. Open the repository in the list and select **Install**. Adding the link alone does
   not install the files.
4. Restart Home Assistant when it asks.
5. Go to **Settings → Devices & services → Add integration** and search for
   **eufy Life Lights**.

If it still does not appear, check these points:

- The folder `config/custom_components/eufy_e22/manifest.json` must exist after the
  install. If the files are one folder too deep, Home Assistant ignores them.
- Look in `config/custom_components/` for loose files from the old HACS install, such
  as `__init__.py` or `manifest.json`. They break the loader, and Home Assistant logs
  nothing. Remove them and restart.
- Open **Settings → System → Logs** and search for `eufy_e22`.

If the setup form says **Cannot reach the eufy cloud**, the login service returned an
HTTP error. The text after the colon names the host and the status. Eufy moved
accounts to a new backend in 2026, and the old login host may answer with `404` for
some accounts. Send that line in an issue.

## If the lights show as unavailable

The integration needs the link to the eufy broker before it can read or change a
light. Look at the attributes of one light entity:

- `cloud_link: true` means the link to the eufy broker is up.
- `cloud_online` is what the cloud says about the light.
- `cloud_last_error` names the last link problem.

To send a useful report, turn on the debug log. Add this to `configuration.yaml` and
restart Home Assistant:

```yaml
logger:
  logs:
    custom_components.eufy_e22: debug
```

Then open **Settings → System → Logs**, search for `eufy_e22`, and send the lines
that start with `eufy cloud` or `The eufy`.

## What you can control

| Feature | Cloud | Bluetooth |
| --- | --- | --- |
| On and off | yes | yes |
| Brightness | yes | yes |
| RGB colour | yes | yes |
| Warm and cool white | through RGB | yes, separate channels |
| Effects of the eufy catalogue | yes | no |

The light reports on/off, brightness and the running effect. It does not report its
colour, so Home Assistant shows the colour that was last sent.

### Your own scenes

The eufy cloud does not list the scenes that you make in the Eufy Life app. So the
integration learns them from the light itself:

1. Run your scene once in the Eufy Life app.
2. Wait a few seconds. The light reports the scene id to the cloud.
3. The integration asks the cloud for that id and adds the scene to the effect list.

The scene stays in the list after a restart. A scene that the cloud has no definition
for cannot be added.

To follow this in the log, turn on the debug log (see below) and search for `The light
runs scene`. The line names the id and the name of each scene that arrives. The next
line says if the scene can be written, how many layers it has, and whether the app
draws it on the phone (the dynamic id). If it cannot be written, the log gives the
reason and the raw cloud answer, for example:

```
The scene Candy Cane cannot be written: Unknown layer type 3
Scene 579388 answer: ...
```

A scene that the app draws on the phone has no layers. The integration sends it as a
dynamic colour frame: the effect id, one palette, and the lights that use each colour,
as the cloud answer gives them.

The effect list shows only the scenes that the integration can send. Send those two
lines in an issue.

## Good to know

- The integration logs in again by itself when the token expires. It stores the
  password for that.
- The effect list comes from the eufy catalogue of your account. Effects that cannot
  be written are hidden.
- A cloud account can be shared with other eufy users. The integration sends commands
  for the owner of the light.
- This integration is not official and not endorsed by Anker or eufy.

## Files

- `custom_components/eufy_e22/cloud.py` — cloud login, encrypted API, MQTT link,
  frames and payloads.
- `custom_components/eufy_e22/protocol.py` — Bluetooth frame format.
- `custom_components/eufy_e22/client.py` — Bluetooth link.
- `tools/protocol_check.py` — self-test of both frames. Run
  `python tools/protocol_check.py`. It needs `bleak`, `cryptography` and `paho-mqtt`.
