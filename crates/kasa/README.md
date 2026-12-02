# TP-Link Kasa

Local control of TP-Link Kasa plugs, wall switches, dimmers, bulbs, power strips and
cameras. Devices are found with the Kasa UDP probes on ports 9999 and 20002 and adopted
automatically. Plugs, switches and bulbs speak the legacy XOR-obfuscated JSON protocol on
TCP 9999; newer switches and plugs speak SMART JSON over KLAP or TPAP on HTTP 80 (see
[Protocols](#protocols)). Cameras are controlled over LINKIE2 (HTTPS 10443) and stream
over HTTPS 19443. Nothing goes through the TP-Link cloud. Cameras, and KLAP/TPAP devices
bound to a Kasa account, still need the account email and password, because they use
them to authenticate local requests.

This is a port of the [Scrypted Kasa plugin](https://github.com/sv-tools/scrypted-kasa-plugin).

> **Status: plugs, switches, dimmers, bulbs, strips and camera controls work; camera
> video reaches the host but has no viewer yet.** The component targets the
> `streaming-plugin` world (`oxidhome` `fe4021c`):
>
> - **Works:** discovery by broadcast through the host's discovery socket (the
>   `255.255.255.255` probe and the subnet broadcast of each local network the grant
>   covers), with `discovery_targets` as a unicast fallback; TCP 9999 to smart-home
>   devices and KLAP/TPAP over HTTP 80 (polling, commands with H5 outcomes); and camera control and snapshots over
>   HTTPS (LINKIE2 on 10443, snapshots on 19443) through the SDK's HTTP client, with the host
>   trusting each camera's self-signed certificate on first use and pinning it by the
>   camera's device id, so the pin follows the camera to a new address. The host
>   checks every send, connect and request against the manifest's network rules.
>   Discovery replies wake the plugin early; every tick, early or on the 1 s fallback
>   cadence, also runs queued camera commands and due polls.
> - **Media:** `setup-pipeline` describes each camera's pipeline, two RTP tracks (H.264
>   and G.711 µ-law) passed through on demand, and the plugin opens the camera's live
>   stream over HTTPS into its pipes while the host wants data (`on-demand-change`). The
>   pipeline has no sinks until the host serves them (OxidHome 9.5/9.6).
>
> Everything below the host boundary is also tested natively against fakes: the protocol
> core, discovery, polling, commands, camera controls and stream re-packetization into
> RTP. [Platform gaps](#platform-gaps) lists what is still missing.

## Supported devices

| Family | Models (from the Scrypted plugin's testing and the protocol) |
|---|---|
| Plugs | HS100, HS103, HS105, HS107, HS110, KP100, KP115, KP125, EP25 |
| Wall switches | HS200, HS210, KS200 |
| Dimmers | HS220, KS230 (3-way) |
| Bulbs | LB1xx, KL1xx (dimmable, color, variable color temperature) |
| Power strips | HS300, KP303 (per-outlet on/off) |
| Cameras | KD110, KC200, KC401, KC410S (pan/tilt), KC420WS (spotlight), EC71 |
| KLAP/TPAP switches and plugs | KS205 (switch), KS225 (dimmer), EP40M (two outlets); KP115 and KS230 with Third-party Compatibility off |

Tapo devices, and KLAP/TPAP bulbs, hubs and cameras, are not supported.

## Protocols

| Protocol | Discovery | Transport | Devices |
|---|---|---|---|
| IOT | UDP 9999 | XOR-obfuscated JSON on TCP 9999 | the legacy families above |
| KLAP v2 (v1 when the reply says `lv: 1`) | UDP 20002 (TDP) | SMART JSON, AES-128-CBC with a SHA-256 signature, on HTTP 80 | Matter-era KS205, KS225, EP40M on firmware 1.1.x; KP115 1.1.1 and KS230 with Third-party Compatibility off |
| TPAP | UDP 20002 (TDP) | SMART JSON, AES-128-CCM, on HTTP 80 after a SPAKE2+ (RFC 9383, P-256) login | KS205 and EP40M on firmware 1.4.0 |

Each discovery run sends both probes. The 20002 reply names the protocol
(`mgt_encrypt_schm.encrypt_type`), and the plugin follows it: a device that answers
both (KS230 1.1.4) stays on IOT while IOT polls work, and moves to KLAP or TPAP when they
fail and discovery finds it on 20002 (the same device by MAC, so it keeps its local id).
An IOT reply moves it back.

- **Login.** KLAP proves the credentials by hash; the plugin checks the device's
  handshake-1 proof locally against the configured account (and its email lowercased),
  then the factory defaults, so nothing is sent for a credential that doesn't match.
  TPAP uses the MAC-derived default passcode on unbound devices (`pake` 0) and the
  account on bound ones (`pake` 2, with the `extra_crypt` transforms the device asks
  for); a device whose `owner` hash doesn't match `kasa_username` is not tried. The
  device picks the PBKDF2 iteration count: below 1,000 or above 100,000 the login stops
  before anything derived from the passcode is sent (a warning names the count;
  commands return `unavailable`), and each login logs the count at debug level.
- **Sessions** live in memory, reused until the device's timeout (less a minute). An
  expired session (KLAP HTTP 403, a TPAP session `error_code`) gets one new login and
  the request is sent once more; it hadn't run.
- **Rejected logins** are not retried for 10 minutes, doubling to 6 hours: TPAP devices
  lock out after 15 wrong passcodes.
- **State.** `get_device_info`, `get_led_info` and, for devices with outlets,
  `get_child_device_list` are mapped onto the same model as IOT. A plug that lists
  outlets becomes a strip, a switch that reports brightness a dimmer. Nicknames
  (base64) and firmware versions fill in on the first read; for every protocol, a
  device's name follows its alias when a read reports a new one. A device that moves
  from IOT to KLAP/TPAP loses its energy meter (not read over SMART); an IOT reply
  brings it back.

Power strips were not modeled in the Scrypted plugin. Here each outlet uses the
documented `context.child_ids` addressing, with the child id exactly as the strip
reports it (as python-kasa does). This hasn't been tested on hardware.

## Device mapping

Every physical device becomes one main `OxidHome` device. Some also get child devices.
Kasa-specific features are namespaced extensions under `dev.oxidhome.kasa` (M2). Local
ids are stable across restarts, keyed by the Kasa `deviceId`.

| Kasa device | `OxidHome` device (local id) | Capabilities |
|---|---|---|
| Plug, wall switch | `<id>` | `switch` (+ `status-led@1`) |
| Plug with energy meter (`ENE`) | `<id>` | `switch`, `status-led@1`, `energy-meter@1` |
| | `<id>/power` | `sensor` (W): live power, for charts and automations |
| Dimmer | `<id>` | `switch`, `dimmer` (+ `status-led@1`) |
| Bulb | `<id>` | `switch`, `dimmer`, `color-light` (HSV and/or 2700–6500 K, per bulb) |
| Power strip | `<id>` | `status-led@1` |
| | `<id>/outlet-<childId>` | `switch`, named after the outlet's alias |
| Camera | `<id>` | `video-stream`, `audio-stream`, `camera-control@1`, `status-led@1`, `motion@1` (opt-in), `pan-tilt@1` (when the camera has it) |
| | `<id>/spotlight` | `switch` (when present) |
| | `<id>/siren` | `siren` (when present; the camera stops it after its configured duration). A sensitive capability: commanding it needs the owner token or a role grant naming the `alarm` category |
| | `<id>/privacy` | `switch`: on = camera off (video stops for every client) |

Every device carries the metadata `kasa_id`, `kasa_class`, `address` and `mac`.

### Standard capabilities

- **`switch`**: `set { state }`, `toggle`. State `state`.
- **`siren`**: `set { state }`, `toggle`. State `state`.
- **`dimmer`**: `set { level }` with `level` in (0, 1]. Kasa has no 0 % brightness, so
  use `switch` to turn the device off. State `level`.
- **`color-light`**: `set { hue, saturation, value? }` (all 0–1), or
  `set { color_temp_kelvin }`. Setting HSV drops the bulb out of white mode, as the Kasa
  app does. State `hue`, `saturation`, `value`, plus `color_temp_kelvin` on bulbs with
  a white channel (0 while in color mode).
- **`sensor`**: `value` in watts.

### Extensions (`extension(dev.oxidhome.kasa/<name>@1)`)

| Extension | State | Commands |
|---|---|---|
| `status-led` | `on` | `set { on }` |
| `energy-meter` | `voltage_v`, `current_a`, `power_w`, `total_wh`, `today_wh`, `month_wh`, `history` (JSON: `days_wh` for the last 30 days, `months_wh` for the last 12 months) | `refresh` |
| `motion` | `detected` (held 10 s after the camera last reports motion) | none |
| `pan-tilt` | `max_x`, `max_y`, `presets` (JSON list of `{index, name}`) | `move { direction: left\|right\|top\|bottom, speed? 1–10 \| magnitude? 0–1 }`, `goto-preset { index }` |
| `camera-control` | none | `reboot`, `snapshot` (returns `snapshot_blob`, `snapshot_blob_id`, `snapshot_bytes`) |

### Command outcomes (H5)

**Plugs, switches, dimmers, bulbs and strips** answer each command synchronously, in one
TCP exchange (or a few HTTP ones for KLAP and TPAP, login included):

| What happened | Result |
|---|---|
| The device confirmed the change | `ok-with-state`, carrying the state that was set, plus a `state-changed` event so subscribers see it |
| The arguments were invalid | `err(invalid-argument)`; nothing is sent to the device |
| The connection couldn't be made | `err(unavailable)`; nothing reached the device |
| The device returned `err_code` ≠ 0 | `err(unavailable)`, or `err(invalid-argument)` for `-3` |
| The request was sent but no usable reply came back | `unknown`; the cached on/off is dropped, so a `toggle` waits for the next read |
| KLAP/TPAP: a login step failed | `err(unavailable)`; the command only goes out after the login |
| KLAP/TPAP: the login was rejected, or is held back after a rejection | `err(permission-denied)` |
| KLAP/TPAP: the device returned `error_code` ≠ 0 | `err(invalid-argument)` for `-1008` and `-1002`, else `err(unavailable)` |

**Camera commands** first answer `accepted`. On the next `tick` (within about a second
when idle; later while another call holds the instance) the plugin makes the call and reports the result with `complete-command`:

| What happened | Result |
|---|---|
| The call succeeded | `ok` or `ok-with-state` |
| The camera rejected the credentials (HTTP 401/403) | `err(permission-denied)` |
| The camera is off (`-40919`) | `err(unavailable)` |
| PTZ argument or end stop (`-41203`) | `err(invalid-argument)` |
| Unsupported (`-10008`) | `err(invalid-argument)` |
| The call timed out after the request was sent, or the camera answered HTTP 5xx | `unknown`; a later `toggle` waits for the next read. A snapshot changes nothing, so it fails with `err(unavailable)` instead |

A tick starts new network work only during its first 12 s, well inside the host's 30 s
watchdog. Queued commands and due polls that don't fit wait for the next tick, in order.

## Configuration

| Field | Type | Default | Meaning |
|---|---|---|---|
| `discovery` | bool | `true` | Run UDP discovery. |
| `discovery_broadcast` | bool | `true` | Send the probe to 255.255.255.255 and to the subnet broadcast of each of the host's networks that a granted IP or CIDR rule covers whole (`host-network::local-networks`; the send also needs a `udp` rule). |
| `discovery_targets` | string | empty | Fallback for devices broadcast doesn't reach: comma-separated addresses, or /24-or-narrower networks, to probe one by one, 3 ms apart. Some cameras (KC420WS) ignore broadcast but answer unicast, and devices on another VLAN never hear it. A single address works as a manual add. At most 1,024 hosts per run; past that, the rest are skipped and a warning is logged at start. |
| `discovery_interval_s` | int | 300 | Seconds between discovery runs; 0 runs it only at start; minimum 60. |
| `poll_interval_s` | int | 30 | State poll interval per device; minimum 5. |
| `kasa_username` | string | empty | Kasa account email (at most 512 bytes). |
| `kasa_password` | secret | none | Kasa account password (at most 512 bytes). Without it, cameras are registered, but their commands return `unavailable` and they are not polled; KLAP/TPAP devices bound to the account are registered, but their polls and commands are refused with `permission-denied`. Unbound KLAP/TPAP devices and legacy IOT devices don't need it. |
| `camera_motion` | bool | `false` | Poll each camera's motion state once a second. |

Adopted devices are remembered in plugin storage: an index (`devices`) and one small
record per device (`device/<id>`, names clipped to 64 characters). Only changed records
are written. They come back on restart before discovery runs, and follow DHCP address
changes when discovery sees them again. If storage can't be read at start, saving waits
until a read succeeds, so a partial discovery can't overwrite the stored list. Outlets a
strip stops reporting are removed from the host. When another device answers at a device's address (DHCP
reuse), nothing more is sent there until discovery finds the device again.

## Required capabilities

- **Network:** private ranges only (10/8, 172.16/12, 192.168/16) on the Kasa ports, plus
  the limited broadcast. The owner can narrow the ranges to the LAN's real subnet when
  granting.
  - UDP `255.255.255.255:9999`: the broadcast probe. A broadcast needs a rule naming that
    exact address and port; no range covers it.
  - UDP 9999 on the private ranges: the replies (devices answer from their own address),
    the subnet broadcast of each local network a rule covers whole, and
    `discovery_targets`. A rule narrower than the interface's network turns the subnet
    broadcast off for it: narrowing the grant to the cameras' addresses (or any range
    smaller than the LAN) drops subnet broadcast discovery on that network, leaving the
    limited broadcast and `discovery_targets`. The grant output lists each network hidden
    this way (`hidden-local-network` in `oxidhome plugin grant`, `hidden_local_networks`
    in the API), and the host logs a warning when the plugin first asks for its
    networks.
  - UDP `255.255.255.255:20002` and UDP 20002 on the private ranges: the same for the
    TDP probe that KLAP and TPAP devices answer.
  - TCP 9999: plugs, switches and bulbs.
  - TCP 80: KLAP and TPAP. Plain HTTP (the host's `tcp` rules cover it); the payload is
    encrypted with the session key the login derives. No observed device offers HTTPS
    (`is_support_https`); one that asks for it is skipped.
  - HTTPS 10443: camera control.
  - HTTPS 19443: stream and snapshots.

  Two-way audio (HTTPS 18443) isn't requested: the talkback framing is implemented, but
  nothing can drive it yet (gap 11).
- **Devices:** the capability keys in the mapping table.
- **Storage:** 512 KB, for up to 256 devices at a few hundred bytes to ~2 KB each.
- **Blobs:** 16 MB, enough for one snapshot per camera, overwritten in place.

## Security model

- The Kasa account password is a `secret` config field. It is sent only to cameras on the
  LAN:
  - base64-encoded as the Basic-auth password on 19443;
  - as an md5 hex digest on 10443 (and on 18443 for talkback, which nothing drives
    yet).

  Both encodings are trivially reversible or brute-forceable, and that is the firmware's
  scheme, not this plugin's. The password never goes to the cloud.
- Camera certificates are self-signed. The host trusts each on first use and pins it by
  the camera's identity, not its address: every request names the TLS pin key
  `<deviceId>-<port>` (one per port, 10443 and 19443, since nothing documents that a
  camera serves one certificate on both). An id of digits and uppercase letters (a Kasa
  `deviceId`, 40 hex characters, or a camera's separatorless `mic_mac` when it was
  adopted without one) is used as is; any other id (with lowercase letters, which the
  host's case-insensitive keys would merge with another id, or a colon-separated MAC)
  is replaced by `h_` and its md5 in hex. A different certificate under a known key is
  refused (and audited) at any address until the owner resets the pin with `oxidhome
  tls-pin reset` (the host lists it as `key:<key>`). Requests go to the camera's IP, so
  the certificate's name isn't checked; the pin is what ties it to the camera. Discovery
  is plain UDP and runs no TLS, and every HTTPS request goes to an adopted camera, so
  each carries its key; only a camera's first contact on each port is trust on first
  use. Whoever answers then is trusted, so a LAN attacker present at that moment can
  still capture the credentials. Use a dedicated Kasa account, or isolate cameras on
  their own VLAN.
- Discovery replies are unauthenticated UDP, and cameras are adopted automatically: any
  host that answers a probe as a camera is polled with the credential encodings. The
  plugin also follows a known device to a new address when discovery sees it there (DHCP
  changes), so a LAN attacker who answers with a camera's id moves the camera to its own
  address. On a port the camera was already contacted on, the attacker's certificate
  fails the pin and those credentials aren't sent; a port not contacted yet (19443
  before the first snapshot or stream) pins the attacker's certificate on first use
  and sends it those credentials. Either way the camera is unreachable until discovery
  sees the real one again, and on a port pinned to the attacker until the owner resets
  that pin. Turn `discovery` off once cameras are adopted to freeze the device list and
  their addresses.
- KLAP and TPAP never send the password. KLAP sends a hash of it only after the device
  proved it knows the same hash. TPAP is a PAKE, but the client sends its confirmation
  first, so a LAN host answering as a bound TPAP device (at its address, or as a new
  device on discovery) gets one transcript to brute-force the password offline, at a
  PBKDF2 cost it picks. The plugin refuses a cost below 1,000 iterations, so that
  transcript costs at least 1,000 PBKDF2-SHA256 rounds per guess; a weak password is
  still at risk. The owner-hash check limits that to devices that claim the configured
  account in discovery (a device that asks for the account without naming one isn't
  tried). Session keys and tokens live in memory only and are kept out of
  logs and `Debug` output.
- The IOT protocol has no authentication. Anyone on the LAN can switch these devices,
  and the plugin adds no protection.
- Every device reply is untrusted:
  - frames are capped at 256 KiB;
  - multipart headers at 32 KiB and parts at 8 MiB;
  - snapshots at 4 MiB and must start with a JPEG marker;
  - at most 256 adopted devices, 16 outlets per strip, 64-byte ids and 64 discovery
    replies per tick;
  - video parts with more than 256 NAL units are dropped;
  - malformed JSON is logged and ignored.

## Platform gaps

These are what the SDK, the current WIT (`oxidhome:plugin@0.1.0` at oxidhome `fe4021c`)
and the host lack for this plugin to run end to end. The plugin doesn't work around any
of them by changing the WIT. Numbers are kept stable so code comments can refer to them.

### Sockets and HTTPS (Phase 8)

0. **Closed (8.1, oxidhome/oxidhome#211).** The SDK has the `streaming-plugin` world:
   the component exports `setup-pipeline` through `streaming_plugin!`, and the world
   provides `wasi:sockets`, `wasi:http` and `host-media`.
1. **Closed (8.1, oxidhome/oxidhome#211).** The world creates sockets, gated on
   `[capabilities] network`.
2. **Closed (8.3, oxidhome/oxidhome#231).** Broadcast goes through the host's discovery
   socket (`oxidhome_sdk::streaming::discovery`), behind a `udp` rule naming
   `255.255.255.255:9999`. `discovery_targets` stays as a unicast fallback. Since
   oxidhome/oxidhome#250 an empty receive means the queue is drained, and `WouldBlock`
   means the host discarded its bound of refused datagrams before an allowed one: the
   plugin then keeps the listening window open and reads again on the next wakeup or
   tick (for at most one more window), so a flood can't close it early.
3. **Closed (8.3, oxidhome/oxidhome#231).** `host-network::local-networks` lists the
   host's networks the grant covers whole; the plugin sends each one's subnet broadcast.
   (It doesn't unicast-sweep them as the Scrypted plugin does; cameras that ignore
   broadcast go in `discovery_targets`.) Since oxidhome/oxidhome#250 the grant output
   lists the networks a narrowed grant hides (see
   [Required capabilities](#required-capabilities)).
4. **Closed (oxidhome/oxidhome#223).** Camera HTTPS runs over `wasi:http`. The host
   trusts a camera's self-signed certificate on first use and pins it; for IP-literal
   URLs only the name check is skipped. Since oxidhome/oxidhome#249 the pin is keyed by
   the camera's device id and port (`Request::tls_pin_key`), not its address (see
   [Security model](#security-model)). Since oxidhome/oxidhome#242 the plugin uses the
   SDK's HTTP client, always through `send_streaming` so an error status is answered
   without reading its body. The plugin sets each exchange's total timeout (5 s for
   LINKIE2, 10 s for a snapshot or the live stream's head, all under the SDK's 25 s
   default), which bounds the head and, through `BodyReader::read_to_end`
   (oxidhome/oxidhome#245), the rest of a LINKIE2 reply or snapshot, so a trickling camera
   can't hold a `tick` out of the watchdog's reach; the live stream's body only has a 60 s
   idle timeout. For camera writes,
   `Error::may_have_reached_server` decides `err` versus `unknown` up to the head; a body
   that fails after it counts as sent.
5. **`credential-ref` sends the password as-is (Phase 9).** A host-run source on 19443
   would need the base64-encoded password, and talk on 18443 needs the md5 hex. The
   plugin computes both itself and sends them in its own requests, so the password does
   reach plugin memory.
6. **Closed (oxidhome/oxidhome#224, #242).** The host ticks the plugin early when a held
   socket (the discovery socket included) or HTTP response body is readable, so discovery
   replies and live-stream data don't wait for the 1 s fallback tick. Each tick, early or not, also runs queued camera commands and due
   polls. The 3 ms pacing of `discovery_targets` probes blocks inside a tick, for about
   190 ms per 64 probes.

### Media (Phase 9)

7. **Closed (9.1, oxidhome/oxidhome#252).** The plugin takes its pipe writers from the
   pipeline's handle (`host-media::pipeline`, then `pipeline-handle.pipe`).
8. **Closed (9.1, oxidhome/oxidhome#252).** A `plugin-pipe` source has up to four
   tracks: the camera's video and audio, muxed on its one connection, go into tracks 0
   and 1.
9. **Closed (9.1, oxidhome/oxidhome#252).** `on-demand-change` opens the camera's single
   stream connection when the first consumer comes and closes it 10 s after the last one
   left. A stream that drops or fails to open while consumers remain is reopened on the
   tick, backing off from 1 s to 30 s (reset once frames flow again), with one warning
   per outage. When the pipeline itself is gone (its pipes or writes answer an error
   other than a refused packet), or no Kasa credentials are configured, the plugin
   waits for the next `on-demand-change`.
10. **Closed (9.1, oxidhome/oxidhome#254).** The host ingests RTP, so the plugin writes
    pre-framed RTP from its own packetizer (FU-A, MTU 1400; PCMU 160-sample packets),
    passed through unchanged. It stamps arrival time, as the Scrypted plugin does. The
    stream is drained per tick, and stream data wakes the plugin early (gap 6, at most
    every 100 ms), so video frames that arrive within one such tick share a timestamp
    (audio advances by sample count). The host refuses a malformed packet on its own
    and the pipeline goes on, so the plugin drops it and keeps streaming.
11. **No outbound audio yet.** The WIT has a `talkback` sink and reader, but the host
    answers `unavailable` until WebRTC (9.5), so the plugin describes no talkback sink.
    The 18443 framing is implemented and tested (`protocol::talk`), but nothing feeds it.

### Device model

12. **One sensor per device.** Live power gets a child `sensor` device. Voltage, current
    and energy totals live in the `energy-meter@1` extension.
13. **No device role or type.** The spotlight and privacy switch are plain `switch`
    devices; a UI can't tell them apart from an outlet. (The siren uses the `siren`
    capability.)
14. **No settings, readme or device-config UI.** The Scrypted plugin's adoption form,
    per-device settings and energy readme are not ported. Energy history is published as
    JSON in the extension state instead.

## Out of scope

- **HomeKit:** PrivacyMode binding, Link Status Indicator, accessory grouping. That's
  OxidHome's job, if it ever does it.
- **The Scrypted settings UI:** discover and adopt buttons, the per-device settings and
  Readme tabs, room pickers. Here devices are adopted automatically, with config fields
  instead.
- **The in-plugin RTSP server** (`src/camera/rtsp.ts`). Re-streaming is the host media
  pipeline's job; the plugin writes RTP into pipes.

## TODO

- Talkback glue once the host serves the `talkback` sink (gap 11); its 18443 requests
  need the camera's pin key too (`HttpRequest::pinned_to`).
- Snapshot fallback: return the last good JPEG for up to 10 minutes when the camera is
  slow, as the Scrypted plugin does.
- Sinks (RTSP, WebRTC) once the host serves them (OxidHome 9.5/9.6).
- Cache SPS/PPS per camera for a fast stream start, once the pipeline can take it.
- Energy meters on individual strip outlets (HS300). Needs `context.child_ids` on the
  `emeter` calls.
- Integration tests against `oxidhome-test-host`, which loads `streaming-plugin`
  components.
- KLAP/TPAP gaps:
  - TPAP over TLS (`tls` ≠ 0) and the `shared_token` passcode (`pake` 3): no observed
    Kasa device needs them; such a device is logged and skipped. TLS would pin the
    certificate per device like cameras (`tls_pin_key`).
  - HTTPS-only devices (`is_support_https`), KLAP/TPAP bulbs, hubs and cameras, and
    energy meters (`get_energy_usage`): not modeled.
  - KLAP v1 and the TPAP `extra_crypt` transforms are tested against known answers
    only, not hardware.
  - Protocol flip-flop (left as is until seen on hardware): a device that answers the
    9999 probe but refuses TCP 9999 would flip between IOT and KLAP on each discovery
    run; observed firmware closes both together.
  - Batch the poll's reads into one `multipleRequest`.
- Review round 3 follow-ups:
  - bound the camera command queue by the host's pending-command limit (64, 5 min expiry)
    and check a job's age before sending it;
  - schedule motion reads fairly with ordinary polls, and settle expired motion holds
    outside the network budget;
  - escape `/` in device ids so a physical id can't collide with a generated child id;
  - keep a stored device whose re-registration the host refuses at restore in the index
    until it is explicitly retired;
  - track bulb brightness separately from power, so a confirmed `dimmer::set` before
    the first read is kept.

## Development

```sh
cargo test -p oxidhome-kasa-plugin                     # protocol + end-to-end over fakes
cargo clippy -p oxidhome-kasa-plugin --target wasm32-wasip2 --all-features --lib -- -D warnings
cargo build -p oxidhome-kasa-plugin --target wasm32-wasip2 --release
```

Layout:

| Path | Contents |
|---|---|
| `src/protocol/` | Pure protocol, no I/O, with known-answer tests: `cipher` (XOR autokey), `iot` (framing, requests, sysinfo, light, emeter, energy history), `discovery` (probe, reply walk, classification, sweep), `tdp` (UDP 20002 probe and replies), `klap` (handshake, session framing), `tpap` (SPAKE2+, AES-CCM framing), `smart` (SMART requests and replies), `http` (auth encodings), `linkie` (LINKIE2 requests and responses), `camera` (LED, spotlight, siren, privacy, PTZ, motion, reboot, snapshot), `multipart` (stream parser, SPS/PPS), `rtp` (H.264 FU-A, PCMU, sender reports), `talk` (talkback framing). |
| `src/kasa.rs` | Plugin logic over `Host` + `Net`. |
| `src/smart.rs` | One KLAP or TPAP request over `Net`: login, session reuse, one retry on expiry. |
| `src/mapping.rs` | Device and capability mapping. |
| `src/media.rs` | Stream session: multipart → RTP → pipes. |
| `src/wasm.rs` | Component exports through `oxidhome-sdk` (`streaming_plugin!`), and `Host`/`Net` over the SDK host calls, `host-media`, `std::net` (TCP), the discovery socket and the SDK's HTTP client. |
| `src/fake.rs`, `src/e2e.rs` | Simulated devices and end-to-end tests. |
| `tests/manifest.rs` | Validates `manifest.toml` with the host's `oxidhome-manifest`. |

## Credits

Protocol knowledge comes from:

- the Scrypted Kasa plugin and its `docs/PROTOCOL.md`;
- [python-kasa](https://github.com/python-kasa/python-kasa), for the IOT protocol,
  strip child addressing, KLAP and UDP 20002 discovery;
- RFC 9383 (SPAKE2+), whose P-256 test vectors check the TPAP core;
- the softScheck TP-Link Smart Home protocol write-up, for the XOR cipher.
