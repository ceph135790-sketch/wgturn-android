# VK Teams mode

## Configuration

Select **VK Teams** in the TURN mode dropdown. The UI automatically enables TURN over UDP because the current VK Teams Guest API returns plain `turn:` URLs, which default to UDP.

Equivalent configuration:

```ini
#@wgt:EnableTURN = true
#@wgt:UseUDP = true
#@wgt:IPPort = PROTON_WIREGUARD_IP:PORT
#@wgt:Mode = vk_teams
#@wgt:PeerType = wireguard
#@wgt:StreamNum = 1
#@wgt:StreamsPerCred = 1
```

No `VKLink`, call invitation, VK Calls hash or personal VK account is required. Replace `PROTON_WIREGUARD_IP:PORT` with the actual WireGuard endpoint configured for the tunnel.

TCP is selected only when VK Teams returns a plain TURN URL explicitly marked `?transport=tcp`. The current upstream test material validates TURN Allocate over UDP, not TCP. Unsupported `turns:`, STUN-only or mismatched transport URLs are not silently converted.

## Logging

The Go engine writes VK Teams diagnostics through the existing Android log tag:

```powershell
adb logcat -s WireGuard/TurnClient
```

Look for the `[VK Teams]` prefix. Expected messages cover:

- mode and transport selection;
- cache hit, miss, expiry and invalidation;
- guest registration, session start, OK Calls token, anonymous login and conversation creation;
- retry count, rate-limit cooldown and provider failures;
- number of TURN URLs, credential lifetime and selected endpoint host/port;
- TURN Listen, Allocate and direct WireGuard relay activation.

The logger must never print guest tokens, aimsid, OK Calls session/auth keys, TURN username/password, request bodies or credential-bearing URLs. Do not include exported logs containing credentials from external tools without first reviewing them.

## Compatibility notes

- The existing `PeerType=wireguard` path remains direct and does not add DTLS.
- Credentials are cached only in memory and are not written to app storage.
- An authentication error from TURN invalidates the process-local VK Teams credential group.
- A successful TURN Allocate does not prove that the configured Proton endpoint accepts the relay traffic. Confirm WireGuard handshake and real bidirectional traffic on-device.
