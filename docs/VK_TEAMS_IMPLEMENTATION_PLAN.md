# VK Teams mode implementation plan

**Status:** Approved by the project owner on 2026-12-18  
**Working branch:** `feature/vk-teams`  
**Base:** `main` (kept unchanged)  
**Upstream:** `kiper292/wireguard-turn-android`

## Goal

Add a third TURN credential provider, `Mode=vk_teams`, using the VK Teams guest flow from qWDTT. The resulting TURN relay must carry ordinary WireGuard UDP packets directly to the configured Proton VPN WireGuard endpoint.

## Fixed design decisions

- No personal VK account login, VKLink, call invitation, or VK Calls hash list.
- Keep existing `vk_link` and `wb` modes backward-compatible.
- Keep the existing `PeerType=wireguard` / `runNoDTLS` direct relay path. Do not add a VPS, DTLS wrapper, traffic rewrite, or WireGuard payload changes.
- All VK Teams HTTP requests must use WG Turn's protected network dialer and DNS path (`getCustomNetDialer`, `getCustomDialContext` / `protectControl` as appropriate).
- Use Go 1.25 and the existing TLS-client dependency line unless a concrete compatibility blocker is found.
- First release uses in-process credential caching; do not persist guest tokens or TURN passwords to disk.
- Respect the actual TURN credential expiry parsed from the username and server Date header, with a safety margin and a bounded fallback.
- Parse all returned TURN URLs, but only select a URL/transport combination supported by the current WG Turn client. Do not silently assume unsupported URL schemes or transports work.
- The current VK Teams response uses plain `turn:` URLs (UDP by default); the Android UI enables `UseUDP` when this mode is selected. TCP is used only if the API explicitly returns a `transport=tcp` URL.
- Add dedicated VK Teams diagnostics. Logs may include stage names, HTTP status/error codes, cache events, selected TURN host/port, remaining credential lifetime, Allocate status and reconnect causes. Never log guest tokens, aimsid, auth/session keys, TURN username/password, request bodies, or full credential-bearing URLs.
- Preserve qWDTT attribution and GPL-3.0 licensing obligations for any code derived from qWDTT. Do not relabel copied code as Apache-2.0.

## Ordered implementation stages

1. Verify the fork and baseline; create this branch and keep `main` unchanged.
2. Add/adapt the VK Teams Guest API provider (guest registration, Teams session, OK Calls token, anonymous login, conversation creation, TURN response parsing).
3. Adapt its HTTP/TLS transport to WG Turn's protected dialer/DNS path; implement context cancellation, timeouts, response size limits and sanitized errors.
4. Integrate credential expiry and in-process cache handling, bounded retries, rate-limit cooldown and registration budget.
5. Add `vk_teams` selection to the Go engine without changing the existing relay path.
6. Add Android UI/config serialization and validation; VKLink must be optional only for `vk_teams` and `wb`.
7. Add unit tests for API response parsing, URL selection, expiry, retry/rate-limit and cache behavior; verify legacy modes.
8. Add GPL-3.0 attribution/notices for derived qWDTT code and document the new mode.
9. Build a release APK through GitHub Actions from this branch.
10. Test on a real Android device: guest flow, TURN Allocate, WireGuard handshake, bidirectional traffic, reconnect, credential refresh and longer-running relay. TURN Allocate alone is not proof of Proton/WireGuard compatibility.
11. Review the complete diff and test evidence. Do not merge to `main` or upstream automatically.

## Logging requirements

Use a distinct tag/prefix such as `[VK Teams]` and stream IDs where relevant. Log each flow stage start/success/failure, attempts and cooldowns, cache hit/miss/expiry, credential lifetime (not the credential), TURN URL selection (host/port only), Allocate result and relay reconnect/error category. Sanitize upstream error text and never include secret values.

## Completion criteria

- `vk_teams` selectable in Android UI and round-trips through config.
- Guest credential acquisition works without user authentication, VKLink or hashes.
- Requests use protected networking.
- Credentials are cached and refreshed safely according to expiry.
- TURN Allocate works and direct `PeerType=wireguard` remains no-DTLS.
- Proton WireGuard handshake and real bidirectional traffic are proven on-device.
- Existing `vk_link` and `wb` modes remain functional.
- CI produces an APK; logs contain no secrets; licensing is correct.
