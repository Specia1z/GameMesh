# Lanmesh

Lanmesh is a separate game virtual-network product, not an extension of Mole's port-forwarding UI.

**Required architecture rules:** read [`ARCHITECTURE.md`](./ARCHITECTURE.md) before changing backend or data-plane code. Architecture decisions are recorded in [`docs/DECISIONS.md`](./docs/DECISIONS.md).

## Product split

- **Player client:** sign in, choose a game and preferred region, create/join an isolated room. A Windows Wintun client now enrolls devices, gets its peer roster from the authenticated control plane, authenticates peers with device-pinned Ed25519/X25519 and encrypts layer-3 packets before relay forwarding. NAT traversal and game discovery remain future work.
- **Admin control plane:** user lifecycle, supported game profiles, relay inventory/health, room policy, and later plans/billing. Only `admin` JWT roles reach `/api/v1/admin/*`.
- **Data plane:** room-scoped relay datagram forwarding, Windows Wintun `/32`, signed peer handshake and pairwise AEAD are implemented. The client activates peer-only `/32` routes after a peer handshake and encrypted liveness response. `/api/v1/client/network` still reports `not_installed`; UI connection-state integration is not complete.

For the first MVP, each room gets an isolated `/24` from `100.64.0.0/10`; this CGNAT range is reserved for overlays and avoids using the same default subnet for every room. PostgreSQL persists rooms and unique host assignments; Redis stores client presence/heartbeats. The allocator currently has 16,384 `/24` room networks and rejects further allocations instead of silently reusing a subnet. This is control-plane allocation, not a claim that packets route to those virtual IPs yet.

The deterministic subnet/IP rules live in the pure-Go `internal/domain/room` package. Store adapters reserve ordinals and membership host IDs transactionally and delegate network calculations to that domain package.

## Local development

Requires Go 1.24+, Node 20+, Docker Compose.

```powershell
Copy-Item .env.example .env
docker compose up --build
```

Open `http://localhost:5173`. API health: `http://localhost:8080/healthz`.

Default local admin: `admin@lanmesh.local` / `change-this-admin-password`. Change it before exposing the service. Registration is enabled for development; disable it or add email verification/rate limiting for public operation.

Without Postgres/Redis, the API can run in development using in-memory storage:

```powershell
$env:LANMESH_MODE='development'
$env:HTTP_ADDR=':8080'
$env:ADMIN_PASSWORD='change-this-admin-password'
go run ./cmd/lanmeshd
```

Run Vite separately with `VITE_API_PROXY_TARGET=http://localhost:8080`.

## Current API

- `POST /api/v1/auth/register`, `POST /api/v1/auth/login`
- `GET /api/v1/dashboard`
- `POST /api/v1/rooms`, `POST /api/v1/rooms/{roomID}/join`
- `GET|POST /api/v1/devices`, `DELETE /api/v1/devices/{deviceID}`
- `PUT /api/v1/devices/{deviceID}/identity-key` (signed proof of possession; key is immutable once registered)
- `POST /api/v1/rooms/{roomID}/tickets` with `{ "deviceId": "..." }` for an authenticated room member
- `GET /api/v1/rooms/{roomID}/peers?device_id=...&session_id=...` (authorized peer roster)
- `DELETE /api/v1/rooms/{roomID}/sessions/{sessionID}` with `{ "deviceId": "..." }` (close own enrolled session)
- `GET /api/v1/agent-ticket-key` returns only the public Ed25519 verification key
- `GET /api/v1/admin/overview`, `GET /api/v1/admin/users`, `PATCH /api/v1/admin/users/{userID}`
- `POST|PUT /api/v1/admin/games[/{gameID}]`, `POST|PUT /api/v1/admin/relays[/{relayID}]`
- `POST /api/v1/client/heartbeat`, `GET /api/v1/client/network`

Room membership allocates overlay addresses. The client registers a device Ed25519 public key with proof of possession, obtains a short-lived room ticket, and enrolls over HTTPS. The control plane atomically checks account/device/membership/session authorization and serves the peer roster; the packet relay is not an identity trust anchor. Peers authenticate ephemeral X25519 handshakes with their pinned device key, derive directional AES-GCM keys, and carry IPv4 endpoints inside authenticated encrypted packets. The relay sees only its outer per-session HMAC header and forwards the opaque encrypted payload. Current addressing allows one active endpoint per user-room and sessions expire after 15 minutes. Linux TUN, NAT traversal/direct links, LAN discovery, UI status integration and real Windows-driver validation remain future work. Production uses separate `AGENT_TICKET_SECRET` and `RELAY_PACKET_KEY_SECRET`; the relay receives only the public ticket verifier key.

On Windows, configure HTTPS control/relay URLs and the relay UDP endpoint, install the official Wintun driver, and place the matching `wintun.dll` beside the executable (or on `PATH`). Run from an elevated shell. The device must be registered and joined to the room:

```powershell
go build -o bin/lanmesh-client.exe ./cmd/lanmesh-client
./bin/lanmesh-client.exe -api https://control.example -relay https://relay.example:8443 -relay-udp relay.example:9900 -token $env:LANMESH_ACCESS_TOKEN -device <device-id> -room <room-id>
```

The client gets the overlay IP via enrollment, stores its Ed25519 identity protected by Windows DPAPI, polls the authenticated control-plane peer roster and configures peer-only `/32` routes once peer sessions are secure. Both control and enrollment URLs must use HTTPS.

The standalone relay endpoint is opt-in in Compose (`docker-compose --profile relay up`) and requires `RELAY_TLS_DIR` to contain `tls.crt` and `tls.key`. Set `AGENT_TICKET_PUBLIC_KEY` from `public_key` in `GET /api/v1/agent-ticket-key`; the relay refuses to start without TLS files and a valid Ed25519 public key. Peer identity rosters and authenticated session close are served only by the control plane; the relay's HTTPS service handles enrollment only. `RELAY_PACKET_KEY_SECRET` must be stable and identical wherever API/relay processes use the same database; changing it requires closing active sessions and re-enrolling clients.

## Same-machine tests

```powershell
go test ./... -count=1
cd web; npm run build
```

Tests exercise role-based API access, room allocation/password/isolated subnet behavior, device-key proof/immutability, control-plane peer-roster and session-close authorization, ownership/revocation, ticket scope/expiry, signed X25519/AES-GCM handshakes, replay/tamper rejection, two encrypted clients through the UDP relay, and TUN packet/route boundaries. They do not validate cross-NAT/direct links, an installed Wintun device, real game traffic or LAN discovery.

PostgreSQL enrollment tests are opt-in. Start a PostgreSQL test database and set `LANMESH_TEST_DATABASE_URL`, then run `go test ./internal/store -run '^TestPostgresEnrollment' -count=1 -v`; the suite exercises ordered/idempotent migrations, concurrent single-use ticket redemption, the per-device-room session limit, membership/account/device revocation, and expiry cleanup.

## Next engineering milestones

1. Exercise two Windows hosts with official Wintun drivers, verify real packet traffic, session expiry and revocation, then implement Linux TUN.
2. Integrate connection state into `/api/v1/client/network` and UI after adapter, peer handshake, packet path and teardown are observable.
3. Add authenticated NAT path challenge/rebinding and direct peer links with bounded encrypted relay fallback.
4. Implement game-profile-specific LAN discovery proxying with ACLs and broadcast/byte quotas.
5. Continue splitting remaining MVP `internal/app` and `internal/store` catalog/room/admin responsibilities and add architecture boundary tests.

Before implementing new backend features, keep the changes inside the responsibility/package boundaries in `ARCHITECTURE.md`; do not add another dataplane concern to `internal/app/api.go` or `internal/store/store.go`.
