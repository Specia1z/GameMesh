# Architecture Decisions

## ADR-0001: Dataplane work starts with an explicit boundary

- Status: Accepted
- Context: Control-plane room and IP allocation do not route packets. Adding device sessions or UDP forwarding directly to the existing catch-all store/API would mix identity, membership, wire authentication and packet forwarding responsibilities.
- Decision: Before implementing any dataplane feature, keep domain types and ports separate from HTTP, Postgres/Redis and relay runtime. Use a short-lived room/device ticket to enroll an agent; keep relay agent credentials distinct from user JWTs. Relay packet forwarding is room-scoped and authenticates the outer routing envelope; end-to-end payload encryption belongs to clients and must be established before virtual peer routes are enabled.
- Consequences: An initial uncommitted draft of device fields in `internal/store` was removed before delivery. Device registration and ticket minting are control-plane-only identity slices; enrollment and relay forwarding now live in dedicated protocol and relay-agent slices. No API/UI will report network-connected until the virtual interface and secure packet path are installed and verified.

## ADR-0002: Room address policy is a pure domain package

- Status: Accepted
- Context: Memory and PostgreSQL adapters previously duplicated overlay subnet and member-host arithmetic, making collisions and address-pool boundaries storage implementation details.
- Decision: `internal/domain/room` owns deterministic `/24` allocation from `100.64.0.0/10`, prefix validation, creator/member host selection, and exhaustion errors. Store adapters delegate calculations to this package and retain only sequence/unique-membership transactions and persistence.
- Consequences: The entire 16,384 subnet range and host allocation rules are unit-tested without a database. API and broad Repository remain transitional and are not the target final architecture.

## ADR-0003: Device enrollment uses a distinct short-lived room ticket

- Status: Accepted
- Context: A relay/client enrollment credential must not inherit player login authority, and room membership/device ownership can be revoked independently of login.
- Decision: Device identity, use case, HTTP translation, signing, and persistence are split into dedicated packages/files from the legacy room/API logic. A player can register up to 10 named devices, list/revoke only owned devices, and request a room ticket only if the server confirms that active device belongs to the authenticated user and that user is a current member of the open room. The ticket uses `AGENT_TICKET_SECRET`, distinct issuer/audience, EdDSA with Ed25519 (agents receive only the public verification key), a random 192-bit nonce/JTI, and a 2-minute TTL. It has no IP assignment and does not represent a network connection.
- Replay/revocation policy: Enrollment atomically consumes the ticket JTI, rechecks active user/device/membership in the same database transaction, enforces one active session per user-room (current addressing allocates one membership IP per user), and caps session lifetime at 15 minutes. Session validation rechecks authorization; the relay refreshes active authorization every 10 seconds and fails closed on store errors. Account/device revocation closes PostgreSQL sessions and removes stored frame keys.
- Consequences: Idempotent migrations `002_devices.sql` and `003_enrollment.sql` add device, consumed-ticket and bounded-session records; the runner applies them in order. Device/enrollment adapter methods do not expand the broad Repository interface. A separate HTTPS-only `cmd/lanmesh-relay` verifies tickets with only the public Ed25519 key, creates authorization sessions, and passes opaque authenticated datagrams. Development generates an ephemeral ticket key if absent; production startup requires an explicit distinct key of at least 32 bytes.

## ADR-0004: Relay-only datagrams use bounded, room-scoped authenticated forwarding

- Status: Accepted
- Context: Enrollment sessions authorize clients but do not yet carry game data. A relay prototype needs a strict routing envelope and bounded UDP lifecycle before it can be connected to any virtual interface.
- Decision: `internal/protocol/relayframe` defines versioned HMAC-SHA256 envelopes binding target session, origin session, sequence, virtual source/destination IPv4, and an opaque payload. `internal/relay/packetagent` pins the first authenticated UDP endpoint per session, accepts only its allocated virtual source address, uses a replay window, limits per-session packet/byte rate and fanout, and resolves destinations only through active same-room membership sessions. It copies the payload unchanged and re-authenticates only the outer hop with the destination session key. Session authorization is refreshed from PostgreSQL every 10 seconds; stale/revoked sessions are removed. Each user-room is limited to one active endpoint because current room addressing allocates one IP per user.
- Consequences: Migration `004_packet_sessions.sql` enforces the user-room endpoint constraint and stores random per-session packet keys only as AEAD ciphertext under `RELAY_PACKET_KEY_SECRET`. Enrollment sends each session's random HMAC key only over HTTPS. Relay HMAC authenticates its outer hop only; peer payload confidentiality is supplied separately by clients.

## ADR-0005: Windows virtual interface with authenticated peer sessions

- Status: Accepted
- Context: The relay authenticates its outer hop but must not vouch for peer identity. Installing routes before both the control-plane roster and peer key handshake are validated would black-hole or misroute traffic.
- Decision: Device Ed25519 identity keys are pinned through an authenticated control-plane API with proof of possession. Peer roster is returned only after the authenticated user's current device/session/membership is rechecked. Clients use signed ephemeral X25519 handshakes and directional AES-GCM; the relay remains opaque. `internal/virtualif` binds a Windows Wintun `/32`, enforces raw IPv4 boundaries and installs only authenticated live peer `/32` routes.
- Consequences: Migration `005_device_identity_keys.sql` stores immutable device identity keys. The standalone client enrolls via the relay, fetches peer keys only from the control plane, closes its session through the control plane, and protects its local Windows key with DPAPI. Integration tests cover encrypted two-client loopback through relay. Real Wintun hosts, NAT traversal, Linux TUN and UI connection-state remain unvalidated.

## ADR-0006: The relay is not a peer identity trust anchor

- Status: Accepted
- Context: A relay-provided peer-key roster would allow a compromised relay to substitute keys and impersonate peers despite end-to-end encryption.
- Decision: The authenticated control plane is the only source for device-pinned peer identity keys and current room peer membership. Relay HTTPS exposes only ticket redemption/enrollment and UDP forwarding; peer roster and session closure use the user's authenticated control-plane API.
- Consequences: Peer roster queries bind authenticated user, device, room and active enrollment session, and recheck membership/revocation. Relay packet HMAC keys authorize transport framing but cannot authorize identity-key changes.

## ADR-0007: Session close is a control-plane operation

- Status: Accepted
- Context: A session packet HMAC key is scoped to relay framing and is not an application authentication token. Using it to close sessions would let a stolen transport key mutate authorization state, while exposing the peer roster at the relay would make that service an identity trust anchor.
- Decision: The client closes its session with the authenticated control-plane API. The store verifies user, device ownership, room membership, session ID, expiry and device status in a transaction before clearing the relay packet key and closing that session.
- Consequences: Relay HTTPS exposes enrollment only; control-plane APIs own roster and session lifecycle authorization.
