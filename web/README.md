# Lanmesh Web

Responsive Chinese-language React + TypeScript player dashboard and operations console.

## Run locally

```sh
npm install
npm run dev
```

API requests use the `/api/v1` prefix. To forward Vite development requests to a backend, copy `.env.example` to `.env.local` and set `VITE_API_PROXY_TARGET` to its origin. Authentication is required to load the player dashboard and perform room actions. The session token is stored in `localStorage` and sent as a Bearer token.

The app does not silently enable mock authentication when the API is down. For local UI previews only, set `VITE_ENABLE_DEMO_MODE=true` in a development environment to use mock data after a network failure. This demo mode is not real authentication or a security boundary. Optionally set `VITE_DEMO_ADMIN=true` as well to enable the explicit local demo admin account (`admin@lanmesh.local` / `demo-admin`).

## API endpoints

- `GET /api/v1/dashboard` — player dashboard, games, rooms, and network metrics
- `POST /api/v1/auth/login` and `POST /api/v1/auth/register` — return `{ token, user: { id, name, email, role } }`
- `GET /api/v1/admin/overview` — admin users, games, relay lines, and metrics (admin role required)
- `POST /api/v1/rooms` — create a room (JSON request body)
- `POST /api/v1/rooms/:roomId/join` — join a room

Authenticated API requests include `Authorization: Bearer <token>`. Responses may be returned directly or wrapped as `{ "data": ... }`. API errors, including admin `403`, are surfaced rather than replaced with mock administrator data.
