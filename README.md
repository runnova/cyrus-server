# Cyrus Server

Go API for accounts, user key/value data, presence, authorization and WebRTC
signaling between peers.

## Requirements

- Go 1.25+
- PostgreSQL 14+ (only the client `psql` is needed if you let `./cyrus` run its
  own local cluster; otherwise a server you point `DATABASE_URL` at)

## Quick start: ./cyrus

`./cyrus` does the setup, build and lifecycle for you:

```bash
./cyrus init      # check tools, create database, apply migrations, build, generate admin token
./cyrus start     # build and run in the background
./cyrus status    # running? probes public, admin and the database
./cyrus logs -f   # tail the server log
./cyrus stop      # stop the background server
./cyrus stop --all # also stop the local postgres cluster
./cyrus run       # run in the foreground instead
./cyrus admin     # print the admin panel URL and token location
./cyrus migrate   # (re)apply migrations

./cyrus db status # local cluster state and whether DATABASE_URL is reachable
./cyrus db start  # start the local cluster (created on first use)
./cyrus db stop   # stop the local cluster
./cyrus db logs   # tail the postgres log
./cyrus db psql   # open a psql shell on DATABASE_URL
```

`run` and `start` run `init` automatically if it has not been done yet. It reads
`DATABASE_URL`, `PORT`, `SESSION_TTL` and `ADMIN_ADDR` from `.env` (creating a
placeholder `.env` if one is missing). Runtime state lives in `.cyrus/` (binary,
pid, logs, generated admin token, and the managed postgres data dir, all
gitignored); the admin token can also come from the `ADMIN_TOKEN` environment
variable.

### Managed local database

If nothing is listening at the host/port in `DATABASE_URL` and that host is
local (`localhost`, `127.0.0.1`, `::1`), `./cyrus` creates and starts its own
PostgreSQL cluster in `.cyrus/pgdata` using `initdb`/`pg_ctl`, with the username
from `DATABASE_URL` and trust auth on loopback, then creates the database named
in `DATABASE_URL`. `init`, `run`, `start` and `migrate` all make sure it is up
first; `./cyrus db ...` controls it directly. The port comes from `DATABASE_URL`
(default 5432). If a server is already reachable there (system postgres or a
remote host), `./cyrus` leaves it alone and only manages the database itself.

You need the server binaries (`initdb`, `pg_ctl`) for this; on Fedora/RHEL they
come from the `postgresql-server` package. Without them, point `DATABASE_URL` at
an existing server.

## Manual setup

Create a database:

```sql
CREATE DATABASE goapi;
```

Apply the migrations in order:

```bash
for f in internal/db/migrations/*.sql; do
  psql "$DATABASE_URL" -v ON_ERROR_STOP=1 -f "$f"
done
```

Copy the environment file and export the values:

```bash
cp .env.example .env
set -a; source .env; set +a
```

`ADMIN_TOKEN` (at least 32 characters) is required. Optional variables:
`PORT` (default `8080`), `SESSION_TTL` (Go duration, default `720h`),
`ADMIN_ADDR` (default `127.0.0.1:9090`).

Install dependencies and run:

```bash
go mod tidy
go run ./cmd/server
```

The public API listens on `http://localhost:8080`, the admin server on
`http://127.0.0.1:9090`.

## Public API

Authentication uses `Authorization: Bearer <token>`. Session tokens are random
opaque tokens; only their SHA-256 hashes are stored in PostgreSQL.

```text
POST   /login                    {username, password} -> {token, expiry}
POST   /logout
POST   /register                 {username, email, password}
GET    /me                       full user data (no sessions/password)
DELETE /me                       {password}

GET    /keys                     all keys of the authenticated user
PUT    /keys/{key_path}          {value}
GET    /keys/{key_path}
DELETE /keys/{key_path}

GET    /users/{username}         public profile, presence, created_at, public_key
GET    /users/{username}/{key}   reads a public key (profile/*, presence, public_key, public/*)
POST   /presence                 {status: ONLINE|OFFLINE|AWAY, text: string|null}

GET    /authorized               {users: [...]}
POST   /authorize/{username}
DELETE /authorize/{username}
GET    /blocked                  {users: [...]}
POST   /block/{username}
DELETE /block/{username}

POST   /connect/{username}       invite an authorized user -> {connection_id}
POST   /accept/{connection_id}   {connection_id, peer: {username}}
POST   /reject/{connection_id}
DELETE /connections/{connection_id}
POST   /signal                   {connection_id, payload}
GET    /events                   server-sent events: invited, accepted, signal, disconnected
```

The signaling flow is: both users authorize each other, the caller `POST`s
`/connect/{username}`, the target receives an `invited` event on `/events` and
accepts (or rejects), then both sides exchange WebRTC offers/answers/ICE
candidates through `POST /signal`; payloads are forwarded as `signal` events to
the other peer. Pending and accepted connections are limited to one per user;
`GET /events` opening marks the user `ONLINE` and closing the last stream marks
them `OFFLINE` (the presence text is kept).

`user_lists/authorized` and `user_lists/blocked` are read-only through the key
API; they change only via the authorize/block endpoints. Key paths are up to
250 bytes using `A-Z a-z 0-9 !@#$%^&*()_+|[]\-=,;'` per segment, values up to
500 bytes, and a user's whole key space is capped at 6,144 bytes.

## Rate limits

Rate-limit state is in memory and resets when the server restarts. Limits are
per endpoint as documented in `about/spec.md`; requests past a limit extend the
cooldown by `window_minutes * excess_requests` seconds, and a cooldown past 12
hours suspends that IP/user/email globally for the lifetime of the process.
`POST /api/ratelimits/reset` with `{"username": "..."}` on the admin server
clears every bucket and any suspension for that user (the admin page shows a
"Reset rate limit" button on rate limited users in the sessions and users
tabs).

## Admin server

`GET /` serves the admin page; the JSON API lives under `/api` behind the
admin bearer token: `stats`, `sessions`, `users`, `ips`, `sessions/end`,
`sessions/purge`, `users/kick`, `users/ban`, `users/unban`, `ratelimits/reset`,
`ips/ban`, `ips/unban`, `pause`, `resume`.
