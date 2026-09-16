# Go API

## Requirements

- Go 1.25+
- PostgreSQL 14+

## Setup

Create a database:

```sql
CREATE DATABASE goapi;
```

Apply the migration:

```bash
psql "$DATABASE_URL" -f internal/db/migrations/001_init.sql
```

Copy the environment file:

```bash
cp .env.example .env
```

Export the values:

```bash
set -a
source .env
set +a
```

Install dependencies and run:

```bash
go mod tidy
go run ./cmd/server
```

The server listens on `http://localhost:8080`.

## Endpoints

```text
POST   /login
POST   /logout
POST   /register
DELETE /me
GET    /me
PUT    /keys/{key_path}
GET    /keys/{key_path}
DELETE /keys/{key_path}
```

Authentication uses:

```text
Authorization: Bearer <token>
```

Session tokens are random opaque tokens. Only their SHA-256 hashes are stored in PostgreSQL.

The current implementation keeps rate-limit state in memory, so rate limits reset when the server restarts and are not shared between multiple server instances.
