# rate limits
> The rate limits are considered conservative.
every message past rate limit increases the cooldown by a penalty.
derived by `cooldown_seconds += rate_limit_window_in_minutes * excess_requests`
Global indefinite IP+User suspension: cooldown > 12 hours

# requests
POST `/login`
Creates a session and returns its token
- body: username, password
- RL: 100/h
- response: 
  - {{token}, {expiry UTC TS}}
  - 401 invalid credentials
  - 429 rate limited

POST `/logout`
Removes the session with the token
- headers: Authorization: Bearer <token>
- response: 204

POST `/register`
Creates a user
- body: email, username, password
- RL: 3 req/day/email, 3 req/day/IP
- response: 
  - 201
  - 400 invalid registration data
  - 409 username unavailable
  - 409 email unavailable
  - 429 rate limited

DELETE `/me`
Deletes user, sessions, connections, SSE clients, and keys
- headers: Authorization: Bearer <token>
- body: password 
- RL:  1 req/hour
- response: 200

PUT `/keys/{key_path}`
Creates or sets the value of the user's key if its writable
> key path can be something like `user_lists/authorized`
- headers: Authorization: Bearer <token>
- body: `{value: ...}`
- RL: 25 req/minute
- response: 
  - 200
  - 201 for new key

GET `/keys/{key_path}`
Returns the value of the user's key
- headers: Authorization: Bearer <token>
- RL: 1000 req/hour
- response: `{value: ...}`

DELETE `/keys/{key_path}`
Removes the key from the user
- headers: Authorization: Bearer <token> 
- RL: 4 req/hour
- response: 200

GET `/me`
Returns user data
> fields like `password_hash` and `sessions` won't be returned in `/me`
- headers: Authorization: Bearer <token>
- RL: 1000 req/hour
- response: `{USER_DATA}`

GET `/users/{username}/{key}`
- headers: Authorization: Bearer <token>
- Reflects a specific user key exposed through `/users/{username}`.
- RL: 30 req/minute
- returns: 
  - `{value: ...}` if key exists
  - 404 if it doesnt or is private

GET `/users/{username}`
Returns public user data
- headers: Authorization: Bearer <token>
- RL: 30 req/minute
- response: 
`{
  display_name, 
  presence: {status: “ONLINE|OFFLINE|AWAY”, text: ""|null},
  created_at, 
  public_key: "..."
}`

POST `/presence`
Sets the `presence` user key
- headers: Authorization: Bearer <token>
- body: {status: “ONLINE|OFFLINE|AWAY”, text: ""|null}
  - null leaves presence text as is.
- response: 200
- RL: 25 req/minute

POST `/connect/{username}`
Invite an authorized user to start a connection.
> Target user's authorized list must contain the authenticated user's username.
- headers: Authorization: Bearer <token>
- RL: 25 req/hour
- response:
  - 201 invite created
  - 404 user doesn't exist
  - 409 busy / user is blocked / user blocked you
  - 429 rate limited

DELETE `/connections/{connection_id}`
Revoke any connection I am in.
- headers: Authorization: Bearer <token>
- RL: 50 req/hour
- response:
  - 204
  - 404 if doesn't exist 
  - event: disconnected to the other peer

POST `/accept/{connection_id}`
Accept connection from a user
- headers: Authorization: Bearer <token>
- response: `{connection_id: "...", peer: {username}}`
- RL: 30 req/minute

POST `/reject/{connection_id}`
Reject connection from a user
- headers: Authorization: Bearer <token>
- response: 200
- RL: 30 req/minute

POST `/signal`
Server transports payload to the other user via SSE signal event.
- headers: Authorization: Bearer <token>
- body: `{connection_id, payload}`
- response: 200
- RL: 30 req/minute

GET `/events`
keep alive SSE connection for server-sent events
- headers: 
  - Authorization: Bearer <token>
  - Last-Event-ID: <id> [future use]
- RL: 
  - 50 connection events/minute
  - 100 signal events/minute
- event: invited
  - id
  - data: `{"connection_id":{connection_id},"from":{username}}`
- event: signal
  - id
  - data: `{"connection_id":{connection_id},"payload":{payload}}`
    - payload can be `{type: "offer", "sdp": ...}`
- event: accepted
  - id
  - data: `{"connection_id":{connection_id}}`
- event: disconnected
  - id
  - data: `{"connection_id":"..."}`

GET `/authorized`
Returns all users the authenticated user has authorized.
- headers: Authorization: Bearer <token>
- RL: 30 req/minute
- response:
  {
    "users": ["username1", "username2", "..."]
  }
- response: 200

GET `/blocked`
Returns all users blocked by the authenticated user.
- headers: Authorization: Bearer <token>
- RL: 30 req/minute
- response:
  {
    "users": ["username1", "username2", "..."]
  }
- response: 200

POST `/authorize/{username}`
Authorizes a user.
> Authorized users are reflected through keys/user_lists/authorized.
- headers: Authorization: Bearer <token>
- RL: 25 req/minute
- response:
  - 201 user authorized
  - 404 user doesn't exist
  - 409 user already authorized / user is blocked
  - 429 rate limited

DELETE `/authorize/{username}`
> Removes a user from the authorized list.
- headers: Authorization: Bearer <token>
- RL: 25 req/minute
- response:
  - 204
  - 404 user is not authorized
  - 429 rate limited

POST `/block/{username}`
Blocks a user.
> A blocked user cannot start or maintain a connection with the authenticated user.
> Blocking also removes the user from the authorized list, if present.
> Blocking purges all connections with that user.
- headers: Authorization: Bearer <token>
- RL: 25 req/minute
- response:
  - 201 user blocked
  - 404 user doesn't exist
  - 409 user already blocked
  - 429 rate limited

DELETE `/block/{username}`
Unblocks a user.
- headers: Authorization: Bearer <token>
- RL: 25 req/minute
- response:
  - 204
  - 404 user is not blocked
  - 429 rate limited

# USER_DATA
username [read_only]: {
  profile: {
    display_name, [writable]
    avatar, [writable]
    banner, [writable]
    accent [writable]
  }, 
  presence: {
    status: "ONLINE" | "OFFLINE" | "AWAY",  [writable]
    text: "" | null [writable]
  },
  created_at, [read_only]
  public_key: "...", [writable]
  password_hash, [read_only]
  user_lists: {
    authorized, [read_only]
    blocked [read_only]
  }
  sessions [read_only]: {
    token_hash:{
      ip,
      user_agent,
      notifications: {
        status: true|false,
        token: "FCM TOKEN"
      },
      expiry
    }
  }
}
> Read only fields are written by the system via specific APIs. For example `/block` writes to `user_lists/blocked`.

# limits & requirements
- total user object space: 6,144 bytes [everything stored in user]
- user writable keys
  - max-length 
    - keys 250 UTF-8 bytes
    - values 500 UTF-8 bytes
  - A-Z a-z 0-9 `!@#$%^&*()_+|[]\-=,;'`
- username
  - case-insensitive
  - length
    - min: 2, max: 30
- sessions
  - max 10 active sessions
  - 4 sessions per ip
- email
  - case-insensitive
  - emails must be unique. Evey email must be different
  - no + emails.
  - max 100 UTF-8 bytes
- password
  - min 8 UTF-8 bytes
  - max 100 UTF-8 bytes

# server data
{
  banned_emails,
  banned_usernames,
  stats: {
    total_users: 0
  },
  users_database,
}
