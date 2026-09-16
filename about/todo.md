- GET /user/username: get user public data
- GET /presence: reflect keys/presence

- GET /authorized: reflect keys/public/authorized
- POST /authorize/username: add item to keys/public/authorized
- DELETE /authorize/username: remove item from keys/public/authorized

- GET /blocked: reflect keys/public/blocked
- POST /block/username: add item to keys/public/blocked
- DELETE /block/username: remove item from keys/public/blocked
