# members-api

Profile API and public member pages for the running club site. Plain Node, no packages.

```bash
npm start      # PORT=3000 by default
npm test       # node --test
```

| Route | Who | What |
|---|---|---|
| `GET /api/profile` | signed-in member | their own profile as JSON: `id`, `displayName`, `bio` |
| `PATCH /api/profile` | signed-in member | change `displayName` (1-60 characters) and/or `bio` (up to 500); any other field is a 400 |
| `GET /members/:id` | anyone | the public member page (HTML) |

`src/app.js` exports `createApp()`, the request listener the tests and `src/server.js` use.
`src/store.js` is the in-memory store used in development and tests; production swaps in the database-backed module with the same functions.
