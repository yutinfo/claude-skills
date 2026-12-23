# shop-api

Order API for the storefront. Fastify 5 + node-postgres, TypeScript run directly by Node (no build step).

## Setup

```sh
npm install
psql "$DATABASE_URL" -f schema.sql
DATABASE_URL=postgres://localhost/shop npm start
```

## Scripts

- `npm run typecheck` - type-check with `tsc --noEmit`
- `npm test` - run the vitest suite (the db module is mocked, no database needed)

## Auth

Every route requires a `sid` session cookie. `src/plugins/auth.ts` resolves it to
`request.user` (`{ id, role }`) and replies 401 otherwise. Local session ids:
`dev-alice`, `dev-bob`, `dev-admin`.
