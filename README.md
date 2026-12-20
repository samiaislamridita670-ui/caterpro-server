# CaterPro API Server

Express + MongoDB backend for the CaterPro platform. See the
[root README](../README.md) for the full architecture, API reference and data model.

## Quick start

```powershell
npm install
Copy-Item .env.example .env    # fill in real values
node seed.js                   # optional demo data
npm start                      # http://localhost:5000
```

## Key files

| File | Purpose |
|------|---------|
| `src/server.js` | All API routes (auth wrappers, packages, bookings, payments, assistant, admin) |
| `src/auth.js` | BetterAuth config: MongoDB adapter on the existing `users` collection, legacy scrypt password compatibility, bearer sessions |
| `migrate-auth.js` | Idempotent one-time linking of existing users to BetterAuth accounts |
| `seed.js` | Demo admin/manager + sample packages |
| `test-api.js` | 18-scenario integration suite (`node test-api.js`) |
| `test-gateway-stub.js` | Local SSLCommerz test double for payment tests |
| `cleanup-orphan-run.js` | Removes records left by interrupted test runs |

## Environment

Copy `.env.example` → `.env`. Secrets required for full functionality:
`SSLCOMMERZ_STORE_ID` / `SSLCOMMERZ_STORE_PASSWORD` (payments),
`GEMINI_API_KEY` (AI assistant). Without them the related endpoints return 503
with instructions — nothing is faked.

## Checks

```powershell
node --check src/server.js   # syntax
node test-api.js             # integration tests (server must be running)
```
