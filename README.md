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
| `src/server.js` | All API routes (auth wrappers, packages, bookings, payments, assistant, admin), CORS allow-list, rate limits, `/api/health` |
| `src/auth.js` | BetterAuth config: MongoDB adapter on the existing `users` collection, legacy scrypt password compatibility, bearer sessions, proxy-aware rate limiting |
| `render.yaml` | Render Blueprint (build/start/health check + env var declarations) |
| `Dockerfile` / `.dockerignore` | Optional container image for Docker hosts |
| `migrate-auth.js` | Idempotent one-time linking of existing users to BetterAuth accounts |
| `seed.js` | Demo admin/manager + sample packages |
| `test-api.js` | 25-scenario integration suite (`node test-api.js`) |
| `test-gateway-stub.js` | Local SSLCommerz test double for payment tests |
| `check-leftovers.js` | Read-only check for records left behind by test runs |
| `cleanup-orphan-run.js` | Removes records left by interrupted test runs |

## Environment

Copy `.env.example` → `.env`. Full reference: [`../ENVIRONMENT.md`](../ENVIRONMENT.md).

| Group | Variables |
|-------|-----------|
| Core | `PORT` (Render injects it), `NODE_ENV`, `CLIENT_URL`, `CORS_ORIGIN`, `MONGODB_URI`, `JWT_SECRET` |
| Public URLs | `PUBLIC_API_URL`, `BETTER_AUTH_URL` (both = the deployed API URL) |
| Payments | `SSLCOMMERZ_STORE_ID`, `SSLCOMMERZ_STORE_PASSWORD`, `SSLCOMMERZ_BASE_URL` |
| AI | `GEMINI_API_KEY`, `GEMINI_MODEL` |

Secrets stay in `.env` (git-ignored) or the Render dashboard — never in code.
`CLIENT_URL` accepts a comma-separated list of origins (production + previews).

Without the payment/AI credentials those endpoints return **503** naming exactly
what is missing — nothing is faked.

## Deploy (Render)

`render.yaml` describes the service: build `npm ci`, start `npm start`,
health check `/api/health`, `NODE_ENV=production`. Steps and the post-deploy
verification checklist are in [`../DEPLOYMENT.md`](../DEPLOYMENT.md).

```powershell
# local health check
Invoke-RestMethod http://localhost:5000/api/health
```

## Checks

```powershell
node --check src/server.js   # syntax
node --check src/auth.js
node test-api.js             # integration tests (server must be running)

# full payment flow against the local gateway double (optional)
node test-gateway-stub.js                                  # terminal 1
$env:SSLCOMMERZ_BASE_URL='http://localhost:5099'
$env:SSLCOMMERZ_STORE_ID='stub-store'
$env:SSLCOMMERZ_STORE_PASSWORD='stub-password'
node src/server.js                                         # terminal 2
node test-api.js                                           # terminal 3
```

<!-- CATERPRO ASSIGNMENT DETAILS -->

## Project Purpose

CaterPro API Server powers the CaterPro platform. It manages authentication, users, catering packages, bookings, payments, AI assistant requests and administrative operations.

**Live API:** https://caterpro-server-amk3.onrender.com

**Health Check:** https://caterpro-server-amk3.onrender.com/api/health

## Key Features

- Express REST API.
- MongoDB database integration.
- BetterAuth authentication (email/password + Google, JWT bearer sessions).
- Role-based authorization (admin / manager / customer) with package-ownership
  scoping: managers only ever see and manage their own packages' bookings and
  payments.
- User and profile management.
- Catering package management with validated, clamped list queries
  (search/category/sort/page/limit).
- Booking creation, detail lookup (`GET /api/bookings/:id` with ownership
  checks), status transitions and customer self-cancellation.
- Payment processing integration with SSLCommerz.
- Server-side payment verification (amount, currency and transaction-id checks
  before anything is marked Paid).
- Gemini AI assistant API.
- Aggregation-based analytics: status distribution, monthly revenue, popular
  packages, per-manager totals, completed bookings awaiting payment
  (`GET /api/admin/analytics`, `GET /api/analytics/manager`).
- Admin and manager operations.
- CORS configuration and API security, rate limiting on auth and AI routes.
- Health-check endpoint.

## NPM Packages Used

- `better-auth` — ^1.7.30
- `cors` — ^2.8.6
- `dotenv` — ^18.0.10
- `express` — ^5.3.0
- `mongodb` — ^7.10.1
- `zod` — ^4.6.7

## Environment Variables

Configure the following variables in the server .env file or Render dashboard:

- PORT
- NODE_ENV
- CLIENT_URL
- MONGODB_URI
- JWT_SECRET
- BETTER_AUTH_URL
- PUBLIC_API_URL
- SSLCOMMERZ_STORE_ID
- SSLCOMMERZ_STORE_PASSWORD
- SSLCOMMERZ_BASE_URL
- GEMINI_API_KEY
- GEMINI_MODEL

Never commit real credentials or secret keys to GitHub.
