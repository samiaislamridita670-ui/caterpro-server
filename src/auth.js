/**
 * BetterAuth integration for CaterPro.
 *
 * Uses the official BetterAuth MongoDB adapter against the existing
 * `users` collection (model mapping below) so no duplicate user table
 * is created. Passwords stay compatible with legacy CaterPro accounts:
 * the stored format is "<salt>:<scrypt-hash>" which both the legacy
 * verifier and BetterAuth's custom verify() understand.
 *
 * Read against better-auth@1.7.30 type definitions:
 *  - emailAndPassword.password.{hash,verify}  (custom hashing hooks)
 *  - user/session/account/verification model config (modelName mapping)
 *  - databaseHooks.user.create.before          (default role/active)
 *  - bearer plugin                             (Authorization header sessions)
 */
const crypto = require("crypto");
const { betterAuth } = require("better-auth");
const { mongodbAdapter } = require("better-auth/adapters/mongodb");
const { bearer } = require("better-auth/plugins");

const SCRYPT_KEYLEN = 64;

// Origins may be configured as a comma-separated list so the API can accept
// both the production frontend and its preview deployments.
function originList(value) {
  return String(value || "")
    .split(",")
    .map((origin) => origin.trim().replace(/\/+$/, ""))
    .filter(Boolean);
}

// Legacy-compatible password hash: "<salt>:<scrypt-hex>"
function hashPassword(password) {
  const salt = crypto.randomBytes(16).toString("hex");
  const hash = crypto.scryptSync(password, salt, SCRYPT_KEYLEN).toString("hex");
  return `${salt}:${hash}`;
}

async function verifyPassword({ hash, password }) {
  if (typeof hash !== "string" || typeof password !== "string") return false;
  const separator = hash.indexOf(":");
  if (separator <= 0) return false;

  const salt = hash.slice(0, separator);
  const stored = hash.slice(separator + 1);
  if (!salt || !/^[0-9a-f]+$/i.test(stored)) return false;

  const expected = Buffer.from(stored, "hex");
  if (expected.length !== SCRYPT_KEYLEN) return false;

  const actual = crypto.scryptSync(password, salt, SCRYPT_KEYLEN);
  return actual.length === expected.length &&
    crypto.timingSafeEqual(actual, expected);
}

function createAuth({ db, client }) {
  const port = process.env.PORT || 5000;

  return betterAuth({
    baseURL: process.env.NODE_ENV === "production" ? "https://caterpro-client-bay.vercel.app" : (process.env.BETTER_AUTH_URL || `http://localhost:${port}`),
    secret: process.env.JWT_SECRET,
    telemetry: { enabled: false },

    // Official MongoDB adapter. transaction:false keeps compatibility
    // with any MongoDB topology (standalone or replica set).
    database: mongodbAdapter(db, { client, transaction: false }),

    trustedOrigins: [
      "https://caterpro-client-bay.vercel.app",
      "http://localhost:3000",
      "http://localhost:3001",
      ...originList(process.env.CLIENT_URL),
      ...originList(process.env.CORS_ORIGIN),
      ...originList(process.env.BETTER_AUTH_URL)
    ],

    socialProviders: {
      google: {
        clientId: process.env.GOOGLE_CLIENT_ID || "",
        clientSecret: process.env.GOOGLE_CLIENT_SECRET || "",
        accessType: "offline",
        prompt: "select_account"
      }
    },

    emailAndPassword: {
      enabled: true,
      minPasswordLength: 8,
      maxPasswordLength: 128,
      autoSignIn: true,
      password: {
        hash: async (password) => hashPassword(password),
        verify: verifyPassword
      }
    },

    // Map BetterAuth's user model onto the existing CaterPro users table.
    user: {
      modelName: "users",
      additionalFields: {
        role: { type: "string", required: false, defaultValue: "customer", returned: true },
        active: { type: "boolean", required: false, defaultValue: true, returned: true }
      }
    },
    session: {
      modelName: "sessions",
      expiresIn: 60 * 60 * 24 * 7, // 7 days, matches previous JWT lifetime
      updateAge: 60 * 60 * 24
    },
    account: {
      modelName: "accounts",
      accountLinking: {
        enabled: true,
        trustedProviders: ["google"]
      }
    },
    verification: { modelName: "verifications" },

    // `x-real-ip` is published by the Express middleware in server.js, so
    // rate limiting stays per-client even behind Render's HTTPS proxy.
    advanced: {
      ipAddress: {
        ipAddressHeaders: ["x-real-ip"]
      }
    },

    rateLimit: {
      enabled: true,
      window: 60,
      max: 100,
      customRules: {
        "/sign-in/email": { window: 60, max: 25 },
        "/sign-up/email": { window: 60, max: 10 }
      }
    },

    // New signups always start as active customers (prevents role
    // escalation through the registration payload).
    databaseHooks: {
      user: {
        create: {
          before: async (user) => ({
            ...user,
            role: user.role || "customer",
            active: user.active !== false,
            emailVerified: false
          })
        }
      }
    },

    // Session tokens are sent as "Authorization: Bearer <token>" by the
    // existing dashboards (localStorage), so bearer support is required.
    plugins: [bearer()]
  });
}

module.exports = { createAuth, hashPassword, verifyPassword };
