require("dotenv").config();

const express = require("express");
const cors = require("cors");
const { z } = require("zod");
const { MongoClient, ObjectId } = require("mongodb");
const { createAuth, verifyPassword } = require("./auth");
const { toNodeHandler } = require("better-auth/node");

const app = express();

// Browser origins allowed to call the API. CLIENT_URL and CORS_ORIGIN may
// list several origins separated by commas, e.g.
//   CLIENT_URL=https://caterpro.vercel.app,https://caterpro-git-main.vercel.app
// so a production site and its Vercel preview deployments both work.
const EXTRA_ORIGINS = `${process.env.CLIENT_URL || ""},${process.env.CORS_ORIGIN || ""}`
  .split(",")
  .map((origin) => origin.trim().replace(/\/+$/, ""))
  .filter(Boolean);

app.use(cors({
  origin: (origin, callback) => {
    if (!origin || origin === "https://caterpro-client-bay.vercel.app" || /^http:\/\/localhost(:\d+)?$/.test(origin) ||
        origin.endsWith(".netlify.app") ||
        EXTRA_ORIGINS.includes(origin)) return callback(null, true);
    // Disallowed origin: no CORS headers, so the browser blocks the response
    // (instead of failing the request with a 500).
    callback(null, false);
  },
  credentials: true
}));

// Behind Render's HTTPS proxy the client IP must come from X-Forwarded-For,
// otherwise every request would be rate-limited as coming from the proxy.
if (process.env.NODE_ENV === "production") app.set("trust proxy", 1);

// BetterAuth resolves the client IP on its own for its own rate limiter. A
// proxy can forward a chain of addresses, which it refuses to interpret
// without trustedProxies and then falls back to ONE shared bucket for every
// client. Publish a single normalized address instead so authentication rate
// limiting stays per-client in production (same hop our own limiter uses).
app.use((req, res, next) => {
  const forwarded = req.headers["x-forwarded-for"];
  const first = (Array.isArray(forwarded) ? forwarded[0] : String(forwarded || "").split(",")[0])?.trim();
  req.headers["x-real-ip"] = first || req.socket?.remoteAddress || "";
  next();
});

app.use(express.json({ limit: "2mb" }));
// SSLCommerz posts callbacks as application/x-www-form-urlencoded
app.use(express.urlencoded({ extended: true }));

const PORT = process.env.PORT || 5000;

// ---------- SSLCommerz payment gateway (sandbox by default) ----------
// Credentials live only in server/.env and are never sent to any client.
const SSLCOMMERZ = {
  storeId: process.env.SSLCOMMERZ_STORE_ID || "",
  storePassword: process.env.SSLCOMMERZ_STORE_PASSWORD || "",
  baseUrl: (process.env.SSLCOMMERZ_BASE_URL || "https://sandbox.sslcommerz.com").replace(/\/+$/, ""),
  get configured() { return Boolean(this.storeId && this.storePassword); }
};
const CLIENT_URL = (process.env.CLIENT_URL || "http://localhost:3000").replace(/\/+$/, "");
const PUBLIC_API_URL = (process.env.PUBLIC_API_URL || `http://localhost:${PORT}`).replace(/\/+$/, "");
// Every payment session is initiated in Bangladeshi Taka; verification must
// confirm the gateway validated a BDT transaction.
const EXPECTED_CURRENCY = "BDT";

// In-memory sliding-window rate limiter (per route + client IP).
// Used on authentication and AI endpoints; resets on server restart.
function createRateLimiter({ windowMs, max }) {
  const hits = new Map();
  return (req, res, next) => {
    const forwarded = req.headers["x-forwarded-for"];
    const ip = (Array.isArray(forwarded) ? forwarded[0] : forwarded?.split(",")[0])?.trim() ||
      req.socket?.remoteAddress || "unknown";
    const key = `${req.method}:${req.originalUrl.split("?")[0]}:${ip}`;
    const now = Date.now();

    let entry = hits.get(key);
    if (!entry || now - entry.start >= windowMs) {
      entry = { start: now, count: 0 };
      hits.set(key, entry);
    }
    entry.count += 1;

    if (hits.size > 10000) {
      for (const [k, v] of hits) {
        if (now - v.start >= windowMs) hits.delete(k);
      }
    }

    if (entry.count > max) {
      const retryAfter = Math.max(1, Math.ceil((entry.start + windowMs - now) / 1000));
      res.set("Retry-After", String(retryAfter));
      return res.status(429).json({
        success: false,
        message: "Too many requests. Please wait a moment and try again."
      });
    }
    next();
  };
}

// Aligns with BetterAuth's own default windows (sign-in 25/min, sign-up 10/min)
const loginLimiter = createRateLimiter({ windowMs: 60_000, max: 20 });
const registerLimiter = createRateLimiter({ windowMs: 60_000, max: 10 });
const assistantLimiter = createRateLimiter({ windowMs: 60_000, max: 12 });

// ---------- Zod request validation ----------
// validateBody replaces req.body with the parsed (and stripped) value, so
// unknown fields (role, active, managerId, ...) can never reach a handler
// (mass-assignment prevention) and types are guaranteed.
function validateBody(schema) {
  return (req, res, next) => {
    const result = schema.safeParse(req.body ?? {});
    if (!result.success) {
      const issue = result.error.issues[0];
      const field = issue?.path?.join(".") || "body";
      return res.status(400).json({
        success: false,
        message: issue ? `${field}: ${issue.message}` : "Invalid request body"
      });
    }
    req.valid = result.data;
    next();
  };
}

const objectIdString = z.string().trim().regex(/^[0-9a-fA-F]{24}$/, "invalid id");

// NOTE: extra keys (role, active, ...) are intentionally stripped, not an
// error - signup must always succeed as a plain customer (see databaseHooks).
const registerSchema = z.object({
  name: z.string().trim().min(1).max(120),
  email: z.string().trim().min(3).max(254),
  password: z.string().min(8).max(128)
});

const loginSchema = z.object({
  email: z.string().trim().min(1).max(254),
  password: z.string().min(1).max(128)
});

// requestId is an optional client-generated idempotency key: one value per
// booking form session, so a double click, a page retry or a resubmit after a
// lost response reuses the same key and can never create a second booking.
const bookingCreateSchema = z.object({
  packageId: objectIdString,
  eventDate: z.string().trim().min(4).max(64),
  guests: z.coerce.number().int().min(1).max(100000),
  location: z.string().trim().min(1).max(200),
  notes: z.string().max(1000).optional(),
  requestId: z.string().trim().min(8).max(64)
    .regex(/^[A-Za-z0-9_-]+$/, "must be alphanumeric with - or _")
    .optional()
});

const paymentInitSchema = z.object({
  bookingId: objectIdString
});

const roleUpdateSchema = z.object({
  role: z.enum(["customer", "manager"])
});

const statusUpdateSchema = z.object({
  active: z.boolean()
});

const assistantSchema = z.object({
  message: z.string().min(1).max(2000),
  history: z.array(z.object({
    role: z.enum(["user", "assistant"]),
    content: z.string().min(1).max(2000)
  })).max(10).optional()
});

let db = null;
let authApi = null;
let nodeAuthHandler = null;

async function connectDB() {
  if (!process.env.MONGODB_URI) {
    console.error("MONGODB_URI is missing in .env");
    return;
  }

  try {
    const client = new MongoClient(process.env.MONGODB_URI, {
      serverSelectionTimeoutMS: 12000
    });
    await client.connect();
    db = client.db();
    console.log("MongoDB connected:", db.databaseName);

    // BetterAuth instance (official MongoDB adapter, existing users table)
    authApi = createAuth({ db, client });
    nodeAuthHandler = toNodeHandler(authApi);

    await db.collection("users").createIndex({ email: 1 }, { unique: true });
    await db.collection("packages").createIndex({ category: 1 });
    await db.collection("bookings").createIndex({ customerId: 1 });
    await db.collection("bookings").createIndex({ status: 1 });

    // Duplicate-submission backstop: one booking per client idempotency key.
    // (Legacy documents carry no requestId, so the partial index only applies
    // to new bookings and can never collide with existing data.)
    try {
      await db.collection("bookings").createIndex(
        { requestId: 1 },
        { unique: true, partialFilterExpression: { requestId: { $exists: true } }, name: "bookings_request_id_uidx" }
      );
    } catch (error) {
      console.warn("bookings index note:", error.message);
    }

    // Payment integrity: at most ONE paid payment per booking + unique tran ids
    // (database-level backstop against duplicate successful payments)
    try {
      await db.collection("payments").createIndex(
        { bookingId: 1 },
        { unique: true, partialFilterExpression: { status: "Paid" }, name: "payments_paid_booking_uidx" }
      );
      await db.collection("payments").createIndex(
        { tranId: 1 },
        { unique: true, partialFilterExpression: { tranId: { $exists: true } }, name: "payments_tran_id_uidx" }
      );
    } catch (error) {
      console.warn("payments index note:", error.message);
    }
  } catch (error) {
    console.error("MongoDB connection failed:", error.message);
    db = null;
    authApi = null;
    nodeAuthHandler = null;
  }
}

function database(req, res, next) {
  if (!db) return res.status(503).json({
    success: false,
    message: "Database unavailable. Check MongoDB connection."
  });
  next();
}

async function auth(req, res, next) {
  const token = req.headers.authorization?.split(" ")[1];
  if (!token) return res.status(401).json({ message: "Login required" });

  if (!db || !authApi) {
    return res.status(503).json({
      success: false,
      message: "Database unavailable. Check MongoDB connection."
    });
  }

  try {
    // BetterAuth session verification (bearer plugin reads the header)
    const session = await authApi.api.getSession({
      headers: { authorization: `Bearer ${token}` }
    });

    if (!session || !session.user) {
      return res.status(401).json({ message: "Invalid or expired token" });
    }

    // Always use the current database record, never stale session claims
    const user = await db.collection("users").findOne(
      { _id: new ObjectId(session.user.id) },
      { projection: { name: 1, email: 1, role: 1, active: 1 } }
    );

    if (!user) return res.status(401).json({ message: "Login required" });
    if (user.active === false) {
      return res.status(403).json({ message: "Account is deactivated" });
    }

    req.user = {
      id: user._id.toString(),
      email: user.email,
      name: user.name,
      role: user.role
    };
    next();
  } catch {
    res.status(401).json({ message: "Invalid or expired token" });
  }
}

function allow(...roles) {
  return (req, res, next) => {
    if (!roles.includes(req.user.role)) {
      return res.status(403).json({ message: "Permission denied" });
    }
    next();
  };
}

// BetterAuth throws APIError with a STRING status ("UNAUTHORIZED", "FORBIDDEN",
// ...). Numeric comparisons like `status >= 400` are false for those strings,
// so authentication failures used to fall through to a generic 500. Normalize
// to a numeric HTTP code (or null when the error is not an auth error).
function authStatusOf(error) {
  const raw = error?.status ?? error?.statusCode;
  if (typeof raw === "number" && raw >= 400 && raw < 600) return raw;
  const byName = {
    UNAUTHORIZED: 401,
    INVALID_EMAIL_OR_PASSWORD: 401,
    USER_NOT_FOUND: 401,
    EMAIL_NOT_FOUND: 401,
    INVALID_PASSWORD: 400,
    BAD_REQUEST: 400,
    VALIDATION_ERROR: 400,
    FORBIDDEN: 403,
    EMAIL_NOT_VERIFIED: 403,
    NOT_FOUND: 404,
    CONFLICT: 409,
    EMAIL_ALREADY_EXISTS: 409,
    TOO_MANY_REQUESTS: 429
  };
  return byName[String(raw || "").toUpperCase()] || null;
}

// Decodes the session when present but never rejects anonymous visitors.
// Used by public routes that behave differently for privileged users.
async function optionalAuth(req, res, next) {
  const token = req.headers.authorization?.split(" ")[1];
  if (!token || !db || !authApi) return next();
  try {
    const session = await authApi.api.getSession({
      headers: { authorization: `Bearer ${token}` }
    });
    if (session?.user) {
      const user = await db.collection("users").findOne(
        { _id: new ObjectId(session.user.id) },
        { projection: { name: 1, email: 1, role: 1, active: 1 } }
      );
      if (user && user.active !== false) {
        req.user = {
          id: user._id.toString(),
          email: user.email,
          name: user.name,
          role: user.role
        };
      }
    }
  } catch {
    // Invalid token = anonymous visitor
  }
  next();
}

function safeUser(user) {
  return {
    id: user._id,
    name: user.name,
    email: user.email,
    role: user.role,
    active: user.active !== false
  };
}

app.get("/", (req, res) => {
  res.json({ success: true, message: "Welcome to CaterPro API" });
});

app.get("/api/health", (req, res) => {
  res.json({
    success: true,
    server: "running",
    database: db ? "connected" : "disconnected",
    project: "CaterPro"
  });
});

// REGISTER (BetterAuth sign-up, wrapped to keep the existing API contract)
app.post("/api/auth/register", registerLimiter, validateBody(registerSchema), database, async (req, res) => {
  try {
    if (!authApi) return res.status(503).json({ message: "Auth service unavailable" });

    const { name, email, password } = req.valid;
    const normalizedEmail = email.toLowerCase();
    const existing = await db.collection("users").findOne({ email: normalizedEmail });
    if (existing) return res.status(409).json({ message: "Email already registered" });

    // Role and active flags are forced by databaseHooks.user.create.before,
    // so a crafted payload can never escalate privileges at sign-up.
    const result = await authApi.api.signUpEmail({
      body: { name: name.trim(), email: normalizedEmail, password }
    });

    res.status(201).json({
      success: true,
      token: result.token,
      user: {
        id: result.user.id,
        name: result.user.name,
        email: result.user.email,
        role: result.user.role || "customer",
        active: result.user.active !== false
      }
    });
  } catch (error) {
    const status = authStatusOf(error);
    if (status === 409 || /already exists|EMAIL_ALREADY_EXISTS/i.test(String(error?.message || ""))) {
      return res.status(409).json({ message: "Email already registered" });
    }
    if (status && status >= 400 && status < 500) {
      return res.status(status).json({ message: error?.body?.message || error?.message || "Registration failed" });
    }
    console.error("Register error:", error);
    res.status(500).json({ message: "Registration failed" });
  }
});

// LOGIN (BetterAuth email/password, wrapped to keep the existing API contract)
app.post("/api/auth/login", loginLimiter, validateBody(loginSchema), database, async (req, res) => {
  try {
    if (!authApi) return res.status(503).json({ message: "Auth service unavailable" });

    const { email, password } = req.valid;
    const normalizedEmail = String(email).toLowerCase();
    const existing = await db.collection("users").findOne({ email: normalizedEmail });

    if (!existing) {
      return res.status(401).json({ message: "Invalid email or password" });
    }
    if (existing.active === false) {
      return res.status(403).json({
        message: "Account is deactivated. Please contact the administrator."
      });
    }

    // Verify credentials through BetterAuth (creates a DB-backed session).
    // Legacy accounts (seeded users) keep the scrypt hash in users.salt/users.hash
    // and may have no BetterAuth credential record, or one with a stale
    // password. When the password matches the legacy hash, migrate the account
    // record to the "<salt>:<hash>" format BetterAuth verifies and retry once.
    let result;
    try {
      result = await authApi.api.signInEmail({
        body: { email: normalizedEmail, password: String(password) }
      });
    } catch (authError) {
      const legacyMatch = existing.salt && existing.hash &&
        verifyPassword({ hash: `${existing.salt}:${existing.hash}`, password: String(password) });
      if (!legacyMatch) throw authError;

      await db.collection("accounts").updateOne(
        { userId: existing._id, providerId: "credential" },
        {
          $set: { password: `${existing.salt}:${existing.hash}` },
          $setOnInsert: {
            accountId: String(existing._id),
            providerId: "credential",
            scope: "",
            createdAt: new Date()
          }
        },
        { upsert: true }
      );
      result = await authApi.api.signInEmail({
        body: { email: normalizedEmail, password: String(password) }
      });
    }

    res.json({ success: true, token: result.token, user: safeUser(existing) });
  } catch (error) {
    const status = authStatusOf(error);
    // Credential failures must never surface as 500: the login form shows
    // "Invalid email or password" for anything in the 401/400 family.
    if (status === 401 || status === 400 || status === 404) {
      return res.status(401).json({ message: "Invalid email or password" });
    }
    if (status) {
      return res.status(status).json({ message: error?.body?.message || error?.message || "Login failed" });
    }
    console.error("Login error:", error);
    res.status(500).json({ message: "Login failed" });
  }
});

// CURRENT USER
app.get("/api/auth/me", auth, database, async (req, res) => {
  try {
    if (!ObjectId.isValid(req.user.id)) {
      return res.status(401).json({ message: "Invalid or expired token" });
    }
    const user = await db.collection("users").findOne(
      { _id: new ObjectId(req.user.id) },
      { projection: { hash: 0, salt: 0, password: 0, passwordHash: 0 } }
    );
    if (!user) return res.status(404).json({ message: "User not found" });
    res.json({ success: true, user: safeUser(user) });
  } catch (error) {
    res.status(500).json({ message: error.message });
  }
});

// SIGN OUT (revokes the BetterAuth session server-side)
app.post("/api/auth/sign-out", async (req, res) => {
  try {
    const token = req.headers.authorization?.split(" ")[1];
    if (token && authApi) {
      await authApi.api.signOut({ headers: { authorization: `Bearer ${token}` } });
    }
    res.json({ success: true, message: "Signed out" });
  } catch {
    // Idempotent: an already-invalid session still counts as signed out
    res.json({ success: true, message: "Signed out" });
  }
});

// BetterAuth native endpoints (/sign-in/email, /sign-up/email, /get-session,
// /revoke-sessions, ...). Mounted after the CaterPro-specific routes above so
// those keep precedence; everything else under /api/auth is handled here.
app.use("/api/auth", (req, res) => {
  if (!nodeAuthHandler) {
    return res.status(503).json({ success: false, message: "Auth service unavailable" });
  }
  return nodeAuthHandler(req, res);
});

// PACKAGES
const PACKAGE_CATEGORIES = ["Wedding", "Corporate", "Birthday", "Private Dinner", "Other"];

// Zod schema for package create/update. Unknown fields are stripped
// (managerId, createdAt, _id... can never be injected via the body).
const packageBodySchema = z.object({
  name: z.string().trim().min(1).max(120),
  category: z.string().trim().min(1).max(60),
  price: z.coerce.number().positive().max(1000000),
  description: z.string().trim().max(2000).optional(),
  menu: z.array(z.string().trim().min(1).max(120)).max(100).optional(),
  image: z.string().trim().max(1000).optional(),
  active: z.boolean().optional()
});

function validatePackageBody(body, { partial = false } = {}) {
  const schema = partial ? packageBodySchema.partial() : packageBodySchema;
  const result = schema.safeParse(body ?? {});
  if (!result.success) {
    return {
      errors: result.error.issues.map(
        (issue) => `${issue.path.join(".") || "body"}: ${issue.message}`
      ),
      out: {}
    };
  }
  return { errors: [], out: result.data };
}

app.get("/api/packages", optionalAuth, database, async (req, res) => {
  try {
    const { search, category, sort = "newest", page = 1, limit = 9 } = req.query;

    // Privileged users may include inactive packages with ?all=true
    const privileged = req.user && ["admin", "manager"].includes(req.user.role);
    const includeAll = privileged &&
      (req.query.all === "true" || req.query.all === "1");

    // Never trust a stale token role for privileged listing
    if (includeAll && ObjectId.isValid(req.user.id)) {
      const requester = await db.collection("users").findOne(
        { _id: new ObjectId(req.user.id) },
        { projection: { role: 1, active: 1 } }
      );
      if (!requester || requester.active === false ||
          !["admin", "manager"].includes(requester.role)) {
        return res.status(403).json({ message: "Permission denied" });
      }
    }

    const filter = includeAll ? {} : { active: { $ne: false } };

    // ?mine=true returns only the requesting user's own packages
    if (req.query.mine === "true" && req.user && ObjectId.isValid(req.user.id)) {
      filter.managerId = req.user.id;
    }

    if (category) filter.category = String(category);
    if (search) {
      // Escape regex metacharacters: a search like "(.*" must be literal text,
      // never an invalid pattern that crashes the query.
      const escaped = String(search).replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
      filter.name = { $regex: escaped, $options: "i" };
    }

    const sortOption = sort === "price-low"
      ? { price: 1 }
      : sort === "price-high"
      ? { price: -1 }
      : { createdAt: -1 };

    // Query params arrive as strings (and may be garbage): clamp instead of
    // letting NaN reach skip()/limit(), which would throw a 500.
    const requestedPage = Number.parseInt(String(page), 10);
    const requestedLimit = Number.parseInt(String(limit), 10);
    const currentPage = Number.isFinite(requestedPage) && requestedPage > 1 ? requestedPage : 1;
    const pageSize = Number.isFinite(requestedLimit) && requestedLimit > 0
      ? Math.min(50, requestedLimit)
      : 9;

    const [items, total] = await Promise.all([
      db.collection("packages")
        .find(filter)
        .sort(sortOption)
        .skip((currentPage - 1) * pageSize)
        .limit(pageSize)
        .toArray(),
      db.collection("packages").countDocuments(filter)
    ]);

    res.json({
      success: true,
      data: items,
      pagination: {
        page: currentPage,
        limit: pageSize,
        total,
        pages: Math.ceil(total / pageSize)
      }
    });
  } catch (error) {
    res.status(500).json({ message: error.message });
  }
});

app.get("/api/packages/:id", database, async (req, res) => {
  if (!ObjectId.isValid(req.params.id)) {
    return res.status(400).json({ message: "Invalid package ID" });
  }
  const item = await db.collection("packages").findOne({
    _id: new ObjectId(req.params.id)
  });
  if (!item) return res.status(404).json({ message: "Package not found" });
  res.json({ success: true, data: item });
});

app.post("/api/packages", auth, allow("admin", "manager"), database, async (req, res) => {
  try {
    const { errors, out } = validatePackageBody(req.body);
    if (errors.length) {
      return res.status(400).json({ message: errors.join(". ") });
    }

    const item = {
      ...out,
      menu: out.menu || [],
      description: out.description || "",
      image: out.image || "",
      managerId: req.user.id,
      active: true,
      createdAt: new Date()
    };

    const result = await db.collection("packages").insertOne(item);
    res.status(201).json({ success: true, data: { ...item, _id: result.insertedId } });
  } catch (error) {
    res.status(500).json({ message: error.message });
  }
});

app.put("/api/packages/:id", auth, allow("admin", "manager"), database, async (req, res) => {
  try {
    if (!ObjectId.isValid(req.params.id)) {
      return res.status(400).json({ message: "Invalid package ID" });
    }

    const existing = await db.collection("packages").findOne({
      _id: new ObjectId(req.params.id)
    });
    if (!existing) return res.status(404).json({ message: "Package not found" });

    // Managers may only edit their own packages; admins may edit any
    if (req.user.role === "manager" &&
        String(existing.managerId || "") !== req.user.id) {
      return res.status(403).json({
        message: "You can only edit packages you created"
      });
    }

    const { errors, out } = validatePackageBody(req.body, { partial: true });
    if (errors.length) {
      return res.status(400).json({ message: errors.join(". ") });
    }
    if (Object.keys(out).length === 0) {
      return res.status(400).json({ message: "No valid fields to update" });
    }

    const result = await db.collection("packages").updateOne(
      { _id: new ObjectId(req.params.id) },
      { $set: { ...out, updatedAt: new Date() } }
    );
    if (!result.matchedCount) return res.status(404).json({ message: "Package not found" });
    res.json({ success: true, message: "Package updated" });
  } catch (error) {
    res.status(500).json({ message: error.message });
  }
});

app.delete("/api/packages/:id", auth, allow("admin", "manager"), database, async (req, res) => {
  try {
    if (!ObjectId.isValid(req.params.id)) {
      return res.status(400).json({ message: "Invalid package ID" });
    }

    const existing = await db.collection("packages").findOne({
      _id: new ObjectId(req.params.id)
    });
    if (!existing) return res.status(404).json({ message: "Package not found" });

    // Managers may only delete their own packages; admins may delete any
    if (req.user.role === "manager" &&
        String(existing.managerId || "") !== req.user.id) {
      return res.status(403).json({
        message: "You can only delete packages you created"
      });
    }

    const result = await db.collection("packages").deleteOne({
      _id: new ObjectId(req.params.id)
    });
    if (!result.deletedCount) return res.status(404).json({ message: "Package not found" });
    res.json({ success: true, message: "Package deleted" });
  } catch (error) {
    res.status(500).json({ message: error.message });
  }
});

// BOOKINGS
const BOOKING_STATUSES = ["Pending", "Confirmed", "Rejected", "Preparation", "In Progress", "Completed", "Cancelled"];
const NON_TERMINAL_STATUSES = ["Pending", "Confirmed", "Preparation", "In Progress"];
const BOOKING_TRANSITIONS = {
  "Pending": ["Pending", "Confirmed", "Rejected", "Cancelled"],
  "Confirmed": [...NON_TERMINAL_STATUSES, "Completed", "Rejected", "Cancelled"],
  "Preparation": [...NON_TERMINAL_STATUSES, "Completed", "Rejected", "Cancelled"],
  "In Progress": [...NON_TERMINAL_STATUSES, "Completed", "Rejected", "Cancelled"],
  "Completed": ["Completed"],
  "Rejected": ["Rejected", "Pending"],
  "Cancelled": ["Cancelled", "Pending"]
};

function allowedTransitions(from) {
  // Unknown/legacy status: accept any valid status so records stay manageable
  return BOOKING_TRANSITIONS[from] || BOOKING_STATUSES;
}

// Booking visibility follows package ownership: a manager may see and manage
// bookings of packages they own plus the customer-facing unowned packages
// (no managerId). Bookings of packages owned by OTHER managers are excluded.
async function foreignPackageIdsFor(user) {
  if (user.role !== "manager") return [];
  const foreign = await db.collection("packages")
    .find({ managerId: { $nin: [null, "", user.id] } }, { projection: { _id: 1 } })
    .toArray();
  return foreign.map((p) => String(p._id));
}

// True when the booking's package belongs to a different manager.
async function isForeignToManager(user, booking) {
  const foreignIds = await foreignPackageIdsFor(user);
  return foreignIds.includes(String(booking.packageId));
}

app.post("/api/bookings", auth, allow("customer"), database,
  validateBody(bookingCreateSchema),
  async (req, res) => {
  try {
    const { packageId, eventDate, guests, location, notes, requestId } = req.valid;

    const parsedDate = new Date(eventDate);
    if (Number.isNaN(parsedDate.getTime())) {
      return res.status(400).json({ message: "Invalid event date" });
    }

    const bookings = db.collection("bookings");

    // Duplicate-submission guard #1: the client reuses one requestId per form
    // session, so a double click or a resubmit after a lost response returns
    // the booking that was already created instead of a second one. Scoped to
    // the caller so a leaked key can never expose someone else's booking.
    if (requestId) {
      const existing = await bookings.findOne({ requestId, customerId: req.user.id });
      if (existing) {
        return res.status(200).json({
          success: true,
          duplicate: true,
          message: "This booking was already submitted.",
          data: existing
        });
      }
    }

    const [selectedPackage, customer] = await Promise.all([
      db.collection("packages").findOne({
        _id: new ObjectId(packageId),
        active: { $ne: false }
      }),
      db.collection("users").findOne(
        { _id: new ObjectId(req.user.id) },
        { projection: { name: 1, email: 1 } }
      )
    ]);

    if (!selectedPackage) return res.status(404).json({ message: "Package not found" });

    // Duplicate-submission guard #2: an identical booking (same customer,
    // package, date and venue) inside a short window is a re-submit, not a
    // second event. Catches double-submits from clients that send no
    // requestId. eventDate is part of the match so two genuinely different
    // events are never collapsed.
    const recent = await bookings.findOne({
      customerId: req.user.id,
      packageId,
      eventDate: parsedDate,
      location: location.trim(),
      createdAt: { $gte: new Date(Date.now() - 30_000) }
    });
    if (recent) {
      return res.status(200).json({
        success: true,
        duplicate: true,
        message: "This booking was already submitted.",
        data: recent
      });
    }

    // Totals are always calculated server-side: package price x guest count
    const booking = {
      customerId: req.user.id,
      customerName: customer?.name || "",
      customerEmail: customer?.email || "",
      packageId,
      packageName: selectedPackage.name,
      eventDate: parsedDate,
      guests: Number(guests),
      location: location.trim(),
      notes: notes || "",
      pricePerGuest: selectedPackage.price,
      totalPrice: selectedPackage.price * Number(guests),
      status: "Pending",
      paymentStatus: "Unpaid",
      progress: "Pending",
      ...(requestId ? { requestId } : {}),
      createdAt: new Date()
    };

    let result;
    try {
      result = await bookings.insertOne(booking);
    } catch (error) {
      // Unique requestId index fired: either a concurrent request with our key
      // won the race, or the key belongs to another customer. Only the owner
      // ever gets the stored booking back; a foreign key is a clean conflict.
      if (error?.code === 11000 && requestId) {
        const winner = await bookings.findOne({ requestId, customerId: req.user.id });
        if (winner) {
          return res.status(200).json({
            success: true,
            duplicate: true,
            message: "This booking was already submitted.",
            data: winner
          });
        }
        return res.status(409).json({
          message: "That submission key is already in use. Please reload the page and try again."
        });
      }
      throw error;
    }

    res.status(201).json({
      success: true,
      data: { ...booking, _id: result.insertedId }
    });
  } catch (error) {
    res.status(500).json({ message: error.message });
  }
});

app.get("/api/bookings", auth, database, async (req, res) => {
  try {
    const filter = {};
    if (req.user.role === "customer") {
      filter.customerId = req.user.id;
    } else if (req.user.role === "manager") {
      // Managers see their own packages' bookings plus unowned ones - never
      // another manager's bookings.
      const foreignIds = await foreignPackageIdsFor(req.user);
      if (foreignIds.length) filter.packageId = { $nin: foreignIds };
    }

    if (req.query.status !== undefined && req.query.status !== "") {
      if (!BOOKING_STATUSES.includes(req.query.status)) {
        return res.status(400).json({ message: "Invalid booking status filter" });
      }
      filter.status = req.query.status;
    }

    const search = String(req.query.search || "").trim();
    if (search) {
      const escaped = search.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
      const regex = { $regex: escaped, $options: "i" };
      filter.$or = [
        { packageName: regex },
        { location: regex },
        { customerName: regex },
        { customerEmail: regex },
        { customerId: regex },
        { notes: regex }
      ];
    }

    const bookings = await db.collection("bookings")
      .find(filter)
      .sort({ createdAt: -1 })
      .toArray();

    // Attach customer and package details for management views
    const customerIds = [...new Set(bookings.map((b) => String(b.customerId)))]
      .filter((id) => ObjectId.isValid(id))
      .map((id) => new ObjectId(id));
    const packageIds = [...new Set(bookings.map((b) => String(b.packageId)))]
      .filter((id) => ObjectId.isValid(id))
      .map((id) => new ObjectId(id));

    const [customers, packages] = await Promise.all([
      customerIds.length
        ? db.collection("users").find(
            { _id: { $in: customerIds } },
            { projection: { name: 1, email: 1, role: 1 } }
          ).toArray()
        : [],
      packageIds.length
        ? db.collection("packages").find(
            { _id: { $in: packageIds } },
            { projection: { name: 1, category: 1, price: 1, image: 1 } }
          ).toArray()
        : []
    ]);

    const customerMap = new Map(customers.map((c) => [c._id.toString(), c]));
    const packageMap = new Map(packages.map((p) => [p._id.toString(), p]));

    const enriched = bookings.map((b) => {
      const customer = customerMap.get(String(b.customerId));
      const pkg = packageMap.get(String(b.packageId));
      return {
        ...b,
        customer: customer
          ? { name: customer.name, email: customer.email }
          : null,
        customerName: b.customerName || customer?.name || "",
        customerEmail: b.customerEmail || customer?.email || "",
        package: pkg || null,
        packageName: b.packageName || pkg?.name || ""
      };
    });

    res.json({ success: true, data: enriched });
  } catch (error) {
    res.status(500).json({ message: error.message });
  }
});

// BOOKING DETAIL - the /booking/[id] page loads one booking here. Ownership
// rules match the list view: customers only their own, managers only bookings
// of their own or unowned packages, admins everything. Out-of-scope bookings
// answer 404 so their existence is never leaked.
app.get("/api/bookings/:id", auth, database, async (req, res) => {
  try {
    if (!ObjectId.isValid(req.params.id)) {
      return res.status(400).json({ message: "Invalid booking ID" });
    }
    const booking = await db.collection("bookings").findOne({
      _id: new ObjectId(req.params.id)
    });
    if (!booking) return res.status(404).json({ message: "Booking not found" });

    if (req.user.role === "customer" && String(booking.customerId) !== req.user.id) {
      return res.status(404).json({ message: "Booking not found" });
    }
    if (req.user.role === "manager" && await isForeignToManager(req.user, booking)) {
      return res.status(404).json({ message: "Booking not found" });
    }

    const [customer, pkg] = await Promise.all([
      ObjectId.isValid(String(booking.customerId))
        ? db.collection("users").findOne(
            { _id: new ObjectId(String(booking.customerId)) },
            { projection: { name: 1, email: 1, role: 1 } }
          )
        : null,
      ObjectId.isValid(String(booking.packageId))
        ? db.collection("packages").findOne(
            { _id: new ObjectId(String(booking.packageId)) },
            { projection: { name: 1, category: 1, price: 1, image: 1, managerId: 1 } }
          )
        : null
    ]);

    res.json({
      success: true,
      data: {
        ...booking,
        customer: customer ? { name: customer.name, email: customer.email } : null,
        customerName: booking.customerName || customer?.name || "",
        customerEmail: booking.customerEmail || customer?.email || "",
        package: pkg || null,
        packageName: booking.packageName || pkg?.name || ""
      }
    });
  } catch (error) {
    res.status(500).json({ message: error.message });
  }
});

app.patch("/api/bookings/:id/status", auth, allow("admin", "manager"), database,
  validateBody(z.object({ status: z.enum(BOOKING_STATUSES) })),
  async (req, res) => {
  try {
    const { status } = req.valid;

    if (!ObjectId.isValid(req.params.id)) {
      return res.status(400).json({ message: "Invalid booking ID" });
    }

    const booking = await db.collection("bookings").findOne({
      _id: new ObjectId(req.params.id)
    });
    if (!booking) return res.status(404).json({ message: "Booking not found" });

    // Managers may only manage bookings of their own or unowned packages
    if (req.user.role === "manager" && await isForeignToManager(req.user, booking)) {
      return res.status(403).json({ message: "You can only manage bookings for your own packages" });
    }

    const current = booking.status || "Pending";
    if (!allowedTransitions(current).includes(status)) {
      return res.status(400).json({
        message: `Invalid status transition: ${current} → ${status}`
      });
    }

    if (status === current) {
      return res.json({ success: true, message: "Booking status unchanged" });
    }

    // Only status fields are updated; totals are never touched here
    const result = await db.collection("bookings").updateOne(
      { _id: new ObjectId(req.params.id) },
      { $set: { status, progress: status, updatedAt: new Date() } }
    );

    if (!result.matchedCount) return res.status(404).json({ message: "Booking not found" });
    res.json({ success: true, message: "Booking status updated" });
  } catch (error) {
    res.status(500).json({ message: error.message });
  }
});

// CUSTOMER CANCEL - the booking owner may cancel their own booking while it
// is still Pending or Confirmed; admins may cancel any. Managers keep using
// the status endpoint (already scoped to their packages).
app.patch("/api/bookings/:id/cancel", auth, database, async (req, res) => {
  try {
    if (!ObjectId.isValid(req.params.id)) {
      return res.status(400).json({ message: "Invalid booking ID" });
    }
    const booking = await db.collection("bookings").findOne({
      _id: new ObjectId(req.params.id)
    });
    if (!booking) return res.status(404).json({ message: "Booking not found" });

    const isOwner = String(booking.customerId) === req.user.id;
    if (!isOwner && req.user.role !== "admin") {
      return res.status(404).json({ message: "Booking not found" });
    }
    if (!["Pending", "Confirmed"].includes(booking.status)) {
      return res.status(400).json({
        message: `A ${booking.status} booking cannot be cancelled`
      });
    }

    const result = await db.collection("bookings").updateOne(
      { _id: booking._id, status: { $in: ["Pending", "Confirmed"] } },
      { $set: { status: "Cancelled", updatedAt: new Date() } }
    );
    if (!result.matchedCount) {
      return res.status(409).json({ message: "Booking status changed, please refresh" });
    }
    const updated = await db.collection("bookings").findOne({ _id: booking._id });
    res.json({ success: true, message: "Booking cancelled", data: updated });
  } catch (error) {
    res.status(500).json({ message: error.message });
  }
});

// ================= SSLCommerz payment gateway =================
// Flow: POST /api/payments (init) -> gateway page -> browser returns to
// /api/payments/success|fail|cancel -> server verifies val_id with the
// gateway validator BEFORE any payment or booking is marked paid.

function gatewayEndpoint(path) {
  return `${SSLCOMMERZ.baseUrl}${path}`;
}

async function gatewayPost(url, params) {
  const form = new URLSearchParams();

  for (const [key, value] of Object.entries(params)) {
    if (value !== undefined && value !== null) {
      form.append(key, String(value));
    }
  }

  const response = await fetch(url, {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: form,
    signal: AbortSignal.timeout(20000)
  });

  const responseText = await response.text();

  let result;
  try {
    result = JSON.parse(responseText);
  } catch {
    result = {
      status: "ERROR",
      failedreason: "Invalid gateway response"
    };
  }

  const gatewayStatus = String(result.status || "UNKNOWN");
  const failedReason = String(result.failedreason || "")
    .replace(/[\r\n]/g, " ")
    .slice(0, 200);

  if (!response.ok || gatewayStatus.toUpperCase() !== "SUCCESS") {
    console.error("SSLCommerz initialization diagnostic:", {
      httpStatus: response.status,
      gatewayStatus,
      failedReason: failedReason || "Not provided",
      responseType: response.headers.get("content-type") || "unknown"
    });
  }

  return result;
}

// Server-side transaction verification (never trust the browser callback alone)
async function verifyGatewayTransaction(valId) {
  const url = new URL(gatewayEndpoint("/validator/api/validationserverAPI.php"));
  url.searchParams.set("val_id", valId);
  url.searchParams.set("store_id", SSLCOMMERZ.storeId);
  url.searchParams.set("store_passwd", SSLCOMMERZ.storePassword);
  url.searchParams.set("format", "json");
  const response = await fetch(url, { signal: AbortSignal.timeout(20000) });
  const text = await response.text();
  try { return JSON.parse(text); } catch { return null; }
}

function paymentPublicView(p) {
  return {
    _id: p._id,
    bookingId: p.bookingId,
    amount: p.amount,
    status: p.status,
    tranId: p.tranId || null,
    method: p.method,
    createdAt: p.createdAt,
    verifiedAt: p.verifiedAt || null,
    cardType: p.cardType || null,
    bankName: p.bankName || null,
    valId: p.valId || null,
    bankTranId: p.bankTranId || null
  };
}

// Browser callbacks get a redirect; API/test callers (format=json or
// accept: application/json) get JSON.
function callbackResponse(req, res, payload, paymentStatus, httpStatus = 200) {
  const wantsJson = req.query.format === "json" ||
    String(req.get("accept") || "").includes("application/json");
  if (wantsJson) return res.status(httpStatus).json(payload);
  const query = new URLSearchParams({ payment: paymentStatus });
  if (payload.tranId) query.set("tran_id", String(payload.tranId));
  return res.redirect(302, `${CLIENT_URL}/customer?${query.toString()}`);
}

// Atomically mark paid: conditional update makes duplicate callbacks no-ops,
// and at most one Paid payment can ever exist per booking.
async function markPaymentVerified(payment, verification) {
  const updated = await db.collection("payments").updateOne(
    { _id: payment._id, status: { $ne: "Paid" } },
    {
      $set: {
        status: "Paid",
        valId: verification.val_id || null,
        bankTranId: verification.bank_tran_id || null,
        cardType: verification.cardType || verification.card_type || null,
        bankName: verification.bank_name || null,
        currency: verification.currency || "BDT",
        verifiedAt: new Date(),
        updatedAt: new Date()
      }
    }
  );
  if (updated.modifiedCount > 0 && ObjectId.isValid(String(payment.bookingId))) {
    await db.collection("bookings").updateOne(
      { _id: new ObjectId(payment.bookingId), paymentStatus: { $ne: "Paid" } },
      {
        $set: {
          paymentStatus: "Paid",
          transactionId: verification.bank_tran_id || verification.val_id || null,
          paidAt: new Date()
        }
      }
    );
  }
  return updated.modifiedCount > 0;
}

// Full verification pipeline shared by success callback and IPN.
async function verifyAndComplete(payment, valId) {
  if (!SSLCOMMERZ.configured) {
    return {
      ok: false,
      httpStatus: 503,
      message: "Gateway verification unavailable: SSLCOMMERZ_STORE_ID and SSLCOMMERZ_STORE_PASSWORD are not set in server/.env"
    };
  }
  if (!valId) return { ok: false, httpStatus: 400, message: "Missing verification id (val_id)" };

  const verification = await verifyGatewayTransaction(String(valId));
  const status = String(verification?.status || "").toUpperCase();
  if (status !== "VALID" && status !== "VALIDATED") {
    return {
      ok: false,
      httpStatus: 402,
      message: `Gateway verification failed (${verification?.status || "no response"}) - payment not confirmed`
    };
  }

  // Transaction ID: the gateway must be confirming THIS payment, so a val_id
  // lifted from another transaction can never release our booking.
  const reportedTranId = verification.tran_id ?? verification.tranId;
  if (reportedTranId !== undefined && reportedTranId !== null &&
      String(reportedTranId) !== String(payment.tranId)) {
    console.warn(`Payment tranId mismatch for ${payment.tranId}: gateway says ${reportedTranId}`);
    return { ok: false, httpStatus: 409, message: "Gateway transaction id does not match this payment - rejected" };
  }

  if (verification.amount !== undefined && verification.amount !== null &&
      Math.abs(Number(verification.amount) - Number(payment.amount)) > 0.01) {
    console.warn(`Payment amount mismatch for ${payment.tranId}: expected ${payment.amount}, gateway says ${verification.amount}`);
    return { ok: false, httpStatus: 409, message: "Verified amount does not match the booking total - payment rejected" };
  }

  // Currency: every session is initiated in BDT, so a different currency means
  // the verification describes some other transaction. If the gateway omits the
  // field we log it and rely on the tranId + amount checks rather than block a
  // legitimate payment on a field we cannot read.
  const reportedCurrency = verification.currency ?? verification.currency_code;
  if (reportedCurrency !== undefined && reportedCurrency !== null &&
      String(reportedCurrency).toUpperCase() !== EXPECTED_CURRENCY) {
    console.warn(`Payment currency mismatch for ${payment.tranId}: expected ${EXPECTED_CURRENCY}, gateway says ${reportedCurrency}`);
    return { ok: false, httpStatus: 409, message: `Verified currency does not match ${EXPECTED_CURRENCY} - payment rejected` };
  }
  if (reportedCurrency === undefined || reportedCurrency === null) {
    console.warn(`Payment ${payment.tranId}: gateway returned no currency field (tranId and amount matched)`);
  }

  await markPaymentVerified(payment, verification);
  return { ok: true, httpStatus: 200, message: "Payment verified successfully" };
}

async function handlePaymentSuccess(req, res) {
  try {
    const tranId = req.body?.tran_id || req.query?.tran_id;
    const valId = req.body?.val_id || req.query?.val_id;
    if (!tranId) {
      return callbackResponse(req, res, { success: false, message: "Missing transaction id" }, "failed", 400);
    }
    const payment = await db.collection("payments").findOne({ tranId: String(tranId) });
    if (!payment) {
      return callbackResponse(req, res, { success: false, message: "Transaction not found" }, "failed", 404);
    }
    // Idempotent: a second success callback never double-applies
    if (payment.status === "Paid") {
      return callbackResponse(
        req, res,
        { success: true, message: "Payment already verified", tranId, data: paymentPublicView(payment) },
        "success", 200
      );
    }

    const result = await verifyAndComplete(payment, valId);
    return callbackResponse(
      req, res,
      { success: result.ok, message: result.message, tranId },
      result.ok ? "success" : "failed",
      result.httpStatus
    );
  } catch (error) {
    console.error("Payment success callback error:", error.message);
    return callbackResponse(req, res, { success: false, message: "Payment verification error" }, "failed", 500);
  }
}

// forceJson: server-to-server callers (IPN) must always get a JSON body and a
// real status code - a 302 redirect to the storefront would be meaningless to
// the gateway and would hide the outcome from its retry logic.
async function handlePaymentFailure(req, res, status, label, forceJson = false) {
  try {
    const tranId = req.body?.tran_id || req.query?.tran_id;
    if (!tranId) {
      if (forceJson) return res.status(400).json({ success: false, message: "Missing transaction id" });
      return callbackResponse(req, res, { success: false, message: "Missing transaction id" }, "failed", 400);
    }
    const payment = await db.collection("payments").findOne({ tranId: String(tranId) });
    if (!payment) {
      if (forceJson) return res.status(404).json({ success: false, message: "Transaction not found" });
      return callbackResponse(req, res, { success: false, message: "Transaction not found" }, "failed", 404);
    }
    // Never downgrade a verified or already-terminal payment
    if (!["Paid", "Failed", "Cancelled"].includes(payment.status)) {
      await db.collection("payments").updateOne(
        { _id: payment._id, status: { $ne: "Paid" } },
        {
          $set: {
            status,
            failureReason: String(req.body?.error || req.body?.failedreason || req.body?.error_Reason || label),
            updatedAt: new Date()
          }
        }
      );
    }
    const payload = { success: false, message: `Payment ${label}`, tranId };
    if (forceJson) return res.status(200).json(payload);
    return callbackResponse(
      req, res,
      payload,
      status === "Cancelled" ? "cancelled" : "failed",
      200
    );
  } catch (error) {
    console.error(`Payment ${label} callback error:`, error.message);
    if (forceJson) return res.status(500).json({ success: false, message: "Callback error" });
    return callbackResponse(req, res, { success: false, message: "Callback error" }, "failed", 500);
  }
}

// IPN: server-to-server notification, always answered with JSON.
async function handlePaymentIpn(req, res) {
  try {
    const tranId = req.body?.tran_id || req.query?.tran_id;
    const valId = req.body?.val_id || req.query?.val_id;
    const status = String(req.body?.status || req.query?.status || "").toUpperCase();
    if (!tranId) return res.status(400).json({ success: false, message: "Missing transaction id" });

    const payment = await db.collection("payments").findOne({ tranId: String(tranId) });
    if (!payment) return res.status(404).json({ success: false, message: "Transaction not found" });
    if (payment.status === "Paid") {
      return res.status(200).json({ success: true, message: "Payment already verified" });
    }

    if (status === "FAILED") {
      await handlePaymentFailure(req, res, "Failed", "failed", true);
      return;
    }
    if (status === "CANCELLED") {
      await handlePaymentFailure(req, res, "Cancelled", "cancelled", true);
      return;
    }
    if (valId) {
      const result = await verifyAndComplete(payment, valId);
      return res.status(result.httpStatus).json({ success: result.ok, message: result.message });
    }
    return res.status(400).json({ success: false, message: "Unrecognized IPN payload" });
  } catch (error) {
    console.error("Payment IPN error:", error.message);
    return res.status(500).json({ success: false, message: "IPN processing error" });
  }
}

// PAYMENT INITIALIZATION: only after service completion; no advance payment.
// Amount is always taken from the booking record (server-side calculation).
app.post("/api/payments", auth, allow("customer"), database,
  validateBody(paymentInitSchema),
  async (req, res) => {
  try {
    const { bookingId } = req.valid;

    const booking = await db.collection("bookings").findOne({
      _id: new ObjectId(bookingId),
      customerId: req.user.id
    });

    if (!booking) return res.status(404).json({ message: "Booking not found" });
    if (booking.status !== "Completed") {
      return res.status(400).json({ message: "Payment is allowed only after service completion" });
    }
    if (booking.paymentStatus === "Paid") {
      return res.status(409).json({ message: "This booking is already paid" });
    }

    // Credentials are only needed to contact the gateway; business-rule checks
    // above run first so callers always get the precise reason they can't pay.
    if (!SSLCOMMERZ.configured) {
      return res.status(503).json({
        success: false,
        message: "Payment gateway is not configured. Add SSLCOMMERZ_STORE_ID and SSLCOMMERZ_STORE_PASSWORD (sandbox credentials from https://developer.sslcommerz.com/) to server/.env."
      });
    }

    const payments = db.collection("payments");
    const amount = Number(booking.totalPrice); // server-side amount only

    // Reuse an in-flight payment instead of piling up duplicates
    let payment = await payments.findOne({
      bookingId: String(bookingId),
      status: { $in: ["Initiated", "Pending"] }
    });
    const tranId = payment?.tranId ||
      `CATP${Date.now()}${Math.random().toString(16).slice(2, 8)}`.toUpperCase();

    if (payment) {
      await payments.updateOne(
        { _id: payment._id },
        { $set: { amount, updatedAt: new Date() } }
      );
    } else {
      const doc = {
        bookingId: String(bookingId),
        customerId: req.user.id,
        amount,
        method: "SSLCommerz",
        status: "Initiated",
        tranId,
        createdAt: new Date(),
        updatedAt: new Date()
      };
      const inserted = await payments.insertOne(doc);
      payment = { ...doc, _id: inserted.insertedId };
    }

    const init = await gatewayPost(gatewayEndpoint("/gwprocess/v4/api.php"), {
      store_id: SSLCOMMERZ.storeId,
      store_passwd: SSLCOMMERZ.storePassword,
      total_amount: amount.toFixed(2),
      currency: "BDT",
      tran_id: tranId,
      success_url: `${PUBLIC_API_URL}/api/payments/success?tran_id=${tranId}`,
      fail_url: `${PUBLIC_API_URL}/api/payments/fail?tran_id=${tranId}`,
      cancel_url: `${PUBLIC_API_URL}/api/payments/cancel?tran_id=${tranId}`,
      ipn_url: `${PUBLIC_API_URL}/api/payments/ipn`,
      cus_name: req.user.name || "Customer",
      cus_email: req.user.email,
      cus_add1: "Dhaka",
      cus_city: "Dhaka",
      cus_country: "Bangladesh",
      cus_phone: "01700000000",
      shipping_method: "NO",
      product_name: booking.event || booking.packageName || "Catering service",
      product_category: "Catering",
      product_profile: "non-physical-goods",
      value_a: String(payment._id),
      value_b: String(bookingId)
    });

    const gatewayUrl = init.GatewayPageURL || init.redirectGatewayURL ||
      init.redirectGatewayURLNoEncrypt;

    if (String(init.status || "").toUpperCase() !== "SUCCESS" || !gatewayUrl) {
      await payments.updateOne(
        { _id: payment._id },
        {
          $set: {
            status: "Init Failed",
            failureReason: String(init.failedreason || init.status || "Gateway error"),
            updatedAt: new Date()
          }
        }
      );
      return res.status(502).json({
        success: false,
        message: `Gateway initialization failed: ${init.failedreason || init.status || "no redirect URL"}`
      });
    }

    await payments.updateOne(
      { _id: payment._id },
      {
        $set: {
          status: "Initiated",
          sessionKey: init.sessionkey || null,
          gatewayUrl,
          updatedAt: new Date()
        }
      }
    );

    res.status(201).json({
      success: true,
      message: "Redirecting to payment gateway",
      data: { paymentId: String(payment._id), tranId, amount, gatewayUrl }
    });
  } catch (error) {
    if (error?.name === "AbortError" || error?.name === "TimeoutError") {
      return res.status(504).json({ success: false, message: "Payment gateway timed out. Please try again." });
    }
    if (error?.name === "TypeError" && /fetch/i.test(String(error.message))) {
      console.error("Payment gateway fetch diagnostic:", {
        name: error?.name,
        causeCode: error?.cause?.code || "unknown"
      });
      return res.status(502).json({ success: false, message: "Payment gateway is unreachable" });
    }
    console.error("Payment init error:", error.message);
    res.status(500).json({ message: "Payment initialization failed" });
  }
});

app.get("/api/payments", auth, database, async (req, res) => {
  try {
    let filter = {};
    if (req.user.role === "customer") {
      filter = { customerId: req.user.id };
    } else if (req.user.role === "manager") {
      // Managers only see payments of bookings they may manage (their own or
      // unowned packages) - never another manager's bookings.
      const foreignIds = await foreignPackageIdsFor(req.user);
      const foreignBookings = foreignIds.length
        ? await db.collection("bookings").find(
            { packageId: { $in: foreignIds } },
            { projection: { _id: 1 } }
          ).toArray()
        : [];
      const foreignBookingIds = foreignBookings.map((b) => String(b._id));
      filter = foreignBookingIds.length ? { bookingId: { $nin: foreignBookingIds } } : {};
    }
    const data = await db.collection("payments").find(filter)
      .sort({ createdAt: -1 }).toArray();

    // Attach booking context for display (own bookings only for customers)
    const bookingIds = [...new Set(
      data.map((p) => String(p.bookingId)).filter((id) => ObjectId.isValid(id))
    )];
    const bookings = bookingIds.length
      ? await db.collection("bookings").find(
          { _id: { $in: bookingIds.map((id) => new ObjectId(id)) } },
          { projection: { packageName: 1, eventDate: 1, status: 1, paymentStatus: 1 } }
        ).toArray()
      : [];
    const byId = new Map(bookings.map((b) => [b._id.toString(), b]));

    res.json({
      success: true,
      data: data.map((p) => ({
        ...paymentPublicView(p),
        booking: byId.get(String(p.bookingId)) || null
      }))
    });
  } catch (error) {
    res.status(500).json({ message: error.message });
  }
});

// Gateway callbacks (browser redirects arrive as form POST; query also works)
app.all("/api/payments/success", database, handlePaymentSuccess);
app.all("/api/payments/fail", database, (req, res) => handlePaymentFailure(req, res, "Failed", "failed"));
app.all("/api/payments/cancel", database, (req, res) => handlePaymentFailure(req, res, "Cancelled", "cancelled"));
app.all("/api/payments/ipn", database, handlePaymentIpn);

// ================= AI Catering Assistant (Gemini, backend only) =================
// The GEMINI_API_KEY never leaves the server; the browser only ever sees
// the model's reply. Package data comes from MongoDB - never invented.

async function callGemini(systemInstruction, contents) {
  const apiKey = process.env.GEMINI_API_KEY;
  const models = (process.env.GEMINI_MODEL ||
    "gemini-3.5-flash-lite")
    .split(",")
    .map((m) => m.trim())
    .filter(Boolean);

  let lastFailure = null;
  for (const model of models) {
    let response;
    try {
      response = await fetch(
        `https://generativelanguage.googleapis.com/v1beta/models/${model}:generateContent`,
        {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            "x-goog-api-key": apiKey
          },
          body: JSON.stringify({
            systemInstruction: { parts: [{ text: systemInstruction }] },
            contents,
            generationConfig: { temperature: 0.6, maxOutputTokens: 1024 }
          }),
          signal: AbortSignal.timeout(30000)
        }
      );
    } catch (error) {
      lastFailure = error;
      break; // network-level failure: another model name won't help
    }

    if (response.status === 404) {
      // Model not available for this key - fall through to the next candidate
      lastFailure = new Error(`model ${model} not available (404)`);
      continue;
    }

    const raw = await response.text();
    let data;
    try { data = JSON.parse(raw); } catch { data = null; }

    if (!response.ok) {
      const reason = data?.error?.message || `HTTP ${response.status}`;
      const error = new Error(`Gemini ${model}: ${reason}`);
      error.permanent = response.status !== 429 && response.status < 500;
      throw error;
    }

    const text = data?.candidates?.[0]?.content?.parts
      ?.map((part) => part.text || "")
      .join("") || "";
    if (text.trim()) return text.trim();
    lastFailure = new Error(`Gemini ${model} returned an empty response`);
  }

  throw lastFailure || new Error("Gemini request failed");
}

app.post("/api/assistant/chat", assistantLimiter, validateBody(assistantSchema), database, async (req, res) => {
  try {
    const { message, history } = req.valid;

    // ---- input validation (schema guarantees shape; trim defensively) ----
    const cleanMessage = message.trim();
    if (!cleanMessage) {
      return res.status(400).json({
        success: false,
        message: "A non-empty 'message' is required."
      });
    }
    const cleanHistory = Array.isArray(history)
      ? history.slice(-10).map((m) => ({ role: m.role, content: m.content.slice(0, 2000) }))
      : [];

    if (!process.env.GEMINI_API_KEY) {
      return res.status(503).json({
        success: false,
        message: "The AI assistant is not configured. Add GEMINI_API_KEY to server/.env to enable it."
      });
    }

    // ---- real package data from MongoDB ----
    const packages = await db.collection("packages")
      .find(
        { active: { $ne: false } },
        { projection: { name: 1, category: 1, price: 1, description: 1, menu: 1 } }
      )
      .limit(50)
      .toArray();

    const packageDigest = packages.map((p, index) => ({
      id: index + 1,
      name: p.name,
      category: p.category,
      pricePerPersonBdt: p.price,
      description: p.description,
      menu: Array.isArray(p.menu) ? p.menu : []
    }));

    const systemInstruction = [
      "You are the CaterPro catering assistant. CaterPro is a catering service management",
      "platform where customers browse packages and book catering for events.",
      "",
      "STRICT RULES:",
      "- ONLY recommend packages from the live package list provided below. Never invent",
      "  packages, prices, menus or availability.",
      "- All prices are per person in Bangladeshi Taka (BDT, ৳).",
      "- Estimated event cost = pricePerPersonBdt x number of guests. Show this math when",
      "  the user gives a guest count or budget.",
      "- If nothing fits the budget or guest count, say so honestly and suggest adjusting.",
      "- Answer questions about event types (wedding, corporate, birthday, private dinner),",
      "  guest counts, budgets and food preferences. Keep replies concise and friendly.",
      "- If asked for something outside catering/packages, politely steer back.",
      "",
      `LIVE PACKAGE DATA (from CaterPro database, ${packageDigest.length} active packages):`,
      JSON.stringify(packageDigest, null, 2)
    ].join("\n");

    const contents = [
      ...cleanHistory.map((m) => ({
        role: m.role === "assistant" ? "model" : "user",
        parts: [{ text: m.content }]
      })),
      { role: "user", parts: [{ text: cleanMessage }] }
    ];

    const reply = await callGemini(systemInstruction, contents);

    res.json({
      success: true,
      data: { reply, packageCount: packageDigest.length }
    });
  } catch (error) {
    if (error?.name === "AbortError" || error?.name === "TimeoutError") {
      return res.status(504).json({
        success: false,
        message: "The AI service timed out. Please try again."
      });
    }
    // Never leak upstream details or the API key to the client
    console.error("Assistant error:", String(error.message || error).slice(0, 300));
    res.status(502).json({
      success: false,
      message: error?.permanent
        ? "The AI assistant rejected the request. Please rephrase and try again."
        : "The AI assistant is temporarily unavailable. Please try again shortly."
    });
  }
});

// ---------- Analytics aggregations (real data, computed in MongoDB) ----------
// Each helper runs an aggregation pipeline on the backend; nothing is
// estimated on the client. `match` scopes the pipeline (admin = all docs,
// manager = own + unowned package bookings).

const PACKAGE_LOOKUP = {
  from: "packages",
  let: { pid: "$packageId" },
  pipeline: [
    // bookings.packageId is a STRING while packages._id is an ObjectId, so the
    // comparison converts the package id instead of the booking field (which
    // could be malformed and throw).
    { $match: { $expr: { $eq: [{ $toString: "$_id" }, "$$pid"] } } },
    { $project: { name: 1, category: 1, managerId: 1 } }
  ],
  as: "pkg"
};

async function aggStatusDistribution(match) {
  return db.collection("bookings").aggregate([
    { $match: match },
    { $group: { _id: "$status", count: { $sum: 1 } } },
    { $sort: { count: -1 } }
  ]).toArray();
}

async function aggMonthlyRevenue(paymentMatch) {
  return db.collection("payments").aggregate([
    { $match: paymentMatch },
    { $group: {
        _id: { year: { $year: "$createdAt" }, month: { $month: "$createdAt" } },
        revenue: { $sum: { $ifNull: ["$amount", 0] } },
        payments: { $sum: 1 }
      } },
    { $sort: { "_id.year": 1, "_id.month": 1 } }
  ]).toArray();
}

async function aggPopularPackages(match, limit = 5) {
  return db.collection("bookings").aggregate([
    { $match: match },
    { $group: {
        _id: "$packageId",
        bookings: { $sum: 1 },
        revenue: { $sum: { $ifNull: ["$totalPrice", 0] } }
      } },
    { $lookup: PACKAGE_LOOKUP },
    { $unwind: { path: "$pkg", preserveNullAndEmptyArrays: true } },
    { $project: {
        packageId: "$_id",
        name: { $ifNull: ["$pkg.name", "Deleted package"] },
        category: { $ifNull: ["$pkg.category", ""] },
        bookings: 1,
        revenue: 1
      } },
    { $sort: { bookings: -1, revenue: -1 } },
    { $limit: limit }
  ]).toArray();
}

async function aggManagerTotals(match) {
  return db.collection("bookings").aggregate([
    { $match: match },
    { $lookup: PACKAGE_LOOKUP },
    { $unwind: { path: "$pkg", preserveNullAndEmptyArrays: true } },
    { $group: {
        _id: { $ifNull: ["$pkg.managerId", "unowned"] },
        bookings: { $sum: 1 },
        revenue: { $sum: { $ifNull: ["$totalPrice", 0] } },
        completed: { $sum: { $cond: [{ $eq: ["$status", "Completed"] }, 1, 0] } },
        pending: { $sum: { $cond: [{ $eq: ["$status", "Pending"] }, 1, 0] } }
      } },
    { $sort: { bookings: -1 } }
  ]).toArray();
}

async function aggBookingTotals(match) {
  const rows = await db.collection("bookings").aggregate([
    { $match: match },
    { $group: {
        _id: null,
        bookings: { $sum: 1 },
        value: { $sum: { $ifNull: ["$totalPrice", 0] } },
        completed: { $sum: { $cond: [{ $eq: ["$status", "Completed"] }, 1, 0] } },
        completedAwaitingPayment: { $sum: { $cond: [
          { $and: [
            { $eq: ["$status", "Completed"] },
            { $ne: ["$paymentStatus", "Paid"] }
          ] }, 1, 0
        ] } }
      } }
  ]).toArray();
  return rows[0] || { bookings: 0, value: 0, completed: 0, completedAwaitingPayment: 0 };
}

// ADMIN: overview analytics
app.get("/api/admin/analytics", auth, allow("admin"), database, async (req, res) => {
  try {
    const [roleCounts, packages, activePackages, bookings, payments,
           statusDistribution, monthlyRevenue, popularPackages, managerTotals,
           bookingTotals] = await Promise.all([
      db.collection("users").aggregate([
        { $group: { _id: "$role", count: { $sum: 1 } } }
      ]).toArray(),
      db.collection("packages").countDocuments(),
      db.collection("packages").countDocuments({ active: { $ne: false } }),
      db.collection("bookings").find(
        {},
        { projection: { status: 1, totalPrice: 1, createdAt: 1 } }
      ).sort({ createdAt: -1 }).toArray(),
      db.collection("payments").find().toArray(),
      aggStatusDistribution({}),
      aggMonthlyRevenue({ status: "Paid" }),
      aggPopularPackages({}, 5),
      aggManagerTotals({}),
      aggBookingTotals({})
    ]);

    const countOf = (role) =>
      roleCounts.find((r) => r._id === role)?.count || 0;

    const bookingsByStatus = {};
    BOOKING_STATUSES.forEach((s) => { bookingsByStatus[s] = 0; });
    bookings.forEach((b) => {
      const s = b.status || "Pending";
      bookingsByStatus[s] = (bookingsByStatus[s] || 0) + 1;
    });

    const paidPayments = payments.filter((p) => p.status === "Paid");
    const revenue = paidPayments.reduce((sum, p) => sum + Number(p.amount || 0), 0);
    const pendingValue = bookings
      .filter((b) => b.status === "Pending")
      .reduce((sum, b) => sum + Number(b.totalPrice || 0), 0);

    // Per-manager totals: join manager ids to user names (null = unowned)
    const managerIds = managerTotals
      .map((m) => m._id)
      .filter((id) => id !== "unowned" && ObjectId.isValid(String(id)));
    const managers = managerIds.length
      ? await db.collection("users").find(
          { _id: { $in: managerIds.map((id) => new ObjectId(String(id))) } },
          { projection: { name: 1, email: 1 } }
        ).toArray()
      : [];
    const managerById = new Map(managers.map((m) => [m._id.toString(), m]));
    const perManager = managerTotals.map((m) => ({
      managerId: m._id === "unowned" ? null : String(m._id),
      manager: m._id === "unowned"
        ? null
        : (managerById.get(String(m._id))
            ? { name: managerById.get(String(m._id)).name, email: managerById.get(String(m._id)).email }
            : null),
      bookings: m.bookings,
      revenue: m.revenue,
      completed: m.completed,
      pending: m.pending
    }));

    res.json({
      success: true,
      data: {
        users: roleCounts.reduce((sum, r) => sum + r.count, 0),
        customers: countOf("customer"),
        managers: countOf("manager"),
        admins: countOf("admin"),
        packages,
        activePackages,
        bookings: bookings.length,
        bookingsByStatus,
        statusDistribution,
        pendingBookings: bookingsByStatus.Pending || 0,
        pendingValue,
        revenue,
        monthlyRevenue,
        popularPackages,
        managerStats: perManager,
        completedBookings: bookingTotals.completed,
        completedAwaitingPayment: bookingTotals.completedAwaitingPayment,
        payments: payments.length,
        paidPayments: paidPayments.length,
        recentBookings: bookings.slice(0, 5)
      }
    });
  } catch (error) {
    res.status(500).json({ message: error.message });
  }
});

// MANAGER: analytics scoped to the bookings this manager may manage
// (own packages + customer-facing unowned packages). Admins may call it too
// and see everything.
app.get("/api/analytics/manager", auth, allow("admin", "manager"), database, async (req, res) => {
  try {
    const match = {};
    if (req.user.role === "manager") {
      const foreignIds = await foreignPackageIdsFor(req.user);
      if (foreignIds.length) match.packageId = { $nin: foreignIds };
    }

    const [statusDistribution, popularPackages, totals, ownedPackages] = await Promise.all([
      aggStatusDistribution(match),
      aggPopularPackages(match, 5),
      aggBookingTotals(match),
      req.user.role === "manager"
        ? db.collection("packages").countDocuments({ managerId: req.user.id })
        : db.collection("packages").countDocuments()
    ]);

    // Monthly revenue from the Paid payments of the scoped bookings
    const scopedIds = (await db.collection("bookings")
      .find(match, { projection: { _id: 1 } })
      .toArray())
      .map((b) => String(b._id));
    const monthlyRevenue = scopedIds.length
      ? await aggMonthlyRevenue({ status: "Paid", bookingId: { $in: scopedIds } })
      : [];

    res.json({
      success: true,
      data: {
        scope: req.user.role === "manager" ? "manager" : "all",
        bookings: totals.bookings,
        value: totals.value,
        completedBookings: totals.completed,
        completedAwaitingPayment: totals.completedAwaitingPayment,
        ownedPackages,
        statusDistribution,
        monthlyRevenue,
        popularPackages
      }
    });
  } catch (error) {
    res.status(500).json({ message: error.message });
  }
});// =============== ADMIN USER MANAGEMENT ===============

// Shape user records for API responses - never expose credentials
function publicUser(user) {
  return {
    _id: user._id.toString(),
    name: user.name || "",
    email: user.email || "",
    role: user.role || "customer",
    active: user.active !== false,
    createdAt: user.createdAt || null,
    updatedAt: user.updatedAt || null
  };
}

// Get customers and managers
app.get("/api/admin/users", auth, allow("admin"), database, async (req, res) => {
  try {
    const role = req.query.role;
    const filter = {};

    if (role && ["customer", "manager", "admin"].includes(role)) {
      filter.role = role;
    }

    const search = String(req.query.search || "").trim();
    if (search) {
      const escaped = search.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
      const regex = { $regex: escaped, $options: "i" };
      filter.$or = [{ name: regex }, { email: regex }];
    }

    const users = await db.collection("users")
      .find(filter, {
        projection: {
          hash: 0,
          salt: 0,
          password: 0,
          passwordHash: 0
        }
      })
      .sort({ createdAt: -1 })
      .toArray();

    res.json({
      success: true,
      total: users.length,
      users: users.map(publicUser)
    });
  } catch (error) {
    console.error("Admin users error:", error);
    res.status(500).json({ message: "Failed to load users" });
  }
});

// Change customer/manager role
app.patch("/api/admin/users/:id/role", auth, allow("admin"), database,
  validateBody(roleUpdateSchema),
  async (req, res) => {
  try {
    const { role } = req.valid;

    if (!ObjectId.isValid(req.params.id)) {
      return res.status(400).json({ message: "Invalid user ID" });
    }

    const result = await db.collection("users").updateOne(
      { _id: new ObjectId(req.params.id), role: { $ne: "admin" } },
      { $set: { role, updatedAt: new Date() } }
    );

    if (!result.matchedCount) {
      return res.status(404).json({ message: "User not found or protected" });
    }

    res.json({ success: true, message: "User role updated" });
  } catch (error) {
    console.error("Role update error:", error);
    res.status(500).json({ message: "Failed to update role" });
  }
});

// Activate/deactivate a customer or manager
app.patch("/api/admin/users/:id/status", auth, allow("admin"), database,
  validateBody(statusUpdateSchema),
  async (req, res) => {
  try {
    const { active } = req.valid;

    if (!ObjectId.isValid(req.params.id)) {
      return res.status(400).json({ message: "Invalid user ID" });
    }

    const result = await db.collection("users").updateOne(
      { _id: new ObjectId(req.params.id), role: { $ne: "admin" } },
      { $set: { active, updatedAt: new Date() } }
    );

    if (!result.matchedCount) {
      return res.status(404).json({ message: "User not found or protected" });
    }

    res.json({ success: true, message: active ? "User activated" : "User deactivated" });
  } catch (error) {
    console.error("User status error:", error);
    res.status(500).json({ message: "Failed to update user status" });
  }
});

// Delete a customer or manager
app.delete("/api/admin/users/:id", auth, allow("admin"), database, async (req, res) => {
  try {
    if (!ObjectId.isValid(req.params.id)) {
      return res.status(400).json({ message: "Invalid user ID" });
    }

    const target = await db.collection("users").findOne({
      _id: new ObjectId(req.params.id)
    });

    if (!target || !["customer", "manager"].includes(target.role)) {
      return res.status(404).json({ message: "Customer or manager not found" });
    }

    // Never silently destroy booking history: block deletion when
    // bookings or payments still reference this user.
    const [bookingCount, paymentCount] = await Promise.all([
      db.collection("bookings").countDocuments({ customerId: req.params.id }),
      db.collection("payments").countDocuments({ customerId: req.params.id })
    ]);

    if (bookingCount > 0 || paymentCount > 0) {
      return res.status(409).json({
        message:
          `Cannot delete: this user has ${bookingCount} booking(s) and ` +
          `${paymentCount} payment record(s). Deactivate the account instead ` +
          "to preserve booking history."
      });
    }

    const result = await db.collection("users").deleteOne({
      _id: new ObjectId(req.params.id),
      role: { $in: ["customer", "manager"] }
    });

    if (!result.deletedCount) {
      return res.status(404).json({ message: "Customer or manager not found" });
    }

    res.json({ success: true, message: "User deleted" });
  } catch (error) {
    console.error("User delete error:", error);
    res.status(500).json({ message: "Failed to delete user" });
  }
});

// ======================================================

// JSON 404 for unknown API routes (must come after all route definitions)
app.use((req, res) => res.status(404).json({ message: "API route not found" }));

// JSON error handler - never leak stack traces to clients
app.use((err, req, res, next) => {
  const status = err.status || err.statusCode || 500;
  if (status >= 500) console.error("Server error:", err.message);
  res.status(status).json({
    message: status >= 500 && process.env.NODE_ENV === "production"
      ? "Internal server error"
      : err.message || "Something went wrong"
  });
});

// Connect first so BetterAuth is ready before the first request,
// then start listening (connectDB never throws - it degrades to db=null).
connectDB().finally(() => {
  app.listen(PORT, () => {
    console.log(`CaterPro API running at http://localhost:${PORT}`);
    if (!process.env.JWT_SECRET) {
      console.warn("WARNING: JWT_SECRET is not set - BetterAuth will use an unstable secret.");
    }
  });
});
