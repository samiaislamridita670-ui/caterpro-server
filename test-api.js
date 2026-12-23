/**
 * CaterPro API integration test suite.
 *
 * Runs against the locally running server (default http://localhost:5000).
 * Only creates temporary records tagged with a unique run id and removes
 * them at the end. Real user data is never modified or deleted.
 *
 * Usage:  node test-api.js [baseUrl]
 */
require("dotenv").config();
const { MongoClient, ObjectId } = require("mongodb");

const BASE = process.argv[2] || `http://localhost:${process.env.PORT || 5000}`;
const RUN_ID = `apitest-${Date.now()}`;
const TEMP_EMAIL = `${RUN_ID}@example.test`;

// Admin credentials: env override with seed.js defaults (same demo account)
const ADMIN_EMAIL = process.env.ADMIN_EMAIL || "admin@caterpro.com";
const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD || "Admin@123456";

const results = [];
let failures = 0;

function record(name, ok, detail = "") {
  results.push({ name, ok, detail });
  if (!ok) failures++;
  console.log(`${ok ? "PASS" : "FAIL"}  ${name}${detail ? ` - ${detail}` : ""}`);
}

async function api(path, { method = "GET", token, body, expect, origin } = {}) {
  const headers = { "Content-Type": "application/json" };
  if (token) headers.Authorization = `Bearer ${token}`;
  // BetterAuth's native endpoints validate the Origin header (browsers send
  // it automatically); pass a trusted origin when calling them directly.
  if (origin) headers.Origin = origin;
  const res = await fetch(`${BASE}${path}`, {
    method,
    headers,
    body: body === undefined ? undefined : JSON.stringify(body)
  });
  let data = null;
  try { data = await res.json(); } catch { /* non-JSON body */ }
  if (expect !== undefined && res.status !== expect) {
    throw new Error(`${method} ${path} expected ${expect}, got ${res.status}: ${JSON.stringify(data)}`);
  }
  return { status: res.status, data };
}

function assert(condition, message) {
  if (!condition) throw new Error(message);
}

async function main() {
  console.log(`CaterPro API tests against ${BASE}`);
  console.log(`Run id: ${RUN_ID}\n`);

  const created = { userId: null, customerId: null, packageId: null, bookingId: null };
  let adminToken = null;
  let customerToken = null;
  let adminId = null;
  let usedExistingPackageId = null;
  let usedExistingPackagePrice = null;
  // Set by the manager-scoping test, reused by the analytics cross-check
  let scopeManager = null;
  let scopeBookingAId = null;
  let scopeBookingBId = null;

  try {
    // ---------- 1. MongoDB connection ----------
    try {
      const h = await api("/api/health", { expect: 200 });
      assert(h.data.database === "connected", `database status: ${h.data.database}`);
      record("1. MongoDB connection", true, "database connected");
    } catch (e) { record("1. MongoDB connection", false, e.message); }

    // ---------- 2. Admin login ----------
    try {
      const r = await api("/api/auth/login", {
        method: "POST",
        body: { email: ADMIN_EMAIL, password: ADMIN_PASSWORD },
        expect: 200
      });
      assert(r.data.token, "no token returned");
      adminToken = r.data.token;
      assert(r.data.user.role === "admin", `role is ${r.data.user.role}`);
      record("2. Admin login", true, `role=${r.data.user.role}`);
    } catch (e) { record("2. Admin login", false, e.message); }

    // ---------- 3. Admin authentication (/api/auth/me + admin-only route) ----------
    try {
      const me = await api("/api/auth/me", { token: adminToken, expect: 200 });
      assert(me.data.user.role === "admin", "me.role is not admin");
      adminId = String(me.data.user.id);
      await api("/api/admin/analytics", { token: adminToken, expect: 200 });
      record("3. Admin authentication", true, "/api/auth/me + /api/admin/analytics");
    } catch (e) { record("3. Admin authentication", false, e.message); }

    // ---------- 4. Customer listing (+ no credential leakage) ----------
    let tempCreated = false;
    try {
      const r = await api("/api/auth/register", {
        method: "POST",
        body: { name: "API Test Customer", email: TEMP_EMAIL, password: "TestPass@123" },
        expect: 201
      });
      customerToken = r.data.token;
      created.customerId = String(r.data.user.id);
      tempCreated = true;

      const list = await api("/api/admin/users?role=customer", { token: adminToken, expect: 200 });
      assert(Array.isArray(list.data.users), "users is not an array");
      assert(list.data.users.some((u) => u.email === TEMP_EMAIL), "temp customer missing from list");

      const raw = JSON.stringify(list.data);
      assert(!raw.includes('"hash"') && !raw.includes('"salt"') &&
             !raw.includes('"password"') && !raw.includes('"passwordHash"'),
             "credential fields leaked in response");
      record("4. Customer listing", true, `${list.data.users.length} customers, no credential fields`);
    } catch (e) { record("4. Customer listing", false, e.message); }

    // ---------- 5. Manager listing ----------
    try {
      const list = await api("/api/admin/users?role=manager", { token: adminToken, expect: 200 });
      assert(Array.isArray(list.data.users), "users is not an array");
      assert(list.data.users.every((u) => u.role === "manager"), "role filter not applied");
      const search = await api(`/api/admin/users?search=${encodeURIComponent(RUN_ID)}`, {
        token: adminToken, expect: 200
      });
      assert(search.data.users.some((u) => u.email === TEMP_EMAIL), "search by email failed");
      record("5. Manager listing + search", true, `${list.data.users.length} managers, search OK`);
    } catch (e) { record("5. Manager listing + search", false, e.message); }

    // ---------- 6. User role update ----------
    try {
      const toManager = await api(`/api/admin/users/${created.customerId}/role`, {
        method: "PATCH", token: adminToken, body: { role: "manager" }, expect: 200
      });
      assert(toManager.data.success, "no success flag");
      const back = await api(`/api/admin/users/${created.customerId}/role`, {
        method: "PATCH", token: adminToken, body: { role: "customer" }, expect: 200
      });
      assert(back.data.success, "no success flag");

      const badRole = await api(`/api/admin/users/${created.customerId}/role`, {
        method: "PATCH", token: adminToken, body: { role: "superuser" }, expect: 400
      });
      assert(badRole.status === 400, "invalid role accepted");

      const adminProtected = await api(`/api/admin/users/${adminId}/role`, {
        method: "PATCH", token: adminToken, body: { role: "customer" }, expect: 404
      });
      assert(adminProtected.status === 404, "admin role change was not blocked");
      record("6. User role update", true, "role changes OK, invalid role 400, admin protected");
    } catch (e) { record("6. User role update", false, e.message); }

    // ---------- 7. User activation/deactivation ----------
    try {
      await api(`/api/admin/users/${created.customerId}/status`, {
        method: "PATCH", token: adminToken, body: { active: false }, expect: 200
      });

      const denied = await api("/api/auth/login", {
        method: "POST",
        body: { email: TEMP_EMAIL, password: "TestPass@123" },
        expect: 403
      });
      assert(denied.status === 403, "inactive account could log in");

      const tokenDenied = await api("/api/auth/me", { token: customerToken, expect: 403 });
      assert(tokenDenied.status === 403, "inactive account token still worked");

      await api(`/api/admin/users/${created.customerId}/status`, {
        method: "PATCH", token: adminToken, body: { active: true }, expect: 200
      });
      const ok = await api("/api/auth/login", {
        method: "POST",
        body: { email: TEMP_EMAIL, password: "TestPass@123" },
        expect: 200
      });
      customerToken = ok.data.token;
      record("7. User activation/deactivation", true, "inactive login + token blocked, reactivate OK");
    } catch (e) { record("7. User activation/deactivation", false, e.message); }

    // ---------- 8. Package creation ----------
    try {
      const bad = await api("/api/packages", {
        method: "POST", token: adminToken, body: { category: "Wedding", price: -5 }, expect: 400
      });
      assert(bad.status === 400, "invalid package accepted");

      const r = await api("/api/packages", {
        method: "POST", token: adminToken,
        body: {
          name: `${RUN_ID} Package`,
          category: "Corporate",
          price: 777,
          description: "Temporary package created by API tests.",
          menu: ["Test Curry", "Test Rice"]
        },
        expect: 201
      });
      created.packageId = String(r.data.data._id);
      assert(r.data.data.price === 777, "price not stored as number");

      const noAuth = await api("/api/packages", {
        method: "POST", body: { name: "X", category: "Y", price: 1 }, expect: 401
      });
      assert(noAuth.status === 401, "anonymous package create allowed");
      record("8. Package creation", true, "created, validation 400, anon 401");
    } catch (e) { record("8. Package creation", false, e.message); }

    // ---------- 9. Package editing ----------
    try {
      const r = await api(`/api/packages/${created.packageId}`, {
        method: "PUT", token: adminToken,
        body: {
          price: 888,
          category: "Birthday",
          description: "Updated by API tests.",
          menu: ["Updated Dish"]
        },
        expect: 200
      });
      assert(r.data.success, "no success flag");

      const check = await api(`/api/packages/${created.packageId}`, { expect: 200 });
      assert(check.data.data.price === 888, `price is ${check.data.data.price}`);
      assert(check.data.data.category === "Birthday", "category not updated");
      assert(check.data.data.description === "Updated by API tests.", "description not updated");
      assert(Array.isArray(check.data.data.menu) && check.data.data.menu[0] === "Updated Dish",
             "menu not updated");

      const invalid = await api(`/api/packages/${created.packageId}`, {
        method: "PUT", token: adminToken, body: { price: "abc" }, expect: 400
      });
      assert(invalid.status === 400, "invalid price accepted");
      record("9. Package editing", true, "price/category/description/menu updated, invalid 400");
    } catch (e) { record("9. Package editing", false, e.message); }

    // ---------- 10. Package deletion (+ access control) ----------
    try {
      const customerDelete = await api(`/api/packages/${created.packageId}`, {
        method: "DELETE", token: customerToken, expect: 403
      });
      assert(customerDelete.status === 403, "customer could delete a package");

      // Public listing must not show inactive packages
      await api(`/api/packages/${created.packageId}`, {
        method: "PUT", token: adminToken, body: { active: false }, expect: 200
      });
      const publicList = await api("/api/packages?limit=50", { expect: 200 });
      assert(!publicList.data.data.some((p) => String(p._id) === created.packageId),
             "inactive package visible publicly");
      const adminList = await api("/api/packages?limit=50&all=true", {
        token: adminToken, expect: 200
      });
      assert(adminList.data.data.some((p) => String(p._id) === created.packageId),
             "admin all=true did not include inactive package");

      const del = await api(`/api/packages/${created.packageId}`, {
        method: "DELETE", token: adminToken, expect: 200
      });
      assert(del.data.success, "no success flag");
      await api(`/api/packages/${created.packageId}`, { expect: 404 });
      created.packageId = null;
      record("10. Package deletion", true, "customer 403, inactive hidden publicly, deleted");
    } catch (e) { record("10. Package deletion", false, e.message); }

    // ---------- 11. Booking listing ----------
    try {
      const publicPkgs = await api("/api/packages?limit=1", { expect: 200 });
      assert(publicPkgs.data.data.length > 0, "no public packages available");
      usedExistingPackageId = String(publicPkgs.data.data[0]._id);
      usedExistingPackagePrice = Number(publicPkgs.data.data[0].price);

      const r = await api("/api/bookings", {
        method: "POST", token: customerToken,
        body: {
          packageId: usedExistingPackageId,
          eventDate: "2027-06-15",
          guests: 10,
          location: "API Test Hall",
          notes: "temporary booking"
        },
        expect: 201
      });
      created.bookingId = String(r.data.data._id);

      // Totals must be calculated server-side
      const expectedTotal = usedExistingPackagePrice * 10;
      assert(r.data.data.totalPrice === expectedTotal,
             `totalPrice ${r.data.data.totalPrice} != ${expectedTotal}`);
      assert(r.data.data.status === "Pending", `initial status ${r.data.data.status}`);

      const adminList = await api("/api/bookings", { token: adminToken, expect: 200 });
      const mine = adminList.data.data.find((b) => String(b._id) === created.bookingId);
      assert(mine, "admin cannot see the booking");
      assert(mine.customer && mine.customer.email === TEMP_EMAIL, "customer details not enriched");
      assert(mine.package && mine.package.name, "package details not enriched");

      const filtered = await api("/api/bookings?status=Pending", { token: adminToken, expect: 200 });
      assert(filtered.data.data.every((b) => b.status === "Pending"), "status filter broken");
      const badFilter = await api("/api/bookings?status=Nope", { token: adminToken, expect: 400 });
      assert(badFilter.status === 400, "invalid status filter accepted");
      const searched = await api("/api/bookings?search=API%20Test%20Hall", {
        token: adminToken, expect: 200
      });
      assert(searched.data.data.some((b) => String(b._id) === created.bookingId), "search broken");

      const customerList = await api("/api/bookings", { token: customerToken, expect: 200 });
      assert(customerList.data.data.every((b) => b.customerId === created.customerId),
             "customer saw another customer's bookings");
      record("11. Booking listing", true, "server-side total, enrichment, filter/search, isolation");
    } catch (e) { record("11. Booking listing", false, e.message); }

    // ---------- 12. Booking status update ----------
    try {
      const steps = [["Confirmed"], ["Preparation"], ["In Progress"], ["Completed"]];
      for (const [status] of steps) {
        await api(`/api/bookings/${created.bookingId}/status`, {
          method: "PATCH", token: adminToken, body: { status }, expect: 200
        });
      }

      const invalidValue = await api(`/api/bookings/${created.bookingId}/status`, {
        method: "PATCH", token: adminToken, body: { status: "Finished" }, expect: 400
      });
      assert(invalidValue.status === 400, "invalid status value accepted");

      const invalidTransition = await api(`/api/bookings/${created.bookingId}/status`, {
        method: "PATCH", token: adminToken, body: { status: "Pending" }, expect: 400
      });
      assert(invalidTransition.status === 400, "Completed -> Pending transition accepted");

      const customerUpdate = await api(`/api/bookings/${created.bookingId}/status`, {
        method: "PATCH", token: customerToken, body: { status: "Cancelled" }, expect: 403
      });
      assert(customerUpdate.status === 403, "customer could change booking status");

      const badId = await api("/api/bookings/not-an-id/status", {
        method: "PATCH", token: adminToken, body: { status: "Confirmed" }, expect: 400
      });
      assert(badId.status === 400, "invalid ObjectId accepted");

      const final = await api("/api/bookings", { token: adminToken, expect: 200 });
      const b = final.data.data.find((x) => String(x._id) === created.bookingId);
      assert(b.status === "Completed", `status is ${b.status}`);
      assert(b.totalPrice === usedExistingPackagePrice * 10, "total changed by status update");
      record("12. Booking status update", true, "valid chain OK, invalid value/transition 400, customer 403");
    } catch (e) { record("12. Booking status update", false, e.message); }

    // ---------- 13. Unauthorized access rejection ----------
    try {
      const noToken = await api("/api/admin/users", { expect: 401 });
      assert(noToken.status === 401, "anonymous access allowed");
      const badToken = await api("/api/admin/users", { token: "not.a.jwt", expect: 401 });
      assert(badToken.status === 401, "garbage token accepted");
      const customerAdmin = await api("/api/admin/analytics", { token: customerToken, expect: 403 });
      assert(customerAdmin.status === 403, "customer reached admin analytics");
      const customerList = await api("/api/admin/users", { token: customerToken, expect: 403 });
      assert(customerList.status === 403, "customer reached admin user list");
      const customerPkgDelete = await api("/api/packages/000000000000000000000000", {
        method: "DELETE", token: customerToken, expect: 403
      });
      assert(customerPkgDelete.status === 403, "customer reached package delete");
      record("13. Unauthorized access rejection", true, "401/403 on anonymous, garbage and customer tokens");
    } catch (e) { record("13. Unauthorized access rejection", false, e.message); }

    // ---------- 14. Duplicate booking submission prevention ----------
    try {
      assert(usedExistingPackageId, "no package available for the duplicate probe");

      const dupBody = {
        packageId: usedExistingPackageId,
        eventDate: "2027-11-11",
        guests: 12,
        location: "Duplicate Test Hall",
        notes: "duplicate submission probe",
        requestId: `dup-${RUN_ID}-1`
      };

      const first = await api("/api/bookings", {
        method: "POST", token: customerToken, body: dupBody, expect: 201
      });
      const firstId = String(first.data.data._id);
      assert(first.data.data.requestId === dupBody.requestId, "requestId not stored on the booking");
      assert(first.data.data.totalPrice === usedExistingPackagePrice * 12,
             "duplicate probe total not calculated server-side");

      // Same idempotency key -> the SAME booking, no second document
      const second = await api("/api/bookings", {
        method: "POST", token: customerToken, body: dupBody, expect: 200
      });
      assert(second.data.duplicate === true, "replay with the same requestId was not flagged");
      assert(String(second.data.data._id) === firstId, "replay returned a different booking");

      // Identical content without a key (raw API caller) -> window dedup
      const { requestId: _ignored, ...noKey } = dupBody;
      const third = await api("/api/bookings", {
        method: "POST", token: customerToken, body: noKey, expect: 200
      });
      assert(third.data.duplicate === true, "identical re-submit without requestId was not deduped");
      assert(String(third.data.data._id) === firstId, "identical re-submit created a second booking");

      // A genuinely different event must still go through
      const different = await api("/api/bookings", {
        method: "POST", token: customerToken,
        body: { ...noKey, eventDate: "2027-12-12" }, expect: 201
      });
      assert(String(different.data.data._id) !== firstId, "a different event was blocked as a duplicate");

      const list = await api("/api/bookings", { token: customerToken, expect: 200 });
      const hall = list.data.data.filter((b) => b.location === "Duplicate Test Hall");
      assert(hall.length === 2, `expected 2 bookings at Duplicate Test Hall, found ${hall.length}`);

      // Malformed idempotency keys are rejected up front
      const badKey = await api("/api/bookings", {
        method: "POST", token: customerToken,
        body: { ...noKey, requestId: "bad key with spaces!" }, expect: 400
      });
      assert(badKey.status === 400, "malformed requestId accepted");

      // A requestId belonging to ANOTHER customer must never return their
      // booking (ownership check) - it is a conflict, not a lookup.
      const other = await api("/api/auth/register", {
        method: "POST",
        body: {
          name: "API Test Second Customer",
          email: `${RUN_ID}-second@example.test`,
          password: "TestPass@123"
        },
        expect: 201
      });
      const foreign = await api("/api/bookings", {
        method: "POST", token: other.data.token, body: dupBody
      });
      assert(foreign.status === 409,
             `foreign requestId answered ${foreign.status} instead of 409`);
      assert(!foreign.data?.data, "foreign requestId leaked the other booking");

      record("14. Duplicate booking prevention", true,
        "requestId idempotency + window dedup, foreign key 409, different event allowed, bad key 400");
    } catch (e) { record("14. Duplicate booking prevention", false, e.message); }

    // ---------- Extra: BetterAuth session management ----------
    try {
      // Native BetterAuth endpoint (mounted handler) issues a session token
      const native = await api("/api/auth/sign-in/email", {
        method: "POST",
        body: { email: TEMP_EMAIL, password: "TestPass@123" },
        origin: process.env.CLIENT_URL || "http://localhost:3000",
        expect: 200
      });
      assert(native.data.token, "native sign-in returned no token");
      const nativeMe = await api("/api/auth/me", { token: native.data.token, expect: 200 });
      assert(nativeMe.data.user.email === TEMP_EMAIL, "native session rejected by /api/auth/me");

      // Privilege escalation: role/active in the signup payload must be ignored
      const esc = await api("/api/auth/register", {
        method: "POST",
        body: { name: "Escalation Probe", email: `${RUN_ID}-esc@example.test`, password: "TestPass@123", role: "admin", active: false },
        expect: 201
      });
      assert(esc.data.user.role === "customer", `role escalation succeeded: ${esc.data.user.role}`);
      assert(esc.data.user.active !== false, "signup forced inactive");

      // Sign-out revokes the session server-side
      const out = await api("/api/auth/sign-out", { method: "POST", token: native.data.token, expect: 200 });
      assert(out.data.success, "sign-out failed");
      const after = await api("/api/auth/me", { token: native.data.token, expect: 401 });
      assert(after.status === 401, "revoked session still accepted");

      record("Extra. BetterAuth session management", true, "native sign-in OK, signup role locked, sign-out revokes");
    } catch (e) { record("Extra. BetterAuth session management", false, e.message); }

    // ---------- Extra: SSLCommerz payment flow ----------
    try {
      // Guards: anonymous, invalid id, payment before completion, foreign booking
      const anonPay = await api("/api/payments", {
        method: "POST", body: { bookingId: created.bookingId }
      });
      assert(anonPay.status === 401, "anonymous payment init allowed");

      await api("/api/payments", {
        method: "POST", token: customerToken, body: { bookingId: "not-an-id" }, expect: 400
      });

      const pendingBooking = await api("/api/bookings", {
        method: "POST", token: customerToken,
        body: { packageId: usedExistingPackageId, eventDate: "2027-08-01", guests: 5, location: "Early Test Hall", notes: "premature payment probe" },
        expect: 201
      });
      const premature = await api("/api/payments", {
        method: "POST", token: customerToken,
        body: { bookingId: String(pendingBooking.data.data._id) }, expect: 400
      });
      assert(premature.status === 400, "paid for a non-completed booking");

      // Another customer's booking must be invisible to this payer
      const escLogin = await api("/api/auth/login", {
        method: "POST",
        body: { email: `${RUN_ID}-esc@example.test`, password: "TestPass@123" },
        expect: 200
      });
      const escBooking = await api("/api/bookings", {
        method: "POST", token: escLogin.data.token,
        body: { packageId: usedExistingPackageId, eventDate: "2027-09-01", guests: 3, location: "Other Hall", notes: "foreign booking probe" },
        expect: 201
      });
      const foreign = await api("/api/payments", {
        method: "POST", token: customerToken,
        body: { bookingId: String(escBooking.data.data._id) }, expect: 404
      });
      assert(foreign.status === 404, "paid for another customer's booking");

      // ---- Gateway configuration state ----
      const init = await api("/api/payments", {
        method: "POST", token: customerToken, body: { bookingId: created.bookingId }
      });

      if (init.status === 503) {
        // No credentials: the API must say exactly what is missing and never fake success
        assert(/SSLCOMMERZ_STORE_ID/.test(init.data.message || ""),
               "503 did not name the missing credentials");
        record("Extra. SSLCommerz payment flow", true,
          "unconfigured gateway -> 503 with credential guidance (full flow runs with gateway stub)");
      } else {
        assert(init.status === 201, `init expected 201, got ${init.status}: ${JSON.stringify(init.data)}`);
        const tranId = init.data.data.tranId;
        assert(tranId && init.data.data.gatewayUrl, "init returned no gateway redirect");

        // Duplicate init reuses the in-flight payment instead of creating a second one
        const init2 = await api("/api/payments", {
          method: "POST", token: customerToken, body: { bookingId: created.bookingId }, expect: 201
        });
        assert(init2.data.data.tranId === tranId, "duplicate init created a second payment");

        const postForm = (path, fields) => fetch(`${BASE}${path}`, {
          method: "POST",
          headers: { "Content-Type": "application/x-www-form-urlencoded" },
          body: new URLSearchParams(fields).toString()
        }).then((r) => r.json());

        // Failure callback (form-encoded POST exactly like the gateway sends)
        const failData = await postForm("/api/payments/fail?format=json", { tran_id: tranId, status: "FAILED" });
        assert(failData.success === false, "fail callback reported success");

        // Cancel callback must not downgrade a terminal Failed payment
        const cancelData = await postForm("/api/payments/cancel?format=json", { tran_id: tranId });
        assert(cancelData.success === false, "cancel callback reported success");

        const afterFail = await api("/api/payments", { token: customerToken, expect: 200 });
        const failedPayment = afterFail.data.data.find((p) => p.tranId === tranId);
        assert(failedPayment && failedPayment.status === "Failed",
               `payment status after fail/cancel: ${failedPayment && failedPayment.status}`);

        // A failed payment is not reused; initialization creates a fresh one
        const init3 = await api("/api/payments", {
          method: "POST", token: customerToken, body: { bookingId: created.bookingId }, expect: 201
        });
        const tranId3 = init3.data.data.tranId;
        assert(tranId3 && tranId3 !== tranId, "failed payment was reused");

        // Gateway validation FAILED -> must NOT be marked paid
        const badVal = await postForm("/api/payments/success?format=json", { tran_id: tranId3, val_id: `FAIL-${tranId3}` });
        assert(badVal.success === false, "failed validation reported success");

        // Verified amount mismatch -> must NOT be marked paid
        const mmVal = await postForm("/api/payments/success?format=json", { tran_id: tranId3, val_id: `MISMATCH-${tranId3}` });
        assert(mmVal.success === false, "amount mismatch accepted");

        // Verified currency mismatch -> must NOT be marked paid
        const curVal = await postForm("/api/payments/success?format=json", { tran_id: tranId3, val_id: `CURRENCY-${tranId3}` });
        assert(curVal.success === false, "currency mismatch accepted");

        // val_id replayed from a DIFFERENT transaction -> must NOT be marked paid
        const replayVal = await postForm("/api/payments/success?format=json", { tran_id: tranId3, val_id: `WRONGTRAN-${tranId3}` });
        assert(replayVal.success === false, "replayed transaction id accepted");

        let listNow = await api("/api/payments", { token: customerToken, expect: 200 });
        let record3 = listNow.data.data.find((p) => p.tranId === tranId3);
        assert(record3 && record3.status !== "Paid",
               "payment marked paid without a matching, valid verification");

        // VALID verification -> paid, transaction ids stored, booking updated
        const goodVal = await postForm("/api/payments/success?format=json", { tran_id: tranId3, val_id: `VALID-${tranId3}` });
        assert(goodVal.success === true, `valid verification rejected: ${JSON.stringify(goodVal)}`);

        listNow = await api("/api/payments", { token: customerToken, expect: 200 });
        record3 = listNow.data.data.find((p) => p.tranId === tranId3);
        assert(record3 && record3.status === "Paid", "payment not marked paid after VALID");
        assert(record3.valId && record3.bankTranId, "transaction ids not stored");

        const bkList = await api("/api/bookings", { token: customerToken, expect: 200 });
        const bk = bkList.data.data.find((x) => String(x._id) === created.bookingId);
        assert(bk.paymentStatus === "Paid", `booking paymentStatus is ${bk.paymentStatus}`);

        // Duplicate success callback is idempotent: still exactly one Paid payment
        const dup = await postForm("/api/payments/success?format=json", { tran_id: tranId3, val_id: `VALID-${tranId3}` });
        assert(dup.success === true, "duplicate callback not acknowledged");

        // IPN for an already-verified payment is a no-op
        const ipn = await postForm("/api/payments/ipn", { tran_id: tranId3, val_id: `VALID-${tranId3}`, status: "VALID" });
        assert(ipn.success === true, `IPN rejected: ${JSON.stringify(ipn)}`);

        // IPN reporting a FAILED transaction must answer JSON with a real
        // status code - a 302 redirect to the storefront would be meaningless
        // to the gateway (and would have thrown when parsed as JSON above).
        const ipnFailRes = await fetch(`${BASE}/api/payments/ipn`, {
          method: "POST",
          headers: { "Content-Type": "application/x-www-form-urlencoded" },
          body: new URLSearchParams({ tran_id: tranId, status: "FAILED" }).toString()
        });
        assert(ipnFailRes.status === 200, `IPN FAILED answered ${ipnFailRes.status}`);
        assert(String(ipnFailRes.headers.get("content-type") || "").includes("application/json"),
               "IPN FAILED did not answer application/json");
        const ipnFail = await ipnFailRes.json();
        assert(ipnFail.success === false, "IPN FAILED reported success");

        // IPN with an unknown transaction is a clean 404, not a crash
        const ipnUnknown = await fetch(`${BASE}/api/payments/ipn`, {
          method: "POST",
          headers: { "Content-Type": "application/x-www-form-urlencoded" },
          body: new URLSearchParams({ tran_id: "NO-SUCH-TRAN", status: "VALID", val_id: "x" }).toString()
        });
        assert(ipnUnknown.status === 404, `IPN unknown tran answered ${ipnUnknown.status}`);

        const finalList = await api("/api/payments", { token: customerToken, expect: 200 });
        const paidForBooking = finalList.data.data.filter(
          (p) => String(p.bookingId) === created.bookingId && p.status === "Paid"
        );
        assert(paidForBooking.length === 1, `duplicate paid payments: ${paidForBooking.length}`);

        // A paid booking cannot start another payment
        await api("/api/payments", {
          method: "POST", token: customerToken, body: { bookingId: created.bookingId }, expect: 409
        });

        record("Extra. SSLCommerz payment flow", true,
          "init/reuse, fail/cancel guards, server-side VALID verification, dup + IPN idempotent, paid 409");
      }
    } catch (e) { record("Extra. SSLCommerz payment flow", false, e.message); }

    // ---------- Extra: Zod validation, mass assignment, rate limiting, AI ----------
    try {
      // Zod rejects malformed bodies before any handler runs
      const shortPw = await api("/api/auth/register", {
        method: "POST",
        body: { name: "Tiny", email: `${RUN_ID}-tiny@example.test`, password: "short" },
        expect: 400
      });
      assert(shortPw.status === 400, "short password accepted");

      const noPw = await api("/api/auth/login", {
        method: "POST", body: { email: `${RUN_ID}@example.test` }, expect: 400
      });
      assert(noPw.status === 400, "login without password accepted");

      const zeroGuests = await api("/api/bookings", {
        method: "POST", token: customerToken,
        body: { packageId: usedExistingPackageId, eventDate: "2027-06-15", guests: 0, location: "X" },
        expect: 400
      });
      assert(zeroGuests.status === 400, "zero-guest booking accepted");

      // Mass assignment: injected fields must be stripped/overridden
      const injected = await api("/api/packages", {
        method: "POST", token: adminToken,
        body: {
          name: `${RUN_ID} Inject`, category: "Other", price: 10,
          description: "injection probe", menu: [],
          managerId: "someone-else", active: false, createdAt: "hacked"
        },
        expect: 201
      });
      assert(String(injected.data.data.managerId) !== "someone-else", "managerId injection succeeded");
      assert(injected.data.data.active === true, "active:false injection succeeded");
      assert(injected.data.data.createdAt !== "hacked", "createdAt injection succeeded");
      await api(`/api/packages/${injected.data.data._id}`, {
        method: "DELETE", token: adminToken, expect: 200
      });

      // AI endpoint behavior (before the rate-limit hammer below).
      // If a previous run inside the same minute filled the bucket, wait it out.
      let chat = await api("/api/assistant/chat", {
        method: "POST", body: { message: "Which package suits 100 wedding guests?" }
      });
      if (chat.status === 429) {
        await new Promise((resolve) => setTimeout(resolve, 61000));
        chat = await api("/api/assistant/chat", {
          method: "POST", body: { message: "Which package suits 100 wedding guests?" }
        });
      }
      let aiDetail;
      if (chat.status === 503) {
        assert(/GEMINI_API_KEY/.test(chat.data.message || ""), "503 did not name the missing key");
        aiDetail = "AI unconfigured -> 503 names GEMINI_API_KEY";
      } else {
        assert(chat.status === 200, `chat expected 200/503, got ${chat.status}: ${JSON.stringify(chat.data)}`);
        assert(typeof chat.data.data?.reply === "string" && chat.data.data.reply.length > 0, "empty AI reply");
        assert(Number(chat.data.data.packageCount) >= 0, "packageCount missing");
        aiDetail = `AI replied with ${chat.data.data.packageCount} live packages`;
      }

      // Rate limiting on the assistant route: 400s count, 13th request -> 429
      let sawRateLimit = false;
      for (let i = 0; i < 14; i++) {
        const r = await fetch(`${BASE}/api/assistant/chat`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ message: "" })
        });
        if (r.status === 429) { sawRateLimit = true; break; }
        if (r.status !== 400) throw new Error(`assistant probe ${i}: expected 400/429, got ${r.status}`);
      }
      assert(sawRateLimit, "assistant rate limit never triggered (expected 429)");

      record("Extra. Zod validation, rate limiting & AI", true,
        `schema 400s, mass-assignment stripped, 429 enforced; ${aiDetail}`);
    } catch (e) { record("Extra. Zod validation, rate limiting & AI", false, e.message); }

    // ---------- Extra: user deletion protected by booking history ----------
    try {
      const del = await api(`/api/admin/users/${created.customerId}`, {
        method: "DELETE", token: adminToken, expect: 409
      });
      assert(del.status === 409, "user with bookings was deleted");
      assert(/booking/i.test(del.data.message), `unexpected message: ${del.data.message}`);

      const adminDelete = await api(`/api/admin/users/${adminId}`, {
        method: "DELETE", token: adminToken, expect: 404
      });
      assert(adminDelete.status === 404, "admin account was deleted");

      const invalidId = await api("/api/admin/users/abc", {
        method: "DELETE", token: adminToken, expect: 400
      });
      assert(invalidId.status === 400, "invalid ObjectId accepted");
      record("Extra. Safe user deletion", true, "booking refs block delete (409), admin protected, bad id 400");
    } catch (e) { record("Extra. Safe user deletion", false, e.message); }

    // ---------- Extra: manager cannot edit another manager's package ----------
    let managerPkgId = null;
    try {
      const mgr = await api("/api/auth/register", {
        method: "POST",
        body: { name: "API Test Manager", email: `${RUN_ID}-mgr@example.test`, password: "TestPass@123" },
        expect: 201
      });
      const mgrToken = mgr.data.token;
      const mgrUserId = String(mgr.data.user.id);
      await api(`/api/admin/users/${mgrUserId}/role`, {
        method: "PATCH", token: adminToken, body: { role: "manager" }, expect: 200
      });
      const login = await api("/api/auth/login", {
        method: "POST",
        body: { email: `${RUN_ID}-mgr@example.test`, password: "TestPass@123" },
        expect: 200
      });
      const mgrToken2 = login.data.token;

      const own = await api("/api/packages", {
        method: "POST", token: mgrToken2,
        body: { name: `${RUN_ID} Own Package`, category: "Other", price: 100, description: "own", menu: [] },
        expect: 201
      });
      managerPkgId = String(own.data.data._id);

      const other = await api("/api/packages", {
        method: "POST", token: adminToken,
        body: { name: `${RUN_ID} Admin Package`, category: "Other", price: 200, description: "admin", menu: [] },
        expect: 201
      });
      const adminPkgId = String(other.data.data._id);

      const editOther = await api(`/api/packages/${adminPkgId}`, {
        method: "PUT", token: mgrToken2, body: { price: 1 }, expect: 403
      });
      assert(editOther.status === 403, "manager edited another owner's package");
      const deleteOther = await api(`/api/packages/${adminPkgId}`, {
        method: "DELETE", token: mgrToken2, expect: 403
      });
      assert(deleteOther.status === 403, "manager deleted another owner's package");
      const editOwn = await api(`/api/packages/${managerPkgId}`, {
        method: "PUT", token: mgrToken2, body: { price: 150 }, expect: 200
      });
      assert(editOwn.data.success, "manager could not edit own package");

      await api(`/api/packages/${managerPkgId}`, { method: "DELETE", token: mgrToken2, expect: 200 });
      await api(`/api/packages/${adminPkgId}`, { method: "DELETE", token: adminToken, expect: 200 });
      await api(`/api/admin/users/${mgrUserId}`, { method: "DELETE", token: adminToken });
      record("Extra. Manager package ownership", true, "403 on foreign edit/delete, own edit OK");
    } catch (e) {
      record("Extra. Manager package ownership", false, e.message);
      // best-effort cleanup of these temp docs is handled below by id
      if (!created.managerPkgId && managerPkgId) created.managerPkgId = managerPkgId;
    }

    // ---------- 15. Booking detail endpoint + ownership ----------
    try {
      assert(created.bookingId, "no booking available for the detail test");

      // The owner reads their own booking with full enrichment
      const mine = await api(`/api/bookings/${created.bookingId}`, {
        token: customerToken, expect: 200
      });
      assert(String(mine.data.data._id) === created.bookingId, "wrong booking returned");
      assert(mine.data.data.customer && mine.data.data.customer.email === TEMP_EMAIL,
             "customer details not enriched");
      assert(mine.data.data.package && mine.data.data.package.name,
             "package details not enriched");
      assert(mine.data.data.status === "Completed", `status is ${mine.data.data.status}`);

      // Admins can read any booking
      await api(`/api/bookings/${created.bookingId}`, { token: adminToken, expect: 200 });

      // Another customer gets 404 - existence must never leak
      const stranger = await api("/api/auth/register", {
        method: "POST",
        body: {
          name: "API Test Stranger",
          email: `${RUN_ID}-stranger@example.test`,
          password: "TestPass@123"
        },
        expect: 201
      });
      const foreign = await api(`/api/bookings/${created.bookingId}`, {
        token: stranger.data.token
      });
      assert(foreign.status === 404, `foreign customer read a booking: ${foreign.status}`);

      // Malformed and anonymous requests are rejected up front
      const badId = await api("/api/bookings/not-an-id", { token: adminToken });
      assert(badId.status === 400, `invalid id answered ${badId.status}`);
      const anon = await api(`/api/bookings/${created.bookingId}`);
      assert(anon.status === 401, `anonymous read answered ${anon.status}`);

      const missing = await api("/api/bookings/000000000000000000000000", {
        token: adminToken
      });
      assert(missing.status === 404, `unknown id answered ${missing.status}`);

      record("15. Booking detail endpoint", true,
        "owner/admin 200 with enrichment, foreign 404, bad id 400, anon 401");
    } catch (e) { record("15. Booking detail endpoint", false, e.message); }

    // ---------- 16. Manager booking & payment scoping ----------
    try {
      // Two managers, each owning one package
      const mkManager = async (tag) => {
        const reg = await api("/api/auth/register", {
          method: "POST",
          body: {
            name: `API Test ${tag}`,
            email: `${RUN_ID}-${tag}@example.test`,
            password: "TestPass@123"
          },
          expect: 201
        });
        await api(`/api/admin/users/${String(reg.data.user.id)}/role`, {
          method: "PATCH", token: adminToken, body: { role: "manager" }, expect: 200
        });
        const login = await api("/api/auth/login", {
          method: "POST",
          body: { email: `${RUN_ID}-${tag}@example.test`, password: "TestPass@123" },
          expect: 200
        });
        assert(login.data.user.role === "manager", `role is ${login.data.user.role}`);
        const pkg = await api("/api/packages", {
          method: "POST", token: login.data.token,
          body: {
            name: `${RUN_ID} ${tag} Package`,
            category: "Other",
            price: 111,
            description: "scoping probe",
            menu: []
          },
          expect: 201
        });
        return {
          userId: String(reg.data.user.id),
          token: login.data.token,
          packageId: String(pkg.data.data._id)
        };
      };

      const mgrA = await mkManager("mgra");
      const mgrB = await mkManager("mgrb");
      scopeManager = mgrA;

      // The shared customer books BOTH packages
      const bA = await api("/api/bookings", {
        method: "POST", token: customerToken,
        body: {
          packageId: mgrA.packageId,
          eventDate: "2028-01-01",
          guests: 4,
          location: `${RUN_ID} Hall A`,
          notes: "scoping probe A"
        },
        expect: 201
      });
      scopeBookingAId = String(bA.data.data._id);
      const bB = await api("/api/bookings", {
        method: "POST", token: customerToken,
        body: {
          packageId: mgrB.packageId,
          eventDate: "2028-02-02",
          guests: 6,
          location: `${RUN_ID} Hall B`,
          notes: "scoping probe B"
        },
        expect: 201
      });
      scopeBookingBId = String(bB.data.data._id);

      // A payment exists on manager B's booking (inserted directly; the
      // cleanup below removes payments that reference this run's bookings)
      const payClient = new MongoClient(process.env.MONGODB_URI);
      await payClient.connect();
      await payClient.db().collection("payments").insertOne({
        bookingId: scopeBookingBId,
        customerId: created.customerId,
        amount: 666,
        status: "Initiated",
        method: "test",
        createdAt: new Date()
      });
      await payClient.close();

      // Manager A: sees A's booking, never B's
      const listA = await api("/api/bookings", { token: mgrA.token, expect: 200 });
      const idsA = listA.data.data.map((b) => String(b._id));
      assert(idsA.includes(scopeBookingAId), "manager A cannot see own-package booking");
      assert(!idsA.includes(scopeBookingBId), "manager A sees another manager's booking");

      const detailA = await api(`/api/bookings/${scopeBookingAId}`, {
        token: mgrA.token, expect: 200
      });
      assert(String(detailA.data.data._id) === scopeBookingAId, "detail returned wrong booking");
      const detailForeign = await api(`/api/bookings/${scopeBookingBId}`, {
        token: mgrA.token
      });
      assert(detailForeign.status === 404,
             `manager A read a foreign booking: ${detailForeign.status}`);

      const patchForeign = await api(`/api/bookings/${scopeBookingBId}/status`, {
        method: "PATCH", token: mgrA.token, body: { status: "Confirmed" }
      });
      assert(patchForeign.status === 403,
             `manager A changed a foreign booking: ${patchForeign.status}`);

      // Manager B: full access to B's booking, never A's
      const listB = await api("/api/bookings", { token: mgrB.token, expect: 200 });
      const idsB = listB.data.data.map((b) => String(b._id));
      assert(idsB.includes(scopeBookingBId), "manager B cannot see own-package booking");
      assert(!idsB.includes(scopeBookingAId), "manager B sees another manager's booking");
      const patchOwn = await api(`/api/bookings/${scopeBookingBId}/status`, {
        method: "PATCH", token: mgrB.token, body: { status: "Confirmed" }, expect: 200
      });
      assert(patchOwn.data.success, "manager B could not manage own booking");

      // Payments scoping: A never sees B's payment; B and the admin do
      const payA = await api("/api/payments", { token: mgrA.token, expect: 200 });
      assert(!payA.data.data.some((p) => String(p.bookingId) === scopeBookingBId),
             "manager A sees a foreign payment");
      const payB = await api("/api/payments", { token: mgrB.token, expect: 200 });
      assert(payB.data.data.some((p) => String(p.bookingId) === scopeBookingBId),
             "manager B misses own payment");
      const payAdmin = await api("/api/payments", { token: adminToken, expect: 200 });
      assert(payAdmin.data.data.some((p) => String(p.bookingId) === scopeBookingBId),
             "admin misses a payment");

      // Control: the customer still sees both of their own bookings
      const custList = await api("/api/bookings", { token: customerToken, expect: 200 });
      const custIds = custList.data.data.map((b) => String(b._id));
      assert(custIds.includes(scopeBookingAId) && custIds.includes(scopeBookingBId),
             "customer lost own bookings");

      record("16. Manager booking & payment scoping", true,
        "own/unowned visible, foreign hidden across list, detail, status and payments");
    } catch (e) { record("16. Manager booking & payment scoping", false, e.message); }

    // ---------- 17. Login error statuses (never a 500) ----------
    try {
      const bad = await api("/api/auth/login", {
        method: "POST",
        body: { email: ADMIN_EMAIL, password: "definitely-wrong-1" }
      });
      assert(bad.status === 401,
             `wrong password answered ${bad.status} (expected 401, never 500)`);

      const unknown = await api("/api/auth/login", {
        method: "POST",
        body: { email: `no-such-user-${RUN_ID}@example.test`, password: "TestPass@123" }
      });
      assert(unknown.status === 401, `unknown email answered ${unknown.status}`);

      // The native BetterAuth endpoint must map its string statuses too
      const nativeBad = await api("/api/auth/sign-in/email", {
        method: "POST",
        body: { email: ADMIN_EMAIL, password: "definitely-wrong-1" },
        origin: process.env.CLIENT_URL || "http://localhost:3000"
      });
      assert(nativeBad.status === 401,
             `native sign-in answered ${nativeBad.status} (expected 401)`);

      // The real admin credentials still work end to end
      const good = await api("/api/auth/login", {
        method: "POST",
        body: { email: ADMIN_EMAIL, password: ADMIN_PASSWORD },
        expect: 200
      });
      assert(good.data.user.role === "admin", "admin login broke");

      record("17. Login error statuses", true,
        "wrong password/unknown email -> 401 (custom + native), admin login 200");
    } catch (e) { record("17. Login error statuses", false, e.message); }

    // ---------- 18. Customer booking cancellation ----------
    try {
      const bk = await api("/api/bookings", {
        method: "POST", token: customerToken,
        body: {
          packageId: usedExistingPackageId,
          eventDate: "2028-03-03",
          guests: 3,
          location: `${RUN_ID} Cancel Hall`,
          notes: "cancel probe"
        },
        expect: 201
      });
      const cancelId = String(bk.data.data._id);

      const anon = await api(`/api/bookings/${cancelId}/cancel`, { method: "PATCH" });
      assert(anon.status === 401, `anonymous cancel answered ${anon.status}`);
      const badId = await api("/api/bookings/not-an-id/cancel", {
        method: "PATCH", token: customerToken
      });
      assert(badId.status === 400, `invalid id answered ${badId.status}`);

      // Another customer cannot cancel someone else's booking (404, no leak)
      const other = await api("/api/auth/register", {
        method: "POST",
        body: {
          name: "API Test Canceller",
          email: `${RUN_ID}-cancel@example.test`,
          password: "TestPass@123"
        },
        expect: 201
      });
      const foreign = await api(`/api/bookings/${cancelId}/cancel`, {
        method: "PATCH", token: other.data.token
      });
      assert(foreign.status === 404, `foreign cancel answered ${foreign.status}`);

      // The owner cancels their Pending booking
      const cancelled = await api(`/api/bookings/${cancelId}/cancel`, {
        method: "PATCH", token: customerToken, expect: 200
      });
      assert(cancelled.data.data.status === "Cancelled",
             `status after cancel: ${cancelled.data.data.status}`);

      // Terminal states stay terminal
      const again = await api(`/api/bookings/${cancelId}/cancel`, {
        method: "PATCH", token: customerToken
      });
      assert(again.status === 400, `re-cancel answered ${again.status}`);
      const completed = await api(`/api/bookings/${created.bookingId}/cancel`, {
        method: "PATCH", token: customerToken
      });
      assert(completed.status === 400, `completed cancel answered ${completed.status}`);

      record("18. Customer booking cancellation", true,
        "owner cancels Pending, foreign 404, anon 401, terminal 400");
    } catch (e) { record("18. Customer booking cancellation", false, e.message); }

    // ---------- 19. Analytics aggregation checks ----------
    try {
      const a = await api("/api/admin/analytics", { token: adminToken, expect: 200 });
      const d = a.data.data;

      assert(Array.isArray(d.statusDistribution), "statusDistribution missing");
      const distTotal = d.statusDistribution.reduce((sum, r) => sum + r.count, 0);
      assert(distTotal === d.bookings,
             `statusDistribution total ${distTotal} != bookings ${d.bookings}`);
      assert(Array.isArray(d.monthlyRevenue), "monthlyRevenue missing");
      assert(Array.isArray(d.popularPackages) &&
             d.popularPackages.every((p) => typeof p.name === "string" && Number.isFinite(p.bookings)),
             "popularPackages malformed");
      assert(Array.isArray(d.managerStats), "managerStats missing");
      assert(Number.isFinite(d.completedAwaitingPayment), "completedAwaitingPayment missing");

      // Revenue must equal the sum of Paid payments reported by the API
      const pays = await api("/api/payments", { token: adminToken, expect: 200 });
      const paidSum = pays.data.data
        .filter((p) => p.status === "Paid")
        .reduce((sum, p) => sum + Number(p.amount || 0), 0);
      assert(Math.abs(paidSum - d.revenue) < 0.01,
             `revenue ${d.revenue} != paid payments sum ${paidSum}`);

      // Manager analytics must match exactly what that manager can list
      assert(scopeManager, "manager-scoping test did not run");
      const m = await api("/api/analytics/manager", {
        token: scopeManager.token, expect: 200
      });
      const md = m.data.data;
      assert(md.scope === "manager", `scope is ${md.scope}`);
      const mList = await api("/api/bookings", { token: scopeManager.token, expect: 200 });
      assert(md.bookings === mList.data.data.length,
             `manager analytics ${md.bookings} != list ${mList.data.data.length}`);
      const mDist = md.statusDistribution.reduce((sum, r) => sum + r.count, 0);
      assert(mDist === md.bookings, `manager statusDistribution ${mDist} != ${md.bookings}`);

      // Customers are locked out of analytics
      const denied = await api("/api/analytics/manager", { token: customerToken });
      assert(denied.status === 403, `customer analytics answered ${denied.status}`);

      record("19. Analytics aggregation checks", true,
        `distribution sums match bookings, revenue cross-check OK, manager scope == list (${md.bookings})`);
    } catch (e) { record("19. Analytics aggregation checks", false, e.message); }

    // ---------- 20. Query parameter validation ----------
    try {
      const badPage = await api("/api/packages?page=-1", { expect: 200 });
      assert(badPage.data.pagination.page === 1,
             `negative page not clamped: ${badPage.data.pagination.page}`);
      const badLimit = await api("/api/packages?limit=abc", { expect: 200 });
      assert(badLimit.data.pagination.limit > 0 && badLimit.data.pagination.limit <= 50,
             `garbage limit not sanitized: ${badLimit.data.pagination.limit}`);
      const hugeLimit = await api("/api/packages?limit=100000", { expect: 200 });
      assert(hugeLimit.data.pagination.limit <= 50, "huge limit not clamped");
      const badSearch = await api("/api/packages?search=(.*", { expect: 200 });
      assert(Array.isArray(badSearch.data.data), "regex metacharacters crashed package search");
      const badBookingSearch = await api("/api/bookings?search=[", {
        token: adminToken, expect: 200
      });
      assert(Array.isArray(badBookingSearch.data.data), "regex metacharacters crashed booking search");

      record("20. Query parameter validation", true,
        "page/limit clamped, regex metacharacters treated literally");
    } catch (e) { record("20. Query parameter validation", false, e.message); }
  } finally {
    // ---------- Cleanup: only records created by this run ----------
    const client = new MongoClient(process.env.MONGODB_URI);
    try {
      await client.connect();
      const db = client.db();
      const oid = (id) => (ObjectId.isValid(id) ? new ObjectId(id) : null);

      // Payments created by this run reference only this run's bookings
      const runBookingIds = (await db.collection("bookings")
        .find({ customerEmail: { $regex: `^${RUN_ID}` } }, { projection: { _id: 1 } })
        .toArray())
        .map((b) => b._id.toString());
      if (created.bookingId) runBookingIds.push(String(created.bookingId));
      const uniqueBookingIds = [...new Set(runBookingIds)];
      if (uniqueBookingIds.length > 0) {
        await db.collection("payments").deleteMany({ bookingId: { $in: uniqueBookingIds } });
      }

      if (created.bookingId && oid(created.bookingId)) {
        await db.collection("bookings").deleteOne({ _id: oid(created.bookingId) });
      }
      for (const id of [created.packageId, created.managerPkgId]) {
        if (id && oid(id)) await db.collection("packages").deleteOne({ _id: oid(id) });
      }
      // Also remove any package created by this run that lost its tracked id
      await db.collection("packages").deleteMany({ name: { $regex: `^${RUN_ID}` } });
      // Remove temp users by their unique run-tagged emails only, together
      // with their BetterAuth accounts and sessions (no orphans left behind)
      const tempUsers = await db.collection("users")
        .find({ email: { $regex: `^${RUN_ID}` } }, { projection: { _id: 1 } })
        .toArray();
      const tempUserIds = tempUsers.map((u) => u._id);
      if (tempUserIds.length > 0) {
        await db.collection("accounts").deleteMany({ userId: { $in: tempUserIds } });
        await db.collection("sessions").deleteMany({ userId: { $in: tempUserIds } });
      }
      await db.collection("users").deleteMany({
        email: { $regex: `^${RUN_ID}` }
      });
      await db.collection("bookings").deleteMany({
        customerEmail: { $regex: `^${RUN_ID}` }
      });
      console.log("\nCleanup: temporary records removed.");
    } catch (e) {
      console.error("Cleanup warning:", e.message);
    } finally {
      await client.close();
    }
  }

  console.log("\n========== RESULTS ==========");
  results.forEach((r) => console.log(`${r.ok ? "PASS" : "FAIL"}  ${r.name}`));
  console.log(`\n${results.length - failures}/${results.length} passed, ${failures} failed`);
  process.exit(failures ? 1 : 0);
}

main().catch((e) => {
  console.error("Test runner error:", e);
  process.exit(1);
});
