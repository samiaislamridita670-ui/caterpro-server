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

        let listNow = await api("/api/payments", { token: customerToken, expect: 200 });
        let record3 = listNow.data.data.find((p) => p.tranId === tranId3);
        assert(record3 && record3.status !== "Paid", "payment marked paid without valid verification");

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
