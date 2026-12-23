// Read-only leftover check: counts only records tagged by the API test suite.
// Never prints connection details and never deletes anything.
require("dotenv").config();
const { MongoClient } = require("mongodb");

(async () => {
  const client = new MongoClient(process.env.MONGODB_URI);
  try {
    await client.connect();
    const db = client.db();
    const rx = { $regex: "^apitest-" };

    const leftoverBookings = await db.collection("bookings")
      .find({ customerEmail: rx }, { projection: { _id: 1 } })
      .toArray();
    const leftoverIds = leftoverBookings.map((b) => b._id.toString());

    const [users, bookings, packages, paymentsOnLeftovers] = await Promise.all([
      db.collection("users").countDocuments({ email: rx }),
      db.collection("bookings").countDocuments({ customerEmail: rx }),
      db.collection("packages").countDocuments({ name: rx }),
      leftoverIds.length
        ? db.collection("payments").countDocuments({ bookingId: { $in: leftoverIds } })
        : Promise.resolve(0),
    ]);

    // Real (non-test) data must still be present - proves nothing was wiped
    const [realUsers, realBookings, realPackages, realPayments] = await Promise.all([
      db.collection("users").countDocuments({ email: { $not: rx } }),
      db.collection("bookings").countDocuments({ customerEmail: { $not: rx } }),
      db.collection("packages").countDocuments({ name: { $not: rx } }),
      db.collection("payments").countDocuments(),
    ]);

    console.log("LEFTOVER test records:");
    console.log(`  users=${users} bookings=${bookings} packages=${packages} paymentsOnLeftovers=${paymentsOnLeftovers}`);
    console.log("REAL data still present:");
    console.log(`  users=${realUsers} bookings=${realBookings} packages=${realPackages} payments=${realPayments}`);

    const leaked = users + bookings + packages + paymentsOnLeftovers;
    console.log(leaked === 0 ? "OK: zero test leftovers" : `WARN: ${leaked} test records left behind`);
  } catch (e) {
    console.error("CHECK ERROR:", e.message);
    process.exitCode = 1;
  } finally {
    await client.close();
  }
})();
