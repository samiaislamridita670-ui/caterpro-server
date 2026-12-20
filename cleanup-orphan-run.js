/** One-off cleanup: records left by the interrupted test run apitest-1797723076222 */
require("dotenv").config();
const { MongoClient } = require("mongodb");

const RUN = "^apitest-1797723076222";

async function main() {
  const client = new MongoClient(process.env.MONGODB_URI);
  await client.connect();
  const db = client.db();

  const users = await db.collection("users")
    .find({ email: { $regex: RUN } }, { projection: { _id: 1, email: 1 } })
    .toArray();
  const ids = users.map((u) => u._id);
  console.log("orphan users:", users.map((u) => u.email).join(", ") || "none");

  if (ids.length > 0) {
    console.log("accounts removed:", (await db.collection("accounts").deleteMany({ userId: { $in: ids } })).deletedCount);
    console.log("sessions removed:", (await db.collection("sessions").deleteMany({ userId: { $in: ids } })).deletedCount);
  }
  console.log("users removed:", (await db.collection("users").deleteMany({ email: { $regex: RUN } })).deletedCount);
  console.log("packages removed:", (await db.collection("packages").deleteMany({ name: { $regex: RUN } })).deletedCount);
  console.log("bookings removed:", (await db.collection("bookings").deleteMany({ customerEmail: { $regex: RUN } })).deletedCount);

  // Any remaining apitest-* bookings (from any interrupted run) and their payments
  const testBookings = await db.collection("bookings")
    .find({ customerEmail: { $regex: "^apitest-" } }, { projection: { _id: 1 } })
    .toArray();
  const bookingIds = testBookings.map((b) => b._id.toString());
  if (bookingIds.length > 0) {
    console.log("payments removed:", (await db.collection("payments").deleteMany({ bookingId: { $in: bookingIds } })).deletedCount);
    console.log("stray test bookings removed:", (await db.collection("bookings").deleteMany({ _id: { $in: testBookings.map((b) => b._id) } })).deletedCount);
  }

  const remaining = await db.collection("users").find({}, { projection: { email: 1, role: 1 } }).toArray();
  console.log("DB users now:", remaining.map((u) => `${u.email}(${u.role})`).join(", "));
  console.log("payments total:", await db.collection("payments").countDocuments());
  await client.close();
}

main().catch((e) => { console.error(e.message); process.exit(1); });
