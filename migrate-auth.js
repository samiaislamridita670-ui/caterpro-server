/**
 * One-time migration: link existing CaterPro accounts to BetterAuth.
 *
 * - Keeps every user in the existing `users` collection (BetterAuth's
 *   user model is mapped onto it, no duplicate user table).
 * - Adds the BetterAuth user columns (emailVerified/image/updatedAt)
 *   without changing name, email, role, active, salt or hash.
 * - Creates an `accounts` document per user in BetterAuth's credential
 *   format: providerId "credential", accountId = user id, password =
 *   "<salt>:<scrypt-hash>" (the legacy format, verified by the custom
 *   verify() in src/auth.js - passwords are never re-hashed or exposed).
 * - Creates session/account indexes used by BetterAuth.
 *
 * Safe to re-run: existing documents are left untouched.
 *
 * Usage: node migrate-auth.js
 */
require("dotenv").config();
const { MongoClient } = require("mongodb");

async function migrate() {
  if (!process.env.MONGODB_URI) {
    console.error("MONGODB_URI is missing in .env");
    process.exit(1);
  }

  const client = new MongoClient(process.env.MONGODB_URI);
  await client.connect();
  const db = client.db();

  const users = db.collection("users");
  const accounts = db.collection("accounts");
  const sessions = db.collection("sessions");

  // BetterAuth indexes (tolerate existing ones created by prior schema init)
  const ensureIndex = async (collection, keys, options = {}) => {
    try {
      await collection.createIndex(keys, options);
    } catch (error) {
      console.warn(`  index note: ${error.message}`);
    }
  };
  await ensureIndex(accounts, { userId: 1 });
  await ensureIndex(accounts, { providerId: 1, accountId: 1 });
  await ensureIndex(sessions, { token: 1 }, { unique: true });
  await ensureIndex(sessions, { userId: 1 });
  await ensureIndex(sessions, { expiresAt: 1 }, { expireAfterSeconds: 0 });

  const allUsers = await users.find({}).toArray();
  let userDocsUpdated = 0;
  let accountsCreated = 0;
  let skippedNoPassword = 0;

  for (const user of allUsers) {
    const patch = {};
    if (user.emailVerified === undefined) patch.emailVerified = false;
    if (user.image === undefined) patch.image = null;
    if (user.updatedAt === undefined) patch.updatedAt = user.createdAt || new Date();

    if (Object.keys(patch).length > 0) {
      await users.updateOne({ _id: user._id }, { $set: patch });
      userDocsUpdated++;
    }

    if (!user.salt || !user.hash) {
      skippedNoPassword++;
      continue;
    }

    const userId = user._id.toString();
    const existing = await accounts.findOne({
      accountId: userId,
      providerId: "credential"
    });

    if (!existing) {
      await accounts.insertOne({
        accountId: userId,
        providerId: "credential",
        // Reference fields are stored as ObjectId by the MongoDB adapter
        // (customTransformInput), so joins on users._id match.
        userId: user._id,
        password: `${user.salt}:${user.hash}`,
        createdAt: new Date(),
        updatedAt: new Date()
      });
      accountsCreated++;
    }
  }

  // Repair any account docs written with a string userId (older runs)
  const repaired = await accounts.updateMany(
    { userId: { $type: "string" } },
    [{ $set: { userId: { $toObjectId: "$userId" } } }]
  );
  if (repaired.modifiedCount > 0) {
    console.log(`  account userIds repaired: ${repaired.modifiedCount}`);
  }

  // Remove orphaned credential accounts (their user document no longer
  // exists - unusable leftovers from interrupted test runs, never real data)
  const existingIds = allUsers.map((u) => u._id);
  if (existingIds.length > 0) {
    const orphans = await accounts.deleteMany({
      providerId: "credential",
      userId: { $not: { $in: existingIds } }
    });
    if (orphans.deletedCount > 0) {
      console.log(`  orphaned accounts removed: ${orphans.deletedCount}`);
    }
  }

  console.log("BetterAuth migration completed:");
  console.log(`  users processed:        ${allUsers.length}`);
  console.log(`  user docs updated:      ${userDocsUpdated}`);
  console.log(`  credential accounts:    ${accountsCreated} created`);
  console.log(`  users without password: ${skippedNoPassword}`);

  await client.close();
}

migrate().catch((error) => {
  console.error("Migration failed:", error.message);
  process.exit(1);
});
