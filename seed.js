require("dotenv").config();
const { MongoClient } = require("mongodb");
const crypto = require("crypto");

function hashPassword(password, salt) {
  return crypto.scryptSync(password, salt, 64).toString("hex");
}

async function seed() {
  const client = new MongoClient(process.env.MONGODB_URI);
  await client.connect();

  const db = client.db("caterpro");
  const users = db.collection("users");
  const packages = db.collection("packages");

  const accounts = [
    { name: "CaterPro Admin", email: "admin@caterpro.com", password: "Admin@123456", role: "admin" },
    { name: "CaterPro Manager", email: "manager@caterpro.com", password: "Manager@123456", role: "manager" }
  ];

  for (const account of accounts) {
    const existing = await users.findOne({ email: account.email });

    if (!existing) {
      const salt = crypto.randomBytes(16).toString("hex");
      await users.insertOne({
        name: account.name,
        email: account.email,
        salt,
        hash: hashPassword(account.password, salt),
        role: account.role,
        createdAt: new Date()
      });
      console.log(account.role + " account created.");
    } else {
      console.log(account.role + " account already exists.");
    }
  }

  const count = await packages.countDocuments();

  if (count === 0) {
    const demoPackages = [
      {
        name: "Royal Wedding Feast",
        category: "Wedding",
        description: "An elegant wedding catering experience.",
        price: 850,
        menu: ["Biryani", "Roast Chicken", "Borhani", "Dessert"],
        active: true
      },
      {
        name: "Corporate Excellence",
        category: "Corporate",
        description: "Professional catering for business events.",
        price: 550,
        menu: ["Fried Rice", "Chicken BBQ", "Salad", "Soft Drinks"],
        active: true
      },
      {
        name: "Birthday Celebration",
        category: "Birthday",
        description: "A delightful birthday party menu.",
        price: 400,
        menu: ["Polao", "Chicken Fry", "Cake", "Drinks"],
        active: true
      },
      {
        name: "Premium Private Dinner",
        category: "Private Dinner",
        description: "A premium private dining experience.",
        price: 1200,
        menu: ["Grilled Fish", "Steak", "Soup", "Dessert"],
        active: true
      }
    ];

    await packages.insertMany(
      demoPackages.map(item => ({ ...item, createdAt: new Date() }))
    );

    console.log("4 demo packages inserted.");
  } else {
    console.log("Packages already exist:", count);
  }

  console.log("Database seeding completed.");
  await client.close();
}

seed().catch(error => {
  console.error(error);
  process.exit(1);
});
