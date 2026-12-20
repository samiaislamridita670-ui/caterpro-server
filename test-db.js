require("dotenv").config();

const dns = require("dns");
dns.setServers(["10.208.195.85"]);

const { MongoClient } = require("mongodb");

async function testConnection() {
    const client = new MongoClient(process.env.MONGODB_URI);

    try {
        await client.connect();
        await client.db("caterpro").command({ ping: 1 });

        console.log("SUCCESS: MongoDB Connected!");
        console.log("Database: caterpro");
    } catch (error) {
        console.log("MongoDB Connection Failed:");
        console.log(error.message);
    } finally {
        await client.close();
    }
}

testConnection();
