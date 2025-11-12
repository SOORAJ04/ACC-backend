"use strict";

const express = require("express");
const cors = require("cors");
const mongoose = require("mongoose");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
require("dotenv").config();

const app = express();

// Config
const PORT = process.env.PORT || 10000;
const MONGO_URI = process.env.MONGO_URI;
const JWT_SECRET = process.env.JWT_SECRET || "dev_secret_change_me";
const CORS_ORIGIN = process.env.CORS_ORIGIN || "*";

// ✅ Secure CORS setup
const allowedOrigins = [
  process.env.CORS_ORIGIN,
  "https://helpful-bombolone-11bcb9.netlify.app", // Your Netlify frontend
  "http://localhost:5500", // Local test
  "http://127.0.0.1:5500"
];

app.use(
  cors({
    origin: function (origin, callback) {
      // Allow requests with no origin (e.g. mobile apps or Postman)
      if (!origin) return callback(null, true);
      if (allowedOrigins.includes(origin)) return callback(null, true);
      return callback(new Error("Not allowed by CORS"));
    },
    methods: ["GET", "POST", "PUT", "DELETE", "OPTIONS"],
    allowedHeaders: ["Content-Type", "Authorization"],
  })
);

app.use(express.json({ limit: "2mb" }));

// Storage layer: MongoDB (when MONGO_URI provided) OR in-memory fallback
let storage = null;

function signToken(username) {
	return jwt.sign({ sub: username }, JWT_SECRET, { expiresIn: "7d" });
}

function authMiddleware(req, res, next) {
	try {
		const header = req.headers.authorization || "";
		const token = header.startsWith("Bearer ") ? header.slice(7) : null;
		if (!token) return res.status(401).json({ error: "Unauthorized" });
		const payload = jwt.verify(token, JWT_SECRET);
		req.user = { username: payload.sub };
		next();
	} catch (e) {
		return res.status(401).json({ error: "Unauthorized" });
	}
}

async function initMongo() {
	mongoose.set("strictQuery", true);
	await mongoose.connect(MONGO_URI, { dbName: process.env.DB_NAME || "work_tracker" });

	const userSchema = new mongoose.Schema(
		{
			username: { type: String, unique: true, required: true, index: true },
			passwordHash: { type: String, required: true },
		},
		{ timestamps: true }
	);

	const dataSchema = new mongoose.Schema(
		{
			username: { type: String, unique: true, required: true, index: true },
			dealers: { type: Object, default: {} },
		},
		{ timestamps: true }
	);

	const User = mongoose.model("User", userSchema);
	const UserData = mongoose.model("UserData", dataSchema);

	storage = {
		createUser: async (username, password) => {
			const exists = await User.findOne({ username });
			if (exists) return null;
			const passwordHash = await bcrypt.hash(password, 10);
			await User.create({ username, passwordHash });
			await UserData.create({ username, dealers: {} });
			return true;
		},
		getUser: async (username) => {
			return await User.findOne({ username });
		},
		getDealers: async (username) => {
			const doc = await UserData.findOne({ username });
			return doc?.dealers || {};
		},
		setDealers: async (username, dealers) => {
			const doc = await UserData.findOneAndUpdate(
				{ username },
				{ $set: { dealers } },
				{ upsert: true, new: true }
			);
			return doc.dealers;
		}
	};

	console.log("MongoDB connected");
}

function initMemory() {
	console.warn("MONGO_URI not set. Falling back to in-memory storage (development only).");
	const users = new Map(); // username -> { passwordHash }
	const data = new Map(); // username -> dealers object
	storage = {
		createUser: async (username, password) => {
			if (users.has(username)) return null;
			const passwordHash = await bcrypt.hash(password, 10);
			users.set(username, { passwordHash });
			data.set(username, {});
			return true;
		},
		getUser: async (username) => {
			const u = users.get(username);
			return u ? { username, passwordHash: u.passwordHash } : null;
		},
		getDealers: async (username) => {
			return data.get(username) || {};
		},
		setDealers: async (username, dealers) => {
			data.set(username, dealers || {});
			return data.get(username);
		}
	};
}

// Initialize storage
(async () => {
	try {
		if (MONGO_URI) {
			await initMongo();
		} else {
			initMemory();
		}
	} catch (e) {
		console.error("Storage init error", e);
		process.exit(1);
	}
})();

// Routes
app.get("/", (_req, res) => res.json({ status: "ok" }));

// Auth
app.post("/api/auth/register", async (req, res) => {
	try {
		const { username, password } = req.body || {};
		if (!username || !password) return res.status(400).json({ error: "Missing fields" });
		const created = await storage.createUser(username, password);
		if (!created) return res.status(409).json({ error: "User exists" });
		const token = signToken(username);
		return res.json({ token });
	} catch (e) {
		console.error(e);
		return res.status(500).json({ error: "Server error" });
	}
});

app.post("/api/auth/login", async (req, res) => {
	try {
		const { username, password } = req.body || {};
		if (!username || !password) return res.status(400).json({ error: "Missing fields" });
		const user = await storage.getUser(username);
		if (!user) return res.status(401).json({ error: "Invalid credentials" });
		const ok = await bcrypt.compare(password, user.passwordHash);
		if (!ok) return res.status(401).json({ error: "Invalid credentials" });
		const token = signToken(username);
		return res.json({ token });
	} catch (e) {
		console.error(e);
		return res.status(500).json({ error: "Server error" });
	}
});

// Data
app.get("/api/data", authMiddleware, async (req, res) => {
	try {
		const dealers = await storage.getDealers(req.user.username);
		return res.json({ dealers });
	} catch (e) {
		console.error(e);
		return res.status(500).json({ error: "Server error" });
	}
});

app.put("/api/data", authMiddleware, async (req, res) => {
	try {
		const dealers = req.body?.dealers || {};
		const saved = await storage.setDealers(req.user.username, dealers);
		return res.json({ dealers: saved });
	} catch (e) {
		console.error(e);
		return res.status(500).json({ error: "Server error" });
	}
});

// Backup/Restore
app.post("/api/backup/restore", authMiddleware, async (req, res) => {
	try {
		const dealers = req.body?.dealers || {};
		const saved = await storage.setDealers(req.user.username, dealers);
		return res.json({ dealers: saved });
	} catch (e) {
		console.error(e);
		return res.status(500).json({ error: "Server error" });
	}
});

app.listen(PORT, () => console.log(`Server running on port ${PORT}`));



