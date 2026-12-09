const path = require("path");
const express = require("express");
const http = require("http");
const crypto = require("crypto");
const { promisify } = require("util");
const { Pool } = require("pg");
const { Server } = require("socket.io");

const app = express();
const server = http.createServer(app);
const io = new Server(server, {
  cors: {
    origin: "*",
    methods: ["GET", "POST"]
  }
});

const PORT = process.env.PORT || 3000;

if (!process.env.DATABASE_URL) {
  throw new Error("DATABASE_URL is missing from Render.");
}

const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: { rejectUnauthorized: false }
});

const scrypt = promisify(crypto.scrypt);
const sessions = new Map();
// CORS - allow the game to communicate with the server
app.use((req, res, next) => {
  res.setHeader("Access-Control-Allow-Origin", "*");
  res.setHeader("Access-Control-Allow-Headers", "Content-Type, Authorization");
  res.setHeader("Access-Control-Allow-Methods", "GET, POST, OPTIONS");

  if (req.method === "OPTIONS") {
    return res.sendStatus(204);
  }

  next();
});
app.use(express.json({ limit: "20kb" }));

// Create the accounts table if it does not exist.
async function setupDatabase() {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS accounts (
      id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
      username VARCHAR(20) UNIQUE NOT NULL,
      password_hash TEXT NOT NULL,
      rank VARCHAR(20) NOT NULL DEFAULT 'Bronze 1',
      xp INTEGER NOT NULL DEFAULT 0,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    )
  `);

  await pool.query(`
    CREATE UNIQUE INDEX IF NOT EXISTS accounts_username_lower_unique
    ON accounts (LOWER(username))
  `);

  console.log("Neon database connected. Accounts table ready.");
}

// Securely hash passwords.
async function hashPassword(password) {
  const salt = crypto.randomBytes(16).toString("hex");
  const derivedKey = await scrypt(password, salt, 64);

  return `${salt}:${derivedKey.toString("hex")}`;
}

async function verifyPassword(password, storedHash) {
  const parts = storedHash.split(":");

  if (parts.length !== 2) return false;

  const [salt, savedKey] = parts;
  const derivedKey = await scrypt(password, salt, 64);
  const savedBuffer = Buffer.from(savedKey, "hex");

  return savedBuffer.length === derivedKey.length &&
    crypto.timingSafeEqual(savedBuffer, derivedKey);
}

// Create a temporary login session.
function createSession(account) {
  const token = crypto.randomBytes(32).toString("hex");

  sessions.set(token, String(account.id));

  return {
    token,
    account: {
      id: account.id,
      username: account.username,
      rank: account.rank,
      xp: account.xp
    }
  };
}

// Register account.
app.post("/api/register", async (req, res) => {
  try {
    const username =
      typeof req.body.username === "string"
        ? req.body.username.trim()
        : "";

    const password =
      typeof req.body.password === "string"
        ? req.body.password
        : "";

    if (!/^[a-zA-Z0-9_]{3,20}$/.test(username)) {
      return res.status(400).json({
        error: "Username must be 3–20 characters and use only letters, numbers, or underscores."
      });
    }

    if (password.length < 8 || password.length > 128) {
      return res.status(400).json({
        error: "Password must be between 8 and 128 characters."
      });
    }

    if (username.toLowerCase() === "v3x") {
      return res.status(403).json({
        error: "This username is reserved."
      });
    }

    const passwordHash = await hashPassword(password);

    const result = await pool.query(
      `INSERT INTO accounts (username, password_hash, rank, xp)
       VALUES ($1, $2, 'Bronze 1', 0)
       RETURNING id, username, rank, xp`,
      [username, passwordHash]
    );

    const session = createSession(result.rows[0]);

    res.status(201).json({
      message: "Account created successfully.",
      ...session
    });
  } catch (error) {
    if (error.code === "23505") {
      return res.status(409).json({
        error: "That username is already taken."
      });
    }

    console.error("Registration error:", error);
    res.status(500).json({
      error: "Could not create account."
    });
  }
});

// Log in.
app.post("/api/login", async (req, res) => {
  try {
    const username =
      typeof req.body.username === "string"
        ? req.body.username.trim()
        : "";

    const password =
      typeof req.body.password === "string"
        ? req.body.password
        : "";

    const result = await pool.query(
      `SELECT id, username, password_hash, rank, xp
       FROM accounts
       WHERE LOWER(username) = LOWER($1)`,
      [username]
    );

    if (result.rows.length === 0) {
      return res.status(401).json({
        error: "Incorrect username or password."
      });
    }

    const account = result.rows[0];

    const valid = await verifyPassword(
      password,
      account.password_hash
    );

    if (!valid) {
      return res.status(401).json({
        error: "Incorrect username or password."
      });
    }

    const session = createSession(account);

    res.json({
      message: "Login successful.",
      ...session
    });
  } catch (error) {
    console.error("Login error:", error);
    res.status(500).json({
      error: "Could not log in."
    });
  }
});

// Check the currently logged-in account.
app.get("/api/me", async (req, res) => {
  try {
    const authorization = req.headers.authorization || "";
    const token = authorization.startsWith("Bearer ")
      ? authorization.slice(7)
      : "";

    const accountId = sessions.get(token);

    if (!accountId) {
      return res.status(401).json({
        error: "Please log in again."
      });
    }

    const result = await pool.query(
      `SELECT id, username, rank, xp
       FROM accounts WHERE id = $1`,
      [accountId]
    );

    if (result.rows.length === 0) {
      sessions.delete(token);
      return res.status(401).json({
        error: "Account not found."
      });
    }

    res.json({ account: result.rows[0] });
  } catch (error) {
    console.error("Account lookup error:", error);
    res.status(500).json({
      error: "Could not load account."
    });
  }
});

// Log out.
app.post("/api/logout", (req, res) => {
  const authorization = req.headers.authorization || "";
  const token = authorization.startsWith("Bearer ")
    ? authorization.slice(7)
    : "";

  sessions.delete(token);

  res.json({ message: "Logged out." });
});

// Serve the game.
app.get("/", (req, res) => {
  res.sendFile(path.join(__dirname, "index.html"));
});

// Matchmaking queues.
const queues = {
  1: [],
  2: [],
  3: []
};

const rooms = new Map();

io.on("connection", (socket) => {
  console.log("Player connected:", socket.id);

  socket.on("joinQueue", (teamSize) => {
    teamSize = Number(teamSize);

    if (![1, 2, 3].includes(teamSize)) {
      socket.emit("queueError", "Invalid game mode.");
      return;
    }

    // Remove player from previous queues.
    for (const queue of Object.values(queues)) {
      const index = queue.indexOf(socket.id);
      if (index !== -1) queue.splice(index, 1);
    }

    const queue = queues[teamSize];

    if (!queue.includes(socket.id)) {
      queue.push(socket.id);
    }

    socket.data.teamSize = teamSize;

    socket.emit("queueJoined", {
      mode: `${teamSize}v${teamSize}`,
      playersWaiting: queue.length,
      playersNeeded: teamSize * 2
    });

    const needed = teamSize * 2;

    if (queue.length >= needed) {
      const players = queue.splice(0, needed);
      const roomId = `match-${Date.now()}-${crypto.randomUUID()}`;

      rooms.set(roomId, players);

      for (const playerId of players) {
        const playerSocket = io.sockets.sockets.get(playerId);

        if (!playerSocket) continue;

        playerSocket.join(roomId);
        playerSocket.emit("matchFound", {
          roomId,
          players: players.length,
          mode: `${teamSize}v${teamSize}`
        });
      }
    }
  });

  socket.on("leaveQueue", () => {
    for (const queue of Object.values(queues)) {
      const index = queue.indexOf(socket.id);
      if (index !== -1) queue.splice(index, 1);
    }

    socket.emit("queueLeft");
  });

  socket.on("disconnect", () => {
    for (const queue of Object.values(queues)) {
      const index = queue.indexOf(socket.id);
      if (index !== -1) queue.splice(index, 1);
    }

    for (const [roomId, players] of rooms.entries()) {
      if (players.includes(socket.id)) {
        rooms.delete(roomId);
        io.to(roomId).emit(
          "matchCancelled",
          "A player disconnected."
        );
      }
    }

    console.log("Player disconnected:", socket.id);
  });
});

// Start only after the database connects.
async function startServer() {
  await setupDatabase();

  server.listen(PORT, "0.0.0.0", () => {
    console.log(`VOXEL STRIKE server running on port ${PORT}`);
  });
}

startServer().catch((error) => {
  console.error("Server startup failed:", error);
  process.exit(1);
});
