
const path = require("path");
const express = require("express");
const http = require("http");
const crypto = require("crypto");
const { promisify } = require("util");
const { Pool } = require("pg");
const { Server } = require("socket.io");

const scrypt = promisify(crypto.scrypt);
const app = express();
const server = http.createServer(app);
const io = new Server(server, {
  cors: { origin: "*", methods: ["GET", "POST"] }
});

app.use(express.json({ limit: "20kb" }));
app.use((req, res, next) => {
  res.setHeader("Access-Control-Allow-Origin", "*");
  res.setHeader("Access-Control-Allow-Headers", "Content-Type, Authorization");
  res.setHeader("Access-Control-Allow-Methods", "GET, POST, OPTIONS");
  if (req.method === "OPTIONS") return res.sendStatus(204);
  next();
});

const PORT = process.env.PORT || 10000;
const DATABASE_URL = process.env.DATABASE_URL;
if (!DATABASE_URL) console.error("WARNING: DATABASE_URL is not set. Account features will not work.");

const pool = DATABASE_URL ? new Pool({
  connectionString: DATABASE_URL,
  ssl: { rejectUnauthorized: false }
}) : null;

const sessions = new Map();
const queues = { 1: [], 2: [], 3: [] };
const matches = new Map();
const socketPlayers = new Map();

const RANKS = [
  "Bronze 1", "Bronze 2", "Bronze 3",
  "Silver 1", "Silver 2", "Silver 3",
  "Platinum 1", "Platinum 2", "Platinum 3",
  "Gold 1", "Gold 2", "Gold 3",
  "Ruby 1", "Ruby 2", "Ruby 3",
  "Diamond"
];

const XP_PER_RANK = 220;

async function setupDatabase() {
  if (!pool) return;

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

  await pool.query(
    "CREATE UNIQUE INDEX IF NOT EXISTS accounts_username_lower_idx ON accounts (LOWER(username))"
  );

  console.log("Database connected. Accounts table ready.");
}

function safeAccount(row) {
  return {
    id: String(row.id),
    username: row.username,
    rank: row.rank,
    xp: Number(row.xp || 0)
  };
}

function authFromRequest(req) {
  const header = req.headers.authorization || "";
  const token = header.startsWith("Bearer ") ? header.slice(7) : "";
  return sessions.get(token) || null;
}

function requireDatabase(res) {
  if (!pool) {
    res.status(503).json({
      error: "The database is not configured on the server."
    });
    return false;
  }
  return true;
}

app.get("/", (req, res) => {
  res.sendFile(path.join(__dirname, "index.html"));
});

app.get("/health", (req, res) => {
  res.json({
    ok: true,
    service: "VOXEL STRIKE",
    databaseConfigured: !!pool
  });
});

app.post("/api/register", async (req, res) => {
  if (!requireDatabase(res)) return;

  try {
    const username = String(req.body.username || "").trim();
    const password = String(req.body.password || "");

    if (!/^[A-Za-z0-9_]{3,20}$/.test(username)) {
      return res.status(400).json({
        error: "Username must be 3–20 letters, numbers, or underscores."
      });
    }

    if (
      username.toLowerCase() === "v3x" ||
      username.toLowerCase() === "admin"
    ) {
      return res.status(400).json({
        error: "That username is reserved."
      });
    }

    if (password.length < 8 || password.length > 128) {
      return res.status(400).json({
        error: "Password must be at least 8 characters."
      });
    }

    const salt = crypto.randomBytes(16).toString("hex");
    const derived = await scrypt(password, salt, 64);
    const passwordHash = `${salt}:${derived.toString("hex")}`;

    const result = await pool.query(
      `INSERT INTO accounts
       (username, password_hash, rank, xp)
       VALUES ($1, $2, 'Bronze 1', 0)
       RETURNING id, username, rank, xp`,
      [username, passwordHash]
    );

    const token = crypto.randomBytes(32).toString("hex");
    const account = safeAccount(result.rows[0]);

    sessions.set(token, account.id);
    res.json({ token, account });

  } catch (error) {
    if (error.code === "23505") {
      return res.status(409).json({
        error: "That username is already taken."
      });
    }

    console.error("Register error:", error);
    res.status(500).json({ error: "Could not create account." });
  }
});

app.post("/api/login", async (req, res) => {
  if (!requireDatabase(res)) return;

  try {
    const username = String(req.body.username || "").trim();
    const password = String(req.body.password || "");

    const result = await pool.query(
      `SELECT id, username, password_hash, rank, xp
       FROM accounts
       WHERE LOWER(username) = LOWER($1)`,
      [username]
    );

    if (!result.rows.length) {
      return res.status(401).json({
        error: "Incorrect username or password."
      });
    }

    const row = result.rows[0];
    const [salt, storedHex] = row.password_hash.split(":");
    const actual = await scrypt(password, salt, 64);
    const expected = Buffer.from(storedHex, "hex");

    if (
      actual.length !== expected.length ||
      !crypto.timingSafeEqual(actual, expected)
    ) {
      return res.status(401).json({
        error: "Incorrect username or password."
      });
    }

    const token = crypto.randomBytes(32).toString("hex");
    const account = safeAccount(row);

    sessions.set(token, account.id);
    res.json({ token, account });

  } catch (error) {
    console.error("Login error:", error);
    res.status(500).json({ error: "Could not log in." });
  }
});

app.get("/api/me", async (req, res) => {
  if (!requireDatabase(res)) return;

  const accountId = authFromRequest(req);

  if (!accountId) {
    return res.status(401).json({
      error: "Please log in again."
    });
  }

  try {
    const result = await pool.query(
      "SELECT id, username, rank, xp FROM accounts WHERE id = $1",
      [accountId]
    );

    if (!result.rows.length) {
      return res.status(401).json({
        error: "Account not found."
      });
    }

    res.json({ account: safeAccount(result.rows[0]) });

  } catch (error) {
    console.error("Account lookup error:", error);
    res.status(500).json({ error: "Could not load account." });
  }
});

app.post("/api/logout", (req, res) => {
  const header = req.headers.authorization || "";
  const token = header.startsWith("Bearer ") ? header.slice(7) : "";

  if (token) sessions.delete(token);

  res.json({ ok: true });
});

async function awardXp(accountId, amount) {
  if (!pool || !accountId || amount <= 0) return null;

  const result = await pool.query(
    "SELECT id, username, rank, xp FROM accounts WHERE id = $1",
    [accountId]
  );

  if (!result.rows.length) return null;

  const row = result.rows[0];
  let rankIndex = Math.max(0, RANKS.indexOf(row.rank));
  let xp = Number(row.xp || 0) + amount;

  while (xp >= XP_PER_RANK && rankIndex < RANKS.length - 1) {
    xp -= XP_PER_RANK;
    rankIndex++;
  }

  if (rankIndex === RANKS.length - 1) xp = 0;

  const updated = await pool.query(
    `UPDATE accounts
     SET rank = $1, xp = $2
     WHERE id = $3
     RETURNING id, username, rank, xp`,
    [RANKS[rankIndex], xp, accountId]
  );

  return safeAccount(updated.rows[0]);
}

function getSocketAccount(socket) {
  return socket.data.account || null;
}

function cleanQueue(teamSize) {
  queues[teamSize] = queues[teamSize].filter(id => {
    const socket = io.sockets.sockets.get(id);
    return !!socket && !socket.data.matchId;
  });
}

function removeFromQueues(socketId) {
  for (const size of [1, 2, 3]) {
    queues[size] = queues[size].filter(id => id !== socketId);
  }
}

function publicPlayers(match) {
  return [...match.players.values()].map(player => ({
    id: player.socketId,
    username: player.username,
    team: player.team,
    x: player.x,
    y: player.y,
    z: player.z,
    yaw: player.yaw,
    pitch: player.pitch,
    hp: player.hp,
    alive: player.alive
  }));
}

function emitMatchState(match) {
  io.to(match.id).emit("matchState", {
    matchId: match.id,
    teamSize: match.teamSize,
    players: publicPlayers(match)
  });
}

function startMatch(teamSize, socketIds) {
  const id = `vs_${crypto.randomBytes(8).toString("hex")}`;
  const match = {
    id,
    teamSize,
    players: new Map(),
    createdAt: Date.now()
  };

  socketIds.forEach((socketId, index) => {
    const socket = io.sockets.sockets.get(socketId);
    if (!socket) return;

    const account = getSocketAccount(socket);
    const team = index < teamSize ? "blue" : "red";
    const spawnX = team === "blue" ? -9 : 9;

    const player = {
      socketId,
      accountId: account.id,
      username: account.username,
      team,
      x: spawnX,
      y: 1,
      z: (index % teamSize) * 2 - 1,
      yaw: team === "blue" ? -Math.PI / 2 : Math.PI / 2,
      pitch: 0,
      hp: 200,
      alive: true,
      lastMove: 0,
      lastShot: 0
    };

    match.players.set(socketId, player);
    socket.data.matchId = id;
    socket.join(id);

    socket.emit("matchFound", {
      matchId: id,
      teamSize,
      team,
      spawn: {
        x: player.x,
        y: player.y,
        z: player.z,
        yaw: player.yaw
      }
    });
  });

  matches.set(id, match);
  emitMatchState(match);
}

function tryFillQueue(teamSize) {
  cleanQueue(teamSize);

  const needed = teamSize * 2;

  while (queues[teamSize].length >= needed) {
    const ids = queues[teamSize].splice(0, needed);
    const valid = ids.filter(id => io.sockets.sockets.has(id));

    if (valid.length === needed) {
      startMatch(teamSize, valid);
    }
  }

  const waiting = queues[teamSize].length;

  for (const id of queues[teamSize]) {
    const socket = io.sockets.sockets.get(id);

    if (socket) {
      socket.emit("queueStatus", {
        teamSize,
        waiting,
        needed: needed - waiting
      });
    }
  }
}

function endMatch(match, reason) {
  if (!match) return;

  io.to(match.id).emit("matchEnded", {
    reason: reason || "Match ended."
  });

  for (const socketId of match.players.keys()) {
    const socket = io.sockets.sockets.get(socketId);

    if (socket) {
      socket.leave(match.id);
      socket.data.matchId = null;
      socket.data.teamSize = null;
    }

    socketPlayers.delete(socketId);
  }

  matches.delete(match.id);
}

io.use((socket, next) => {
  const token = socket.handshake.auth && socket.handshake.auth.token;
  const accountId = token && sessions.get(token);

  if (!accountId) {
    return next(new Error(
      "Please log in before connecting to matchmaking."
    ));
  }

  socket.data.accountId = accountId;
  next();
});

io.on("connection", async socket => {
  try {
    const result = await pool.query(
      "SELECT id, username, rank, xp FROM accounts WHERE id = $1",
      [socket.data.accountId]
    );

    if (!result.rows.length) {
      return socket.disconnect(true);
    }

    socket.data.account = safeAccount(result.rows[0]);
    socket.emit("serverReady", {
      account: socket.data.account
    });

  } catch (error) {
    console.error("Socket account error:", error);
    socket.disconnect(true);
    return;
  }

  socket.on("joinQueue", teamSizeValue => {
    const teamSize = Number(teamSizeValue);

    if (![1, 2, 3].includes(teamSize)) {
      return socket.emit(
        "gameError",
        "Choose 1v1, 2v2, or 3v3."
      );
    }

    if (socket.data.matchId) {
      return socket.emit(
        "gameError",
        "You are already in a match."
      );
    }

    removeFromQueues(socket.id);
    socket.data.teamSize = teamSize;
    queues[teamSize].push(socket.id);

    socket.emit("queueJoined", { teamSize });
    tryFillQueue(teamSize);
  });

  socket.on("leaveMatch", () => {
    const match = matches.get(socket.data.matchId);

    if (match) {
      endMatch(
        match,
        `${socket.data.account.username} left the match.`
      );
    }
  });

  socket.on("leaveQueue", () => {
    removeFromQueues(socket.id);
    socket.data.teamSize = null;
    socket.emit("queueLeft");

    for (const size of [1, 2, 3]) {
      tryFillQueue(size);
    }
  });

  socket.on("playerMove", data => {
    const match = matches.get(socket.data.matchId);
    if (!match) return;

    const player = match.players.get(socket.id);
    if (!player || !data || !player.alive) return;

    const now = Date.now();
    if (now - player.lastMove < 35) return;

    player.lastMove = now;

    const x = Number(data.x);
    const z = Number(data.z);
    const yaw = Number(data.yaw);
    const pitch = Number(data.pitch);

    if (![x, z, yaw, pitch].every(Number.isFinite)) return;

    player.x = Math.max(-22, Math.min(22, x));
    player.z = Math.max(-22, Math.min(22, z));
    player.y = 1;
    player.yaw = yaw;
    player.pitch = Math.max(-1.3, Math.min(1.3, pitch));

    socket.to(match.id).emit("playerMoved", {
      id: socket.id,
      x: player.x,
      y: player.y,
      z: player.z,
      yaw: player.yaw,
      pitch: player.pitch,
      hp: player.hp,
      alive: player.alive
    });
  });

  socket.on("shoot", async data => {
    const match = matches.get(socket.data.matchId);
    if (!match) return;

    const shooter = match.players.get(socket.id);
    if (!shooter || !shooter.alive) return;

    const now = Date.now();
    if (now - shooter.lastShot < 300) return;

    shooter.lastShot = now;

    const yaw = Number(data && data.yaw);
    const pitch = Number(data && data.pitch);

    if (!Number.isFinite(yaw) || !Number.isFinite(pitch)) return;

    const dx = -Math.sin(yaw) * Math.cos(pitch);
    const dy = Math.sin(pitch);
    const dz = -Math.cos(yaw) * Math.cos(pitch);

    let target = null;
    let bestDistance = 28;

    for (const candidate of match.players.values()) {
      if (
        candidate.socketId === socket.id ||
        candidate.team === shooter.team ||
        !candidate.alive
      ) continue;

      const vx = candidate.x - shooter.x;
      const vy = 1 - (shooter.y + 0.25);
      const vz = candidate.z - shooter.z;
      const distance = Math.sqrt(vx * vx + vy * vy + vz * vz);

      if (distance > bestDistance || distance < 0.1) continue;

      const dot =
        (vx / distance) * dx +
        (vy / distance) * dy +
        (vz / distance) * dz;

      if (dot > 0.965) {
        target = candidate;
        bestDistance = distance;
      }
    }

    if (!target) {
      socket.emit("shotResult", { hit: false });
      return;
    }

    target.hp = Math.max(0, target.hp - 50);

    if (target.hp <= 0) {
      target.alive = false;

      let updatedAccount = null;

      try {
        updatedAccount = await awardXp(shooter.accountId, 50);
      } catch (error) {
        console.error("XP award error:", error);
      }

      io.to(match.id).emit("playerEliminated", {
        attackerId: shooter.socketId,
        targetId: target.socketId,
        attackerName: shooter.username,
        targetName: target.username,
        targetHp: 0,
        account: updatedAccount
      });

      if (updatedAccount) {
        const shooterSocket =
          io.sockets.sockets.get(shooter.socketId);

        if (shooterSocket) {
          shooterSocket.emit("accountUpdated", updatedAccount);
        }
      }

      setTimeout(() => {
        const current = matches.get(match.id);

        if (!current || !current.players.has(target.socketId)) {
          return;
        }

        target.hp = 200;
        target.alive = true;
        target.x = target.team === "blue" ? -9 : 9;
        target.z = 0;

        emitMatchState(current);
      }, 2500);

    } else {
      io.to(match.id).emit("playerDamaged", {
        targetId: target.socketId,
        hp: target.hp,
        attackerId: shooter.socketId
      });
    }

    socket.emit("shotResult", { hit: true });
  });

  socket.on("disconnect", () => {
    removeFromQueues(socket.id);

    const match = matches.get(socket.data.matchId);

    if (match) {
      endMatch(
        match,
        `${socket.data.account ? socket.data.account.username : "A player"} disconnected. Match closed.`
      );
    }

    for (const size of [1, 2, 3]) {
      tryFillQueue(size);
    }
  });
});

setupDatabase()
  .then(() => {
    server.listen(PORT, () => {
      console.log(`VOXEL STRIKE server running on port ${PORT}`);
    });
  })
  .catch(error => {
    console.error("Database startup failed:", error);
    process.exit(1);
  });
