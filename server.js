const path = require("path");
const express = require("express");
const http = require("http");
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

const queues = {
  1: [],
  2: [],
  3: []
};

const rooms = new Map();

app.get("/", (req, res) => {
  res.sendFile(path.join(__dirname, "index.html"));
});

io.on("connection", (socket) => {
  console.log("Player connected:", socket.id);

  socket.on("joinQueue", (teamSize) => {
    teamSize = Number(teamSize);

    if (![1, 2, 3].includes(teamSize)) {
      socket.emit("queueError", "Invalid game mode.");
      return;
    }

    // Remove player from any previous queue.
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
      const roomId = `match-${Date.now()}-${Math.random()}`;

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
        io.to(roomId).emit("matchCancelled", "A player disconnected.");
      }
    }

    console.log("Player disconnected:", socket.id);
  });
});

server.listen(PORT, "0.0.0.0", () => {
  console.log(`VOXEL STRIKE server running on port ${PORT}`);
});
