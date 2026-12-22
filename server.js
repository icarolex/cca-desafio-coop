// Relay do CCA Desafio — salas de até 4 jogadores.
// Protocolo igual ao dos outros jogos: criar/entrar/reconectar;
// qualquer outra mensagem é repassada a todos da sala com o campo "de".
const http = require("http");
const { WebSocketServer } = require("ws");

const PORT = process.env.PORT || 3000;
const MAX = 4;
const rooms = new Map(); // codigo -> { players: [ {ws, token, jogador} | null ] }

function makeCode() {
  const chars = "ABCDEFGHJKMNPQRSTUVWXYZ23456789";
  let code = "";
  do {
    code = Array.from({ length: 5 }, () => chars[Math.floor(Math.random() * chars.length)]).join("");
  } while (rooms.has(code));
  return code;
}
function makeToken() {
  return Math.random().toString(36).slice(2) + Date.now().toString(36);
}
function send(ws, obj) {
  if (ws && ws.readyState === 1) ws.send(JSON.stringify(obj));
}
function roster(room) {
  return room.players.map((p) => (p ? p.jogador : null)); // alinhado pelo papel
}
function broadcast(room, obj, except) {
  room.players.forEach((p) => {
    if (p && p.ws !== except) send(p.ws, obj);
  });
}
function cleanJogador(j) {
  j = j || {};
  return {
    nome: String(j.nome || "Colega").slice(0, 18),
    avatar: Math.max(0, Math.min(9, +j.avatar || 0)),
    policial: !!j.policial,
  };
}

const server = http.createServer((req, res) => {
  res.writeHead(200, { "Content-Type": "text/plain; charset=utf-8" });
  res.end("CCA Desafio — relay online. Salas abertas: " + rooms.size);
});
const wss = new WebSocketServer({ server, path: "/coop" });

wss.on("connection", (ws) => {
  let room = null, code = null, papel = -1;

  ws.on("message", (raw) => {
    let msg;
    try { msg = JSON.parse(raw); } catch (e) { return; }
    if (!msg || !msg.t) return;

    if (msg.t === "ping") return;

    if (msg.t === "criar") {
      code = makeCode();
      room = { players: [] };
      papel = 0;
      const token = makeToken();
      room.players[0] = { ws, token, jogador: cleanJogador(msg.jogador) };
      rooms.set(code, room);
      send(ws, { t: "sala-criada", codigo: code, papel, token, jogadores: roster(room) });
      return;
    }

    if (msg.t === "entrar") {
      code = String(msg.codigo || "").toUpperCase();
      room = rooms.get(code);
      if (!room) { send(ws, { t: "erro", msg: "Sala " + code + " não encontrada. Confira o código com seu colega." }); return; }
      const livres = room.players.filter(Boolean).length;
      if (livres >= MAX) { send(ws, { t: "erro", msg: "Essa sala já está cheia (4 colegas)." }); room = null; return; }
      papel = room.players.findIndex((p) => !p);
      if (papel === -1) papel = room.players.length;
      const token = makeToken();
      room.players[papel] = { ws, token, jogador: cleanJogador(msg.jogador) };
      send(ws, { t: "entrou", codigo: code, papel, token, jogadores: roster(room) });
      broadcast(room, { t: "jogadores", jogadores: roster(room) }, ws);
      return;
    }

    if (msg.t === "reconectar") {
      code = String(msg.codigo || "").toUpperCase();
      room = rooms.get(code);
      const p = room && room.players[msg.papel];
      if (!p || p.token !== msg.token) {
        send(ws, { t: "erro", msg: "Não foi possível reconectar à sala." });
        room = null; return;
      }
      papel = msg.papel;
      p.ws = ws;
      if (msg.jogador) p.jogador = cleanJogador(msg.jogador);
      send(ws, { t: "reconectou", codigo: code, papel, token: p.token, jogadores: roster(room) });
      broadcast(room, { t: "jogadores", jogadores: roster(room) }, ws);
      return;
    }

    if (!room || papel < 0) return;
    // repassa pra todos os outros da sala, marcando quem mandou
    broadcast(room, Object.assign({}, msg, { de: papel }), ws);
  });

  ws.on("close", () => {
    if (!room || papel < 0) return;
    const p = room.players[papel];
    if (p && p.ws === ws) {
      // guarda o lugar por 2 minutos pra reconexão
      const guardado = p;
      setTimeout(() => {
        if (room.players[papel] === guardado && guardado.ws.readyState !== 1) {
          room.players[papel] = null;
          if (room.players.every((x) => !x)) rooms.delete(code);
          else broadcast(room, { t: "jogadores", jogadores: roster(room) });
        }
      }, 120000);
      broadcast(room, { t: "jogadores", jogadores: roster(room) });
    }
  });
});

server.listen(PORT, () => console.log("CCA Desafio relay na porta " + PORT));
