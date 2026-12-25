// Relay do CCA Desafio — salas de até 4 jogadores.
// Protocolo igual ao dos outros jogos: criar/entrar/reconectar;
// qualquer outra mensagem é repassada a todos da sala com o campo "de".
const http = require("http");
const crypto = require("crypto");
const { WebSocketServer } = require("ws");

// Alunos: login = e-mail, senha = CPF. Só hashes ficam aqui:
// chave = sha256(e-mail normalizado); senha = scrypt(CPF só dígitos, salt).
const ALUNOS = [
 {
  "chave": "781810ae551fd744d81319a5b689fcd53b53bc9c4d402883de87e6f9ec7e49f6",
  "salt": "4a66ac7c2b1744a72c5d3356c617043d",
  "hash": "e799d3e2b43ce08619a62591fda428171646341e8d4595b7ce11daf7ef02487eea44df3eddb9747c7190cb3674ae2f04475a8f2475f71f37e1a955032be2b918",
  "turma": "CFSD PM"
 },
 {
  "chave": "643757aad886aba58ef49509af7a599cb3d76587161d825395e21e743d473c7e",
  "salt": "dee8b45f78a3fc19186e18ec37f8da7f",
  "hash": "01999f536397a5cfce8c03ff8e1f247e41fc2cfa1941ed9c892f6e94ddc167e212da885447937be228b69c3c77082e6a11eaf001754ff19b403422907a0f4acb",
  "turma": "CFSD PM"
 },
 {
  "chave": "89c813cf3367665e7a16e4dfdfc1498d4d5e7bb92c9e8709afc46ccf70a909d7",
  "salt": "dc14b3570cfff3d02ced7b0c5931ea73",
  "hash": "001752e908b7c414d5610927a403ca295289456a998807e7884157490a583b4612c44acadca430d81fbff854bc6c5a119f20a923fb221d73089286034c4a121c",
  "turma": "CFSD PM"
 },
 {
  "chave": "48ddb8693af493476feefd3c412ac96d0b69f30698f25a155fd56467515b5475",
  "salt": "bb4d6311afcf4fea78329173b703b51c",
  "hash": "b9a9db54ae6255f2b440900a4a310608b4ab17949d385e88ef3c6eb50385195aa472ed89116830e3aa6ebf3c911910e5b9cf6e4f629d0c70f959ba66a8d13d9e",
  "turma": "CFSD PM"
 },
 {
  "chave": "8ba72a820ec0694c0007ece56edeee58613ec009b75254c9c1fd8f13c4288bc3",
  "salt": "d0ca04cee3efa66d4c6afcf20dab748c",
  "hash": "ac7f740272929abd3c5bc9241c4d72845d004b740e84f2fd0154cc6b1f25c21cdeaafe10da8c45faffc901959ad15ad3c2d469298469493e0b0a579370ac0727",
  "turma": "CFSD PM"
 },
 {
  "chave": "1b4aa1fd881c180ceebee0ea14a563a93bea1fdd7ff260af12fc7f735493b8cc",
  "salt": "a6f71a03899f8f845a0008603bc04669",
  "hash": "00fa7ced3ae01cdba3b849084f15762bd4bbefc490c2e1d420ab1203d9afce2744d3a2bde7dd94240d7e1d3ce044bbd83d4e35291f1850cc006904655b394fe7",
  "turma": "CFSD PM"
 },
 {
  "chave": "8d636a073e0d5fde766c8bf9e2f73ac4d8baaaea3178736688f944e4e4107101",
  "salt": "354a1ba39b22fb5f87cb8b05d8ab8d81",
  "hash": "0a34bcfe02e667087ada78730a6d54cc6748ecc93038d49cc1eed9360269d3bb986c5bb0a94eb3e4bfebcb73b3c8f6deea7130b97b72a2b0ff1b16e94844f4cf",
  "turma": "CFSD PM"
 }
];
const tentativas = new Map(); // ip -> [timestamps]
function conferirLogin(email, senha) {
  const chave = crypto.createHash("sha256").update(String(email || "").trim().toLowerCase()).digest("hex");
  const aluno = ALUNOS.find((a) => a.chave === chave);
  const digitos = String(senha || "").replace(/\D/g, "");
  // scrypt sempre (mesmo sem aluno) pra não vazar quem existe pelo tempo
  const salt = aluno ? Buffer.from(aluno.salt, "hex") : Buffer.alloc(16, 7);
  const hash = crypto.scryptSync(digitos, salt, 64, { N: 16384, r: 8, p: 1 });
  if (!aluno) return null;
  const esperado = Buffer.from(aluno.hash, "hex");
  return crypto.timingSafeEqual(hash, esperado) ? aluno : null;
}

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
  const cors = {
    "Access-Control-Allow-Origin": "*",
    "Access-Control-Allow-Methods": "POST, GET, OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type",
  };
  if (req.method === "OPTIONS") { res.writeHead(204, cors); res.end(); return; }
  if (req.method === "POST" && req.url === "/login") {
    const ip = req.socket.remoteAddress || "?";
    const agora = Date.now();
    const recentes = (tentativas.get(ip) || []).filter((t) => agora - t < 600000);
    if (recentes.length >= 30) {
      res.writeHead(429, Object.assign({ "Content-Type": "application/json" }, cors));
      res.end(JSON.stringify({ ok: false, erro: "Muitas tentativas. Aguarde alguns minutos." }));
      return;
    }
    recentes.push(agora); tentativas.set(ip, recentes);
    let corpo = "";
    req.on("data", (c) => { corpo += c; if (corpo.length > 4096) req.destroy(); });
    req.on("end", () => {
      let dados = {};
      try { dados = JSON.parse(corpo); } catch (e) {}
      const aluno = conferirLogin(dados.email, dados.senha);
      if (!aluno) {
        res.writeHead(401, Object.assign({ "Content-Type": "application/json" }, cors));
        res.end(JSON.stringify({ ok: false, erro: "E-mail ou CPF não confere. Confira e tente de novo." }));
        return;
      }
      const prefixo = String(dados.email).trim().toLowerCase().split("@")[0].replace(/[^a-z]/g, " ");
      const nome = (prefixo.trim().split(/\s+/)[0] || "aluno");
      res.writeHead(200, Object.assign({ "Content-Type": "application/json" }, cors));
      res.end(JSON.stringify({ ok: true, nome: nome.charAt(0).toUpperCase() + nome.slice(1), turma: aluno.turma }));
    });
    return;
  }
  res.writeHead(200, Object.assign({ "Content-Type": "text/plain; charset=utf-8" }, cors));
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
