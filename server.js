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
 },
 {
  "chave": "6c43d38937c7de20c2054bfdbed3537b7af3a07b774dc1817eb095892280f9d5",
  "salt": "1aa9429311dd64544d06c5bf9750bd02",
  "hash": "c5a041ebbd3b6c918c3bc0df5bfbf290d5b48fdffd9ac90c8bda95487b3de800c168a5b81ab459e0c202e4f03c74332e7eae385d152835598981e267df9d9f92",
  "turma": "CFSD PM",
  "nome": "CCA"
 }
];
const tentativas = new Map(); // ip -> [timestamps]
const codigosReset = new Map(); // chave -> {hash, expira, tentativas}
// Senhas alteradas e envio do código ficam num Apps Script gratuito do
// próprio usuário (persistente, fora do Render). Sem as variáveis de
// ambiente, o login inicial (e-mail + CPF) continua funcionando e a
// troca/recuperação respondem que ainda não estão ativadas.
const SCRIPT_URL = process.env.APPS_SCRIPT_URL || "";
const SCRIPT_SEGREDO = process.env.APPS_SCRIPT_SEGREDO || process.env.SEGREDO || "";
const cacheOverrides = new Map(); // chave -> {valor, quando}

function chaveDoEmail(email) {
  return crypto.createHash("sha256").update(String(email || "").trim().toLowerCase()).digest("hex");
}
function alunoDoEmail(email) {
  const chave = chaveDoEmail(email);
  return ALUNOS.find((a) => a.chave === chave) || null;
}
function hashSenha(senha, saltHex) {
  return crypto.scryptSync(String(senha), Buffer.from(saltHex, "hex"), 64, { N: 16384, r: 8, p: 1 });
}
async function chamarScript(acao, dados) {
  if (!SCRIPT_URL || !SCRIPT_SEGREDO) return null;
  const resp = await fetch(SCRIPT_URL, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(Object.assign({ acao, segredo: SCRIPT_SEGREDO }, dados)),
    signal: AbortSignal.timeout(20000),
  });
  if (!resp.ok) throw new Error("script " + resp.status);
  return resp.json();
}
async function overrideDoAluno(chave) {
  const cache = cacheOverrides.get(chave);
  if (cache && Date.now() - cache.quando < 60000) return cache.valor;
  const r = await chamarScript("buscar", { chave });
  const valor = r && r.ok ? (r.registro || null) : null;
  cacheOverrides.set(chave, { valor, quando: Date.now() });
  return valor;
}
async function conferirSenha(aluno, senha) {
  // Se já trocou a senha, vale só a nova; senão, o CPF (só dígitos).
  let override = null;
  if (SCRIPT_URL && SCRIPT_SEGREDO) override = await overrideDoAluno(aluno.chave);
  if (override && override.salt && override.hash) {
    const hash = hashSenha(String(senha || "").trim(), override.salt);
    return crypto.timingSafeEqual(hash, Buffer.from(override.hash, "hex"));
  }
  const digitos = String(senha || "").replace(/\D/g, "");
  const hash = hashSenha(digitos, aluno.salt);
  return crypto.timingSafeEqual(hash, Buffer.from(aluno.hash, "hex"));
}
async function conferirLogin(email, senha) {
  const aluno = alunoDoEmail(email);
  if (!aluno) {
    hashSenha("00000000000", "07070707070707070707070707070707"); // tempo parecido
    return null;
  }
  return (await conferirSenha(aluno, senha)) ? aluno : null;
}
async function gravarNovaSenha(aluno, novaSenha) {
  const salt = crypto.randomBytes(16).toString("hex");
  const hash = hashSenha(String(novaSenha).trim(), salt).toString("hex");
  const r = await chamarScript("gravar", { chave: aluno.chave, salt, hash });
  if (!r || !r.ok) throw new Error("não gravou");
  cacheOverrides.set(aluno.chave, { valor: { salt, hash }, quando: Date.now() });
}
function fazerToken(aluno) {
  const corpo = Buffer.from(JSON.stringify({ c: aluno.chave, exp: Date.now() + 30 * 86400000 })).toString("base64url");
  const assinatura = crypto.createHmac("sha256", SCRIPT_SEGREDO || "sem-segredo").update(corpo).digest("base64url");
  return corpo + "." + assinatura;
}
function alunoDoToken(token) {
  const [corpo, assinatura] = String(token || "").split(".");
  if (!corpo || !assinatura || !SCRIPT_SEGREDO) return null;
  const esperada = crypto.createHmac("sha256", SCRIPT_SEGREDO).update(corpo).digest("base64url");
  const a = Buffer.from(assinatura), b = Buffer.from(esperada);
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return null;
  try {
    const dados = JSON.parse(Buffer.from(corpo, "base64url").toString());
    if (!dados.exp || dados.exp < Date.now()) return null;
    return ALUNOS.find((x) => x.chave === dados.c) || null;
  } catch (e) { return null; }
}
function senhaValida(s) {
  s = String(s || "").trim();
  return s.length >= 6 && s.length <= 72;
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
  const rotasAuth = ["/login", "/trocar-senha", "/esqueci-senha", "/redefinir-senha"];
  if (req.method === "POST" && rotasAuth.includes(req.url)) {
    const ip = req.socket.remoteAddress || "?";
    const agora = Date.now();
    const recentes = (tentativas.get(ip) || []).filter((t) => agora - t < 600000);
    const responder = (status, obj) => {
      res.writeHead(status, Object.assign({ "Content-Type": "application/json" }, cors));
      res.end(JSON.stringify(obj));
    };
    if (recentes.length >= 30) { responder(429, { ok: false, erro: "Muitas tentativas. Aguarde alguns minutos." }); return; }
    recentes.push(agora); tentativas.set(ip, recentes);
    let corpo = "";
    req.on("data", (c) => { corpo += c; if (corpo.length > 4096) req.destroy(); });
    req.on("end", async () => {
      let dados = {};
      try { dados = JSON.parse(corpo); } catch (e) {}
      try {
        if (req.url === "/login") {
          const aluno = await conferirLogin(dados.email, dados.senha);
          if (!aluno) { responder(401, { ok: false, erro: "E-mail ou senha não confere. Confira e tente de novo." }); return; }
          const prefixo = String(dados.email).trim().toLowerCase().split("@")[0].replace(/[^a-z]/g, " ");
          const nome = aluno.nome || (prefixo.trim().split(/\s+/)[0] || "aluno");
          responder(200, { ok: true, nome: nome.charAt(0).toUpperCase() + nome.slice(1), turma: aluno.turma, token: SCRIPT_SEGREDO ? fazerToken(aluno) : null });
          return;
        }
        if (!SCRIPT_URL || !SCRIPT_SEGREDO) {
          responder(503, { ok: false, erro: "Troca e recuperação de senha ainda não ativadas. Fale com o professor." });
          return;
        }
        if (req.url === "/trocar-senha") {
          const aluno = alunoDoToken(dados.token);
          if (!aluno) { responder(401, { ok: false, erro: "Entre de novo para trocar a senha." }); return; }
          if (!senhaValida(dados.novaSenha)) { responder(400, { ok: false, erro: "A nova senha precisa ter pelo menos 6 caracteres." }); return; }
          if (!(await conferirSenha(aluno, dados.senhaAtual))) { responder(401, { ok: false, erro: "Senha atual não confere." }); return; }
          await gravarNovaSenha(aluno, dados.novaSenha);
          responder(200, { ok: true });
          return;
        }
        if (req.url === "/esqueci-senha") {
          // Resposta sempre igual, exista ou não o e-mail.
          const aluno = alunoDoEmail(dados.email);
          if (aluno) {
            const codigo = String(crypto.randomInt(100000, 1000000));
            codigosReset.set(aluno.chave, {
              hash: crypto.createHash("sha256").update(codigo).digest("hex"),
              expira: Date.now() + 15 * 60000,
              tentativas: 0,
            });
            await chamarScript("enviarCodigo", { email: String(dados.email).trim().toLowerCase(), codigo });
          }
          responder(200, { ok: true, mensagem: "Se esse e-mail for de aluno, o código chegou nele. Vale por 15 minutos." });
          return;
        }
        if (req.url === "/redefinir-senha") {
          const aluno = alunoDoEmail(dados.email);
          const registro = aluno ? codigosReset.get(aluno.chave) : null;
          if (!senhaValida(dados.novaSenha)) { responder(400, { ok: false, erro: "A nova senha precisa ter pelo menos 6 caracteres." }); return; }
          if (!registro || registro.expira < Date.now() || registro.tentativas >= 5) {
            responder(401, { ok: false, erro: "Código inválido ou vencido. Peça um código novo." }); return;
          }
          registro.tentativas++;
          const hash = crypto.createHash("sha256").update(String(dados.codigo || "").trim()).digest("hex");
          if (hash !== registro.hash) { responder(401, { ok: false, erro: "Código não confere." }); return; }
          codigosReset.delete(aluno.chave);
          await gravarNovaSenha(aluno, dados.novaSenha);
          responder(200, { ok: true });
          return;
        }
      } catch (e) {
        responder(503, { ok: false, erro: "Servidor ocupado agora. Tente de novo em instantes." });
      }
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
