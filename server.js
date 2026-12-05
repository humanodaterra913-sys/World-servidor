// ---------------------------------------------------------------------------
// Wold.exe - servidor de contas, mundos (save na nuvem) e amigos.
// Rode com: npm install && npm start
// Variáveis de ambiente opcionais:
//   PORT         porta HTTP (padrão 3000)
//   JWT_SECRET   segredo para assinar os tokens de login (defina em produção!)
//   DB_PATH      caminho do arquivo do banco (padrão ./data.db)
// ---------------------------------------------------------------------------
const express = require("express");
const cors = require("cors");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const Database = require("better-sqlite3");
const path = require("path");

const PORT = parseInt(process.env.PORT || "3000", 10);
const JWT_SECRET = process.env.JWT_SECRET || "troque-este-segredo-em-producao";
const DB_PATH = process.env.DB_PATH || path.join(__dirname, "data.db");
const PRESENCE_TTL_MS = 60 * 1000;      // host "offline" se não renovar em 60s
const ONLINE_TTL_MS = 2 * 60 * 1000;    // considerado "online" se usou a API nos últimos 2 min

if (JWT_SECRET === "troque-este-segredo-em-producao") {
    console.warn("[AVISO] Defina a variável de ambiente JWT_SECRET com um valor único antes de publicar o servidor.");
}

const db = new Database(DB_PATH);
db.pragma("journal_mode = WAL");

db.exec(`
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    last_seen INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS worlds (
    id TEXT PRIMARY KEY,
    user_id INTEGER NOT NULL,
    name TEXT NOT NULL,
    seed INTEGER NOT NULL,
    mode TEXT NOT NULL DEFAULT 'survival',
    data TEXT NOT NULL DEFAULT '{}',
    created_at INTEGER NOT NULL,
    last_played INTEGER NOT NULL,
    FOREIGN KEY(user_id) REFERENCES users(id)
);
CREATE TABLE IF NOT EXISTS friendships (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_a INTEGER NOT NULL,
    user_b INTEGER NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending',   -- 'pending' | 'accepted'
    requested_by INTEGER NOT NULL,
    created_at INTEGER NOT NULL,
    UNIQUE(user_a, user_b)
);
CREATE TABLE IF NOT EXISTS presence (
    user_id INTEGER PRIMARY KEY,
    world_id TEXT,
    world_name TEXT,
    ip TEXT,
    port INTEGER,
    updated_at INTEGER NOT NULL
);
`);

const app = express();
app.use(cors());
app.use(express.json({ limit: "8mb" })); // mundos salvos podem ser grandes

// Se o servidor rodar atrás de um proxy/reverse-proxy (nginx, Cloudflare etc.)
// descomente a linha abaixo para o req.ip refletir o IP real do visitante:
// app.set("trust proxy", true);

// ----------------------------------------------------------------- helpers
function pairKey(idA, idB) {
    return idA < idB ? [idA, idB] : [idB, idA];
}

function publicUser(row) {
    return { id: row.id, username: row.username };
}

function sign(user) {
    return jwt.sign({ uid: user.id, username: user.username }, JWT_SECRET, { expiresIn: "90d" });
}

function auth(req, res, next) {
    const header = req.headers.authorization || "";
    const token = header.startsWith("Bearer ") ? header.slice(7) : "";
    if (!token) return res.status(401).json({ error: "Faça login novamente." });
    try {
        const payload = jwt.verify(token, JWT_SECRET);
        req.userId = payload.uid;
        req.username = payload.username;
        db.prepare("UPDATE users SET last_seen = ? WHERE id = ?").run(Date.now(), req.userId);
        next();
    } catch (e) {
        return res.status(401).json({ error: "Sessão expirada, faça login de novo." });
    }
}

function isValidUsername(u) {
    return typeof u === "string" && /^[A-Za-z0-9_]{3,20}$/.test(u);
}

// ----------------------------------------------------------------- contas
app.post("/api/register", (req, res) => {
    const { username, password } = req.body || {};
    if (!isValidUsername(username)) {
        return res.status(400).json({ error: "Nome de usuário deve ter 3-20 letras, números ou _." });
    }
    if (typeof password !== "string" || password.length < 4) {
        return res.status(400).json({ error: "Senha deve ter ao menos 4 caracteres." });
    }
    const exists = db.prepare("SELECT id FROM users WHERE username = ?").get(username);
    if (exists) return res.status(409).json({ error: "Esse nome de usuário já existe." });
    const hash = bcrypt.hashSync(password, 10);
    const now = Date.now();
    const info = db.prepare("INSERT INTO users (username, password_hash, created_at, last_seen) VALUES (?,?,?,?)")
        .run(username, hash, now, now);
    const user = { id: info.lastInsertRowid, username };
    res.json({ token: sign(user), user: publicUser(user) });
});

app.post("/api/login", (req, res) => {
    const { username, password } = req.body || {};
    const row = db.prepare("SELECT * FROM users WHERE username = ?").get(username || "");
    if (!row || !bcrypt.compareSync(password || "", row.password_hash)) {
        return res.status(401).json({ error: "Usuário ou senha incorretos." });
    }
    db.prepare("UPDATE users SET last_seen = ? WHERE id = ?").run(Date.now(), row.id);
    res.json({ token: sign(row), user: publicUser(row) });
});

app.get("/api/me", auth, (req, res) => {
    res.json({ user: { id: req.userId, username: req.username } });
});

// ----------------------------------------------------------------- mundos (save na nuvem)
app.get("/api/worlds", auth, (req, res) => {
    const rows = db.prepare(
        "SELECT id, name, seed, mode,
