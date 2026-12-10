require("dotenv").config();
const express = require("express");
const session = require("express-session");
const SQLiteStore = require("connect-sqlite3")(session);
const Database = require("better-sqlite3");
const bcrypt = require("bcryptjs");
const helmet = require("helmet");
const rateLimit = require("express-rate-limit");
const path = require("path");
const fs = require("fs");
const crypto = require("crypto");

const app = express();
const PORT = process.env.PORT || 3000;
const dataDir = path.join(__dirname, "data");
if (!fs.existsSync(dataDir)) fs.mkdirSync(dataDir, { recursive: true });

const db = new Database(path.join(dataDir, "guilds.db"));
db.pragma("journal_mode = WAL");
db.exec(`
  CREATE TABLE IF NOT EXISTS guilds (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    slug TEXT NOT NULL UNIQUE,
    name TEXT NOT NULL
  );
  CREATE TABLE IF NOT EXISTS admins (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    guild_id INTEGER NOT NULL,
    username TEXT NOT NULL COLLATE NOCASE,
    password_hash TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    UNIQUE(guild_id, username),
    FOREIGN KEY(guild_id) REFERENCES guilds(id)
  );
  CREATE TABLE IF NOT EXISTS members (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    guild_id INTEGER NOT NULL,
    ign TEXT NOT NULL,
    uid TEXT NOT NULL DEFAULT '',
    role TEXT NOT NULL DEFAULT 'Member',
    status TEXT NOT NULL DEFAULT 'Active',
    joined TEXT NOT NULL DEFAULT '',
    notes TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY(guild_id) REFERENCES guilds(id)
  );
  CREATE TABLE IF NOT EXISTS announcements (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    guild_id INTEGER NOT NULL,
    title TEXT NOT NULL,
    body TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY(guild_id) REFERENCES guilds(id)
  );
  CREATE TABLE IF NOT EXISTS admin_requests (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    guild_id INTEGER NOT NULL,
    username TEXT NOT NULL COLLATE NOCASE,
    password_hash TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending',
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    reviewed_at TEXT,
    FOREIGN KEY(guild_id) REFERENCES guilds(id)
  );
  CREATE TABLE IF NOT EXISTS member_registrations (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    guild_id INTEGER NOT NULL,
    ign TEXT NOT NULL,
    uid TEXT NOT NULL DEFAULT '',
    contact TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'pending_admin',
    admin_reviewed_by INTEGER,
    server_reviewed_at TEXT,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY(guild_id) REFERENCES guilds(id)
  );
`);
const insertGuild = db.prepare("INSERT OR IGNORE INTO guilds (slug, name) VALUES (?, ?)");
insertGuild.run("rebirth", "REBIRTH NA");
insertGuild.run("synergy", "SYNERGY NA");

app.use(helmet({ contentSecurityPolicy: false }));
app.use(express.json({ limit: "1mb" }));
app.use(express.urlencoded({ extended: false }));
app.use(session({
  store: new SQLiteStore({ db: "sessions.db", dir: dataDir }),
  secret: process.env.SESSION_SECRET || "change-this-secret-before-deploying-not-alive",
  resave: false,
  saveUninitialized: false,
  cookie: { httpOnly: true, sameSite: "lax", maxAge: 1000 * 60 * 60 * 12 }
}));
app.use(express.static(path.join(__dirname, "public")));

const authLimiter = rateLimit({ windowMs: 15 * 60 * 1000, limit: 30, standardHeaders: true, legacyHeaders: false });
const getGuild = (slug) => db.prepare("SELECT * FROM guilds WHERE slug = ?").get(slug);
const requireAuth = (req, res, next) => {
  if (!req.session.admin) return res.status(401).json({ error: "Please sign in first." });
  next();
};
const currentGuildId = (req) => req.session.admin.guildId;

app.get("/api/guilds", (req, res) => {
  res.json(db.prepare("SELECT slug, name FROM guilds ORDER BY id").all());
});

// Admin accounts are requests until the server owner approves them.
app.post("/api/auth/signup", authLimiter, async (req, res) => {
  const { guild: slug, username, password } = req.body || {};
  const guild = getGuild(slug);
  const cleanUser = String(username || "").trim();
  if (!guild) return res.status(400).json({ error: "Choose a valid guild." });
  if (cleanUser.length < 3 || cleanUser.length > 24) return res.status(400).json({ error: "Username must be 3–24 characters." });
  if (String(password || "").length < 10) return res.status(400).json({ error: "Password must be at least 10 characters." });
  const exists = db.prepare("SELECT id FROM admins WHERE guild_id = ? AND username = ?").get(guild.id, cleanUser)
    || db.prepare("SELECT id FROM admin_requests WHERE guild_id = ? AND username = ? AND status = 'pending'").get(guild.id, cleanUser);
  if (exists) return res.status(409).json({ error: "That username already exists or is awaiting approval." });
  const hash = await bcrypt.hash(password, 12);
  db.prepare("INSERT INTO admin_requests (guild_id, username, password_hash) VALUES (?, ?, ?)").run(guild.id, cleanUser, hash);
  res.status(202).json({ ok: true, pending: true, message: "Admin account request submitted. The server owner must approve it before you can sign in." });
});

app.post("/api/auth/login", authLimiter, async (req, res) => {
  const { guild: slug, username, password } = req.body || {};
  const guild = getGuild(slug);
  if (!guild) return res.status(400).json({ error: "Choose a valid guild." });
  const admin = db.prepare("SELECT * FROM admins WHERE guild_id = ? AND username = ?").get(guild.id, String(username || "").trim());
  if (!admin || !(await bcrypt.compare(String(password || ""), admin.password_hash))) {
    return res.status(401).json({ error: "Incorrect username or password for this guild." });
  }
  req.session.admin = { id: admin.id, username: admin.username, guildId: guild.id, guildSlug: guild.slug, guildName: guild.name };
  res.json({ ok: true, admin: req.session.admin });
});

app.post("/api/auth/logout", requireAuth, (req, res) => {
  req.session.destroy(() => res.json({ ok: true }));
});
app.get("/api/auth/me", (req, res) => res.json({ admin: req.session.admin || null }));

// Public member registration: admin review first, then server-owner approval.
app.post("/api/member-registration", authLimiter, (req, res) => {
  const { guild: slug, ign, uid = "", contact = "" } = req.body || {};
  const guild = getGuild(slug);
  const name = String(ign || "").trim();
  if (!guild) return res.status(400).json({ error: "Choose a valid guild." });
  if (name.length < 2 || name.length > 40) return res.status(400).json({ error: "In-game name must be 2–40 characters." });
  const result = db.prepare("INSERT INTO member_registrations (guild_id, ign, uid, contact) VALUES (?, ?, ?, ?)")
    .run(guild.id, name, String(uid).trim().slice(0,80), String(contact).trim().slice(0,120));
  res.status(202).json({ ok: true, requestId: Number(result.lastInsertRowid), message: "Registration submitted. Your guild admin must review it, then the server owner gives final approval." });
});

// Server-owner access is configured through SERVER_ADMIN_USERNAME and SERVER_ADMIN_PASSWORD in .env.
const requireServer = (req, res, next) => {
  if (!req.session.serverAdmin) return res.status(401).json({ error: "Server-owner sign-in required." });
  next();
};
app.post("/api/server/login", authLimiter, async (req, res) => {
  const u = String(req.body?.username || "");
  const p = String(req.body?.password || "");
  if (!process.env.SERVER_ADMIN_USERNAME || !process.env.SERVER_ADMIN_PASSWORD) return res.status(503).json({ error: "Server-owner credentials are not configured. Set SERVER_ADMIN_USERNAME and SERVER_ADMIN_PASSWORD in .env." });
  const okUser = u === process.env.SERVER_ADMIN_USERNAME;
  const expectedPassword = Buffer.from(process.env.SERVER_ADMIN_PASSWORD);
  const suppliedPassword = Buffer.from(p);
  const okPass = suppliedPassword.length === expectedPassword.length && crypto.timingSafeEqual(suppliedPassword, expectedPassword);
  if (!okUser || !okPass) return res.status(401).json({ error: "Invalid server-owner credentials." });
  req.session.serverAdmin = { username: u };
  res.json({ ok: true, serverAdmin: req.session.serverAdmin });
});
app.get("/api/server/me", (req,res) => res.json({ serverAdmin: req.session.serverAdmin || null }));
app.post("/api/server/logout", requireServer, (req,res) => { delete req.session.serverAdmin; res.json({ok:true}); });
app.get("/api/server/admin-requests", requireServer, (req,res) => {
  res.json(db.prepare("SELECT ar.id, ar.username, ar.created_at, g.name AS guildName, g.slug AS guildSlug FROM admin_requests ar JOIN guilds g ON g.id=ar.guild_id WHERE ar.status='pending' ORDER BY ar.id").all());
});
app.post("/api/server/admin-requests/:id/approve", requireServer, (req,res) => {
  const request = db.prepare("SELECT * FROM admin_requests WHERE id=? AND status='pending'").get(req.params.id);
  if (!request) return res.status(404).json({error:"Pending admin request not found."});
  const insert = db.prepare("INSERT INTO admins (guild_id, username, password_hash) VALUES (?, ?, ?)").run(request.guild_id, request.username, request.password_hash);
  db.prepare("UPDATE admin_requests SET status='approved', reviewed_at=CURRENT_TIMESTAMP WHERE id=?").run(request.id);
  res.json({ok:true, adminId:Number(insert.lastInsertRowid)});
});
app.post("/api/server/admin-requests/:id/reject", requireServer, (req,res) => {
  const r=db.prepare("UPDATE admin_requests SET status='rejected', reviewed_at=CURRENT_TIMESTAMP WHERE id=? AND status='pending'").run(req.params.id);
  if(!r.changes) return res.status(404).json({error:"Pending request not found."});
  res.json({ok:true});
});
app.get("/api/server/member-registrations", requireServer, (req,res) => {
  res.json(db.prepare("SELECT mr.*, g.name AS guildName FROM member_registrations mr JOIN guilds g ON g.id=mr.guild_id WHERE mr.status='pending_server' ORDER BY mr.id").all());
});
app.post("/api/server/member-registrations/:id/approve", requireServer, (req,res) => {
  const r=db.prepare("SELECT * FROM member_registrations WHERE id=? AND status='pending_server'").get(req.params.id);
  if(!r) return res.status(404).json({error:"Registration is not awaiting server approval."});
  db.prepare("INSERT INTO members (guild_id, ign, uid, role, status, joined, notes) VALUES (?, ?, ?, 'Member', 'Active', date('now'), ?)").run(r.guild_id,r.ign,r.uid,`Approved registration${r.contact ? " · Contact: "+r.contact : ""}`);
  db.prepare("UPDATE member_registrations SET status='approved', server_reviewed_at=CURRENT_TIMESTAMP WHERE id=?").run(r.id);
  res.json({ok:true});
});
app.post("/api/server/member-registrations/:id/reject", requireServer, (req,res) => {
  const r=db.prepare("UPDATE member_registrations SET status='rejected', server_reviewed_at=CURRENT_TIMESTAMP WHERE id=? AND status='pending_server'").run(req.params.id);
  if(!r.changes) return res.status(404).json({error:"Registration not found."});
  res.json({ok:true});
});
app.get("/api/admin/member-registrations", requireAuth, (req,res) => {
  res.json(db.prepare("SELECT * FROM member_registrations WHERE guild_id=? AND status='pending_admin' ORDER BY id").all(currentGuildId(req)));
});
app.post("/api/admin/member-registrations/:id/approve", requireAuth, (req,res) => {
  const r=db.prepare("UPDATE member_registrations SET status='pending_server', admin_reviewed_by=? WHERE id=? AND guild_id=? AND status='pending_admin'").run(req.session.admin.id,req.params.id,currentGuildId(req));
  if(!r.changes) return res.status(404).json({error:"Pending registration not found."});
  res.json({ok:true,message:"Admin approval recorded. Awaiting final server approval."});
});
app.post("/api/admin/member-registrations/:id/reject", requireAuth, (req,res) => {
  const r=db.prepare("UPDATE member_registrations SET status='rejected', admin_reviewed_by=? WHERE id=? AND guild_id=? AND status='pending_admin'").run(req.session.admin.id,req.params.id,currentGuildId(req));
  if(!r.changes) return res.status(404).json({error:"Pending registration not found."});
  res.json({ok:true});
});

app.get("/api/dashboard", requireAuth, (req, res) => {
  const id = currentGuildId(req);
  const members = db.prepare("SELECT COUNT(*) AS count FROM members WHERE guild_id = ?").get(id).count;
  const active = db.prepare("SELECT COUNT(*) AS count FROM members WHERE guild_id = ? AND status = 'Active'").get(id).count;
  const announcements = db.prepare("SELECT * FROM announcements WHERE guild_id = ? ORDER BY id DESC LIMIT 5").all(id);
  const recentMembers = db.prepare("SELECT * FROM members WHERE guild_id = ? ORDER BY id DESC LIMIT 5").all(id);
  res.json({ stats: { members, active, announcements: db.prepare("SELECT COUNT(*) AS count FROM announcements WHERE guild_id = ?").get(id).count }, announcements, recentMembers });
});

app.get("/api/members", requireAuth, (req, res) => {
  res.json(db.prepare("SELECT * FROM members WHERE guild_id = ? ORDER BY id DESC").all(currentGuildId(req)));
});
app.post("/api/members", requireAuth, (req, res) => {
  const { ign, uid = "", notes = "" } = req.body || {};
  const name = String(ign || "").trim();
  if (!name) return res.status(400).json({ error: "In-game name is required." });
  // Admin-created additions have passed the guild-admin stage; server owner must still approve.
  const result = db.prepare("INSERT INTO member_registrations (guild_id, ign, uid, contact) VALUES (?, ?, ?, ?)")
    .run(currentGuildId(req), name, String(uid), String(notes).slice(0, 120));
  res.status(202).json({ ok: true, pendingServerApproval: true, requestId: Number(result.lastInsertRowid), message: "Player request sent to the server owner for final approval." });
});
app.put("/api/members/:id", requireAuth, (req, res) => {
  const { ign, uid = "", role = "Member", status = "Active", joined = "", notes = "" } = req.body || {};
  const result = db.prepare("UPDATE members SET ign=?, uid=?, role=?, status=?, joined=?, notes=? WHERE id=? AND guild_id=?")
    .run(String(ign || "").trim(), String(uid), String(role), String(status), String(joined), String(notes), req.params.id, currentGuildId(req));
  if (!result.changes) return res.status(404).json({ error: "Member not found." });
  res.json({ ok: true });
});
app.delete("/api/members/:id", requireAuth, (req, res) => {
  const result = db.prepare("DELETE FROM members WHERE id = ? AND guild_id = ?").run(req.params.id, currentGuildId(req));
  if (!result.changes) return res.status(404).json({ error: "Member not found." });
  res.json({ ok: true });
});

app.get("/api/announcements", requireAuth, (req, res) => {
  res.json(db.prepare("SELECT * FROM announcements WHERE guild_id = ? ORDER BY id DESC").all(currentGuildId(req)));
});
app.post("/api/announcements", requireAuth, (req, res) => {
  const { title, body } = req.body || {};
  if (!String(title || "").trim() || !String(body || "").trim()) return res.status(400).json({ error: "Title and message are required." });
  const result = db.prepare("INSERT INTO announcements (guild_id, title, body) VALUES (?, ?, ?)").run(currentGuildId(req), String(title).trim(), String(body).trim());
  res.json(db.prepare("SELECT * FROM announcements WHERE id = ?").get(result.lastInsertRowid));
});
app.delete("/api/announcements/:id", requireAuth, (req, res) => {
  const result = db.prepare("DELETE FROM announcements WHERE id = ? AND guild_id = ?").run(req.params.id, currentGuildId(req));
  if (!result.changes) return res.status(404).json({ error: "Announcement not found." });
  res.json({ ok: true });
});

app.get("*", (req, res) => res.sendFile(path.join(__dirname, "public", "index.html")));
app.listen(PORT, () => console.log(`NOT ALIVE Guild Manager running at http://localhost:${PORT}`));
