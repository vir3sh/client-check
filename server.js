// Client Work Tracker - Express + SQLite (built-in node:sqlite, Node 22.13+). Data & uploads live in DATA_DIR.
try {
  process.loadEnvFile();
} catch (e) {} // loads .env if present (Node 22)
const express = require("express"),
  { DatabaseSync } = require("node:sqlite"),
  bcrypt = require("bcryptjs"),
  multer = require("multer"),
  cookieParser = require("cookie-parser"),
  crypto = require("crypto"),
  fs = require("fs"),
  path = require("path");
const PORT = process.env.PORT || 3000,
  DATA = process.env.DATA_DIR || path.join(__dirname, "data"),
  UP = path.join(DATA, "uploads");
fs.mkdirSync(UP, { recursive: true });
const db = new DatabaseSync(path.join(DATA, "tracker.db"));
db.exec("PRAGMA journal_mode=WAL");
db.exec(`CREATE TABLE IF NOT EXISTS users(id TEXT PRIMARY KEY,username TEXT UNIQUE NOT NULL,name TEXT NOT NULL,role TEXT NOT NULL,title TEXT DEFAULT '',hash TEXT NOT NULL,active INTEGER DEFAULT 1,created INTEGER);
CREATE TABLE IF NOT EXISTS sessions(token TEXT PRIMARY KEY,user_id TEXT NOT NULL,expires INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS must_change(user_id TEXT PRIMARY KEY);
CREATE TABLE IF NOT EXISTS docs(col TEXT,id TEXT,data TEXT NOT NULL,PRIMARY KEY(col,id));
CREATE TABLE IF NOT EXISTS files(id TEXT PRIMARY KEY,name TEXT,type TEXT,path TEXT,by TEXT,ts INTEGER);
CREATE TABLE IF NOT EXISTS audit(n INTEGER PRIMARY KEY AUTOINCREMENT,ts INTEGER,user_id TEXT,user_name TEXT,action TEXT,col TEXT,doc_id TEXT,summary TEXT);`);
const uid = (p) => p + crypto.randomBytes(6).toString("hex"),
  now = () => Date.now();
const log = (u, action, col, id, summary) =>
  db
    .prepare(
      "INSERT INTO audit(ts,user_id,user_name,action,col,doc_id,summary) VALUES(?,?,?,?,?,?,?)",
    )
    .run(
      now(),
      u ? u.id : null,
      u ? u.name : "system",
      action,
      col,
      id,
      String(summary || "").slice(0, 300),
    );
const getDoc = (c, i) => {
  const r = db.prepare("SELECT data FROM docs WHERE col=? AND id=?").get(c, i);
  return r ? JSON.parse(r.data) : null;
};
const putDoc = (c, i, d) =>
  db
    .prepare(
      "INSERT INTO docs(col,id,data) VALUES(?,?,?) ON CONFLICT(col,id) DO UPDATE SET data=excluded.data",
    )
    .run(c, i, JSON.stringify(d));
const allDocs = (c) =>
  db
    .prepare("SELECT id,data FROM docs WHERE col=?")
    .all(c)
    .map((r) => ({ id: r.id, ...JSON.parse(r.data) }));

// ---- fixed accounts: passwords always come from env / .env, never generated ----
// kiran = owner (full power). siddhesh, maithili = managers (tasks + clients). Other users are never touched.
const MANAGED = [
  ["kiran", "Kiran", "owner", "KIRAN_PASSWORD"],
  ["siddhesh", "Siddhesh", "manager", "SIDDHESH_PASSWORD"],
  ["maithili", "Maithili", "manager", "MAITHILI_PASSWORD"],
];
const MANAGED_NAMES = MANAGED.map((m) => m[0]);
for (const [un, name, role, envKey] of MANAGED) {
  const pw = process.env[envKey],
    ok = pw && pw.length >= 8,
    u = db.prepare("SELECT * FROM users WHERE username=?").get(un);
  if (!u) {
    if (!ok) {
      console.warn(
        `[auth] ${un}: set ${envKey} (8+ characters) to create this account.`,
      );
      continue;
    }
    db.prepare("INSERT INTO users VALUES(?,?,?,?,?,?,1,?)").run(
      uid("u"),
      un,
      name,
      role,
      "Management",
      bcrypt.hashSync(pw, 10),
      now(),
    );
    db.prepare(
      "INSERT OR IGNORE INTO must_change SELECT id FROM users WHERE username=?",
    ).run(un);
    console.log("[auth] created account: " + un);
    continue;
  }
  // existing account: the env password is only the FIRST password; it is never re-applied. Users change it themselves in the app.
  if (u.role !== role || !u.active || u.name !== name)
    db.prepare("UPDATE users SET role=?,active=1,name=? WHERE id=?").run(
      role,
      name,
      u.id,
    );
}
// legacy shared accounts from earlier versions are switched off (history is kept); other old "admin" role users become managers
for (const un of ["admin", "owner"])
  if (!MANAGED_NAMES.includes(un)) {
    const u = db
      .prepare("SELECT id FROM users WHERE username=? AND active=1")
      .get(un);
    if (u) {
      db.prepare("UPDATE users SET active=0 WHERE id=?").run(u.id);
      db.prepare("DELETE FROM sessions WHERE user_id=?").run(u.id);
      console.log("[auth] removed legacy account: " + un);
    }
  }
db.prepare("UPDATE users SET role='manager' WHERE role='admin'").run();

const app = express();
app.set("trust proxy", 1);
app.use(express.json({ limit: "2mb" }), cookieParser());
const tries = new Map(); // simple login throttle
const sec = (req) => req.secure || req.get("x-forwarded-proto") === "https";
function auth(req, res, next) {
  const t = req.cookies.sid;
  if (t) {
    const r = db
      .prepare(
        "SELECT u.* FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token=? AND s.expires>? AND u.active=1",
      )
      .get(t, now());
    if (r) {
      req.user = r;
      return next();
    }
  }
  res.status(401).json({ error: "Please log in" });
}
const isStaff = (u) => u.role === "owner" || u.role === "manager";
const staffOnly = (req, res, next) =>
  isStaff(req.user) ? next() : res.status(403).json({ error: "Managers only" });
const ownerOnly = (req, res, next) =>
  req.user.role === "owner"
    ? next()
    : res.status(403).json({ error: "Only the owner (Kiran) can do this" });
const pub = (u) => ({
  id: u.id,
  username: u.username,
  name: u.name,
  role: u.role,
  title: u.title,
  active: !!u.active,
});

app.post("/api/login", (req, res) => {
  const k = req.ip + "|" + String(req.body.username || "").toLowerCase(),
    t = tries.get(k) || { n: 0, until: 0 };
  if (t.until > now())
    return res
      .status(429)
      .json({ error: "Too many attempts. Try again in a few minutes." });
  const u = db.prepare("SELECT * FROM users WHERE username=? AND active=1").get(
    String(req.body.username || "")
      .trim()
      .toLowerCase(),
  );
  if (!u || !bcrypt.compareSync(String(req.body.password || ""), u.hash)) {
    t.n++;
    if (t.n >= 6) {
      t.until = now() + 9e5;
      t.n = 0;
    }
    tries.set(k, t);
    return res.status(401).json({ error: "Wrong username or password" });
  }
  tries.delete(k);
  const token = crypto.randomBytes(32).toString("hex");
  db.prepare("INSERT INTO sessions VALUES(?,?,?)").run(
    token,
    u.id,
    now() + 30 * 864e5,
  );
  res.cookie("sid", token, {
    httpOnly: true,
    sameSite: "lax",
    secure: sec(req),
    maxAge: 30 * 864e5,
  });
  log(u, "login", "users", u.id, "");
  res.json({ me: pub(u) });
});
app.post("/api/logout", (req, res) => {
  db.prepare("DELETE FROM sessions WHERE token=?").run(req.cookies.sid || "");
  res.clearCookie("sid");
  res.json({ ok: 1 });
});

app.use("/api", auth);
app.get("/api/state", (req, res) => {
  const adm = isStaff(req.user),
    own = req.user.role === "owner";
  let clients = allDocs("clients"),
    tasks = allDocs("tasks");
  if (!adm) {
    tasks = tasks.filter((t) => t.assignee === req.user.id);
    clients = clients.map(({ id, name, services, deliverables }) => ({
      id,
      name,
      services,
      deliverables,
    }));
  }
  const users = db.prepare("SELECT * FROM users").all().map(pub);
  res.json({
    me: {
      ...pub(req.user),
      mustChange: !!db
        .prepare("SELECT 1 FROM must_change WHERE user_id=?")
        .get(req.user.id),
    },
    users: own
      ? users
      : users.map((u) => ({
          id: u.id,
          name: u.name,
          role: u.role,
          title: u.title,
          active: u.active,
        })),
    clients,
    tasks,
  });
});

const MEMBER_FIELDS = [
  "status",
  "rounds",
  "logs",
  "issues",
  "approvedAt",
  "notes",
];
const ARR = ["rounds", "logs", "issues"];
const summ = (old, p) =>
  Object.keys(p)
    .map((k) =>
      Array.isArray(p[k])
        ? `${k} ${((old && old[k]) || []).length}→${p[k].length}`
        : typeof p[k] !== "object"
          ? `${k}=${String(p[k]).slice(0, 40)}`
          : k,
    )
    .join(", ");
function write(req, res, merge) {
  const { col, id } = req.params,
    u = req.user,
    adm = isStaff(u),
    old = getDoc(col, id),
    d = req.body || {};
  if (!["clients", "tasks"].includes(col))
    return res.status(404).json({ error: "bad collection" });
  if (col === "clients" && !adm)
    return res.status(403).json({ error: "Management only" });
  if (col === "tasks" && !adm) {
    // creative team limits
    if (!old) {
      if (merge) return res.status(404).json({ error: "not found" });
      d.assignee = u.id;
      d.createdBy = u.id;
      d.status = "todo";
    } else {
      if (old.assignee !== u.id)
        return res.status(403).json({ error: "Not your task" });
      if (!merge) return res.status(403).json({ error: "Not allowed" });
      for (const k of Object.keys(d))
        if (!MEMBER_FIELDS.includes(k)) delete d[k];
    }
  }
  if (
    col === "tasks" &&
    !old &&
    (!(d.deadline > 0) || !d.title || !d.clientId || !d.category)
  )
    return res
      .status(400)
      .json({ error: "Title, client, category and deadline are required" });
  if (merge) {
    if (!old) return res.status(404).json({ error: "not found" });
    for (const k of ARR)
      if (d[k] && old[k] && d[k].length < old[k].length)
        return res
          .status(409)
          .json({ error: "Someone else just updated this task. Refreshing." });
  }
  const out = merge ? { ...old, ...d } : d;
  putDoc(col, id, out);
  log(u, merge ? "update" : "create", col, id, summ(old, d));
  res.json(out);
}
app.put("/api/doc/:col/:id", (q, s) => write(q, s, false));
app.patch("/api/doc/:col/:id", (q, s) => write(q, s, true));
app.delete("/api/doc/:col/:id", staffOnly, (req, res) => {
  const { col, id } = req.params;
  if (!["clients", "tasks"].includes(col)) return res.status(404).end();
  const old = getDoc(col, id);
  if (col === "clients")
    for (const t of allDocs("tasks").filter((t) => t.clientId === id)) {
      db.prepare("DELETE FROM docs WHERE col=? AND id=?").run("tasks", t.id);
      log(
        req.user,
        "delete",
        "tasks",
        t.id,
        "with client " + (old && old.name),
      );
    }
  db.prepare("DELETE FROM docs WHERE col=? AND id=?").run(col, id);
  log(req.user, "delete", col, id, old && (old.name || old.title));
  res.json({ ok: 1 });
});
app.get("/api/audit/:id", ownerOnly, (req, res) =>
  res.json(
    db
      .prepare(
        "SELECT ts,user_name,action,summary FROM audit WHERE doc_id=? ORDER BY n DESC LIMIT 200",
      )
      .all(req.params.id),
  ),
);

// uploads (image / video / pdf, up to 300 MB)
const OK = /^(image\/|video\/|application\/pdf$)/;
const upl = multer({
  storage: multer.diskStorage({
    destination: UP,
    filename: (q, f, cb) =>
      cb(
        null,
        uid("f") + path.extname(f.originalname).slice(0, 8).toLowerCase(),
      ),
  }),
  limits: { fileSize: (+process.env.MAX_UPLOAD_MB || 300) * 1048576 },
  fileFilter: (q, f, cb) => cb(null, OK.test(f.mimetype)),
});
app.post("/api/upload", (req, res) =>
  upl.single("file")(req, res, (e) => {
    if (e)
      return res
        .status(400)
        .json({
          error: e.code === "LIMIT_FILE_SIZE" ? "File too large" : e.message,
        });
    if (!req.file)
      return res
        .status(400)
        .json({ error: "Only image, video or PDF files are allowed" });
    const id = path.basename(
      req.file.filename,
      path.extname(req.file.filename),
    );
    db.prepare("INSERT INTO files VALUES(?,?,?,?,?,?)").run(
      id,
      req.file.originalname,
      req.file.mimetype,
      req.file.filename,
      req.user.id,
      now(),
    );
    log(req.user, "upload", "files", id, req.file.originalname);
    res.json({ id, name: req.file.originalname, type: req.file.mimetype });
  }),
);
app.get("/files/:id", auth, (req, res) => {
  const f = db.prepare("SELECT * FROM files WHERE id=?").get(req.params.id);
  if (!f) return res.status(404).end();
  res.setHeader("Content-Type", f.type);
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.setHeader(
    "Content-Disposition",
    "inline; filename*=UTF-8''" + encodeURIComponent(f.name),
  );
  res.sendFile(path.join(UP, f.path));
});

// users (management)
const validPw = (p) => typeof p === "string" && p.length >= 8;
app.post("/api/users", ownerOnly, (req, res) => {
  const { name, username, password, role, title } = req.body,
    un = String(username || "")
      .trim()
      .toLowerCase();
  if (!name || !/^[a-z0-9._-]{3,30}$/.test(un))
    return res
      .status(400)
      .json({ error: "Name and username (3-30 letters/numbers) required" });
  if (!validPw(password))
    return res
      .status(400)
      .json({ error: "Password must be at least 8 characters" });
  if (db.prepare("SELECT 1 FROM users WHERE username=?").get(un))
    return res.status(400).json({ error: "Username already taken" });
  const id = uid("u");
  db.prepare("INSERT INTO users VALUES(?,?,?,?,?,?,1,?)").run(
    id,
    un,
    name.trim(),
    role === "manager" || role === "admin" ? "manager" : "member",
    title || "",
    bcrypt.hashSync(password, 10),
    now(),
  );
  db.prepare("INSERT OR IGNORE INTO must_change VALUES(?)").run(id);
  log(req.user, "create", "users", id, name);
  res.json({ ok: 1 });
});
app.patch("/api/users/:id", ownerOnly, (req, res) => {
  const u = db.prepare("SELECT * FROM users WHERE id=?").get(req.params.id);
  if (!u) return res.status(404).end();
  const { password, active, name, title } = req.body;
  if (MANAGED_NAMES.includes(u.username) && (active === false || name))
    return res
      .status(400)
      .json({
        error:
          "Kiran, Siddhesh and Maithili are permanent accounts and cannot be removed or renamed here.",
      });
  if (password !== undefined)
    return res
      .status(400)
      .json({
        error: "Passwords can only be changed by the person themselves.",
      });
  if (active !== undefined) {
    if (u.id === req.user.id)
      return res.status(400).json({ error: "You cannot deactivate yourself" });
    db.prepare("UPDATE users SET active=? WHERE id=?").run(
      active ? 1 : 0,
      u.id,
    );
    if (!active) db.prepare("DELETE FROM sessions WHERE user_id=?").run(u.id);
  }
  if (name) db.prepare("UPDATE users SET name=? WHERE id=?").run(name, u.id);
  if (title !== undefined)
    db.prepare("UPDATE users SET title=? WHERE id=?").run(title, u.id);
  log(req.user, "update", "users", u.id, Object.keys(req.body).join(","));
  res.json({ ok: 1 });
});
app.post("/api/password", (req, res) => {
  const { old, next } = req.body;
  if (!bcrypt.compareSync(String(old || ""), req.user.hash))
    return res.status(400).json({ error: "Current password is wrong" });
  if (!validPw(next))
    return res
      .status(400)
      .json({ error: "New password must be at least 8 characters" });
  db.prepare("UPDATE users SET hash=? WHERE id=?").run(
    bcrypt.hashSync(next, 10),
    req.user.id,
  );
  db.prepare("DELETE FROM sessions WHERE user_id=? AND token<>?").run(
    req.user.id,
    req.cookies.sid || "",
  );
  db.prepare("DELETE FROM must_change WHERE user_id=?").run(req.user.id);
  log(req.user, "password", "users", req.user.id, "");
  res.json({ ok: 1 });
});

app.use(express.static(path.join(__dirname, "public")));
app.listen(PORT, () =>
  console.log("Work Tracker running on http://localhost:" + PORT),
);
