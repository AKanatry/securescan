// Benchmark corpus (JavaScript): injection classes in Express handlers. A line ending in "// VULN: SSnnn" is a true positive.
const express = require("express");
const { exec, execSync, spawn, execFile } = require("child_process");
const fs = require("fs");
const path = require("path");
const sqlite3 = require("sqlite3").verbose();
const mysql = require("mysql");
const { Pool } = require("pg");
const { Sequelize } = require("sequelize");
const knex = require("knex")({ client: "pg" });

const app = express();
const router = express.Router();
const db = new sqlite3.Database("app.db");
const pool = new Pool();
const sequelize = new Sequelize("sqlite::memory:");
const connection = mysql.createConnection({ host: "localhost" });

// ------------------------------------------------------------------ command injection
app.get("/ping", (req, res) => {
  const host = req.query.host;
  exec(`ping -c1 ${host}`, (err, out) => res.type("text").send(out)); // VULN: SS002
});

app.post("/convert", async (req, res) => {
  const { file, format } = req.body;
  const out = execSync("convert " + file + " out." + format); // VULN: SS002
  res.json({ size: out.length });
});

router.get("/run/:tool", function (req, res) {
  spawn(req.params.tool, ["--version"]); // VULN: SS002
  res.sendStatus(204);
});

app.get("/git", (req, res) => {
  execFile(req.query.bin, ["status"], () => res.end()); // VULN: SS002
});

app.get("/ping-safe", (req, res) => {
  const host = String(req.query.host);
  if (!/^[a-z0-9.-]+$/i.test(host)) {
    return res.status(400).send("bad host");
  }
  exec(`ping -c1 ${host}`, (err, out) => res.type("text").send(out));
});

app.get("/ls-safe", (req, res) => {
  execFile("ls", ["-l", req.query.dir], (err, out) => res.type("text").send(out));
});

app.get("/cmd-const", (req, res) => {
  exec("uptime", (err, out) => res.type("text").send(out));
});

// ------------------------------------------------------------------ SQL injection
app.get("/user", (req, res) => {
  db.all("SELECT * FROM users WHERE id = " + req.query.id, (err, rows) => res.json(rows)); // VULN: SS001
});

app.get("/search", (req, res) => {
  const term = req.query.q;
  connection.query(`SELECT * FROM items WHERE name LIKE '%${term}%'`, (err, rows) => res.json(rows)); // VULN: SS001
});

app.get("/orders/:id", async (req, res) => {
  const { rows } = await pool.query(`SELECT * FROM orders WHERE id = ${req.params.id}`); // VULN: SS001
  res.json(rows);
});

app.get("/report", async (req, res) => {
  const [rows] = await sequelize.query("SELECT * FROM reports ORDER BY " + req.query.sort); // VULN: SS001
  res.json(rows);
});

app.get("/raw", async (req, res) => {
  const rows = await knex.raw(`select * from t where owner = '${req.body.owner}'`); // VULN: SS001
  res.json(rows);
});

app.get("/user-safe", (req, res) => {
  db.all("SELECT * FROM users WHERE id = ?", [req.query.id], (err, rows) => res.json(rows));
});

app.get("/orders-safe/:id", async (req, res) => {
  const { rows } = await pool.query("SELECT * FROM orders WHERE id = $1", [req.params.id]);
  res.json(rows);
});

app.get("/int-safe", (req, res) => {
  const id = parseInt(req.query.id, 10);
  db.all("SELECT * FROM users WHERE id = " + id, (err, rows) => res.json(rows));
});

app.get("/escape-safe", (req, res) => {
  connection.query("SELECT * FROM t WHERE name = " + connection.escape(req.query.name), (err, rows) => res.json(rows));
});

app.get("/const-sql", (req, res) => {
  db.all("SELECT count(*) AS n FROM users", (err, rows) => res.json(rows));
});

// ------------------------------------------------------------------ path traversal
app.get("/download", (req, res) => {
  const name = req.query.name;
  fs.readFile(path.join(__dirname, "uploads", name), (err, data) => res.send(data)); // VULN: SS004
});

app.get("/read", (req, res) => {
  const data = fs.readFileSync("/srv/data/" + req.query.file, "utf8"); // VULN: SS004
  res.type("text").send(data);
});

app.get("/stream", (req, res) => {
  fs.createReadStream(req.params.file).pipe(res); // VULN: SS004
});

app.post("/save", (req, res) => {
  fs.writeFile("/tmp/" + req.body.name, req.body.content, () => res.sendStatus(201)); // VULN: SS004
});

app.delete("/remove", (req, res) => {
  fs.unlinkSync(`./files/${req.query.f}`); // VULN: SS004
  res.sendStatus(204);
});

app.get("/send", (req, res) => {
  res.sendFile(req.query.p); // VULN: SS004
});

app.get("/dl", (req, res) => {
  res.download("/srv/reports/" + req.query.r); // VULN: SS004
});

app.get("/basename-safe", (req, res) => {
  const name = path.basename(req.query.name);
  fs.readFile(path.join(__dirname, "uploads", name), (err, data) => res.send(data));
});

app.get("/resolved-safe", (req, res) => {
  const base = path.resolve(__dirname, "uploads");
  const target = path.resolve(base, req.query.name);
  if (!target.startsWith(base + path.sep)) {
    return res.sendStatus(403);
  }
  fs.readFile(target, (err, data) => res.send(data));
});

app.get("/allowlist-safe", (req, res) => {
  const ALLOWED = ["a.txt", "b.txt"];
  if (!ALLOWED.includes(req.query.name)) {
    return res.sendStatus(404);
  }
  fs.readFile("/srv/" + req.query.name, (err, data) => res.send(data));
});

app.get("/static-file", (req, res) => {
  fs.readFile(path.join(__dirname, "index.html"), (err, data) => res.send(data));
});

// ------------------------------------------------------------------ code injection / deserialization
app.post("/calc", (req, res) => {
  const result = eval(req.body.expression); // VULN: SS003
  res.json({ result });
});

app.post("/fn", (req, res) => {
  const f = new Function("a", "b", req.body.code); // VULN: SS003
  res.json({ out: f(1, 2) });
});

app.get("/plugin", (req, res) => {
  const mod = require(req.query.name); // VULN: SS003
  res.json(Object.keys(mod));
});

app.post("/run-vm", (req, res) => {
  const vm = require("vm");
  res.json(vm.runInNewContext(req.body.script, {})); // VULN: SS003
});

app.post("/restore", (req, res) => {
  const serialize = require("node-serialize");
  const obj = serialize.unserialize(req.body.state); // VULN: SS008
  res.json(obj);
});

app.post("/parse-safe", (req, res) => {
  const obj = JSON.parse(req.body.state);
  res.json(obj);
});

module.exports = { app, router };
