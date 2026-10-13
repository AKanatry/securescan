// Regression cases for what the first blind evaluation of unfamiliar Node projects showed (juice-shop, hackathon-starter,
// the Express examples, vulnerable-node, vuln-nodejs-app). Written after the fixes: coverage, not a blind measurement.
const express = require("express");
const fs = require("fs");
const path = require("path");
const { exec } = require("child_process");

const app = express();
const DOCS = { intro: "intro.md", guide: "guide.md" };

// route handlers produced by a factory and wrapped by a helper
const wrap = (handler) => (req, res, next) => Promise.resolve(handler(req, res, next)).catch(next);
const lookup = () => (req, res) => {
  exec("host " + req.query.name); // VULN: SS002
  res.end();
};
const health = () => (req, res) => res.json({ ok: true });
app.get("/lookup", wrap(lookup()));
app.get("/health", wrap(health()));

// state the server fills in is not request input
app.get("/me", (req, res) => {
  res.send("<p>" + req.user.name + " visited " + req.session.count + " times</p>");
});

// a redirect that keeps a fixed path prefix stays on the site; one that does not, does not
app.get("/old/:id", (req, res) => res.redirect("/products/" + req.params.id));
app.get("/auth/:provider", (req, res) => res.redirect(`/auth/${req.params.provider}/start`));
app.get("/jump/:id", (req, res) => {
  res.redirect("/" + req.params.id); // VULN: SS009
});

// allow-lists and traversal checks
app.get("/docs/:file", (req, res) => {
  if (!Object.values(DOCS).includes(req.params.file)) {
    return res.sendStatus(404);
  }
  fs.readFile(path.join(__dirname, "docs", req.params.file), (err, data) => res.send(data));
});
app.get("/ftp/:file", (req, res) => {
  const file = String(req.params.file);
  if (file.includes("/") || file.includes("..")) {
    return res.sendStatus(403);
  }
  res.sendFile(path.resolve("ftp/", file));
});
app.get("/raw/:file", (req, res) => {
  res.sendFile(path.resolve("ftp/", req.params.file)); // VULN: SS004
});

// helper modules wire their routes dynamically: a function shaped like a handler is still an entry point
exports.report = function (req, res) {
  exec("report --user " + req.query.user); // VULN: SS002
  res.end();
};
exports.notAHandler = function (req, other) {
  exec("report --user " + req.query.user);
};
