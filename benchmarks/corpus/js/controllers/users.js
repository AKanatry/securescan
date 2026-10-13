// Controller module: the routes are declared in ../routes.js, so the handlers are found across files.
const { exec } = require("child_process");
const fs = require("fs");
const db = require("../db");
const { renderCard } = require("../views");

exports.list = function (req, res) {
  const order = req.query.order || "name";
  db.query("SELECT * FROM users ORDER BY " + order, (err, rows) => res.json(rows)); // VULN: SS001
};

exports.get = async (req, res) => {
  const rows = await db.query("SELECT * FROM users WHERE id = ?", [req.params.id]);
  res.json(rows[0]);
};

exports.avatar = (req, res) => {
  fs.createReadStream(`./avatars/${req.params.id}.png`).pipe(res); // VULN: SS004
};

exports.lookup = (req, res) => {
  exec("host " + req.query.domain, (err, out) => res.type("text").send(out)); // VULN: SS002
};

exports.card = (req, res) => {
  res.send(renderCard(req.query.name)); // VULN: SS006
};

function internalHelper(value) {
  return exec("echo " + value); // VULN: SS002
}

exports.helperRoute = (req, res) => {
  internalHelper(req.body.value);
  res.sendStatus(202);
};

module.exports.notARoute = function (req, res) {
  exec("rm -rf " + req);
};
