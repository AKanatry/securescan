// Corpus: XPath, LDAP and prototype pollution.
const express = require("express");
const xpath = require("xpath");
const ldap = require("ldapjs");
const ldapEscape = require("ldap-escape");
const _ = require("lodash");

const app = express();
const client = ldap.createClient({ url: "ldap://directory.internal" });

app.get("/users", (req, res) => {
  const nodes = xpath.select("//user[name='" + req.query.name + "']", req.app.locals.doc); // VULN: SS012
  res.json(nodes.length);
});

app.get("/users-safe", (req, res) => {
  const nodes = xpath.select("//user[name=$name]", req.app.locals.doc);
  res.json(nodes.length);
});

app.get("/who", (req, res) => {
  client.search("dc=example,dc=com", { filter: "(uid=" + req.query.uid + ")" }, () => res.end()); // VULN: SS013
});

app.get("/who-safe", (req, res) => {
  client.search("dc=example,dc=com", { filter: ldapEscape.filter`(uid=${req.query.uid})` }, () => res.end());
});

app.post("/settings", (req, res) => {
  const settings = {};
  settings[req.body.section][req.body.key] = req.body.value; // VULN: SS014
  _.set(settings, req.body.path, req.body.value); // VULN: SS014
  res.json(settings);
});

app.post("/counters", (req, res) => {
  const counters = {};
  counters[req.body.name] = 1;
  _.set(counters, "total", req.body.value);
  res.json(counters);
});
