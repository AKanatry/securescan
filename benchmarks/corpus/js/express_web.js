// Benchmark corpus (JavaScript): output, outbound requests, redirects and templates in Express handlers.
const express = require("express");
const axios = require("axios");
const got = require("got");
const http = require("http");
const fetch = require("node-fetch");
const ejs = require("ejs");
const pug = require("pug");
const Handlebars = require("handlebars");
const escapeHtml = require("escape-html");
const DOMPurify = require("isomorphic-dompurify");

const app = express();

// ------------------------------------------------------------------ cross-site scripting
app.get("/hello", (req, res) => {
  res.send("<h1>Hello " + req.query.name + "</h1>"); // VULN: SS006
});

app.get("/greet", (req, res) => {
  const { user } = req.query;
  res.status(200).send(`<p>Welcome back, ${user}!</p>`); // VULN: SS006
});

app.get("/error", (req, res) => {
  res.status(404).send("Page not found: " + req.originalUrl); // VULN: SS006
});

app.post("/echo", (req, res) => {
  res.write("<pre>" + req.body.text + "</pre>"); // VULN: SS006
  res.end();
});

app.get("/banner", (req, res) => {
  const title = req.query.title || "Home";
  res.set("Content-Type", "text/html");
  res.end("<title>" + title + "</title>"); // VULN: SS006
});

app.get("/hello-safe", (req, res) => {
  res.send("<h1>Hello " + escapeHtml(req.query.name) + "</h1>");
});

app.get("/clean-safe", (req, res) => {
  res.send(DOMPurify.sanitize(req.query.html));
});

app.get("/json-safe", (req, res) => {
  res.json({ echo: req.query.q });
});

app.get("/object-safe", (req, res) => {
  res.send({ name: req.query.name, ok: true });
});

app.get("/number-safe", (req, res) => {
  res.send("<p>Page " + Number(req.query.page) + "</p>");
});

app.get("/static-safe", (req, res) => {
  res.send("<h1>Welcome</h1>");
});

// ------------------------------------------------------------------ server-side request forgery
app.get("/proxy", async (req, res) => {
  const r = await axios.get(req.query.url); // VULN: SS005
  res.send(r.data);
});

app.post("/webhook-test", async (req, res) => {
  const response = await fetch(req.body.target, { method: "POST" }); // VULN: SS005
  res.json({ status: response.status });
});

app.get("/avatar", (req, res) => {
  got(`http://${req.query.host}/avatar.png`).then((r) => res.send(r.body)); // VULN: SS005
});

app.get("/legacy-fetch", (req, res) => {
  http.get(req.query.u, (upstream) => upstream.pipe(res)); // VULN: SS005
});

app.get("/pull", async (req, res) => {
  const url = new URL(req.query.src);
  const r = await axios.get(url.href); // VULN: SS005
  res.json(r.data);
});

app.get("/fixed-host-safe", async (req, res) => {
  const r = await axios.get("https://api.example.com/items/" + encodeURIComponent(req.query.id));
  res.json(r.data);
});

app.get("/config-url-safe", async (req, res) => {
  const r = await axios.get(process.env.UPSTREAM_URL);
  res.json(r.data);
});

// ------------------------------------------------------------------ open redirect
app.get("/login-next", (req, res) => {
  res.redirect(req.query.next); // VULN: SS009
});

app.get("/out", (req, res) => {
  const target = "http://" + req.query.host + "/landing";
  res.redirect(302, target); // VULN: SS009
});

app.get("/back", (req, res) => {
  res.redirect(req.headers.referer); // VULN: SS009
});

app.get("/next-safe", (req, res) => {
  const next = req.query.next;
  if (typeof next === "string" && next.startsWith("/") && !next.startsWith("//")) {
    return res.redirect(next);
  }
  res.redirect("/");
});

app.get("/fixed-redirect-safe", (req, res) => {
  res.redirect("/dashboard");
});

// ------------------------------------------------------------------ template injection
app.post("/render", (req, res) => {
  res.send(ejs.render(req.body.template, { user: "x" })); // VULN: SS007
});

app.post("/pug", (req, res) => {
  const fn = pug.compile(req.body.source); // VULN: SS007
  res.send(fn({}));
});

app.post("/hbs", (req, res) => {
  const t = Handlebars.compile(req.body.tpl); // VULN: SS007
  res.send(t({ name: "x" }));
});

app.get("/page-safe", (req, res) => {
  res.send(ejs.render("<p><%= name %></p>", { name: req.query.name }));
});

module.exports = app;
