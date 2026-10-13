// Corpus: crypto, TLS, cookie and secret patterns (no taint needed).
const crypto = require("crypto");
const https = require("https");
const jwt = require("jsonwebtoken");
const express = require("express");
const session = require("express-session");
const axios = require("axios");

const app = express();

function hashPassword(password) {
  return crypto.createHash("md5").update(password).digest("hex"); // VULN: SS020
}

function fingerprint(buffer) {
  return crypto.createHash("sha1").update(buffer).digest("hex"); // VULN: SS020
}

function checksumSafe(buffer) {
  return crypto.createHash("sha256").update(buffer).digest("hex");
}

function legacyEncrypt(text, key) {
  const cipher = crypto.createCipher("aes192", key); // VULN: SS021
  return cipher.update(text, "utf8", "hex") + cipher.final("hex");
}

function ecbEncrypt(text, key) {
  const cipher = crypto.createCipheriv("aes-128-ecb", key, null); // VULN: SS021
  return cipher.update(text, "utf8", "hex") + cipher.final("hex");
}

function gcmEncrypt(text, key, iv) {
  const cipher = crypto.createCipheriv("aes-256-gcm", key, iv);
  return cipher.update(text, "utf8", "hex") + cipher.final("hex");
}

function resetToken() {
  return Math.random().toString(36).slice(2); // VULN: SS022
}

function resetTokenSafe() {
  return crypto.randomBytes(24).toString("hex");
}

function pickBanner(banners) {
  return banners[Math.floor(Math.random() * banners.length)];
}

const insecureAgent = new https.Agent({ rejectUnauthorized: false }); // VULN: SS023

async function fetchPartner(url) {
  return axios.get(url, { httpsAgent: new https.Agent({ rejectUnauthorized: true }) });
}

process.env.NODE_TLS_REJECT_UNAUTHORIZED = "0"; // VULN: SS023

function verifyUnsigned(token) {
  return jwt.verify(token, "k", { algorithms: ["HS256", "none"] }); // VULN: SS029
}

function verifySigned(token, secret) {
  return jwt.verify(token, secret, { algorithms: ["HS256"] });
}

app.use(session({ secret: "keyboard cat", cookie: { secure: false } })); // VULN: SS040

app.get("/set", (req, res) => {
  res.cookie("sid", "abc123"); // VULN: SS034
  res.cookie("pref", "dark", { httpOnly: true, secure: true });
  res.send("ok");
});

const API_TOKEN = "ghp_Zx8Qw3rT5yU7iO9pLkJhGfDsA1sDfGhJkLzX"; // VULN: SS042
const DB_PASSWORD = "Sup3rS3cretPassw0rd!"; // VULN: SS040
const fromEnv = process.env.DB_PASSWORD;

app.listen(3000, "0.0.0.0"); // VULN: SS033

module.exports = { hashPassword, fingerprint, checksumSafe, legacyEncrypt, ecbEncrypt, gcmEncrypt, resetToken, resetTokenSafe,
  pickBanner, insecureAgent, fetchPartner, verifyUnsigned, verifySigned, API_TOKEN, DB_PASSWORD, fromEnv };
