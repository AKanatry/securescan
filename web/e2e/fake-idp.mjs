// A tiny OpenID Connect provider for the end-to-end tests: it "authenticates" anyone instantly (no login form), signs
// ID tokens with a generated RSA key, and checks PKCE and the client secret like a real provider.
// POST /control {mode: "ok" | "unverified", email?, sub?, name?} changes what the next sign-in looks like.
import crypto from "node:crypto";
import http from "node:http";

const PORT = Number(process.env.E2E_IDP_PORT ?? 8125);
const ISSUER = `http://127.0.0.1:${PORT}`;
const CLIENT_ID = "e2e-client";
const CLIENT_SECRET = "e2e-client-secret-that-is-long-enough-0123456789";
const { publicKey, privateKey } = crypto.generateKeyPairSync("rsa", { modulusLength: 2048 });
const jwk = { ...publicKey.export({ format: "jwk" }), kid: "e2e-key", use: "sig", alg: "RS256" };

const b64 = (buf) => Buffer.from(buf).toString("base64url");
const codes = new Map();
let control = { mode: "ok", email: "sso.user@example.com", sub: "sso-user-1", name: "Sam SSO" };

function idToken(entry) {
  const now = Math.floor(Date.now() / 1000);
  const claims = {
    iss: ISSUER, aud: CLIENT_ID, sub: control.sub, email: control.email, email_verified: control.mode !== "unverified",
    name: control.name, iat: now, exp: now + 300, nonce: entry.nonce,
  };
  const input = `${b64(JSON.stringify({ alg: "RS256", kid: "e2e-key", typ: "JWT" }))}.${b64(JSON.stringify(claims))}`;
  const sig = crypto.createSign("RSA-SHA256").update(input).sign(privateKey);
  return `${input}.${b64(sig)}`;
}

function send(res, status, body, headers = {}) {
  const raw = typeof body === "string" ? body : JSON.stringify(body);
  res.writeHead(status, { "Content-Type": "application/json", ...headers });
  res.end(raw);
}

const server = http.createServer((req, res) => {
  const url = new URL(req.url, ISSUER);
  if (url.pathname === "/health") return send(res, 200, { ok: true });
  if (url.pathname === "/.well-known/openid-configuration") {
    return send(res, 200, {
      issuer: ISSUER, authorization_endpoint: `${ISSUER}/authorize`, token_endpoint: `${ISSUER}/token`, jwks_uri: `${ISSUER}/jwks`,
      token_endpoint_auth_methods_supported: ["client_secret_post"],
    });
  }
  if (url.pathname === "/jwks") return send(res, 200, { keys: [jwk] });
  if (url.pathname === "/authorize") {
    const q = url.searchParams;
    if (q.get("client_id") !== CLIENT_ID || q.get("code_challenge_method") !== "S256" || !q.get("state") || !q.get("nonce")) {
      return send(res, 400, { error: "invalid_request" });
    }
    const code = crypto.randomBytes(16).toString("hex");
    codes.set(code, { challenge: q.get("code_challenge"), nonce: q.get("nonce"), redirect: q.get("redirect_uri") });
    const back = new URL(q.get("redirect_uri"));
    back.searchParams.set("code", code);
    back.searchParams.set("state", q.get("state"));
    res.writeHead(302, { Location: back.toString() });
    return res.end();
  }
  if (url.pathname === "/token" && req.method === "POST") {
    let data = "";
    req.on("data", (c) => (data += c));
    req.on("end", () => {
      const form = new URLSearchParams(data);
      const entry = codes.get(form.get("code") ?? "");
      codes.delete(form.get("code") ?? "");
      const challenge = b64(crypto.createHash("sha256").update(form.get("code_verifier") ?? "").digest());
      if (!entry || form.get("client_secret") !== CLIENT_SECRET || challenge !== entry.challenge || form.get("redirect_uri") !== entry.redirect) {
        return send(res, 400, { error: "invalid_grant" });
      }
      return send(res, 200, { id_token: idToken(entry), access_token: "unused", token_type: "Bearer" });
    });
    return;
  }
  if (url.pathname === "/control" && req.method === "POST") {
    let data = "";
    req.on("data", (c) => (data += c));
    req.on("end", () => {
      control = { ...control, ...JSON.parse(data || "{}") };
      send(res, 200, control);
    });
    return;
  }
  return send(res, 404, { error: "not_found" });
});

server.listen(PORT, "127.0.0.1", () => console.log(`fake idp on ${ISSUER}`));
