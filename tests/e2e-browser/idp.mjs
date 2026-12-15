/*
 * chrono-ikepass
 * idp.mjs
 *
 * Created by Kimiharu Miyakoshi on 2026/11/18.
 * Copyright © 2003-2026 Chronosystem Co., Ltd.
 * SPDX-License-Identifier: MIT OR Apache-2.0
 */

// Minimal OpenID Provider for the browser end-to-end test. It answers the way Keycloak does:
// the authorization endpoint shows a login form on its own origin, the form posts back to the
// provider, and the provider answers 302 to the client's redirect_uri with code, state,
// session_state and iss. An SSO cookie skips the form unless prompt=login or max_age forces it.
// acr_values=mfa-fresh is a step-up like a Keycloak Level of Authentication condition with Max
// Age 0: with an SSO session only the second factor (code 123456) is asked; without one the
// password form is enough here. The token carries acr "mfa", or "mfa-fresh" after a step-up.
//
//   node idp.mjs <port> <issuer> <cert.pem> <key.pem>
//
// Users: any username; the password is "pw". Groups come from IDP_GROUPS (comma separated),
// except for these name prefixes used by the error scenarios:
//   user-*     groups ["vpn-users"] (not an administrator)
//   nogroup-*  no groups
//   deny-*     the provider answers error=access_denied instead of a code
//   noacr-*    the provider ignores acr_values and answers from its SSO session
// A name with "@" is also the email address (any domain); others get @IDP_EMAIL_DOMAIN.
import { createServer } from "node:https";
import { readFileSync } from "node:fs";
import { createHash, generateKeyPairSync, randomBytes, sign } from "node:crypto";

const [port, issuer, certFile, keyFile] = process.argv.slice(2);
const CLIENT_ID = process.env.IDP_CLIENT_ID ?? "ikepass";
const CLIENT_SECRET = process.env.IDP_CLIENT_SECRET ?? "e2e-client-secret";
const GROUPS = (process.env.IDP_GROUPS ?? "vpn-admins").split(",").filter(Boolean);
const EMAIL_DOMAIN = process.env.IDP_EMAIL_DOMAIN ?? "example.com";
const base = new URL(issuer).pathname.replace(/\/$/, "");

const { privateKey, publicKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
const kid = "e2e-" + randomBytes(4).toString("hex");
const jwk = { ...publicKey.export({ format: "jwk" }), kid, use: "sig", alg: "RS256" };

const pending = new Map(); // login form id -> authorization request
const codes = new Map(); // code -> { req, user, authTime }
const sso = new Map(); // SSO cookie -> { user, authTime }
const tokens = new Map(); // access token -> user

const STEP_UP_ACR = "mfa-fresh";
const SECOND_FACTOR = "123456";
const stepUp = (q) => (q.acr_values ?? "").split(" ").includes(STEP_UP_ACR);

const b64u = (b) => Buffer.from(b).toString("base64url");
const now = () => Math.floor(Date.now() / 1000);
const esc = (s) => String(s).replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);

function jwt(claims) {
  const input = `${b64u(JSON.stringify({ alg: "RS256", kid, typ: "JWT" }))}.${b64u(JSON.stringify(claims))}`;
  return `${input}.${b64u(sign("sha256", Buffer.from(input), privateKey))}`;
}

function cookies(req) {
  return Object.fromEntries(
    (req.headers.cookie ?? "").split(";").map((c) => c.trim().split("=")).filter((kv) => kv.length === 2),
  );
}

async function body(req) {
  const chunks = [];
  for await (const c of req) chunks.push(c);
  return new URLSearchParams(Buffer.concat(chunks).toString());
}

function send(res, status, type, text, headers = {}) {
  res.writeHead(status, { "content-type": type, "cache-control": "no-store", ...headers });
  res.end(text);
}

const json = (res, status, v) => send(res, status, "application/json", JSON.stringify(v));

function groupsOf(user) {
  if (user.startsWith("user-")) return ["vpn-users"];
  if (user.startsWith("nogroup-")) return [];
  return GROUPS;
}

const emailOf = (user) => (user.includes("@") ? user : `${user}@${EMAIL_DOMAIN}`);
const nameOf = (user) => user.split("@")[0];

// Keycloak answers 302 (not 303) to the client's redirect_uri.
function redirectWithCode(res, req, user, authTime, extraHeaders = {}, acr = "mfa") {
  const code = b64u(randomBytes(24));
  codes.set(code, { req, user, authTime, acr });
  const u = new URL(req.redirect_uri);
  u.searchParams.set("state", req.state);
  u.searchParams.set("session_state", b64u(randomBytes(8)));
  u.searchParams.set("iss", issuer);
  u.searchParams.set("code", code);
  res.writeHead(302, { location: u.toString(), "cache-control": "no-store", ...extraHeaders });
  res.end();
}

function loginForm(res, id, error) {
  send(
    res,
    200,
    "text/html; charset=utf-8",
    `<!doctype html><html><head><meta charset="utf-8"><title>Sign in to e2e</title></head><body>
<h1>Sign in</h1>${error ? `<p id="error">${esc(error)}</p>` : ""}
<form id="kc-form-login" method="post" action="${base}/login-actions/authenticate?id=${esc(id)}">
<input id="username" name="username" autocomplete="username">
<input id="password" name="password" type="password" autocomplete="current-password">
<input id="kc-login" type="submit" value="Sign In">
</form></body></html>`,
  );
}

function secondFactorForm(res, id, error) {
  send(
    res,
    200,
    "text/html; charset=utf-8",
    `<!doctype html><html><head><meta charset="utf-8"><title>Second factor</title></head><body>
<h1>One-time code</h1>${error ? `<p id="error">${esc(error)}</p>` : ""}
<form id="kc-otp-login-form" method="post" action="${base}/login-actions/authenticate?id=${esc(id)}">
<input id="otp" name="otp" autocomplete="one-time-code">
<input id="kc-login" type="submit" value="Sign In">
</form></body></html>`,
  );
}

async function handle(req, res) {
  const url = new URL(req.url, issuer);
  const path = url.pathname;
  if (path === `${base}/.well-known/openid-configuration`) {
    return json(res, 200, {
      issuer,
      authorization_endpoint: `${issuer}/protocol/openid-connect/auth`,
      token_endpoint: `${issuer}/protocol/openid-connect/token`,
      userinfo_endpoint: `${issuer}/protocol/openid-connect/userinfo`,
      jwks_uri: `${issuer}/protocol/openid-connect/certs`,
      response_types_supported: ["code"],
      subject_types_supported: ["public"],
      id_token_signing_alg_values_supported: ["RS256"],
      code_challenge_methods_supported: ["S256"],
      token_endpoint_auth_methods_supported: ["client_secret_basic", "client_secret_post"],
    });
  }
  if (path === `${base}/protocol/openid-connect/certs`) return json(res, 200, { keys: [jwk] });
  if (path === `${base}/protocol/openid-connect/auth`) {
    const q = Object.fromEntries(url.searchParams);
    if (q.client_id !== CLIENT_ID || q.response_type !== "code" || !q.redirect_uri || !q.state) {
      return send(res, 400, "text/plain", "invalid authorization request");
    }
    const cookie = cookies(req).E2E_IDENTITY;
    const s = sso.get(cookie);
    const forced = q.prompt === "login" || (q.max_age !== undefined && s && now() - s.authTime > Number(q.max_age));
    const id = b64u(randomBytes(16));
    if (s && !forced && stepUp(q) && !s.user.startsWith("noacr-")) {
      pending.set(id, { ...q, stepUpOf: cookie });
      return secondFactorForm(res, id);
    }
    if (s && !forced) return redirectWithCode(res, q, s.user, s.authTime);
    pending.set(id, q);
    return loginForm(res, id);
  }
  if (path === `${base}/login-actions/authenticate` && req.method === "POST") {
    const id = url.searchParams.get("id");
    const q = pending.get(id);
    const f = await body(req);
    if (!q) return send(res, 400, "text/plain", "login form expired");
    if (q.stepUpOf) {
      const s = sso.get(q.stepUpOf);
      if (!s) return send(res, 400, "text/plain", "session expired");
      if (f.get("otp") !== SECOND_FACTOR) return secondFactorForm(res, id, "Invalid authenticator code.");
      pending.delete(id);
      s.authTime = now();
      return redirectWithCode(res, q, s.user, s.authTime, {}, STEP_UP_ACR);
    }
    if (!f.get("username") || f.get("password") !== "pw") return loginForm(res, id, "Invalid username or password.");
    pending.delete(id);
    if (f.get("username").startsWith("deny-")) {
      const u = new URL(q.redirect_uri);
      u.searchParams.set("error", "access_denied");
      u.searchParams.set("state", q.state);
      u.searchParams.set("iss", issuer);
      res.writeHead(302, { location: u.toString(), "cache-control": "no-store" });
      return res.end();
    }
    const authTime = now();
    const cookie = b64u(randomBytes(16));
    sso.set(cookie, { user: f.get("username"), authTime });
    return redirectWithCode(
      res,
      q,
      f.get("username"),
      authTime,
      { "set-cookie": `E2E_IDENTITY=${cookie}; Path=${base}/; Secure; HttpOnly; SameSite=None` },
      stepUp(q) ? STEP_UP_ACR : "mfa",
    );
  }
  if (path === `${base}/protocol/openid-connect/token` && req.method === "POST") {
    const f = await body(req);
    let [id, secret] = [f.get("client_id"), f.get("client_secret")];
    const auth = req.headers.authorization ?? "";
    if (auth.startsWith("Basic ")) {
      [id, secret] = Buffer.from(auth.slice(6), "base64").toString().split(":").map(decodeURIComponent);
    }
    if (id !== CLIENT_ID || secret !== CLIENT_SECRET) return json(res, 401, { error: "invalid_client" });
    const c = codes.get(f.get("code"));
    codes.delete(f.get("code"));
    if (!c || c.req.redirect_uri !== f.get("redirect_uri")) return json(res, 400, { error: "invalid_grant" });
    const challenge = createHash("sha256").update(f.get("code_verifier") ?? "").digest("base64url");
    if (challenge !== c.req.code_challenge) return json(res, 400, { error: "invalid_grant" });
    const at = b64u(randomBytes(24));
    tokens.set(at, c.user);
    const iat = now();
    return json(res, 200, {
      token_type: "Bearer",
      access_token: at,
      expires_in: 300,
      id_token: jwt({
        iss: issuer,
        aud: CLIENT_ID,
        azp: CLIENT_ID,
        sub: `sub-${c.user}`,
        iat,
        exp: iat + 300,
        auth_time: c.authTime,
        acr: c.acr,
        nonce: c.req.nonce,
        preferred_username: nameOf(c.user),
        name: nameOf(c.user),
        email: emailOf(c.user),
        email_verified: true,
        groups: groupsOf(c.user),
      }),
    });
  }
  if (path === `${base}/protocol/openid-connect/userinfo`) {
    const user = tokens.get((req.headers.authorization ?? "").replace(/^Bearer /, ""));
    if (!user) return json(res, 401, { error: "invalid_token" });
    return json(res, 200, { sub: `sub-${user}`, preferred_username: nameOf(user), groups: groupsOf(user) });
  }
  send(res, 404, "text/plain", "not found");
}

createServer({ cert: readFileSync(certFile), key: readFileSync(keyFile) }, (req, res) => {
  handle(req, res).catch((e) => send(res, 500, "text/plain", String(e)));
}).listen(Number(port), "127.0.0.1", () => console.log(`idp listening on ${issuer}`));
