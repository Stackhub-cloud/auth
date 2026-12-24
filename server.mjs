import { createHash, randomBytes, timingSafeEqual } from "node:crypto";
import { createServer } from "node:http";

const opaque = /^[A-Za-z0-9_-]{43}$/;
const random = () => randomBytes(32).toString("base64url");
const digest = value => createHash("sha256").update(value).digest();
const key = value => digest(value).toString("hex");
const escape = value => String(value).replace(/[&<>"']/g, x =>
  ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[x]);

function localPath(value, origin) {
  if (!/^\/(?!\/)[^\\\x00-\x20]*$/.test(value)) throw new Error("Use a fixed app-relative redirect URL");
  const url = new URL(value, origin);
  if (url.origin !== origin || ["/login", "/logout"].includes(url.pathname)) {
    throw new Error("Invalid app return URL");
  }
  return url.pathname + url.search;
}

function cookie(req, name) {
  const values = req.headers.cookie?.split(";").map(x => x.trim())
    .filter(x => x.startsWith(name + "=")).map(x => x.slice(name.length + 1)) ?? [];
  return values.length === 1 && opaque.test(values[0]) ? values[0] : null;
}

async function readAction(req) {
  if (!/^application\/x-www-form-urlencoded(?:;|$)/i.test(req.headers["content-type"] ?? "")) return null;
  let size = 0;
  const parts = [];
  for await (const chunk of req) {
    size += chunk.length;
    if (size > 1024) return null;
    parts.push(chunk);
  }
  const values = new URLSearchParams(Buffer.concat(parts).toString()).getAll("action");
  return values.length === 1 ? values[0] : null;
}

export function createAuthServer({ provider, publicOrigin, sessionKey, afterLogin = "/", afterLogout = "/", now = Date.now }) {
  const origin = new URL(publicOrigin);
  const secure = origin.protocol === "https:";
  if (publicOrigin !== origin.origin || (!secure &&
      (origin.protocol !== "http:" || !["localhost", "127.0.0.1", "[::1]"].includes(origin.hostname)))) {
    throw new Error("Use HTTPS for the auth origin, or HTTP on literal localhost for local testing");
  }
  if (!/^[A-Za-z0-9_-]{43,128}$/.test(sessionKey ?? "")) throw new Error("Set a private router session key");
  const expected = digest(`Bearer ${sessionKey}`);
  const loginReturn = localPath(afterLogin, publicOrigin);
  const logoutReturn = localPath(afterLogout, publicOrigin);
  const sessionName = secure ? "__Host-stackhub_session" : "stackhub_session";
  const attemptName = secure ? "__Host-stackhub_attempt" : "stackhub_attempt";
  const attempts = new Map();
  const sessions = new Map();
  const sessionTTL = 8 * 60 * 60;
  let starting = 0;
  const setCookie = (name, value, ttl) =>
    `${name}=${value}; Path=/; Max-Age=${ttl}; HttpOnly; SameSite=Lax${secure ? "; Secure" : ""}`;

  function form(path, label, action) {
    return `<form method="post" action="${path}"><button name="action" value="${action}">${label}</button></form>`;
  }

  return createServer(async (req, res) => {
    res.setHeader("Cache-Control", "no-store");
    res.setHeader("Referrer-Policy", "no-referrer");
    res.setHeader("X-Content-Type-Options", "nosniff");
    const write = (status, body = "", headers = {}) => { res.writeHead(status, headers).end(body); };
    const json = (status, body, headers = {}) => write(status, JSON.stringify(body), {
      "Content-Type": "application/json", ...headers,
    });
    const page = (status, title, body, nonce = random(), headers = {}) => write(status,
      `<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>${title}</title><main><h1>${title}</h1>${body}</main></html>`, {
      "Content-Type": "text/html; charset=utf-8",
      "Content-Security-Policy": `default-src 'none'; script-src 'nonce-${nonce}'; connect-src 'self'; frame-ancestors 'none'; form-action 'self'; base-uri 'none'`,
      ...headers,
    });
    try {
      // No query parameter controls a redirect or selects a user session.
      const [path, query] = (req.url || "").split("?");
      if (!["/login", "/logout", "/session", "/health"].includes(path)) return write(404);
      const time = now();
      for (const records of [attempts, sessions]) {
        for (const [id, record] of records) if (record.expires <= time) records.delete(id);
      }
      const sessionToken = cookie(req, sessionName);
      const attemptToken = cookie(req, attemptName);
      const session = sessionToken && sessions.get(key(sessionToken));
      const attempt = attemptToken && attempts.get(key(attemptToken));
      if (path === "/health") return write(req.method === "GET" ? 204 : 405);
      if (path === "/session") {
        if (req.method !== "GET") return write(405, "", { Allow: "GET" });
        if (!req.headers.authorization || !timingSafeEqual(digest(req.headers.authorization), expected)) return write(404);
        if (!session) return json(401, { error: "not_signed_in" });
        const identityHeaders = { "X-StackHub-Subject": encodeURIComponent(session.identity.subject),
          "X-StackHub-Issuer": session.identity.issuer };
        const proof = query === "proof=1" ? session.proof : undefined;
        return json(200, { ...session.identity, ...(proof && { proof }) }, identityHeaders);
      }
      if (req.method === "GET") {
        if (path === "/logout") return page(200, "Sign out of StackHub", form("/logout", "Sign out", "logout"));
        if (session) return write(303, "", { Location: loginReturn });
        return page(200, "Sign in with StackHub", form("/login", "Continue", "start"));
      }
      if (req.method !== "POST") return write(405, "", { Allow: "GET, POST" });
      if (req.headers.origin !== publicOrigin) return write(403);
      const action = await readAction(req);
      if (path === "/logout" && action === "logout") {
        if (sessionToken) sessions.delete(key(sessionToken));
        if (attemptToken) attempts.delete(key(attemptToken));
        return write(303, "", { Location: logoutReturn, "Set-Cookie": [
          setCookie(sessionName, "", 0), setCookie(attemptName, "", 0),
        ] });
      }
      if (path !== "/login") return write(400);
      if (action === "start") {
        if (session) return write(303, "", { Location: loginReturn });
        if (attemptToken) attempts.delete(key(attemptToken));
        if (attempts.size + starting >= 128 || sessions.size >= 4096) return write(429);
        starting++;
        let issued;
        try { issued = await provider.start(); } finally { starting--; }
        const token = random();
        attempts.set(key(token), {
          device: issued.device, expires: now() + issued.ttl * 1000, interval: issued.interval,
          next: now() + issued.interval * 1000, busy: false,
        });
        const nonce = random();
        return page(200, "Sign in with StackHub",
          `<p>Enter this code in StackHub: <strong>${escape(issued.code)}</strong></p>
<p><a href="${escape(issued.url)}" target="_blank" rel="noreferrer">Open StackHub</a></p>
<p id="status" role="status">Waiting for approval.</p>
<noscript>${form("/login", "Check approval", "check")}</noscript>
<script nonce="${nonce}">async function poll(){try{const r=await fetch('/login',{method:'POST',body:new URLSearchParams({action:'poll'})});
const x=await r.json();if(x.status==='approved'){location.assign(x.next);return}
if(x.status==='pending'){setTimeout(poll,x.retryAfter*1000);return}
}catch{}document.getElementById('status').textContent='Sign-in was not completed. Return to sign-in to try again.'}
setTimeout(poll,${issued.interval * 1000})</script><p><a href="/login">Start again</a></p>`,
          nonce, { "Set-Cookie": setCookie(attemptName, token, issued.ttl) });
      }
      if (!["poll", "check"].includes(action)) return write(400);
      const pending = () => action === "check"
        ? page(200, "Waiting for StackHub approval", form("/login", "Check approval", "check"))
        : json(200, { status: "pending", retryAfter: attempt.interval });
      const failed = () => action === "check"
        ? page(401, "Sign-in incomplete", '<p><a href="/login">Try again</a></p>')
        : json(200, { status: "denied" });
      if (!attempt || attempt.expires <= now()) return failed();
      if (attempt.busy || attempt.next > now()) return pending();
      attempt.busy = true;
      let result;
      try { result = await provider.poll(attempt.device); }
      catch { result = { status: "denied" }; }
      finally { attempt.busy = false; }
      const attemptId = key(attemptToken);
      if (attempts.get(attemptId) !== attempt || attempt.expires <= now()) return failed();
      if (result.status === "pending" || result.status === "slow-down") {
        if (result.status === "slow-down") attempt.interval = Math.min(60, attempt.interval + 5);
        attempt.next = now() + attempt.interval * 1000;
        return pending();
      }
      attempts.delete(attemptId);
      if (result.status !== "approved" || sessions.size >= 4096) return failed();
      if (sessionToken) sessions.delete(key(sessionToken));
      const token = random();
      sessions.set(key(token), { identity: result.identity, proof: result.proof, expires: now() + sessionTTL * 1000 });
      const headers = { "Set-Cookie": [setCookie(sessionName, token, sessionTTL), setCookie(attemptName, "", 0)] };
      return action === "check"
        ? write(303, "", { ...headers, Location: loginReturn })
        : json(200, { status: "approved", next: loginReturn }, headers);
    } catch {
      return page(502, "StackHub sign-in unavailable", '<p><a href="/login">Try again</a></p>');
    }
  });
}
