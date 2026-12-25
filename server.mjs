import { createHash, randomBytes, timingSafeEqual } from "node:crypto";
import { createServer } from "node:http";

const opaque = /^[A-Za-z0-9_-]{43}$/;
const random = () => randomBytes(32).toString("base64url");
const digest = value => createHash("sha256").update(value).digest();
const key = value => digest(value).toString("hex");
const escape = value => String(value).replace(/[&<>"']/g, x =>
  ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[x]);

const styles = `
*{box-sizing:border-box}html{color-scheme:light}body{margin:0;min-height:100vh;display:grid;place-items:center;padding:24px;background:#f4f6f5;color:#182320;font:16px/1.5 system-ui,sans-serif}
main{width:min(100%,420px);padding:32px;border:1px solid #d7e0dc;background:#fff;border-radius:8px;box-shadow:0 12px 32px #1028200b}
h1{margin:10px 0 8px;font-size:26px;line-height:1.22;overflow-wrap:anywhere}p{margin:0 0 24px;color:#4d635b}.brand{color:#15534b;font-weight:700;font-size:14px;margin:0}
button,.back{min-height:44px;width:100%;display:grid;place-items:center;padding:10px 14px;border-radius:6px;font:inherit;font-weight:650;text-decoration:none;overflow-wrap:anywhere;text-align:center}
button{border:1px solid transparent;background:#15534b;color:#fff;cursor:pointer}button:hover{background:#103f39}button:focus-visible,.back:focus-visible{outline:3px solid #327e71;outline-offset:3px}
.back{margin-top:10px;border:1px solid #d7e0dc;color:#24453d}.back:hover{background:#f4f6f5}
.inline{color:#15534b;text-underline-offset:3px;font-weight:650}.inline:focus-visible{outline:3px solid #327e71;outline-offset:3px}
@media(max-width:480px){body{padding:16px}main{padding:24px}}
`;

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

export function createAuthServer({ provider, publicOrigin, sessionKey, appName = "StackHub", afterLogin = "/", afterLogout = "/", now = Date.now }) {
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
  const app = escape(appName.trim().slice(0, 80) || "StackHub");
  const sessionName = secure ? "__Host-stackhub_session" : "stackhub_session";
  const attemptName = secure ? "__Host-stackhub_attempt" : "stackhub_attempt";
  const signedOutName = secure ? "__Host-stackhub_signed_out" : "stackhub_signed_out";
  const attempts = new Map();
  const sessions = new Map();
  const sessionTTL = 8 * 60 * 60;
  const attemptTTL = 10 * 60;
  let starting = 0;
  const setCookie = (name, value, ttl) =>
    `${name}=${value}; Path=/; Max-Age=${ttl}; HttpOnly; SameSite=Lax${secure ? "; Secure" : ""}`;
  const clearAttempt = () => setCookie(attemptName, "", 0);
  const form = (path, label, action) =>
    `<form method="post" action="${path}"><button name="action" value="${action}">${label}</button></form>`;

  return createServer(async (req, res) => {
    res.setHeader("Cache-Control", "no-store");
    res.setHeader("Referrer-Policy", "no-referrer");
    res.setHeader("X-Content-Type-Options", "nosniff");
    const write = (status, body = "", headers = {}) => { res.writeHead(status, headers).end(body); };
    const json = (status, body, headers = {}) => write(status, JSON.stringify(body), {
      "Content-Type": "application/json", ...headers,
    });
    const redirect = (Location, cookies) => write(303, "", { Location, ...(cookies && { "Set-Cookie": cookies }) });
    const page = (status, title, body, { handoff, cookies } = {}) => {
      const nonce = random();
      const post = handoff ? `<form hidden method="post" action="${escape(handoff.start)}"><input type="hidden" name="attempt" value="${escape(handoff.attempt)}"></form><script nonce="${nonce}">document.forms[0].submit()</script>` : "";
      const policy = handoff ? `script-src 'nonce-${nonce}'; form-action ${new URL(handoff.start).origin} ${handoff.issuer}` : "form-action 'self'";
      return write(status, `<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>${title}</title><style nonce="${nonce}">${styles}</style><main><div class="brand">StackHub</div><h1>${title}</h1>${body}</main>${post}</html>`, {
        "Content-Type": "text/html; charset=utf-8",
        "Content-Security-Policy": `default-src 'none'; style-src 'nonce-${nonce}'; frame-ancestors 'none'; base-uri 'none'; ${policy}`,
        "Referrer-Policy": handoff ? "origin" : "same-origin",
        ...(cookies && { "Set-Cookie": cookies }),
      });
    };
    try {
      const { pathname: path, search, searchParams } = new URL(req.url || "/", origin);
      if (!["/login", "/logout", "/session", "/health"].includes(path)) return write(404);
      const time = now();
      for (const records of [attempts, sessions]) {
        for (const [id, record] of records) if (record.expires <= time) records.delete(id);
      }
      const sessionToken = cookie(req, sessionName);
      const attemptToken = cookie(req, attemptName);
      const signedOut = cookie(req, signedOutName);
      const session = sessionToken && sessions.get(key(sessionToken));
      const attempt = attemptToken && attempts.get(key(attemptToken));
      if (path === "/health") return write(req.method === "GET" ? 204 : 405);
      if (path === "/session") {
        if (req.method !== "GET") return write(405, "", { Allow: "GET" });
        if (!req.headers.authorization || !timingSafeEqual(digest(req.headers.authorization), expected)) return write(404);
        if (!session) return json(401, { error: "not_signed_in" });
        const identityHeaders = { "X-StackHub-Subject": encodeURIComponent(session.identity.subject),
          "X-StackHub-Issuer": session.identity.issuer };
        const proof = search === "?proof=1" ? session.proof : undefined;
        return json(200, { ...session.identity, ...(proof && { proof }) }, identityHeaders);
      }
      if (req.method === "GET") {
        if (path === "/logout") {
          return page(200, `Sign out of ${app}?`, '<p>Your connected accounts will stay linked.</p>' +
            form("/logout", "Sign out", "logout") + '<a class="back" href="/">Cancel</a>');
        }
        if (session) return redirect(loginReturn);
        if (["ticket", "state", "error"].some(name => searchParams.has(name))) {
          const one = name => searchParams.getAll(name).length === 1 ? searchParams.get(name) : null;
          if (!attempt || one("state") !== attempt.state) {
            return redirect("/login?retry=1");
          }
          attempts.delete(key(attemptToken));
          const ticket = one("ticket");
          if (searchParams.has("error") || !ticket || !opaque.test(ticket) || sessions.size >= 4096) {
            return redirect("/login?retry=1", [clearAttempt()]);
          }
          try {
            const { identity, proof } = await provider.exchange({ ticket, state: attempt.state, verifier: attempt.verifier });
            if (!identity || sessions.size >= 4096) return redirect("/login?retry=1", [clearAttempt()]);
            const token = random();
            sessions.set(key(token), { identity, proof, expires: now() + sessionTTL * 1000 });
            return redirect(loginReturn, [setCookie(sessionName, token, sessionTTL), clearAttempt(),
              ...(signedOut ? [setCookie(signedOutName, "", 0)] : [])]);
          } catch {
            return redirect("/login?retry=1", [clearAttempt()]);
          }
        }
        if (searchParams.get("retry") === "1") {
          return page(401, "Sign-in did not complete", `<p>Open ${app} again to try a new sign-in.</p>`);
        }
        // AuthKit may still have a shared session. Never restore the local session
        // after an explicit logout unless the user follows this browser-bound link.
        if (signedOut && (searchParams.getAll("signin").length !== 1 || searchParams.get("signin") !== signedOut)) {
          return page(200, "You're signed out", `<a class="inline" href="/login?signin=${signedOut}">Sign in</a>`);
        }
        if (attemptToken) attempts.delete(key(attemptToken));
        if (attempts.size + starting >= 128 || sessions.size >= 4096) return write(429);
        const token = random();
        const fields = { state: random(), verifier: random() };
        starting++;
        let authorization;
        try {
          authorization = await provider.authorize({ ...fields, requireLogin: Boolean(signedOut) });
        } finally { starting--; }
        attempts.set(key(token), { ...fields, expires: now() + attemptTTL * 1000 });
        return page(200, "Opening StackHub", "<noscript>JavaScript is required to sign in.</noscript>", {
          handoff: authorization, cookies: [setCookie(attemptName, token, attemptTTL)],
        });
      }
      if (path !== "/logout" || req.method !== "POST") {
        return write(405, "", { Allow: path === "/logout" ? "GET, POST" : "GET" });
      }
      if (req.headers.origin !== publicOrigin) return write(403);
      const action = await readAction(req);
      if (action !== "logout") return write(400);
      if (sessionToken) sessions.delete(key(sessionToken));
      if (attemptToken) attempts.delete(key(attemptToken));
      return redirect(logoutReturn, [setCookie(sessionName, "", 0), clearAttempt(),
        setCookie(signedOutName, random(), 30 * 24 * 60 * 60)]);
    } catch {
      return page(502, "StackHub sign-in unavailable", "<p>No new session was started.</p>");
    }
  });
}
