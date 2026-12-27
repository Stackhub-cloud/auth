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

export function createAuthServer({ provider, publicOrigin, sessionKey, appName = "StackHub", afterLogin = "/", afterLogout = "/",
  setupPath, setupReady, sessionFiles, appSignout, now = Date.now }) {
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
  const setup = setupPath && localPath(setupPath, publicOrigin);
  if (Boolean(setup) !== Boolean(setupReady) || setup === '/login/complete') throw new Error('Configure a fixed setup path and readiness check together');
  const signout = appSignout && localPath(appSignout, publicOrigin);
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
  return createServer(async (req, res) => {
    res.setHeader("Cache-Control", "no-store");
    res.setHeader("Referrer-Policy", "no-referrer");
    res.setHeader("X-Content-Type-Options", "nosniff");
    const write = (status, body = "", headers = {}) => { res.writeHead(status, headers).end(body); };
    const json = (status, body, headers = {}) => write(status, JSON.stringify(body), {
      "Content-Type": "application/json", ...headers,
    });
    const redirect = (Location, cookies) => write(303, "", { Location, ...(cookies && { "Set-Cookie": cookies }) });
    const handoffPage = (handoff, token) => {
      const nonce = random();
      return write(200, `<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Sign in</title><form hidden method="post" action="${escape(handoff.start)}"><input type="hidden" name="attempt" value="${escape(handoff.attempt)}"></form><script nonce="${nonce}">document.forms[0].submit()</script><noscript>Enable JavaScript to sign in to ${app}.</noscript></html>`, {
        "Content-Type": "text/html; charset=utf-8",
        // Chrome also checks the form's redirects, including the callback to this stack.
        "Content-Security-Policy": `default-src 'none'; frame-ancestors 'none'; base-uri 'none'; script-src 'nonce-${nonce}'; form-action 'self' ${new URL(handoff.start).origin} ${handoff.issuer}`,
        "Referrer-Policy": "origin",
        "Set-Cookie": [setCookie(attemptName, token, attemptTTL)],
      });
    };
    const errorPage = (status, title) => {
      const nonce = random();
      return write(status, `<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>${title}</title><style nonce="${nonce}">body{margin:0;padding:24px;min-height:100dvh;box-sizing:border-box;display:grid;place-items:center;background:#f7f8fa;color:#17212b;font:16px/1.5 system-ui,sans-serif}main{width:min(100%,26rem);box-sizing:border-box;padding:28px;border:1px solid #d9dfe6;border-radius:8px;background:#fff}h1{margin:0 0 16px;font-size:22px}a{color:#1758bd;font-weight:600;text-underline-offset:3px}</style><main><h1>${title}</h1><a href="/login">Try again</a></main></html>`, {
        "Content-Type": "text/html; charset=utf-8",
        "Content-Security-Policy": `default-src 'none'; style-src 'nonce-${nonce}'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'`,
      });
    };
    try {
      const { pathname: path, search, searchParams } = new URL(req.url || "/", origin);
      if (!["/login", "/logout", "/session", "/health", ...(setup ? ["/login/complete"] : []), ...(signout ? [signout] : [])].includes(path)) return write(404);
      const time = now();
      for (const records of [attempts, sessions]) {
        for (const [id, record] of records) if (record.expires <= time) {
          if (records === sessions) await sessionFiles?.remove(id);
          records.delete(id);
        }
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
        if (!session) return search === '?navigation=1' ? redirect('/login') : json(401, { error: "not_signed_in" });
        const identityHeaders = { "X-StackHub-Subject": encodeURIComponent(session.identity.subject),
          "X-StackHub-Issuer": session.identity.issuer,
          "X-StackHub-WebUI-User": key(JSON.stringify([session.identity.issuer, session.identity.subject])) + "@stackhub.local" };
        if (search === "?proof=mail") {
          const profile = req.headers["x-stackhub-mail-profile"];
          const owner = req.headers["x-stackhub-mail-owner"];
          if (!["gmail-api", "gmail-imap", "microsoft"].includes(profile) || typeof owner !== "string" || !/^[a-f0-9]{64}$/.test(owner)) {
            return json(400, { error: "invalid_mail_request" });
          }
          if (!session.mailSession || !provider.mailProof) return json(401, { error: "not_signed_in_for_mail" });
          const proof = await provider.mailProof({ mailSession: session.mailSession, profile, owner });
          return json(200, { ...session.identity, proof }, identityHeaders);
        }
        const proof = search === "?proof=microsoft" ? session.microsoftProof : search === "?proof=1" ? session.proof : undefined;
        return json(200, { ...session.identity, ...(proof && { proof }) }, identityHeaders);
      }
      if (path === '/login/complete') {
        if (req.method !== 'GET') return write(405, '', { Allow: 'GET' });
        if (!session) return redirect('/login');
        return redirect(await setupReady(`${sessionName}=${sessionToken}`) ? loginReturn : setup);
      }
      if (req.method === "GET" && path === "/login") {
        if (session) return redirect(setup || loginReturn);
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
            const { identity, proof, microsoftProof, mailSession } = await provider.exchange({
              ticket, state: attempt.state, verifier: attempt.verifier, publicOrigin,
            });
            if (!identity || sessions.size >= 4096) return redirect("/login?retry=1", [clearAttempt()]);
            const token = random();
            const record = { identity, proof, microsoftProof, mailSession, expires: now() + sessionTTL * 1000 };
            await sessionFiles?.save(token, record);
            sessions.set(key(token), record);
            return redirect(setup || loginReturn, [setCookie(sessionName, token, sessionTTL), clearAttempt(),
              ...(signedOut ? [setCookie(signedOutName, "", 0)] : [])]);
          } catch {
            return redirect("/login?retry=1", [clearAttempt()]);
          }
        }
        if (searchParams.get("retry") === "1") {
          return errorPage(401, "Sign-in did not complete");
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
        return handoffPage(authorization, token);
      }
      const jsonSignout = path === signout;
      if ((path !== "/logout" && !jsonSignout) || req.method !== "POST") {
        return write(405, "", { Allow: path === "/logout" || jsonSignout ? "POST" : "GET" });
      }
      if (req.headers.origin !== publicOrigin) return write(403);
      if (!jsonSignout && await readAction(req) !== "logout") return write(400);
      if (sessionToken) {
        await sessionFiles?.remove(key(sessionToken));
        sessions.delete(key(sessionToken));
      }
      if (attemptToken) attempts.delete(key(attemptToken));
      if (session?.mailSession && provider.revokeMail) await provider.revokeMail(session.mailSession).catch(() => {});
      const cookies = [setCookie(sessionName, "", 0), clearAttempt(), setCookie(signedOutName, random(), 30 * 24 * 60 * 60)];
      if (jsonSignout) return json(200, { status: true, redirect_url: logoutReturn },
        { "Set-Cookie": [...cookies, "token=; Path=/; Max-Age=0; Secure; HttpOnly"] });
      return redirect(logoutReturn, cookies);
    } catch {
      return errorPage(502, "Sign-in is temporarily unavailable");
    }
  });
}
