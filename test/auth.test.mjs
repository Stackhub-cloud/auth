import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { once } from "node:events";
import { test } from "node:test";
import { createAuthServer } from "../server.mjs";
import { stackhubSignIn } from "../stackhub.mjs";

const routerKey = "test-only-router-key-012345678901234567890123";
const issuer = "https://stackhub-test.authkit.app";
const broker = "https://stackhub.example.test";
const ticket = "T".repeat(43);
const startURL = broker + "/api/auth/workos/local/start";
const brokerAttempt = "A".repeat(43);
const identity = { issuer, subject: "user_fixture", email: "user@example.test", name: "User" };
const pair = (response, prefix) => response.headers.getSetCookie().find(value => value.startsWith(prefix))?.split(";")[0];

test('optional setup resumes into the app only after the private readiness check', async t => {
  let flow, ready = false, saved;
  const server = createAuthServer({ publicOrigin: 'https://chat.microstacks.local', sessionKey: routerKey,
    setupPath: '/models/connect?handoff=1', afterLogin: '/', appSignout: '/api/v1/auths/signout',
    setupReady: cookie => {
      assert.equal(cookie, '__Host-stackhub_session=' + saved);
      return ready;
    },
    sessionFiles: { save: async token => { saved = token; }, remove: async () => { saved = undefined; } },
    provider: {
      async authorize(options) { flow = options; return { start: startURL, issuer, attempt: brokerAttempt }; },
      async exchange() { return { identity }; },
    },
  }).listen(0, '127.0.0.1');
  await once(server, 'listening');
  t.after(() => { server.close(); server.closeAllConnections(); });
  const url = 'http://127.0.0.1:' + server.address().port;
  const req = (path, cookie, extra = {}) => fetch(url + path, { redirect: 'manual', ...extra,
    headers: { ...(cookie && { cookie }), ...extra.headers } });
  assert.equal((await req('/login/complete?success=true')).headers.get('location'), '/login');
  const start = await req('/login');
  const done = await req('/login?' + new URLSearchParams({ state: flow.state, ticket }), pair(start, '__Host-stackhub_attempt='));
  assert.equal(done.headers.get('location'), '/models/connect?handoff=1');
  const cookie = pair(done, '__Host-stackhub_session=');
  assert.equal((await req('/login/complete?success=true', cookie)).headers.get('location'), '/models/connect?handoff=1');
  ready = true;
  assert.equal((await req('/login/complete', cookie)).headers.get('location'), '/');
  const logout = await req('/api/v1/auths/signout', cookie, { method: 'POST', headers: { origin: 'https://chat.microstacks.local' } });
  assert.equal(logout.status, 200);
  assert.equal(saved, undefined);
  assert.equal((await req('/login/complete', cookie)).headers.get('location'), '/login');
});

test("one component owns login, private session checks, and revocable logout", async t => {
  let time = Date.now();
  let exchanges = 0;
  let mailProofs = 0;
  let revoked = false;
  let current;
  // Use an HTTPS configuration to verify secure cookies; the isolated test listener
  // uses HTTP and forwards headers just as the TLS-terminating gateway would.
  const publicOrigin = "https://inbox.microstacks.local";
  const server = createAuthServer({
    publicOrigin, appName: "Inbox", sessionKey: routerKey, now: () => time,
    provider: {
      async authorize(options) {
        current = options;
        return { start: startURL, attempt: brokerAttempt, issuer };
      },
      async exchange(options) {
        assert.deepEqual(options, { state: current.state, verifier: current.verifier, ticket, publicOrigin });
        exchanges++;
        return { identity, proof: "fixture-proof", microsoftProof: "stack_microsoft_" + "a".repeat(43), mailSession: "private-session" };
      },
      async mailProof({ mailSession, profile, owner }) {
        assert.equal(mailSession, "private-session");
        assert.equal(profile, "gmail-api");
        assert.equal(owner, "a".repeat(64));
        return "mail-proof-" + ++mailProofs;
      },
      async revokeMail(mailSession) {
        assert.equal(mailSession, "private-session");
        revoked = true;
      },
    },
  }).listen(0, "127.0.0.1");
  await once(server, "listening");
  t.after(() => server.close());
  const url = "http://127.0.0.1:" + server.address().port;
  const request = (path, options) => fetch(url + path, { redirect: "manual", ...options });
  const post = (path, action, cookie = null, origin = publicOrigin) => request(path, {
    method: "POST", headers: { origin, ...(cookie && { cookie }) }, body: new URLSearchParams({ action }),
  });
  const session = (cookie, bearer = routerKey) =>
    request("/session", { headers: { cookie, Authorization: "Bearer " + bearer } });

  const failed = await request("/login?retry=1");
  assert.equal(failed.status, 401);
  assert.match(await failed.text(), /Sign-in did not complete/);
  assert.equal(current, undefined, "a failed callback never silently starts another flow");
  assert.equal((await post("/login", "start")).status, 405);
  const start = await request("/login");
  assert.equal(start.status, 200);
  assert.equal(start.headers.get("referrer-policy"), "origin");
  const formAction = start.headers.get("content-security-policy").split(";")
    .map(value => value.trim()).find(value => value.startsWith("form-action "));
  assert.equal(formAction, `form-action 'self' ${broker} ${issuer}`);
  const html = await start.text();
  assert.ok(html.includes(`method="post" action="${startURL}"`));
  assert.ok(html.includes(brokerAttempt));
  assert.match(html, /document\.forms\[0\]\.submit\(\)/);
  assert.doesNotMatch(html, /<button|<h1|Opening StackHub/);
  assert.equal(current.requireLogin, false, "ordinary entry can reuse hosted sign-in");
  assert.equal(html.includes(current.verifier), false);
  assert.match(start.headers.getSetCookie()[0], /HttpOnly; SameSite=Lax; Secure/);
  const attempt = pair(start, "__Host-stackhub_attempt=");
  const complete = (state, value = ticket, cookie = attempt) => request("/login?" + new URLSearchParams({
    ticket: value, state,
  }), { headers: { cookie } });
  for (const result of [await complete("other"), await complete(current.state, ticket, "")]) {
    assert.equal(result.headers.get("location"), "/login?retry=1");
  }
  assert.equal(exchanges, 0);
  const done = await complete(current.state);
  assert.equal(done.headers.get("location"), "/");
  const signedIn = pair(done, "__Host-stackhub_session=");
  assert.ok(signedIn);
  assert.equal((await complete(current.state)).headers.get("location"), "/login?retry=1");
  assert.equal(exchanges, 1);
  assert.equal((await request("/login", { headers: { cookie: signedIn } })).headers.get("location"), "/");
  assert.equal((await session(signedIn, "wrong")).status, 404);
  assert.equal((await session("")).status, 401);
  assert.deepEqual(await (await session(signedIn)).json(), identity);
  const proofResponse = await request("/session?proof=1", {
    headers: { cookie: signedIn, Authorization: "Bearer " + routerKey },
  });
  assert.deepEqual(await proofResponse.json(), { ...identity, proof: "fixture-proof" });
  assert.equal((await request("/session?proof=1", { headers: { cookie: signedIn } })).status, 404);
  const microsoft = await request("/session?proof=microsoft", {
    headers: { cookie: signedIn, authorization: `Bearer ${routerKey}` },
  });
  assert.deepEqual(await microsoft.json(), { ...identity, proof: "stack_microsoft_" + "a".repeat(43) });
  assert.equal((await request("/session?proof=microsoft", { headers: { cookie: signedIn } })).status, 404);
  const mailHeaders = { cookie: signedIn, "X-StackHub-Mail-Profile": "gmail-api", "X-StackHub-Mail-Owner": "a".repeat(64) };
  assert.equal((await request("/session?proof=mail", { headers: mailHeaders })).status, 404);
  time += 10 * 60_000;
  for (const i of [1, 2]) {
    const result = await request("/session?proof=mail", { headers: { ...mailHeaders, Authorization: "Bearer " + routerKey } });
    assert.deepEqual(await result.json(), { ...identity, proof: "mail-proof-" + i });
  }

  const signOut = await request("/logout", { headers: { cookie: signedIn } });
  assert.equal(signOut.status, 405);
  assert.equal(signOut.headers.get("allow"), "POST");
  assert.equal((await session(signedIn)).status, 200, "a GET never signs the user out");
  assert.equal((await post("/logout", "logout", signedIn, "https://other.example")).status, 403);
  const loggedOut = await post("/logout", "logout", signedIn);
  assert.equal(loggedOut.headers.get("location"), "/");
  assert.match(loggedOut.headers.getSetCookie()[0], /Max-Age=0/);
  assert.equal((await session(signedIn)).status, 401, "replaying the old cookie fails");
  assert.equal(revoked, true);
  const signedOut = pair(loggedOut, "__Host-stackhub_signed_out=");
  const explicit = await request("/login", { headers: { cookie: signedOut } });
  assert.equal(explicit.status, 200);
  assert.equal(current.requireLogin, true, "sign-in after explicit logout requests reauthentication");
  assert.match(await explicit.text(), /document\.forms\[0\]\.submit\(\)/);
  assert.equal(explicit.headers.getSetCookie().some(value => value.startsWith("__Host-stackhub_signed_out=")), false);
  const resumed = pair(explicit, "__Host-stackhub_attempt=");
  const newSession = await complete(current.state, ticket, signedOut + "; " + resumed);
  assert.equal(newSession.headers.get("location"), "/");
  assert.match(newSession.headers.getSetCookie()[2], /stackhub_signed_out=;.*Max-Age=0/);
  const expiring = pair(await request("/login"), "__Host-stackhub_attempt=");
  time += 600001;
  assert.equal((await complete(current.state, ticket, expiring)).headers.get("location"), "/login?retry=1");
  assert.equal(exchanges, 2);
});

test("the browser receives only a StackHub start URL and redemption returns a vetted identity", async () => {
  const state = "S".repeat(43);
  const verifier = "V".repeat(43);
  let details = identity;
  let expectedPrompt;
  const provider = stackhubSignIn(broker, issuer, async (target, options) => {
    const url = new URL(target);
    assert.equal(url.origin, broker);
    assert.equal(options.redirect, "error");
    if (url.pathname === "/api/auth/workos/local/attempts") {
      assert.deepEqual(JSON.parse(options.body), { state,
        challenge: createHash("sha256").update(verifier).digest("base64url"),
        ...(expectedPrompt && { prompt: expectedPrompt }),
      });
      return Response.json({ attempt: brokerAttempt });
    }
    assert.equal(url.pathname, "/api/auth/workos/local/redeem");
    assert.deepEqual(JSON.parse(options.body), { ticket, state, verifier, mail: true });
    return Response.json({ identity: details, proof: "fixture-proof" });
  });
  assert.deepEqual(await provider.authorize({ state, verifier }), { start: startURL, attempt: brokerAttempt, issuer });
  expectedPrompt = "login";
  assert.deepEqual(await provider.authorize({ state, verifier, requireLogin: true }), { start: startURL, attempt: brokerAttempt, issuer });
  assert.deepEqual(await provider.exchange({ ticket, state, verifier }), { identity, proof: "fixture-proof" });
  details = { ...identity, issuer: "https://other.example.test" };
  await assert.rejects(provider.exchange({ ticket, state, verifier }), /Invalid StackHub identity/);
});

test("session startup requires a private key and same-origin return paths", () => {
  const options = { publicOrigin: "https://inbox.microstacks.local", sessionKey: routerKey };
  for (const afterLogin of ["//outside.test/", "/\\outside.test", "/login", "https://outside.test"]) {
    assert.throws(() => createAuthServer({ ...options, afterLogin }));
  }
  assert.throws(() => createAuthServer({ ...options, sessionKey: "weak" }));
  assert.throws(() => createAuthServer({ ...options, publicOrigin: "http://inbox.microstacks.local" }));
});

test("StackHub-owned mode uses the broker as issuer and never reaches AuthKit", async () => {
  const local = "https://inbox.microstacks.local";
  const state = "S".repeat(43);
  const verifier = "V".repeat(43);
  const client = stackhubSignIn(broker, broker, async (target, request) => {
    assert.equal(new URL(target).origin, broker);
    const body = JSON.parse(request.body);
    if (target.endsWith("/attempts")) return Response.json({ attempt: brokerAttempt });
    assert.equal(target, broker + "/api/auth/stack/local/redeem");
    assert.equal(body.mail, true);
    return Response.json({ identity: { ...identity, issuer: broker }, localOrigin: local,
      mailSession: "stack_mail_session_" + "a".repeat(43) });
  }, "stackhub");
  const handoff = await client.authorize({ state, verifier });
  assert.equal(handoff.start, broker + "/api/auth/stack/local/start");
  assert.equal(handoff.issuer, broker);
  const verified = await client.exchange({ state, verifier, ticket, publicOrigin: local });
  assert.equal(verified.identity.issuer, broker);
  assert.match(verified.mailSession, /^stack_mail_session_/);
  await assert.rejects(client.exchange({ state, verifier, ticket, publicOrigin: "https://other.local" }), /Invalid StackHub identity/);
  assert.throws(() => stackhubSignIn(broker, issuer, fetch, "stackhub"));
});
