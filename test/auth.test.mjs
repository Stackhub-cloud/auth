import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { once } from "node:events";
import { test } from "node:test";
import { exportJWK, generateKeyPair, SignJWT } from "jose";
import { createAuthServer } from "../server.mjs";
import { workosBrowser } from "../workos.mjs";

const routerKey = "test-only-router-key-012345678901234567890123";
const issuer = "https://stackhub-test.authkit.app";
const identity = { issuer, subject: "user_fixture", email: "user@example.test", name: "User" };
const pair = (response, prefix) => response.headers.getSetCookie().find(value => value.startsWith(prefix))?.split(";")[0];

test("one component owns login, private session checks, and revocable logout", async t => {
  let time = Date.now();
  let exchanges = 0;
  let current;
  // Use an HTTPS configuration to verify secure cookies; the isolated test listener
  // uses HTTP and forwards headers just as the TLS-terminating gateway would.
  const publicOrigin = "https://inbox.microstacks.local";
  const server = createAuthServer({
    publicOrigin, appName: "Inbox", sessionKey: routerKey, afterLogout: "/app/clear-session", now: () => time,
    provider: {
      issuer,
      authorize(options) {
        current = options;
        return issuer + "/oauth2/authorize?state=" + options.state;
      },
      async exchange(options) {
        const { state, ...expected } = current;
        assert.deepEqual(options, { ...expected, code: "fixture-code" });
        exchanges++;
        return { identity, proof: "fixture-proof" };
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
  assert.equal(start.status, 303);
  assert.equal(new URL(start.headers.get("location")).origin, issuer);
  assert.match(start.headers.getSetCookie()[0], /HttpOnly; SameSite=Lax; Secure/);
  const attempt = pair(start, "__Host-stackhub_attempt=");
  assert.equal(current.callback, publicOrigin + "/login");
  const complete = (state, from, cookie = attempt) => request("/login?" + new URLSearchParams({
    code: "fixture-code", state, iss: from,
  }), { headers: { cookie } });
  for (const result of [await complete("other", issuer), await complete(current.state, "https://wrong.example"),
    await complete(current.state, issuer, "")]) {
    assert.equal(result.headers.get("location"), "/login?retry=1");
  }
  assert.equal(exchanges, 0);
  const done = await complete(current.state, issuer);
  assert.equal(done.headers.get("location"), "/");
  const signedIn = pair(done, "__Host-stackhub_session=");
  assert.ok(signedIn);
  assert.equal((await complete(current.state, issuer)).headers.get("location"), "/login?retry=1");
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

  const signOut = await request("/logout", { headers: { cookie: signedIn } });
  assert.equal(signOut.status, 200);
  assert.match(await signOut.text(), /Sign out of Inbox/);
  assert.equal((await session(signedIn)).status, 200, "a GET never signs the user out");
  assert.equal((await post("/logout", "logout", signedIn, "https://other.example")).status, 403);
  const loggedOut = await post("/logout", "logout", signedIn);
  assert.equal(loggedOut.headers.get("location"), "/app/clear-session");
  assert.match(loggedOut.headers.getSetCookie()[0], /Max-Age=0/);
  assert.equal((await session(signedIn)).status, 401, "replaying the old cookie fails");
  const signedOut = pair(loggedOut, "__Host-stackhub_signed_out=");
  const waiting = await request("/login", { headers: { cookie: signedOut } });
  assert.equal(waiting.status, 200, "an existing hosted session must not undo logout");
  const link = (await waiting.text()).match(/href="(\/login\?signin=[A-Za-z0-9_-]{43})"/)[1];
  assert.equal((await request("/login?signin=other", { headers: { cookie: signedOut } })).status, 200);
  const explicit = await request(link, { headers: { cookie: signedOut } });
  assert.equal(explicit.status, 303);
  assert.match(explicit.headers.getSetCookie()[1], /stackhub_signed_out=;.*Max-Age=0/);
  const expiring = pair(await request("/login"), "__Host-stackhub_attempt=");
  time += 600001;
  assert.equal((await complete(current.state, issuer, expiring)).headers.get("location"), "/login?retry=1");
  assert.equal(exchanges, 1);
});

test("WorkOS must sign a verified identity for the configured issuer and public client", async () => {
  const clientId = "client_fixture";
  const { publicKey, privateKey } = await generateKeyPair("RS256");
  const jwk = { ...await exportJWK(publicKey), kid: "fixture" };
  let audience = clientId;
  let verified = true;
  const request = { callback: "https://inbox.microstacks.local/login", state: "state-fixture", nonce: "nonce-fixture", verifier: "verifier-fixture" };
  let nonce = request.nonce;
  const provider = workosBrowser(issuer, clientId, async (address, options) => {
    const url = new URL(address);
    assert.equal(url.origin, issuer);
    assert.equal(options.redirect, "error");
    if (url.pathname === "/oauth2/jwks") return Response.json({ keys: [jwk] });
    assert.equal(options.body.get("client_id"), clientId);
    assert.equal(options.body.has("client_secret"), false);
    assert.equal(url.pathname, "/oauth2/token");
    assert.equal(options.body.get("grant_type"), "authorization_code");
    assert.equal(options.body.get("code"), "fixture-code");
    assert.equal(options.body.get("code_verifier"), request.verifier);
    assert.equal(options.body.get("redirect_uri"), request.callback);
    const id = await new SignJWT({ email: identity.email, email_verified: verified, name: "User", nonce })
      .setProtectedHeader({ alg: "RS256", kid: "fixture" })
      .setIssuer(issuer).setSubject(identity.subject).setAudience(audience).setIssuedAt().setExpirationTime("5m")
      .sign(privateKey);
    return Response.json({ id_token: id, access_token: "not returned to the browser" });
  });
  const target = new URL(provider.authorize(request));
  assert.equal(target.pathname, "/oauth2/authorize");
  assert.equal(target.searchParams.get("nonce"), request.nonce);
  assert.equal(target.searchParams.get("code_challenge_method"), "S256");
  assert.equal(target.searchParams.get("code_challenge"), createHash("sha256").update(request.verifier).digest("base64url"));
  assert.equal(target.searchParams.has("code_verifier"), false);
  const exchange = () => provider.exchange({ ...request, code: "fixture-code" });
  assert.deepEqual(await exchange(), {
    identity, proof: "not returned to the browser",
  });
  audience = "client_other";
  await assert.rejects(exchange());
  audience = clientId;
  verified = false;
  await assert.rejects(exchange(), /Unverified/);
  verified = true;
  nonce = "other-nonce";
  await assert.rejects(exchange(), /Unverified/);
});

test("session startup requires a private key and same-origin return paths", () => {
  const options = { publicOrigin: "https://inbox.microstacks.local", sessionKey: routerKey };
  for (const afterLogin of ["//outside.test/", "/\\outside.test", "/login", "https://outside.test"]) {
    assert.throws(() => createAuthServer({ ...options, afterLogin }));
  }
  assert.throws(() => createAuthServer({ ...options, sessionKey: "weak" }));
  assert.throws(() => createAuthServer({ ...options, publicOrigin: "http://inbox.microstacks.local" }));
});
