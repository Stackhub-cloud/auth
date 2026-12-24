import assert from "node:assert/strict";
import { once } from "node:events";
import { test } from "node:test";
import { exportJWK, generateKeyPair, SignJWT } from "jose";
import { createAuthServer } from "../server.mjs";
import { workosDevice } from "../workos.mjs";

const routerKey = "test-only-router-key-012345678901234567890123";
const issuer = "https://stackhub-test.authkit.app";
const identity = { issuer, subject: "user_fixture", email: "user@example.test", name: "User" };
const pair = (response, prefix) => response.headers.getSetCookie().find(value => value.startsWith(prefix))?.split(";")[0];

test("one component owns login, private session checks, and revocable logout", async t => {
  let time = Date.now();
  let polls = 0;
  let approved = false;
  // Use an HTTPS configuration to verify secure cookies; the isolated test listener
  // uses HTTP and forwards headers just as the TLS-terminating gateway would.
  const publicOrigin = "https://inbox.microstacks.local";
  const server = createAuthServer({
    publicOrigin, sessionKey: routerKey, afterLogout: "/app/clear-session", now: () => time,
    provider: {
      async start() { return { device: "kept-on-server", code: "ABCD-EFGH", url: issuer + "/device", ttl: 300, interval: 5 }; },
      async poll(device) {
        assert.equal(device, "kept-on-server");
        polls++;
        return approved ? { status: "approved", identity, proof: "fixture-proof" } : { status: "pending" };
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

  assert.equal((await request("/login")).status, 200);
  assert.equal((await post("/login", "start", null, "https://other.example")).status, 403);
  const start = await post("/login", "start");
  assert.equal(start.status, 200);
  assert.match(start.headers.getSetCookie()[0], /HttpOnly; SameSite=Lax; Secure/);
  const attempt = pair(start, "__Host-stackhub_attempt=");
  const page = await start.text();
  assert.match(page, /ABCD-EFGH/);
  assert.doesNotMatch(page, /kept-on-server/);
  assert.equal((await (await post("/login", "poll")).json()).status, "denied");
  assert.equal((await (await post("/login", "poll", attempt)).json()).status, "pending");
  assert.equal(polls, 0);
  time += 5000;
  assert.equal((await (await post("/login", "poll", attempt)).json()).status, "pending");
  time += 5000;
  approved = true;
  const done = await post("/login", "poll", attempt);
  assert.deepEqual(await done.json(), { status: "approved", next: "/" });
  const signedIn = pair(done, "__Host-stackhub_session=");
  assert.ok(signedIn);
  assert.equal((await (await post("/login", "poll", attempt)).json()).status, "denied");
  assert.equal((await request("/login", { headers: { cookie: signedIn } })).headers.get("location"), "/");
  assert.equal((await session(signedIn, "wrong")).status, 404);
  assert.equal((await session("")).status, 401);
  assert.deepEqual(await (await session(signedIn)).json(), identity);
  const proofResponse = await request("/session?proof=1", {
    headers: { cookie: signedIn, Authorization: "Bearer " + routerKey },
  });
  assert.deepEqual(await proofResponse.json(), { ...identity, proof: "fixture-proof" });
  assert.equal((await request("/session?proof=1", { headers: { cookie: signedIn } })).status, 404);

  assert.equal((await request("/logout", { headers: { cookie: signedIn } })).status, 200);
  assert.equal((await session(signedIn)).status, 200, "a GET never signs the user out");
  assert.equal((await post("/logout", "logout", signedIn, "https://other.example")).status, 403);
  const loggedOut = await post("/logout", "logout", signedIn);
  assert.equal(loggedOut.headers.get("location"), "/app/clear-session");
  assert.match(loggedOut.headers.getSetCookie()[0], /Max-Age=0/);
  assert.equal((await session(signedIn)).status, 401, "replaying the old cookie fails");
});

test("WorkOS must sign a verified identity for the configured issuer and public client", async () => {
  const clientId = "client_fixture";
  const { publicKey, privateKey } = await generateKeyPair("RS256");
  const jwk = { ...await exportJWK(publicKey), kid: "fixture" };
  let audience = clientId;
  let verified = true;
  let verification = issuer + "/device";
  const provider = workosDevice(issuer, clientId, async (address, options) => {
    const url = new URL(address);
    assert.equal(url.origin, issuer);
    assert.equal(options.redirect, "error");
    if (url.pathname === "/oauth2/jwks") return Response.json({ keys: [jwk] });
    assert.equal(options.body.get("client_id"), clientId);
    assert.equal(options.body.has("client_secret"), false);
    if (url.pathname === "/oauth2/device_authorization") {
      return Response.json({ device_code: "fixture", user_code: "ABCD-EFGH", verification_uri: verification, expires_in: 300 });
    }
    assert.equal(url.pathname, "/oauth2/token");
    assert.equal(options.body.get("device_code"), "fixture");
    const id = await new SignJWT({ email: identity.email, email_verified: verified, name: "User" })
      .setProtectedHeader({ alg: "RS256", kid: "fixture" })
      .setIssuer(issuer).setSubject(identity.subject).setAudience(audience).setIssuedAt().setExpirationTime("5m")
      .sign(privateKey);
    return Response.json({ id_token: id, access_token: "not returned to the browser" });
  });
  assert.equal((await provider.start()).device, "fixture");
  assert.deepEqual(await provider.poll("fixture"), {
    status: "approved", identity, proof: "not returned to the browser",
  });
  audience = "client_other";
  await assert.rejects(provider.poll("fixture"));
  audience = clientId;
  verified = false;
  await assert.rejects(provider.poll("fixture"), /Unverified/);
  verification = "https://other.example/device";
  await assert.rejects(provider.start(), /Unexpected/);
});

test("session startup requires a private key and same-origin return paths", () => {
  const options = { publicOrigin: "https://inbox.microstacks.local", sessionKey: routerKey };
  for (const afterLogin of ["//outside.test/", "/\\outside.test", "/login", "https://outside.test"]) {
    assert.throws(() => createAuthServer({ ...options, afterLogin }));
  }
  assert.throws(() => createAuthServer({ ...options, sessionKey: "weak" }));
  assert.throws(() => createAuthServer({ ...options, publicOrigin: "http://inbox.microstacks.local" }));
});
