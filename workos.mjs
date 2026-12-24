import { createRemoteJWKSet, customFetch, jwtVerify } from "jose";

export function workosDevice(issuer, clientId, fetcher = fetch) {
  const origin = new URL(issuer);
  if (origin.protocol !== "https:" || issuer !== origin.origin ||
      !/^client_[A-Za-z0-9]{4,128}$/.test(clientId)) throw new Error("Invalid WorkOS configuration");
  const safeFetch = (url, init) => fetcher(url, {
    ...init, redirect: "error", signal: AbortSignal.timeout(8000),
  });
  const keys = createRemoteJWKSet(new URL("/oauth2/jwks", origin), { [customFetch]: safeFetch });
  async function post(path, values) {
    const response = await safeFetch(new URL(path, origin), {
      method: "POST",
      headers: { Accept: "application/json" },
      body: new URLSearchParams({ client_id: clientId, ...values }),
    });
    return { response, body: await response.json().catch(() => null) };
  }

  return {
    async start() {
      const { response, body } = await post("/oauth2/device_authorization", { scope: "openid profile email" });
      if (!response.ok || !body || typeof body.device_code !== "string" || !body.device_code ||
          body.device_code.length > 4096 || typeof body.user_code !== "string" || !/^[A-Za-z0-9-]{1,40}$/.test(body.user_code) ||
          !Number.isSafeInteger(body.expires_in) || body.expires_in < 1) throw new Error("Device authorization unavailable");
      const verify = new URL(body.verification_uri);
      if (verify.origin !== issuer || verify.username || verify.password || verify.hash) {
        throw new Error("Unexpected verification URL");
      }
      return {
        device: body.device_code, code: body.user_code, url: verify.href,
        ttl: Math.min(body.expires_in, 600),
        interval: Number.isSafeInteger(body.interval) ? Math.min(Math.max(5, body.interval), 60) : 5,
      };
    },
    async poll(device) {
      const { response, body } = await post("/oauth2/token", {
        grant_type: "urn:ietf:params:oauth:grant-type:device_code", device_code: device,
      });
      if (!response.ok) {
        if (body?.error === "authorization_pending") return { status: "pending" };
        if (body?.error === "slow_down" || response.status === 429 || response.status >= 500) return { status: "slow-down" };
        return { status: "denied" };
      }
      if (typeof body?.id_token !== "string" || body.id_token.length > 16384) throw new Error("Missing identity");
      const { payload } = await jwtVerify(body.id_token, keys, {
        issuer, audience: clientId, algorithms: ["RS256"], requiredClaims: ["sub", "iat", "exp"],
      });
      if ((Array.isArray(payload.aud) && payload.aud.length > 1 && payload.azp !== clientId) ||
          (payload.azp !== undefined && payload.azp !== clientId) ||
          typeof payload.sub !== "string" || !payload.sub || payload.sub.length > 255 ||
          typeof payload.email !== "string" || !/^[^\s@]+@[^\s@]+$/.test(payload.email) ||
          payload.email.length > 254 || payload.email_verified !== true) throw new Error("Unverified identity");
      const proof = typeof body.access_token === "string" && body.access_token.length <= 16384
        ? body.access_token : undefined;
      return { status: "approved", proof, identity: {
        issuer, subject: payload.sub, email: payload.email,
        name: typeof payload.name === "string" ? payload.name.slice(0, 150) : payload.email,
      } };
    },
  };
}
