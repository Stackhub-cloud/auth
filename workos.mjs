import { createRemoteJWKSet, customFetch, jwtVerify } from "jose";
import { createHash } from "node:crypto";

export function workosBrowser(issuer, clientId, fetcher = fetch) {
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
    issuer,
    authorize({ callback, state, nonce, verifier }) {
      const url = new URL("/oauth2/authorize", origin);
      url.search = new URLSearchParams({
        client_id: clientId, redirect_uri: callback, response_type: "code", scope: "openid profile email",
        state, nonce, code_challenge: createHash("sha256").update(verifier).digest("base64url"),
        code_challenge_method: "S256",
      }).toString();
      return url.href;
    },
    async exchange({ code, callback, nonce, verifier }) {
      const { response, body } = await post("/oauth2/token", {
        grant_type: "authorization_code", code, redirect_uri: callback, code_verifier: verifier,
      });
      if (!response.ok) throw new Error("Token exchange failed");
      if (typeof body?.id_token !== "string" || body.id_token.length > 16384) throw new Error("Missing identity");
      const { payload } = await jwtVerify(body.id_token, keys, {
        issuer, audience: clientId, algorithms: ["RS256"], requiredClaims: ["sub", "iat", "exp", "nonce"],
        maxTokenAge: "10 minutes",
      });
      if (payload.nonce !== nonce || (Array.isArray(payload.aud) && payload.aud.length > 1 && payload.azp !== clientId) ||
          (payload.azp !== undefined && payload.azp !== clientId) ||
          typeof payload.sub !== "string" || !payload.sub || payload.sub.length > 255 ||
          typeof payload.email !== "string" || !/^[^\s@]+@[^\s@]+$/.test(payload.email) ||
          payload.email.length > 254 || payload.email_verified !== true) throw new Error("Unverified identity");
      const proof = typeof body.access_token === "string" && body.access_token.length <= 16384
        ? body.access_token : undefined;
      return { proof, identity: {
        issuer, subject: payload.sub, email: payload.email,
        name: typeof payload.name === "string" ? payload.name.slice(0, 150) : payload.email,
      } };
    },
  };
}
