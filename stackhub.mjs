import { createHash } from "node:crypto";

const opaque = /^[A-Za-z0-9_-]{43}$/;

export function stackhubSignIn(value, expectedIssuer, fetcher = fetch, mode = "workos") {
  const origin = new URL(value);
  const issuer = new URL(expectedIssuer);
  if (origin.protocol !== "https:" || value !== origin.origin ||
      issuer.protocol !== "https:" || expectedIssuer !== issuer.origin) throw new Error("Invalid StackHub sign-in origins");
  if (!["workos", "stackhub"].includes(mode) || (mode === "stackhub" && issuer.origin !== origin.origin)) {
    throw new Error("StackHub-owned sign-in requires the broker as issuer");
  }
  const base = origin.origin + (mode === "stackhub" ? "/api/auth/stack/local" : "/api/auth/workos/local");

  async function post(path, body) {
    const response = await fetcher(base + path, {
      method: "POST", headers: { "Content-Type": "application/json", Accept: "application/json" },
      body: JSON.stringify(body), redirect: "error", cache: "no-store", signal: AbortSignal.timeout(8000),
    });
    if (!response.ok) throw new Error("StackHub sign-in unavailable");
    return response.json();
  }

  return {
    async authorize({ state, verifier, requireLogin }) {
      const challenge = createHash("sha256").update(verifier).digest("base64url");
      const { attempt } = await post("/attempts", { state, challenge, ...(requireLogin && { prompt: "login" }) });
      if (typeof attempt !== "string" || !opaque.test(attempt)) throw new Error("Invalid StackHub attempt");
      return { start: base + "/start", attempt, issuer: issuer.origin };
    },
    async exchange({ ticket, state, verifier, publicOrigin }) {
      const { identity, proof, microsoftProof, mailSession, localOrigin } =
        await post("/redeem", { ticket, state, verifier, mail: true });
      if (identity?.issuer !== expectedIssuer || typeof identity.subject !== "string" ||
          !/^user_[A-Za-z0-9]{1,128}$/.test(identity.subject) ||
          typeof identity.email !== "string" || identity.email.length > 254 || !/^[^\s@]+@[^\s@]+$/.test(identity.email) ||
          typeof identity.name !== "string" || identity.name.length > 150 ||
          (proof !== undefined && (typeof proof !== "string" || proof.length > 16384)) ||
          (microsoftProof !== undefined && (typeof microsoftProof !== "string" || !/^stack_microsoft_[A-Za-z0-9_-]{43}$/.test(microsoftProof))) ||
          (mailSession !== undefined && (typeof mailSession !== "string" ||
            !/^stack_mail_session_[A-Za-z0-9_-]{43}$/.test(mailSession) || localOrigin !== publicOrigin))) {
        throw new Error("Invalid StackHub identity");
      }
      const { subject, email, name } = identity;
      return { identity: { issuer: expectedIssuer, subject, email, name }, proof,
        ...(microsoftProof && { microsoftProof }), ...(mailSession && { mailSession }) };
    },
    async mailProof({ mailSession, profile, owner }) {
      const { proof } = await post("/mail-proof", { mailSession, profile, owner });
      if (typeof proof !== "string" || !/^stack_mail_[A-Za-z0-9_-]{43}$/.test(proof)) throw new Error("Invalid mailbox proof");
      return proof;
    },
    async revokeMail(mailSession) {
      await post("/mail-revoke", { mailSession });
    },
  };
}
