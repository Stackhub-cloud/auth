import { createAuthServer } from "./server.mjs";
import { stackhubSignIn } from "./stackhub.mjs";
import { sessionFiles } from "./session-files.mjs";
import { randomBytes } from "node:crypto";
import { readFile, writeFile, mkdir } from "node:fs/promises";
import { dirname } from "node:path";

const env = process.env;
let sessionKey = env.STACK_AUTH_ROUTER_KEY;
if (!sessionKey && env.STACK_AUTH_ROUTER_KEY_FILE) {
  await mkdir(dirname(env.STACK_AUTH_ROUTER_KEY_FILE), { recursive: true, mode: 0o700 });
  try { await writeFile(env.STACK_AUTH_ROUTER_KEY_FILE, randomBytes(32).toString('base64url'), { flag: 'wx', mode: 0o600 }); }
  catch (error) { if (error.code !== 'EEXIST') throw error; }
  sessionKey = (await readFile(env.STACK_AUTH_ROUTER_KEY_FILE, 'utf8')).trim();
}
const ready = env.STACK_AUTH_SETUP_CHECK_URL && new URL(env.STACK_AUTH_SETUP_CHECK_URL);
if (ready && (ready.protocol !== 'http:' || ready.hostname !== '127.0.0.1' || !ready.port ||
    ready.username || ready.password || ready.search || ready.hash)) throw new Error('Use a private loopback setup check URL');
createAuthServer({
  provider: stackhubSignIn(env.STACK_AUTH_BROKER_ORIGIN, env.STACK_AUTH_ISSUER || env.STACK_AUTH_WORKOS_ISSUER,
    fetch, env.STACK_AUTH_SIGN_IN_MODE || "workos"),
  appName: env.STACK_AUTH_APP_NAME,
  publicOrigin: env.STACK_AUTH_PUBLIC_ORIGIN,
  sessionKey,
  afterLogin: env.STACK_AUTH_AFTER_LOGIN,
  afterLogout: env.STACK_AUTH_AFTER_LOGOUT,
  setupPath: env.STACK_AUTH_SETUP_PATH,
  setupReady: ready ? async cookie => {
    const response = await fetch(ready, { headers: { Cookie: cookie }, redirect: 'error', signal: AbortSignal.timeout(5000) });
    await response.body?.cancel();
    if (![204, 409].includes(response.status)) throw new Error('Setup service unavailable');
    return response.status === 204;
  } : undefined,
  sessionFiles: env.STACK_AUTH_SESSION_DIR ? await sessionFiles(env.STACK_AUTH_SESSION_DIR) : undefined,
  appSignout: env.STACK_AUTH_APP_SIGNOUT_PATH,
}).listen(8788, "0.0.0.0");
