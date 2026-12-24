import { createAuthServer } from "./server.mjs";
import { workosDevice } from "./workos.mjs";

const env = process.env;
createAuthServer({
  provider: workosDevice(env.STACK_AUTH_WORKOS_ISSUER, env.STACK_AUTH_WORKOS_CLIENT_ID),
  publicOrigin: env.STACK_AUTH_PUBLIC_ORIGIN,
  sessionKey: env.STACK_AUTH_ROUTER_KEY,
  afterLogin: env.STACK_AUTH_AFTER_LOGIN,
  afterLogout: env.STACK_AUTH_AFTER_LOGOUT,
}).listen(8788, "0.0.0.0");
