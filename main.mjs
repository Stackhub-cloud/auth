import { createAuthServer } from "./server.mjs";
import { stackhubSignIn } from "./stackhub.mjs";

const env = process.env;
createAuthServer({
  provider: stackhubSignIn(env.STACK_AUTH_BROKER_ORIGIN, env.STACK_AUTH_ISSUER || env.STACK_AUTH_WORKOS_ISSUER,
    fetch, env.STACK_AUTH_SIGN_IN_MODE || "workos"),
  appName: env.STACK_AUTH_APP_NAME,
  publicOrigin: env.STACK_AUTH_PUBLIC_ORIGIN,
  sessionKey: env.STACK_AUTH_ROUTER_KEY,
  afterLogin: env.STACK_AUTH_AFTER_LOGIN,
  afterLogout: env.STACK_AUTH_AFTER_LOGOUT,
}).listen(8788, "0.0.0.0");
