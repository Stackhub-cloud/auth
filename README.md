# StackHub Auth

One mountable authentication component for Microstacks. In StackHub-owned
mode it hands browser sign-in to StackHub and consumes a one-time,
PKCE-bound return ticket. The local stack does not need an OAuth client
secret or its own provider callback registration.

| Route | Caller | Behavior |
| --- | --- | --- |
| `GET /login` | Browser | Start hosted sign-in or receive the one-time StackHub handoff |
| `POST /logout` | Browser, same origin | Revoke the session, clear cookies, and redirect to the configured return path |
| `GET /session` | Router or app over a private route | Verify a session and return the verified issuer, subject, and email |
| `GET /health` | Private runtime check | Check that the service is running |

Point both public routes at **one running component**, preserving the incoming
path. Do not create separate login and logout tasks: this version keeps
sessions and pending OAuth attempts in memory, so a restart signs users out.
Mount the component into a parent stack rather than deploying the repository
as a separate public site. Its root manifest is runnable because Stack links
that manifest when mounting a repository.

## Runtime config

- `STACK_AUTH_PUBLIC_ORIGIN`: the exact HTTPS origin, such as `https://inbox.microstacks.local`. HTTP is accepted only for literal loopback development.
- `STACK_AUTH_BROKER_ORIGIN`: the public HTTPS StackHub origin serving the local sign-in handoff.
- `STACK_AUTH_SIGN_IN_MODE=stackhub`: use StackHub-owned sign-in, with no WorkOS configuration.
- `STACK_AUTH_ISSUER`: the expected verified issuer in StackHub-owned mode. This is the same HTTPS origin as `STACK_AUTH_BROKER_ORIGIN`.
- `STACK_AUTH_APP_NAME`: app name shown in the sign-in fallback when JavaScript is disabled.
- `STACK_AUTH_ROUTER_KEY`: a random 32-byte key, encoded as base64url, provided through the stack's secret provider. Only the router and auth component need it.
- `STACK_AUTH_AFTER_LOGIN`, `STACK_AUTH_AFTER_LOGOUT`: fixed local return paths, defaulting to `/`. Set these to app session bridge paths when an app needs to create its own session or clear local cached data.

Configure the identity provider's callback on the StackHub backend only.
There are no local URLs to register. The browser posts the sign-in attempt
from the stack's HTTPS `.local` origin. StackHub uses that origin, not a
destination supplied to the callback, to return the browser to `/login`.
Legacy WorkOS builds use `STACK_AUTH_WORKOS_ISSUER` instead of setting the
StackHub-owned mode and issuer.

Keep `/session` private. Pass the browser cookie and the router key as
`Authorization: Bearer …` to that endpoint. Only trust identity headers from
this endpoint; discard any client-supplied copies before proxying to the app.
Use the verified **issuer and subject** to identify the user. The email is
profile data, not a substitute for the stable identity.

Gmail, Outlook, and other provider authorization are separate. This component
does not give an app mailbox access or sign the user out of their global
provider session. Apps with their own sessions use the configured local
bridges to create and clear those sessions.

`/login` starts hosted sign-in without showing a second local sign-in
page. After a same-origin logout, it requests a fresh provider prompt instead
of reusing the existing StackHub session. The logout marker survives failed or
canceled attempts and clears only after a new local session is created.
Ordinary visits without that marker can still reuse a hosted session.

### Optional setup dependency

Set `STACK_AUTH_SETUP_PATH` to a same-origin browser route and
`STACK_AUTH_SETUP_CHECK_URL` to a private loopback link. The signed-in
browser goes to the setup route and returns to `/login/complete`. Auth
calls the readiness endpoint using the verified session cookie. A 204
continues to `STACK_AUTH_AFTER_LOGIN`; 409 returns to setup. The browser
cannot assert that setup succeeded.

On a single-node stack, `STACK_AUTH_SESSION_DIR` can project the verified
issuer, subject, and expiry into a local volume for a trusted dependency.
Names are hashes of the opaque cookie, not the cookie itself. The reader
must verify the current generation and expiry and mount the volume read-only.
Logout removes the record; restarting Auth invalidates the generation.
`STACK_AUTH_ROUTER_KEY_FILE` can generate a key on a volume shared privately
with the router. `STACK_AUTH_APP_SIGNOUT_PATH` optionally exposes a
same-origin JSON sign-out route for stock Open WebUI.

## Checks

```sh
npm ci
npm test
npm run check:block
```

The generated `.block` and `.stack` use the stock Node 24 image. Run
`npm run block` after changing the component. The Inbox preview workflow
builds the `Dockerfile` for AMD64 and ARM64 to publish a prebundled image.
For a local image build, run `node prepare.mjs --bundle` before `docker build`.
