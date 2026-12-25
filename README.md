# StackHub Auth

One mountable authentication component for Microstacks. It uses public
WorkOS Connect with authorization code and PKCE via StackHub's public
callback. Users sign in on hosted AuthKit using the enabled methods. The app
doesn't ask for a device code and needs no WorkOS client secret.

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
- `STACK_AUTH_BROKER_ORIGIN`: the public HTTPS StackHub origin serving the Inbox sign-in handoff.
- `STACK_AUTH_WORKOS_ISSUER`: the WorkOS AuthKit HTTPS origin.
- `STACK_AUTH_APP_NAME`: app name shown in the sign-in fallback when JavaScript is disabled.
- `STACK_AUTH_ROUTER_KEY`: a random 32-byte key, encoded as base64url, provided through the stack's secret provider. Only the router and auth component need it.
- `STACK_AUTH_AFTER_LOGIN`, `STACK_AUTH_AFTER_LOGOUT`: fixed local return paths, defaulting to `/`. Set these to app session bridge paths when an app needs to create its own session or clear local cached data.

In the WorkOS Dashboard, register the public StackHub callback
`/api/auth/workos/callback` on the public Connect client used for local stacks.
There are no local URLs to register. The browser posts the sign-in attempt
from the stack's HTTPS `.local` origin. StackHub uses that origin, not a
destination supplied to the callback, to return the browser to `/login`.

Keep `/session` private. Pass the browser cookie and the router key as
`Authorization: Bearer …` to that endpoint. Only trust identity headers from
this endpoint; discard any client-supplied copies before proxying to the app.
Use the verified **issuer and subject** to identify the user. The email is
profile data, not a substitute for the stable identity.

Gmail, Outlook, and other provider authorization are separate. This component
does not give an app mailbox access or sign the user out of their global
WorkOS session. Inbox still needs a bridge to create and clear its local
session before moving its existing sign-in flow here.

`/login` automatically starts hosted AuthKit without showing a second sign-in
page. After a same-origin logout, it requests a fresh AuthKit prompt instead
of reusing the existing hosted session. The logout marker survives failed or
canceled attempts and clears only after a new local session is created.
Ordinary visits without that marker can still reuse a hosted session.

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
