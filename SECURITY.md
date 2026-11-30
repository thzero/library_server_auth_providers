# Security policy

## Supported versions

| Version | Supported |
|---|---|
| 0.19.x | Yes |
| Older | No |

Only the latest minor release receives security fixes. Upgrade before reporting.

## Reporting a vulnerability

Do not open a public issue for a security problem.

Report it privately through [GitHub security advisories](https://github.com/thzero/library_server_auth_providers/security/advisories/new). Include:

- the version of `@thzero/library_server_auth_providers` affected
- a description of the problem and its impact
- steps or code to reproduce it

You should get an acknowledgment within 7 days. Once a fix is released the advisory is published with credit to the reporter, unless you ask otherwise.

## Deployment notes

- Steam replay protection is held in memory per process. Multi-instance deployments need shared storage: override `_nonceReserve`, `_nonceCommit` and `_nonceRelease` to keep nonces in Redis or similar. While the in-memory record is full (10,000 nonces in 5 minutes), new Steam sign-ins are refused.
- Set `auth.jwt.ticket` so account link tickets are signed with their own key pair. Without it they share the login-token key, and the application token check must reject tokens that carry a `typ` claim.
- Keep provider client secrets and signing keys in environment variables or a secret store, never in committed config.
- Send renewal keys only as the cookie built by `RenewalCookie` (HttpOnly, SameSite=Strict, Secure, scoped to the renewal routes), never in a JSON answer. Turn `auth.renewal.cookie.secure` off only for plain http development, and give each app on a host its own cookie name.
- A renewal key presented twice revokes the whole sign-in, except a retry from the same client within `auth.renewal.graceSeconds` (default 120). Accept renewal requests only as JSON, and never combine `credentials` with a `*` CORS origin.
