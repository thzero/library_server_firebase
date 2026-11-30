# Security policy

## Supported versions

| Version | Supported |
|---|---|
| 0.19.x | Yes |
| Older | No |

Only the latest minor release receives security fixes. Upgrade before reporting.

## Reporting a vulnerability

Do not open a public issue for a security problem.

Report it privately through [GitHub security advisories](https://github.com/thzero/library_server_firebase/security/advisories/new). Include:

- the version of `@thzero/library_server_firebase` affected
- a description of the problem and its impact
- steps or code to reproduce it

You should get an acknowledgment within 7 days. Once a fix is released the advisory is published with credit to the reporter, unless you ask otherwise.

## Deployment notes

- Verified tokens are cached for 5 minutes by default. A user revoked or disabled outside this process keeps access until the cache entry expires. Lower `auth.cacheTtl` (milliseconds, `0` disables the cache), or call `invalidateUser(uid)` when you revoke someone.
- Provide the service account through the environment or a secret store. Never commit `config/serviceAccountKey.json`.
