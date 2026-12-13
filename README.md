# espocrm-oidc-bearer

An EspoCRM module that adds the API authentication method `OidcBearer`: a request
carrying an OpenID Connect access token in the header `X-Oidc-Token` is signed in as
the EspoCRM user the token names. EspoCRM's own roles, teams and field rights then
apply to the request, and records it creates or changes name that user as author.

It is meant to sit behind a tool server or gateway that has already checked the token
(allowed clients, effects, revocations, roles). The module checks it a second time and
maps it to a user; it does not replace that first check.

## What the module checks

| Check | Rule |
|---|---|
| Algorithm | `RS256` only; a `crit` header is refused |
| Token type | claim `typ` is `Bearer` (ID, refresh and logout tokens are refused) |
| Expiry | `exp` is required; `exp` and `nbf` with 30 s of clock skew |
| Issuer | `iss` equals `oidcBearerIssuer` |
| Audience | `aud` is exactly `oidcBearerAudience` (a string or a one-element array) |
| Signature | against the key set at EspoCRM's `oidcJwksEndpoint` (cached by EspoCRM) |
| User | the existing, active user named by `oidcUsernameClaim`, normalized like EspoCRM's OIDC sign-in; no user is created or changed |
| Admins | refused unless `oidcBearerAllowAdmin` is `true`; super-admins always refused |

A service account token (Keycloak: `preferred_username` = `service-account-<client id>`)
signs in the regular EspoCRM user of that name, which the operator creates. A second
factor is not asked for (the identity provider has handled it), and no session token is
created: every request carries its own token.

## Install

1. Copy `src/custom/Espo/Modules/OidcBearer` to `custom/Espo/Modules/` of the EspoCRM
   installation (owner: the web server user), then `php command.php rebuild`. Do not mount
   it read-only: the official image's entrypoint changes the owner of the whole tree.
2. Set in `data/config.php` (or `ESPOCRM_CONFIG_*` variables of the official image):

   | Parameter | Example |
   |---|---|
   | `oidcJwksEndpoint` | `https://login.example.org/realms/papaia/protocol/openid-connect/certs` |
   | `oidcUsernameClaim` | `preferred_username` |
   | `oidcBearerIssuer` | `https://login.example.org/realms/papaia` |
   | `oidcBearerAudience` | `mcp-espocrm` |
   | `oidcBearerAllowAdmin` | `false` (default) |

3. Accept the header only where the checking gateway is the one caller: strip
   `X-Oidc-Token` on every published virtual host (Apache: `RequestHeader unset
   X-Oidc-Token early`) and serve the API with the header on an internal port only.

The method does not appear in EspoCRM's administration UI.

## Operating notes

- EspoCRM blocks an IP address after more than 10 refused sign-ins within 60 seconds
  (`authMaxFailedAttemptNumber`, `authFailedAttemptsPeriod`). All requests of a gateway
  come from one address, so the gateway should refuse invalid tokens itself.
- Every request writes an auth log record, as for API users.
- The module uses EspoCRM internals (`Login`, `Jwt\Token`, `Oidc\KeysProvider`,
  `Oidc\UserProvider\Sync`). Run the tests before moving to a new EspoCRM release.

## Tests

`tests/run.sh` starts EspoCRM, MariaDB and a static key set in Docker, installs the
module and runs 24 cases (valid person, service account and admin tokens; refused
expired, untyped, multi-audience, foreign-issuer, foreign-key, unsigned, HMAC and
tampered tokens). `ESPOCRM_IMAGE` selects the EspoCRM image; `KEEP=1` leaves the stack
running.

Tested with EspoCRM 10.0.11.

## License

AGPL-3.0-or-later, see [LICENSE](LICENSE). The module runs inside EspoCRM, which is
licensed under the GNU AGPL v3. "EspoCRM" is a trademark of EspoCRM, Inc.; this project
is not affiliated with EspoCRM, Inc.
