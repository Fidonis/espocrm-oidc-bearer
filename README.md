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

## User type and teams from the sign-in groups

The module also wraps EspoCRM's user provider of the browser sign-in (OIDC): after
EspoCRM found or created the user, the user type and chosen teams follow the groups in
the identity provider's group claim (`oidcGroupClaim`), on every sign-in. Settings in
`data/config.php`; without them nothing changes:

| Parameter | Meaning |
|---|---|
| `oidcRoleAdminGroup` | a group that makes the user an administrator; a user signing in without it becomes a regular user again. Promotion happens only with `oidcAllowAdminUser` on, since EspoCRM refuses the OIDC sign-in of administrators otherwise |
| `oidcRoleTeams` | `{team id: group}`: the user is in the team while the group is in the claim and leaves it when it is not; other teams stay. Use it instead of `oidcSyncTeams`, which replaces all teams of the user |
| `oidcRoleKeepUserNames` | user names that cannot use single sign-on at all (the break-glass administrator): the browser sign-in is refused before EspoCRM looks up, syncs or creates the user (the name compared without regard to case), and so is a bearer sign-in. The account signs in with its password only, and an identity provider account of the same name never becomes it |

Super-admins, portal and API users are never changed. A sign-in whose token carries no
group claim at all changes nothing and logs a warning: a missing mapper must not demote
every administrator. After a change the user's cached access table is cleared, so the next
request uses the new type, also in a session that is already open. Like EspoCRM's own OIDC
sync, the change runs without EspoCRM's save hooks: the user's audit log and webhooks do not
show it. The module writes it to EspoCRM's log at level `INFO`.

Bearer sign-ins (`X-Oidc-Token`) never change a user: with `oidcBearerAllowAdmin` on, a
withdrawn administrator keeps the administrator type for bearer requests until the next
browser sign-in.

**The group claim must reach EspoCRM even for a user without any mapped group.** Keycloak
leaves a claim out when its list is empty, which looks like a missing mapper, so the
withdrawal of the user's last group would change nothing. Send a claim that is never
empty, for example all realm roles of a client with full scope (each user has
`default-roles-<realm>`), not only the groups named here.

## Operating notes

- EspoCRM blocks an IP address after more than 10 refused sign-ins within 60 seconds
  (`authMaxFailedAttemptNumber`, `authFailedAttemptsPeriod`). All requests of a gateway
  come from one address, so the gateway should refuse invalid tokens itself.
- Every request writes an auth log record, as for API users.
- The module uses EspoCRM internals (`Login`, `Jwt\Token`, `Oidc\KeysProvider`,
  `Oidc\UserProvider\Sync`, `Oidc\UserProvider\UserRepository`). Run the tests
  before moving to a new EspoCRM release.

## Tests

`tests/run.sh` starts EspoCRM, MariaDB and a mock identity provider in Docker, installs
the module and runs:

- bearer sign-ins: valid person, service account and admin tokens; refused expired,
  untyped, multi-audience, foreign-issuer, foreign-key, unsigned, HMAC and tampered
  tokens;
- browser sign-ins over HTTP: new administrator, promotion and withdrawal, team granted
  and withdrawn, no change, missing group claim, the rights of an open session, and the
  user's personal data;
- inside the container, `tests/role-sync.php`: grant, withdrawal, missing claim,
  break-glass user refused in any letter case and left unsynced, teams;
- a bearer token for a kept user name.

CI runs them on every pull request. `ESPOCRM_IMAGE` selects the EspoCRM image; `KEEP=1`
leaves the stack running.

Tested with EspoCRM 10.0.13.

## License

AGPL-3.0-or-later, see [LICENSE](LICENSE). The module runs inside EspoCRM, which is
licensed under the GNU AGPL v3. "EspoCRM" is a trademark of EspoCRM, Inc.; this project
is not affiliated with EspoCRM, Inc.
