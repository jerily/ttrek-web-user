# Mounting ttrek-web-user onto a site

A site creates a `tpathexp::router` in each worker and passes it to package `mount`
procedures. A mount registers route handlers with a prefix and captures its own
store/configuration in Tcl command prefixes. There is no global active site.
Different routers, tenants and mounts can use different layouts and databases.

The lifecycle is:

1. The host loads packages and validates site properties.
2. An explicit initializer opens a connection and runs package `initdb` procedures.
   Content packages may also import/synchronize their source directories here.
3. Each worker opens its connection and passes account keys through `-secret_config`.
4. The host mounts packages before any catch-all route, then registers host routes.
5. The HTTP adapter maps `httpMethod` to `method`, preserving body, headers,
   path, `isBase64Encoded` and trusted context. It calls `$router dispatch $request
   $context`, then sends the returned response dictionary.
6. On shutdown remove routes, run `{*}[dict get $accountMount release]`, then close the connection.

Handlers receive `request context params` and return `statusCode headers body`.
`tpathexp` handles path/method matching, 404/405 and HEAD body suppression.
Handlers are independent of the listening server and can be adapted to Lambda.

Expected account errors return HTML with the original error status (for example,
400 for invalid form fields and 401 for incorrect credentials). They render the
relevant form directly, preserve non-secret fields and `return_to`, and keep CSRF
and attempt limits enforced. Expired challenges restart at registration, recovery,
or login as appropriate. Custom form templates can use the `reload_form` boolean
to show a reload link and disable submission when a fresh form is required.

## Translate account pages

Account routes and widgets use `i18n/maker`. The package ships English labels, headings, accessible names and form help in [user_account.json](i18n/user_account.json). Validation and status messages are in [user_messages.json](i18n/user_messages.json). Custom account layouts include `widgets.jinja` and place labels with `{{ widget("user_account:sign_in") }}`. Use a prose placement such as `{{ widget("user_account:prose:authenticator_help") }}` in a block container. The `locale` field identifies the language for the document.

To change a label, add `i18n/user_account.json` to the app. For example, `{"entries":[{"key":"sign_in","translations":{"fr":"Se connecter"}}]}` adds a French label while leaving all other labels and languages available from the package. Keep placeholder tokens such as `%count%` in translated messages. Removing an override restores its package value on import.

Hosted projects declare the i18n mount and its `i18n_locales` setting in `app.json`. A `ttrek-web-prefs` mount with `"locale":{"choicesFrom":"i18n_locales"}` remembers the visitor’s language. Native hosts pass the mounted package list to catalog import and the i18n context to router dispatch after creating the account, catalog and optional preferences mounts.

```tcl
::ttrek::web::i18n::sync $catalogStore [file join $appRoot i18n] $mountedPackages
# In the request adapter
set copyContext [::ttrek::web::i18n::request_context $catalogMount $request $prefsMount]
set response [$router dispatch $request [dict merge $context $copyContext]]
```

## Connection and key ownership

The host passes account policy through configuration.
`::ttrek::web::user::connect` passes its connection dictionary to `::tpersist::db_connect_config`.
Set `db_dialect` to `sqlite` or `postgres` in the host configuration. Pass it to
`connect`, `initdb`, and the account store policy. A borrowed connection must
use that dialect and autocommit mode (`-autobegin 0`). Initialize
schema explicitly before workers serve requests:

```tcl
package require ttrek-web-user
set policy [dict create db_dialect postgres]
set connection [::ttrek::web::user::connect [dict replace $policy \
    postgresql [dict create -host db -database accounts -user accounts]]]
::ttrek::web::user::initdb $connection $policy
set accountStore [::ttrek::web::user::create -connection $connection -config [dict replace $policy tenant mysite \
    aead $aeadHandle mac $macHandle email_hash_salt $emailHashSalt]]
set router [::tpathexp::router]
```

The two handles are registered Tink keysets owned by this worker: AES256_GCM
for AEAD and HMAC_SHA256 for MAC. Provision keyset JSON once, keep it outside
source control with restricted permissions, and reuse it across restarts.
Keep keysets separate from SQL backups. The AEAD key encrypts the bcrypt hash
in both permanent accounts and pending registrations, bound to the tenant,
account ID and password purpose. Bare hashes are not accepted: accounts created
before this storage change need email password recovery after upgrading, and
old pending registrations should be restarted. There is no password migration.
Unregister the handles after destroying the worker's router, then disconnect
its database. A directly supplied connection must use `-autobegin 0`.

## Mounting accounts and content

```tcl
set settings [dict create origin https://community.example issuer Community master_template $master]
set options [dict create -store $accountStore -config $settings]
set accountMount [::ttrek::web::user::mount $router [dict create prefix /user options $options]]
set accounts [dict get $accountMount service]
set dependencies [dict create ttrek-web-user $accounts]
set options [dict create -config [dict create master_template $master]]
::ttrek::web::forum::mount $router [dict create prefix /forum dependencies $dependencies options $options]
foreach kind {wiki blog} {
    set options [dict create -store [dict get $contentStores $kind] \
        -context [list ::site_properties $accounts] \
        -config [dict create ${kind}_allow_create true master_template $master]]
    ::ttrek::web::${kind}::mount $router [dict create prefix /$kind dependencies $dependencies options $options]
}
```

The content packages' generic `-context` callback receives `request context`
and returns typed Jinja properties. For example:

```tcl
proc site_properties {accounts request context} {
    set user [::ttrek::web::user::current_user $accounts $request $context]
    dict create signed_in [list BOOL [expr {$user ne {}}]]
}
```

Values are evaluated once per request and override the template context for that
request only. Hosts may provide any trusted typed properties, not just editing
visibility. Wiki/blog links are generated only when their authorization callback
allows the corresponding action. `show_edit_controls false` can hide them
further; it cannot grant access. `-authorize` and `-csrf` protect editor routes.

Grant `wiki.edit` for creating/editing wiki pages and `blog.edit` for
creating/editing blog posts through [groups and permissions](docs/access.md).
The two grants are independent, and `forum.moderate` implies neither.

The content store uses
`-domain`; use the same site identity as the account store's `-tenant` to keep
content partitioning aligned. Site-to-tenant mapping is trusted configuration,
never a request parameter. Use separate keys/tenants for unrelated sites.

`::ttrek::web::user::mount $router $context` accepts a non-root `prefix` (default `/user`)
and an `options` dictionary with `-store` and `-config`. Pass the result’s `service`
value to `current_user`, `authorize`, and `csrf`. The mount validates settings,
templates, origin and route collisions before registration. Prefixes must not
overlap other packages or prior catch-all routes.

Account templates receive `canonical_path`, the original request path including the mount prefix and excluding the query string. For example, `/accounts/register?flow=email-login` keeps `/accounts/register` even when `view` is `email-login`. A custom layout can prepend the site's public origin to generate a canonical link.

Account templates receive `signed_in` and a `permissions` list for the current visitor. This list contains the configured grants, including wildcard patterns. In app handlers, use `accounts has_permission` with the link’s concrete permission and pass the boolean to the layout. Anonymous visitors receive an empty list.

In `app.json`, set `master_template` to a filename under `templates/` to select a project layout. Omitting it inherits the application layout when available. Set it to `""` to use the package layout. The selected filename also determines the `layoutContexts` provider.

Full pages use `layout-base.jinja` and fill its `content` block. Supply this name in the mount’s `templates` dictionary to share the application layout.

Configuration properties are `master_template` (template source), `templates`
(named template dictionary), `title`, `issuer`, required `origin`, `prefix`, and typed template
`properties`. Reserved account fields override host template properties. An explicit `master_template` replaces `layout-page.html.jinja` and receives the form in its `body` block. Ordinary values are escaped. The QR SVG is generated by `tqrcodegen`, the only raw markup
in the account template. Do not pass user-supplied template source. Overrides are
per mount and do not modify package defaults. The example loads site and per-package properties through tconfig INI sections.

## Sign-in methods

Set these public values in the account mount's `-config`, or in the `settings` of a named JSON mount.

```json
{"package":"ttrek-web-user","id":"accounts","prefix":"/user",
 "settings":{"enabled_flows":"email-login,google","default_flow":"email-login"}}
```

| Flow | Entry and requirements |
| --- | --- |
| `email-login` | Both guest entries show the email form. Confirming a code signs in an existing active member or creates a verified account. Configure email delivery for a live site. |
| `google` | Both entries show a Google button. Supply the OAuth client, secret and exact callback URI. Some Google addresses also require mailbox verification. |
| `password-login` | Login and registration have separate forms. This method enables password recovery and setting or changing a password. |

Use commas between distinct flow names. Surrounding whitespace is allowed. An empty list, an unknown or repeated name, or a default outside the list fails validation. An omitted default selects the first listed flow. Omitting both settings selects password login. A disconnected Google client is unavailable. The first available allowed method takes its place. A Google-only mount shows a setup message and returns HTTP 503 until the client is connected.

To migrate from the previous release, replace the old `email_login_enabled` and `google_enabled` switches with explicit values. Include `password-login` to keep existing password access. For example, a site that offered passwords and email codes can use `enabled_flows=password-login,email-login` and `default_flow=password-login`. Include `google` if the site offers Google sign-in. Before moving an existing site to Google alone, give members time to link their Google identities while their current method is available.

`GET /login` and `GET /register` open the default method. An explicit `?flow=password-login`, `?flow=email-login` or `?flow=google` selects an available alternative. Each form posts to its own route and carries its validated `return_to` through verification and MFA. Password POSTs to the two entry URLs return 405 when password login is disabled. Dedicated disabled routes return 404. Verification, resend and MFA can complete only an allowed originating challenge.

`login_after_email_verification` controls sign-in after password registration or account-email verification. It defaults to false. Email sign-in always requires its code and any enrolled authenticator. The email form applies `registration_honeypot`, `registration_captcha`, CSRF, per-address and IP limits, and `resend_cooldown` before sending a code. [Email sign-in](docs/email-login.md)

## Store configuration

Before upgrading to 0.6.1, run `::ttrek::web::user::initdb $connection $policy` to add
`last_email_login_at` with a zero default. “Manage users” shows linked identity
providers and the last completed email-code sign-in, including MFA completion.

Pass a trusted dictionary to `create -connection $connection -config $account`.
Required fields are `tenant`, `aead`, `mac` (registered key handles owned by
the worker), and `email_hash_salt`. All store properties belong in `-config`.
All policy values are validated and captured in the store:

| Property | Default | Meaning |
| --- | --- | --- |
| `email_hash_salt` | Required | Persistent site-specific salt included in the keyed email lookup digest. Blank values are rejected by `create`. |
| `bcrypt_cost`, `password_min_length` | 12, 15 | New hashes and minimum characters; bcrypt's 72-byte cap always applies. |
| `collect_names` | false | Require first/last names at registration and enable the authenticated profile-edit form. |
| `collect_display_name` | false | Show an optional, editable public name. Blank names remain SQL NULL and fall back to first name, then Member. |
| `require_profile_name` | false | The account mount enables this when a companion's `requiresInputs` group contains only name collection flags. Profile saves require a display name when first and last names are disabled. |
| `collect_username` | false | Require a public handle at registration/profile editing; 3–32 ASCII letters, digits, underscores, starting with a letter. Stored lowercase and unique per tenant for permanent accounts. Email remains the login identifier. |
| `verification_emails_enabled` | true | Allow verification messages independently of recovery and security notifications; the mount's email_enabled switch also applies. |
| `registration_block_plus_addresses` | false | Reject email addresses containing `+` on all domains for new password, email-code and Google registrations. Existing accounts keep their sign-in methods. |
| `email_login_send_limit` | 1 | Sign-in code requests allowed per email address in each fixed `resend_cooldown` window. |
| `resend_cooldown` | 60 | Fixed per-email resend window in seconds (1–3600), in addition to shared verification attempt limits. |
| `secure_cookies` | true | Set Secure and use a `__Host-` cookie name. |
| `require_https_origin` | true | Require HTTPS for the configured origin. |
| `allow_loopback_origin` | false | Accept a matching loopback request host and port for CSRF checks. |
| `allow_oauth_http` | false | Permit HTTP in the OAuth client. |
| `show_verification_codes` | false | Display diagnostic codes on account forms. In `ENV=PROD`, also requires `TTREK_WEB_USER_ALLOW_PROD_VERIFICATION_CODES=1`. |
| `require_email_delivery` | true | Require delivery for email sign-in and mandatory email verification. |
| `aws_email_enabled` | true | Use SES or SQS when email is enabled. |
| `registration_captcha` | false | Require an image CAPTCHA on registration, password recovery, and email-code requests. |
| `registration_honeypot` | false | Check the default values of visually concealed fields on registration, password recovery, email-code requests, and password login. |
| `captcha_ttl` | 300 | Image challenge lifetime in seconds (1–3600), capped by the browser session’s remaining lifetime. |
| `captcha_length` | 6 | Number of characters in each image (4–12). Applies to registration, recovery, and login. |
| `captcha_letters` | true | Include uppercase letters and digits, excluding ambiguous characters. Set false for digits only (0–9). Answers are case-insensitive. |
| `login_captcha_after` | 3 | Require a CAPTCHA before this password-check attempt from the same IP; 3 means after two failures, 1 means always, 0 disables it. |
| `login_captcha_window` | 900 | Fixed counting window in seconds (1–86400) for failed login password checks. |
| `totp_digits`, `totp_period`, `totp_algorithm` | 6, 30, SHA1 | Shared by key URI, verification and LOCAL display. |
| `totp_window` | 1 | Adjacent accepted steps on either side; replay protection always applies. |
| `session_ttl`, `code_ttl`, `challenge_ttl` | 43200, 900, 600 | Authenticated, email-code and anonymous/MFA lifetimes in seconds. |
| `persistent_session_ttl` | 2592000 | Authenticated lifetime in seconds when “Stay signed in” is selected (30 days by default; 1–2592000 and at least `session_ttl`). |
| `cleanup_grace_period` | 3600 | Keep expired records for this many additional seconds before scheduled deletion (0–2592000). Does not extend validity. |
| `throttle_window` | 900 | Persistent rate-limit window in seconds. |
| `browse_limit`, `post_limit`, `account_limit`, `challenge_limit` | 120, 60, 10, 5 | Browse, post and account limits apply per window. Each OTP challenge also has a lifetime budget of `challenge_limit` submissions. |
| `form_max_bytes` | 32768 | Maximum encoded form size. |

`password_min_length` accepts 6–72 characters; ttrek-web-user defaults to 15.
The host chooses its policy through the account config dictionary.

Set `registration_captcha true` in the store's account configuration to
show an image in the password registration, password recovery, and email sign-in
forms. The answer is checked before
hashing a registration password, creating/updating an account, or sending mail.
For tconfig hosts, these are `[account]` properties:

```ini
registration_captcha = true
login_captcha_after = 3
login_captcha_window = 900
captcha_ttl = 300
captcha_length = 6
captcha_letters = true
```

To use only the passive form check, set `registration_honeypot=true`, `registration_captcha=false`, and `login_captcha_after=0`. Hosts that replace the form template must include the package’s form controls and inline style carrying the `form_style_nonce` nonce when `use_form_details` is true. The normal CSRF and attempt limits also apply.

The optional native mount option `-account-created` accepts a Tcl command prefix. It receives the database connection and user ID immediately after a permanent account is inserted. An error rolls back registration. Pending registrations and later sign-ins skip this callback.

The optional mount setting `verified_identity_callback` receives the original request and verified user ID inside the account transaction on successful registration verification or completed verified sign-in. A host can use its own browser cookie to associate guest records with that account. The callback must be idempotent.

Images default to six characters. Set `captcha_letters = false` for digits only,
and `captcha_length` to a value from 4 through 12 to change their length. Image
width and form instructions adjust automatically. Short numeric challenges have
fewer possible answers; keep the existing attempt limits enabled.

Login CAPTCHA is independent of `registration_captcha`. By default, two failed
password checks from the same trusted `context addr` cause the login form to
show a CAPTCHA for the third and subsequent attempts in that window. Missing,
incorrect or expired CAPTCHA answers are rejected before password checking,
even when a client skips the form and POSTs directly. GET requests, successful
logins, malformed forms, CSRF failures and CAPTCHA failures do not increase the
password-failure count. Unknown and inactive accounts use the same generic
login failure and count identically. An IP's count is not cleared by another
user's successful login from that IP.

Counts are scoped to tenant, mount and IP, survive worker restarts, and use the
existing SQL `web_user_limits` table. No tratelimit dependency, Valkey connection,
or new schema is needed. A login form/password check adds one indexed count
lookup; failed password checks update the count outside the account transaction.
Other forms do not query it. Windows are fixed buckets aligned to the Unix epoch,
so a count resets at a window boundary; this is not a rolling window. Existing
per-account and peer hard limits still apply. Do not accept a client-supplied
`X-Forwarded-For` as `context addr`; the host must resolve trusted proxies.

`login_captcha_after 3` permits two typos before adding friction. A shared public
IP can accumulate failures from several users; hosts with that audience may
prefer 5. Set it to 0 to disable login CAPTCHA. The `tcaptcha` package is loaded
when either registration or login CAPTCHA is enabled.

Each image has a random ID and a server-side, expiring verifier bound to the
tenant, mount, form action, and browser session. The answer and credentials are
not stored in CAPTCHA state. The form sends the random `captcha_id` and the user's
`captcha_answer`. The server looks up the verifier and checks the answer with
Tink HMAC; the verifier stays on the server. Each submitted image is consumed before account
work in a separate transaction: a failed password check or later validation
failure cannot restore it. Wrong or expired answers redisplay the same form
with a new image; passwords and CAPTCHA answers are never reflected in HTML.
"Try another image" reloads the form. Images from other tabs remain usable once
until expiry, but verification attempt limits remain tied to the browser session
and action. Image issuance is also rate-limited by peer. Expired verifier rows
are removed by the existing session pruning operation.

Custom `form.html.jinja` overrides must render `captcha_png` and a hidden
`captcha_id`, and collect `captcha_answer`, whenever `captcha_png` is nonempty.
These fields accompany the form's usual fields and `csrf`. The default template
already handles registration, login, and forgotten-password forms. Templates also
receive `captcha_length` and the boolean `captcha_letters` for instructions and
input constraints.

The image CAPTCHA has no audio alternative; hosts enabling it should offer an
accessible registration/recovery alternative. It supplements the existing rate
limits. See [OWASP's guidance on introducing CAPTCHA after failed logins](https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html#captcha).

Generate the salt once with `openssl rand -hex 32`, store it in private host
configuration, and reuse it across workers and restarts. In tconfig INI, set
`[account] email_hash_salt`; encrypted deployments can use `enc:email_hash_salt`.
The salt is included in the Tink MAC input along with the normalized email;
tenant and purpose are also bound. Email and names remain AEAD-encrypted.
Changing the salt or MAC key invalidates existing email lookups.

Use the same policy for all workers serving a tenant. Authenticator apps store
the provisioning parameters, so changing the TOTP digit count, period or
algorithm requires re-enrollment. Upgrading the package alone leaves existing
authenticators unchanged.

The issuer is validated at mount time. Enrollment calls `tmfa::keyuri` with
the user's email address and a unique secret. Recovery tokens and authenticator
secrets use cryptographic randomness. New secrets use 20 bytes for SHA1, 32 for
SHA256 and 64 for SHA512. The manual setup instructions show the same algorithm,
digit count and period as the QR code.

## Account endpoints (relative to prefix)

| Path | Methods | Purpose |
| --- | --- | --- |
| bare prefix, `/` | GET/HEAD | Authenticated account page |
| `/profile` | GET/HEAD, POST | Edit enabled name/username fields when any profile collection flag is enabled |
| `/register` | GET/HEAD, POST | Selected registration flow / submit password registration when enabled |
| `/verify` | GET/HEAD, POST | Confirm a registration or verify an existing account’s email; a username collision permits submitting a replacement with the same code |
| `/resend-verification` | POST | Replace this browser’s verification code without changing its pending credentials |
| `/login` | GET/HEAD, POST | Selected sign-in flow / submit a password when enabled |
| `/email-login`, `/email-login/verify` | GET/HEAD, POST | Request or verify a code when email login is enabled |
| `/forgot` | GET/HEAD, POST | Recovery form / issue reset code |
| `/change-password` | GET/HEAD, POST | Current password plus new password and confirmation; revoke old sessions, preserve MFA |
| `/close-account` | GET/HEAD, POST | Confirm current password, permanently delete account/profile and pending registrations, revoke all sessions |
| `/google/link` | GET/HEAD | Authenticated Google-linking page with current-password confirmation; available when Google Login is enabled |
| `/reset` | GET/HEAD, POST | Reset form / consume code and replace password |
| `/two-factor` | GET/HEAD, POST | Pending-login OTP challenge |
| `/two-factor/setup` | GET/HEAD, POST | Setup page; `operation=begin` or `confirm` |
| `/two-factor/disable` | GET/HEAD, POST | Disable using password and OTP |
| `/logout` | POST | Revoke browser session |

Each endpoint is registered individually in `mount` with its own handler.
Shared helpers enforce session, CSRF, rate-limit and transaction rules.

Form pages use `Referrer-Policy: same-origin` so browser submissions retain
an `Origin` header for comparison with the configured site origin. Null and
foreign origins remain rejected, as do invalid session-bound CSRF tokens.
With `allow_loopback_origin=true`, requests to `localhost`, `127.0.0.1`, or `[::1]` compare the
browser's Origin against the request's loopback host and port, using the scheme
from the configured origin. This supports either address and custom local ports
without disabling CSRF checks. Otherwise the check uses the configured origin.

POST accepts URL-encoded forms and a `csrf` field. Required fields: registration
and login `email password`; forgot `email`; verify/MFA `code`; reset `code password`;
change password `current_password password confirm_password`; close account `current_password`;
setup begin `operation password`; setup confirm `operation code`; disable
`password code`. Duplicate keys, invalid encodings, oversized forms, wrong content
types and invalid CSRF are rejected. GET creates an anonymous session if needed.
Login additionally accepts optional `stay_signed_in=1`; omission means false.
The email-code request also accepts this field. The built-in checkbox starts unchecked
and preserves an explicit choice when the login form is redisplayed.
Successful account POSTs render the next form directly so LOCAL codes can be
shown once without persisting plaintext; reloading a consumed POST is rejected.

The optional `account_home` mount setting selects a local landing page such as `/account` after sign-in and for account navigation. A valid explicit `return_to` takes precedence.

Unauthenticated GET/HEAD requests to protected account pages receive a 302 to
`/user/login?return_to=...` (using the configured prefix). The original path and
query are retained. Login, registration, verification, recovery and MFA forms
carry this destination through their actions and links. After successful login
and any required MFA, a 302 returns the browser there with its new session cookie.
When `login_after_email_verification` is enabled,
registration verification follows the same redirect after any required MFA.
When both `return_to` and `account_home` are empty, the package renders its built-in account page.
Only local paths beginning with a single slash are accepted; external URLs,
backslashes, control characters and encoded authorities are ignored.

Hosts can return `::ttrek::web::user::sign_in_redirect $accounts $request` when another
page requires login. Do not redirect invalid-password or forbidden-action errors
as though they were anonymous page visits.

`current_user mount request ?context?` returns an empty dictionary or the signed-in
member's `id email first_name last_name display_name username email_verified
mfa_enabled` fields. Pending verification/recovery/MFA sessions return empty.
`authorize_permission mount permission request context action path` checks the
signed-in account's current grant for the exact permission. Bind `wiki.edit` or
`blog.edit` as shown above. Revocation applies to already-open forms on submission.
`authorize mount request context action path` only checks authentication; use the
permission adapter for content editing. `csrf mount issue request context {}` returns
a token, and `csrf mount verify request context submitted` returns a boolean.
The wiki/blog editing callback contract matches these signatures exactly.

Invalid or reused login authenticator codes return the MFA form with HTTP 401
and instructions to wait for the next code. The code input stays empty; the pending
session, return destination, and attempt count are preserved. Other form-specific
recovery responses include CAPTCHA failures and username confirmation conflicts.
Remaining expected request errors return plain text and HTTP status. Unexpected failures
propagate to the host, which should return a generic 500 without logging request
credentials or sensitive database parameters.

## Email delivery and LOCAL codes

Set the mount's `issuer` to the public site name. All built-in email subjects
start with `issuer: ` when it is nonempty; for example, `issuer ttrek.sh` and
`title {Your account}` produce `ttrek.sh: Confirm your email for Your account`.
This is the same label used in authenticator apps. An empty issuer preserves
unprefixed subjects. The store's `tenant` remains the account-data identifier.

Mount settings `email_enabled` (false by default), `email_from` (sender address)
and `email_region` (AWS region) control SES delivery. With `email_enabled true`
and `aws_email_enabled true`, sender and region are required and `pure-tcl-aws-ses` 1.0.0 is loaded. Credentials
come from the AWS SDK provider chain. Configure SES sender authorization in the
chosen region. Disable `aws_email_enabled` to skip built-in AWS delivery.

Use the queue URL to identify its messages. A development launcher can
point the AWS SDK at mock services. In production the SDK selects the regional
service endpoints.

Delivery follows commit. A transport failure logs a generic error, keeps the
completed state and replacement cookie, and does not disclose whether a recovery
address exists. There is no durable outbox or application retry worker. Monitor
failures; a user can repeat registration/recovery to request a fresh code.
When delivery is disabled, PROD has no code delivery path by default.

`show_verification_codes` enables verification, recovery and current authenticator codes in forms. With `ENV=PROD`, enabling this setting without `TTREK_WEB_USER_ALLOW_PROD_VERIFICATION_CODES=1` raises a configuration error. By default they are hidden; expiry, replay and CSRF checks apply in both modes.
Reset codes must be entered in the browser that requested them. QR/manual setup
secrets appear during authenticator enrollment in both environments.

## Cookie ownership

Each account mount configures `tsession::cookie` with its own cookie name and
borrowed Tink MAC handle. `tsession` signs, verifies, reads and sets the cookie;
`tsession-sqlite` and `tsession-postgres` persist sessions in
`tsession_sessions`. Both borrow the account connection so credential changes
and revocation are atomic. `create` and `initdb` reject a mismatched dialect.
`ttrek-web-user` owns session policy and rotation; stores enforce absolute expiry. The `secure_cookies` policy sets the Secure attribute. HttpOnly, SameSite=Lax and Path=/
apply in both environments; secure cookies also use a `__Host-` cookie name. A host must
keep the keyset handle alive for the mount's lifetime. No global tsession store
or middleware initialization is used, so separate mounts cannot overwrite each
other's cookie configuration.

By default, sign-in uses a browser-session cookie with no `Max-Age`, while SQL
limits the session to `session_ttl`. Selecting “Stay signed in” uses
`persistent_session_ttl` and adds `Max-Age` for the remaining SQL lifetime. Cookie
refreshes cannot extend that absolute expiry. Browser session restoration can
retain ordinary session cookies; SQL expiry still applies.

For MFA accounts, the preference is stored in the pending challenge, which keeps
its short lifetime and browser-session cookie. Persistence starts only after a
valid authenticator code. Password changes and MFA enrollment/disable preserve
the preference on the replacement session; logout and password recovery clear it.
Existing sessions without the preference keep their original behavior. No schema
migration is needed because the preference lives in the session's stored data.

## Request validation

`api/operations.json` contains inline OpenAPI operations for each POST form.
Password schemas require at least one character. Registration, reset and password
change actions enforce the configured minimum and UTF-8 byte limit before saving.
Mounting captures the JSON and adjusts fields for the three profile collection flags. `topenapi`
0.2.0 validates required fields, types, lengths and allowed operations after
strict form decoding and CSRF verification. Unknown form fields are rejected.
Authorization, password checks, MFA replay and transactions remain in the handlers.
No credential-bearing validation diagnostics are returned to the browser.

## Shared profile widget

The host can bind `::ttrek::web::user::widget $accounts profile` to another package's
`widgets profile` callback. See [WIDGETS.md](WIDGETS.md) for the generic contract,
forum wiring, template overrides and the additive profile-table upgrade.


## Registration policy

`web_user_users.active` controls login eligibility; `verified` records email
ownership. Password registration requires email confirmation. It saves the password
hash and encrypted names/email in `web_user_registrations`, with an expiry matching
`code_ttl`. Each registration
has an independent ID and session-bound HMAC code verifier in `tsession_sessions`.
Multiple registrations for an email or username may coexist. A fresh request
never replaces another pending password or profile.

Confirmation creates the permanent account/profile and revokes competing pending
registrations for that email in one transaction. Unique indexes on permanent
`(tenant, email_key)` and `(tenant, username)` settle races between workers. If
another email has claimed the username, the form returns 409 and lets the user
choose another username with the same unexpired code. A failed promotion leaves
its registration and code usable. Pending email/expiry and expiry-only indexes
support scoped lookup and cleanup; username is nullable when not collected.

Existing active accounts with unverified email can request a confirmation code
from the account page when verification messages are enabled. MFA enrollment
requires verified email. Password recovery works for active unverified accounts;
a successful reset proves email ownership and sets verified while revoking old
sessions. Existing MFA is preserved.

With `require_email_delivery=true`, required verification rejects configurations with either
`verification_emails_enabled false` or mount `email_enabled false`; there is no
built-in alternate verifier. LOCAL can display development codes without sending
mail. Disabling verification messages never disables reset emails or password/MFA
notifications. Mail remains an after-commit attempt, without a durable outbox;
resend provides recovery from a delivery failure. Verification limits are shared
per email as well as per challenge, and resending cannot reset those counters.

Run `::ttrek::web::user::initdb $connection $policy` during explicit maintenance before starting
workers. Repeated initialization leaves existing account and registration data unchanged.

## Scheduled cleanup

The host schedules maintenance, for example every five minutes, using its own
connection and tenant store. Each procedure accepts an optional batch size (default
500, range 1–10000):

```tcl
::ttrek::web::user::prune_sessions $store 500
::ttrek::web::user::prune_registrations $store 500
::ttrek::web::user::prune_limits $store 500
set counts [::ttrek::web::user::prune $store 500]
# registrations N sessions N limits N
```

The individual procedures return deleted-row counts. The wrapper reports counts
per category. A record becomes eligible when `expires <= now - cleanup_grace_period`;
the default grace period keeps expired data for one extra hour. Registration cleanup
also revokes associated verification sessions. Every deletion rechecks tenant and
the same cutoff so a renewed row is preserved; repeated runs are safe. A full batch
means another pass may be useful. Cleanup never removes active accounts. The grace
period delays physical deletion only: expired sessions and codes remain unusable.

For explicit concurrency validation, set `WEB_USER_TEST_PG` to a disposable
PostgreSQL connection-options list and run `tclsh9.1 tests/concurrency.tcl`.

## Account and group administration

Add an admin console mount to reach the account directory and group editor from account navigation. The directory uses `users.manage` and group policy changes require `groups.permissions.manage`. Run `initdb` before enabling the editor. [Administration](docs/admin.md)

### Additional group memberships

A trusted host can pass `-membership-providers` to `create` or `prepare_mount`. The value is a Tcl list of command prefixes local to that account store. The default is an empty list. Keep the prefixes in trusted host configuration.

| Provider call | Contract |
| --- | --- |
| `{*}$provider select $scope` | Return a tpersist SELECT with columns `uid` and `group_name`, in that order. Apply the supplied predicate for the tenant and requested account IDs. |
| `{*}$provider remove $connection $scope` | Remove the provider’s assignments and references for the supplied tenant and group predicate. Use the supplied connection inside the caller’s transaction. |

The account service combines these selections with direct assignments for group lookups, permission checks and batched administration pages. Deleting a managed group or removing a group from configuration calls each provider under the tenant access lock.

## Private account configuration

With `-connection db -policy publicPolicy`, supply `aead_keyset`, `mac_keyset`
and `email_hash_salt` in `options -secret_config`. The mount registers the
keysets and `release` unregisters them. When borrowing an existing `-store`,
omit those three fields. The store owner manages the handles.

For [Google Login](docs/google-login.md), enable `google` and supply
`google_client_id` and `google_redirect_uri` in `-config`. Supply
`google_client_secret` in `-secret_config` for the connected client.

The service retains the OAuth client handle and a tenant-bound encrypted
copy of the email salt. It omits the private dictionary and raw credentials.
Keep the original keys and salt in private storage for reopening the store.
The returned store policy alone cannot recreate it. Treat the prepared
service and store as trusted server-side state.

## Build-time template validation

Account layouts must use distinct names for their partials. The package reserves
all widget template names. Direct template overrides for permission-protected
widgets (`manage-accounts.html.jinja` and `manage-groups.html.jinja`) are rejected
even when template validation is disabled. Rename conflicting project partials
and update the layout references before updating.

`::ttrek::web::user::prepare_templates settings` returns the same template dictionary used
by the mount, without opening a database, creating keys, connecting middleware,
or registering routes. Supply the mount's `master_template` and `templates`
settings to validate both the package defaults and their composition with the
host layout during packaging/CI.

Validation defaults to `true`. After validating the exact deployed templates,
pass `validate_templates false` in the mount's `-config` to skip repeated
validation in production workers. The template strings are still loaded and
composed normally; rendering and escaping are unchanged. Development hosts can
keep the default validation behavior. This option does not cache compiled templates.
