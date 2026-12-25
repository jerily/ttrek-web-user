# Sharing widgets between packages

The account package exports six widgets in its installed `app.json` for pages
using `ttrek-web-widgets`. Use `user/auth_buttons` for **Log in**. A password-first mount also offers **Sign Up**. Signed-in members see **Log out**. Select `user/account_actions` for the signed-in
member's account links and sign-out form. Select `user/profile_card` with a
required `user_id` to display the member's public name and handle. Both use the
account mount's tenant, prefix, and template overrides.

```tcl
set plan [widget collect user/account_actions [list user/profile_card [dict create user_id $authorId] author]]
return [render dashboard.jinja {} -widgets $plan]
```

The account page and `user/account_actions` share `account-actions.html.jinja`.
The registered profile uses `profile-card.html.jinja`. A page can include
`widgets.jinja` and place the profile with `{{ widget("author") }}`.

## Account menu

Place `user/menu` in a header for guests and signed-in members. Guests get a sign-in link that returns to the current page. The menu adds registration when the initial method uses separate forms. Members get an initials badge, the configured account home and a session-bound sign-out form. The disclosure works with a keyboard, pointer or touch.

```tcl
set plan [widget collect {user/menu {identity first_name} account}]
return [render home.jinja {} -widgets $plan]
```

Place `{{ widget("account") }}` where the header includes `widgets.jinja`. The `identity` property accepts `auto`, `first_name`, `display_name`, `username` or `email`. Auto checks the enabled name fields in that order, then masks the email local part. A missing or disabled explicit field also falls back to masked email. Native layouts outside the widget registry can use a fallback account link inside `<span data-user-menu-src="/user/menu">`, with the mount's `_assets/account.css` and `_assets/account.js` module.

## Console tools and nested account links

`user/menu` reads `user/menu.links`. The account page and `user/account_actions` read `user/account_actions.links`. Register a GET route in the contributing package or app manifest and give the link a localized label. The mount prefix and live access rule come from the route.

```json
{"placements":[{"route":"staff","into":["user/menu.links","user/account_actions.links"],"labelKey":"market:staff"}]}
```

`user/manage_accounts` and `user/manage_groups` contribute detail views to `console/admin`. Place either widget into another console by ID. The directory uses `users.manage` and the group editor uses `groups.permissions.manage`. [Managing accounts and groups](docs/admin.md)

## Named callback slots

Consumers with a named `widgets` configuration dictionary, including the forum's
author slot, can bind the existing profile callback directly.

```tcl
{*}$commandPrefix $properties $request $context
# Returns an HTML fragment as a Tcl string.
```

- `commandPrefix` is a trusted Tcl command list supplied by the host. Bind the
  provider's mount and widget name with `list`; do not construct executable text.
- `properties` is an ordinary dictionary whose keys belong to that widget's
  documented contract. For a profile, it contains `user_id`.
- `request` and `context` are the consumer's current request and trusted context,
  passed through unchanged. A provider may use them for access decisions.
- The provider owns its data access, template and escaping. It must enforce its
  visibility policy and escape every user-controlled value before returning HTML.
- The consumer inserts this trusted fragment with `safe`, without escaping it a
  second time. It must never treat request parameters as widget callbacks or markup.
- An absent or empty callback uses the consumer's fallback. Provider errors
  propagate to the host's normal error handler.

Rendering a widget does not write records, set cookies, register routes or change
response headers. Keep assets owned by their package and compatible with the
host's content security policy. The profile widget needs no additional assets.
Cache results only within the current render, keyed by all properties that affect
them; never reuse personalized fragments across requests or tenants.

## Connect the profile widget to a forum

After mounting accounts, the host binds the provider and passes it to the forum:

```tcl
set accounts [dict get [::ttrek::web::user::mount $router [dict create options [dict create -store $store -config $accountConfig]]] service]
set forumConfig [dict create prefix /forum widgets [dict create \
    profile [list ::ttrek::web::user::widget $accounts profile]]]
::ttrek::web::forum::mount $router [dict create options [dict create -store $store -user $accounts -config $forumConfig]]
```

The forum invokes its `profile` slot with `dict create user_id $authorId` for topic
lists, topic authors and replies. It caches repeated authors during one page
render. Without a provider, it displays `Member`. It does not query profile tables
or decrypt names. Another provider can replace the callback without forum changes:

```tcl
proc ::site::member_badge {properties request context} {
    # Load authorized public data for [dict get $properties user_id].
    # Render an escaped HTML fragment with the site's template engine.
}
dict set forumConfig widgets profile ::site::member_badge
```

Other packages can use the same callback contract and document their own slot
names and property dictionaries.

## ttrek-web-user profile provider

```tcl
set html [::ttrek::web::user::widget $accounts profile \
    [dict create user_id $authorId] $request $context]
```

`profile` accepts only `user_id`. It resolves that ID in the account mount's
own tenant and supplies `display_name` and the public `username` to the template.
The display name falls back from an explicit public name to the first name, then
`Member`. Missing or inactive users display `Member`. Email, surname and credentials are never
included in the widget's template data. Unknown widget names are errors.

The host may override `profile.html.jinja` through the account mount's existing
`templates` property. Keep `{{ display_name }}` escaped. The provider's
`public_profile $store $userId` API returns the same public data dictionary;
`current_user` returns names only for the authenticated user's own account.

## Name collection and existing accounts

Set `collect_names true` in the ttrek-web-user store configuration. It defaults to
false. When enabled, registration requires both names, each trimmed and limited
to 100 characters without control characters. Unicode and punctuation are
accepted. When disabled, the registration form omits names and the server rejects
submitted first/last-name fields. The profile-edit endpoint is mounted when any
of `collect_names`, `collect_display_name`, or `collect_username` is enabled.

A host using tconfig can read these settings from `config.ini`.

```ini
[account]
collect_names = true
```

Existing members can use **Your account → Edit profile** (`/user/profile`) to add
or correct names. GET and POST require a fully authenticated session; POST also
requires CSRF validation and passes the normal account rate limits. Updated
names appear on existing forum posts because widgets resolve the current profile.

Names are encrypted with the account's Tink AEAD key in `web_user_profiles`,
bound to the tenant, user ID and field. Run `::ttrek::web::user::initdb` before serving.
Members without
names use `Member` until names are saved. See [MOUNTING.md](MOUNTING.md#store-configuration)
for the required email salt and current storage format.

`collect_display_name` permits a blank value, stored as SQL NULL. Explicit public
names need not be unique. `collect_username` requires a 3–32 character handle,
normalized to lowercase and unique per tenant. Both properties default to false.
