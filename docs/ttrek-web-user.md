# accounts

## accounts google_login return_to

With `ttrek-web-user` mounted, any generated handler can use this command, including a signed-out GET. Supply a local destination such as `/trips` or `/trips?tab=upcoming`. An invalid destination produces HTTP 422.

The result is a dictionary. `enabled` is a boolean. When enabled, `login_url` selects Google on the mounted account login page with an encoded return destination. Otherwise the URL is empty. The account page presents the Google button and handles the session, CSRF-protected POST and OAuth callback. The project owner connects Google sign-in for an HTTPS preview in App settings.

```tcl
proc ::app::welcome {request params user} {
    set login [accounts google_login /trips]
    render welcome.jinja [dict create google_available [list BOOL [dict get $login enabled]] \
        login_url [list S [dict get $login login_url]]]
}
```

```jinja
{% if google_available %}<a href="{{ login_url }}">Sign in to view your trips</a>{% endif %}
```

Smoke validation exercises the Google option for drafts that enable it. Use `preview_capabilities` for the project's actual connection status.

## accounts public_display_names accountIds

Returns a dictionary of account IDs and their public display names for a list of up to 100 IDs in the current app. The account service uses the first name when the public display name is empty, then the localized “Member” label. Requires a signed-in request.

## accounts groups and accounts in_group

`accounts groups` returns the signed-in account’s current group names. `accounts in_group $group` checks one name. Both include configured memberships, direct assignments and memberships supplied by registered providers. A signed-out caller has an empty list of groups.

## Provision account groups

| Handler command | Result |
| --- | --- |
| `accounts create-group $name` | Creates an empty named group. Requires a writable request and `groups.permissions.manage`. An existing name returns 409. |
| `accounts list-groups` | Returns sorted tenant group names for a group administrator with `groups.permissions.manage`. Other callers see their own groups. |
| `accounts delete-group $name` | Deletes a runtime-managed group and its direct and provider-managed assignments. Requires a writable request and authority to manage the group and its grants. |

Verify CSRF before changing groups.

## accounts has_permission permission

Pass a concrete permission name. The result is true when the current account has the exact grant, a matching namespace grant such as `tickets.*`, or the global grant `*`. Signed-out users have no grants. For example, use `[accounts has_permission tickets.review]` to decide whether to show a review link. Protect the destination route with `{"access":{"permission":"tickets.review"}}`. The handler sees its permissions as of the start of the request.

## accounts add_group_member group user_id
## accounts remove_group_member group user_id

Use these commands from an `groups.manage` route on a same-origin POST to the current live revision. Supply an existing user ID in this app and a group declared in its `etc/config.ini`. Both commands return an empty string on success and may be repeated.

```ini
[groups]
admin = owner@example.com
reviewers =

[permissions]
admin = *
reviewers = tickets.review
```

`accounts add_group_member reviewers $member_id` assigns the role. Runtime assignments survive relaunch and disappear when the group is removed. Email addresses listed in config grant membership independently. Edit config to revoke those memberships or to change the bootstrap administrator.

Smoke validation grants the sample user the route's required permission. Membership changes are simulated for POST routes requiring `groups.manage`.
