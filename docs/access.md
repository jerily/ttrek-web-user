# Groups and permissions

Mount `ttrek-web-user`. In a generated app, the owner chooses the administrator in **App settings → Administrator**. Use `etc/config.ini` to give other groups the permissions they need.

```ini
[groups]
editors = mira@example.com, rowan@example.com
moderators = alex@example.com

[permissions]
editors = wiki.edit, blog.edit
moderators = forum.moderate
```

Group names use lowercase letters, digits, underscores and hyphens. Permission names also allow dots and colons. A group can grant individual permissions, a namespace such as `wiki.*`, or all permissions with `*`. An active account with a verified email receives the combined grants of its groups. You can list an address before the person registers.

## Protect a route

Require a concrete permission on both the form and the route that saves it. For example, put this field on each route that requires forum moderation.

```json
{"access": {"permission": "forum.moderate"}}
```

Call `accounts has_permission forum.moderate` in a handler to decide whether to show the moderation link. It returns a boolean. For a custom write, verify the submitted form token with `csrf verify $token` before making changes.

## Content editing

The mounted wiki editor requires `wiki.edit` and the blog editor requires `blog.edit`. Each grant applies to every mount of that package in the project. To allow creation, also enable `wiki_allow_create` or `blog_allow_create` on the corresponding mount. The admin console displays **Manage users** to a member with console access and `users.manage`. [User administration](admin.md)

## Change membership

Edit the email list in `etc/config.ini` to change a configured assignment. The new list takes effect when the revised app launches. For an in-app membership form, protect the POST with `groups.manage`, verify the submitted CSRF token, and call `accounts add_group_member editors $user_id` or `accounts remove_group_member editors $user_id`. These commands require a same-origin POST to the current revision. Removing an assignment leaves any access granted by a configured email or another group in effect. [Account commands](ttrek-web-user.md)
