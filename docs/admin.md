# Account and group administration

Mount the private admin console alongside accounts. Its default `console/admin` dashboard lists **Manage users** for active, verified users with both `admin_dashboard.manage` and `users.manage`. Account navigation includes a link to each authorized console. The directory is the `user/manage_accounts` widget and runs at the console’s detail URL.

The directory shows every registered account in the current tenant, with 50
accounts per page. Choose **Recently signed in** (the default), **Recently
active**, or **Newest registrations**. Each order is descending with the user ID
breaking ties, and pagination retains the chosen order:

- First name when available, masked email (for example, `m•••@example.com`)
  and optional username, with inactive/unverified status labels. The directory
  omits surnames and never substitutes a display name for a missing first name.
- Registration date, last successful sign-in, and last visit in UTC.
  A timestamp that has not been recorded displays **Not recorded**.
- Whether authenticator MFA is enabled. An unfinished setup is still Off.
- Configured groups matched to the account's current email. These assignments
  remain visible for inactive/unverified accounts, whose grants are ineffective.

Pending registrations that have not become accounts are not part of the list.
The directory accepts GET requests. Its response to POST is 405. It does not expose password hashes,
authenticator secrets, session tokens or accounts from another tenant. Responses
are private and uncached. Query parameters accept a positive `page` number and
`sort=last_login`, `sort=last_visit`, or `sort=registered`.

## Manage groups

The `user/manage_groups` detail widget requires `groups.permissions.manage`. Create a group, grant or revoke permissions, and assign or remove registered accounts by email. You can delete a UI-created group with its assignments. The reserved `admin` group is read-only. The editor can delegate permissions it holds, including a namespace it controls. The global wildcard is reserved for host configuration.

Configured groups retain their configured membership. A grant or revocation entered through the UI overrides the configured grant for that group on subsequent syncs. Removing a configured group removes its overrides. UI-created groups and assignments survive configuration sync. Pick distinct names for configured and UI-created groups. Removing a runtime assignment leaves access from other groups or a configured email effective.

Changes use a session-bound same-origin POST and the revision shown on the form. A stale form asks you to reload. New grants and revocations affect existing sessions on the next request.

Run the explicit package `initdb` maintenance step when deploying this version
to install the group ownership, grant override and revision tables and the directory indexes. Requests do
not create schema or synchronize access configuration.

Successful password-only login records `last_login_at`; with MFA, it is recorded
only after the authenticator succeeds. Failed attempts and session rotation for
password or MFA settings do not change the sign-in timestamp.

`current_user` and the shared account HTTP handler call `record_visit` after
resolving an active authenticated session. This updates `last_seen_at` at most
once per minute per tenant/user, using a conditional database update across
workers. Hosts already calling `current_user` for navigation or authorization
need no additional hook. It measures authenticated request activity, not how
long a tab stays open. Looking up another user's profile does not mark them active.
