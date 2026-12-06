# Google sign-in

Include `google` in the account mount’s `enabled_flows`. Set `default_flow` to `google` to lead with **Continue with Google** on both login and registration. To link to sign-in from an app page, call `accounts google_login $return_to` with a local destination such as `/trips`. The command returns a dictionary with `enabled` and `login_url`. When `enabled` is true, use `login_url` as the link destination. When Google sign-in is unavailable, the URL is empty. [Handler and template example](ttrek-web-user.md#accounts-google_login-return_to)

## Connect the app

1. Open **App settings → Google sign-in** on the HTTPS preview. Copy the **Authorized redirect URI**. It includes the account mount prefix. For instance, an account mount at `/members` uses `/members/google/callback`.
2. In Google Cloud, choose a Web application OAuth client, configure its consent audience and test users if required, and add the exact URI to its authorized redirect URIs.
3. Save the **Client ID** and **Client secret** in App settings. Choose **Try sign-in** to open the account login page.

Disconnecting Google hides the sign-in option and preserves existing account links.

## Signing in and linking accounts

Members with a verified Gmail address or a verified address managed by Google Workspace can proceed directly. For other addresses, the member must enter an email code on each Google sign-in. Members with two-factor authentication enabled must also complete their authenticator challenge.

A first Google sign-in can create a passwordless account. To use Google with an existing account, sign in to that account and choose **Link Google account**. Confirm the current password, or use a recent email code for a passwordless account. Each account can link one Google identity. Linking preserves the account’s existing email address.

Before switching an existing site to Google alone, ask members to link their account while they can still use their current sign-in method. The package requires an explicit link for an existing address.

Unlinking Google requires another usable method. Confirm an enabled account password, or use a fresh email sign-in code when email login is available and the account has no usable password. Unlinking signs out other sessions. Members can set a password only on mounts that enable password login. Recent email or linked Google proof lasts five minutes for passwordless account changes.
