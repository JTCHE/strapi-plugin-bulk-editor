# Security Policy

## Supported versions

| Version | Supported |
| ------- | --------- |
| 0.1.12 and later | Yes |
| 0.1.11 and earlier | No |

## Reporting a vulnerability

Please report security issues privately, not in a public issue.

- Open a private advisory at
  https://github.com/JTCHE/strapi-plugin-bulk-editor/security/advisories/new, or
- Email hi@jchd.me.

You will get an acknowledgement within a few days. Once a fix is released, you
are credited in the advisory unless you prefer to stay anonymous.

## Known advisories

### Missing authentication on plugin routes (CWE-306) — fixed in 0.1.12

In 0.1.11 and earlier, `POST /bulk-editor/bulk-update` and
`POST /bulk-editor/get-populated` were registered with `auth: false` and no
permission check. Anyone who could reach the Strapi server could read and
overwrite any entry of any content type without an account, including
`admin::user` and `plugin::users-permissions.user`, which exposed password
hashes and password-reset tokens and allowed admin account takeover.

Both routes now require an authenticated admin and enforce the same
content-manager read/update/publish permissions, field sanitisation, and output
sanitisation as the native edit view. Upgrade to 0.1.12.
