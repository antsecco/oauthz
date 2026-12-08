# Customizing the UI

oauthz serves one hosted UI: the sign-in pages, the account pages and the admin
console. Each tenant, and each organization within a tenant, can set its own
look without rebuilding anything. This guide covers what you can change, how
to change it, and the limits.

| You want to | Use | Section |
|---|---|---|
| Show your name, logo and colours | Branding settings | [Branding](#branding) |
| Give one organization its own look | Branding on that org | [Inheritance](#inheritance-tenant-and-organizations) |
| Change the wording, or translate it | `texts` | [Texts and translations](#texts-and-translations) |
| Restyle beyond the colour settings | `custom_css` | [Custom CSS](#custom-css) |
| Replace the UI entirely | Your own build in `OAUTHZ_UI_DIR` | [Your own UI](#your-own-ui) |
| Serve the UI under another path | `OAUTHZ_ROUTE_UI` | [Paths](#paths) |

## Branding

Branding is a set of optional fields. Set it in the admin console (**Tenant →
Branding**, or an organization's **Edit**), or through the management API:

```bash
curl -s -X PATCH -H "authorization: Bearer $PAT" -H 'content-type: application/json' \
  https://auth.example.com/api/v1/tenant -d @- <<'EOF'
{
  "branding": {
    "display_name": "Acme",
    "logo_url": "https://cdn.acme.example/logo.svg",
    "logo_dark_url": "https://cdn.acme.example/logo-white.svg",
    "favicon_url": "https://cdn.acme.example/favicon.png",
    "theme": {
      "primary_color": "#4f46e5",
      "border_radius": "6px",
      "font_family": "Inter, system-ui, sans-serif",
      "dark": { "primary_color": "#818cf8", "background_color": "#0f1020" }
    },
    "terms_url": "https://acme.example/terms",
    "privacy_url": "https://acme.example/privacy",
    "support_email": "help@acme.example",
    "hide_powered_by": true
  }
}
EOF
```

The `branding` object you send **replaces** the stored one, so send every
field you want to keep. The console's editor does this for you. Organizations
are changed the same way, with `PATCH /api/v1/orgs/{id}`. A super admin can
also set a tenant's branding with `PATCH /api/v1/system/tenants/{id}`.

| Field | What it does |
|---|---|
| `display_name` | The name shown on the sign-in page. |
| `logo_url`, `logo_dark_url` | The logo, and the one to use when the user's system is in dark mode. Without a logo, the oauthz mark is shown. |
| `favicon_url` | The browser tab icon. |
| `theme` | Colours, font and corner radius; see [Theme](#theme). |
| `custom_css` | Extra CSS; see [Custom CSS](#custom-css). |
| `texts` | Your wording, per language; see [Texts and translations](#texts-and-translations). |
| `terms_url`, `privacy_url` | Links shown on the sign-in page. |
| `support_email` | A help address shown on the sign-in page. |
| `hide_powered_by` | `true` hides "Secured by oauthz" on the sign-in page. |

Image and link fields take an `https://` or `http://` URL, a path on the same
host (`/static/logo.svg`) or a `data:image/…` URL, up to 2048 characters.
Anything else is refused with `400`, so nothing can inject script or markup.

### Theme

| Field | CSS variable | Default (light / dark) |
|---|---|---|
| `primary_color` | `--primary`, and also `--accent` (links, focus rings) | `#1c1917` / `#f59e0b` (accent `#b45309` / `#f59e0b`) |
| `background_color` | `--bg` | `#f6f7fb` / `#0b0d12` |
| `text_color` | `--text` | `#111827` / `#e5e7eb` |
| `error_color` | `--danger` | `#dc2626` |
| `font_family` | `--font` | the system font stack |
| `border_radius` | `--radius` | `10px` |
| `dark` | the same fields, used when the user's system prefers dark mode | |

Setting `primary_color` puts white text on primary buttons. For a light
primary colour, set `--on-primary` in [custom CSS](#custom-css) to a dark
colour so the button text stays readable. Each value is a plain CSS value
(at most 200 characters, without `;`, `{`, `}`, `<`, `>`, `"` or `\`).

`font_family` can only name fonts the user already has, such as system fonts
or fonts installed on their device. Custom CSS can't load web fonts, because
`url()` and `@import` are refused (see below).

## Inheritance: tenant and organizations

The branding a page shows depends on the host it is served from. oauthz
starts with its defaults, then applies the tenant's branding, then each
organization from the root down to the one the host belongs to:

```
defaults ← tenant ← root org ← … ← org
```

Each layer overrides only the fields it sets. Leave a field empty to inherit
it.
- `texts` merge key by key, so an organization can change one string and keep
  the tenant's others.
- `custom_css` accumulates: an organization's CSS comes after its parent's.

An organization's look appears on its own host: its subdomain
(`corp.acme.auth.example.com`) or a verified custom domain
(`login.acme-emea.io`); see Tenancy in [FEATURES.md](FEATURES.md). The UI
reads the result from `GET /api/v1/branding` when it loads, so a change shows
on the next page load.

## Texts and translations

`texts` maps a language to message keys and your text for them:

```json
{
  "texts": {
    "en": { "login.submit": "Continue", "login.forgot": "Can't sign in?" },
    "de": { "login.submit": "Weiter", "login.password": "Passwort" },
    "pt-BR": { "login.submit": "Continuar" }
  }
}
```

The UI picks the user's languages in browser order. For each language it uses
an exact match (`pt-BR`) first, then the base language (`pt`), then `en`,
then the built-in English text. A key you don't set keeps the built-in text,
so you can translate a few strings or all of them.

These keys cover the sign-in, registration, password reset, verification,
enrolment, recovery and consent pages. The account pages and the admin
console are in English only.

| Key | Default text |
|---|---|
| `consent.allow` | Allow |
| `consent.as` | You are signed in as |
| `consent.deny` | Deny |
| `consent.wants` | wants to |
| `enroll.explain` | Scan this QR code with an authenticator app, then enter the 6-digit code. |
| `enroll.manual` | Can't scan? Enter this key manually |
| `enroll.submit` | Verify and continue |
| `enroll.title` | Set up an authenticator |
| `login.cancel` | Cancel |
| `login.code` | Code |
| `login.code_sent` | Code sent. |
| `login.code_sent_you` | We sent you a code. |
| `login.continue` | Continue |
| `login.continue_to` | to continue to |
| `login.denied` | You don't have access to this application. |
| `login.email` | Email |
| `login.email_code` | Email me a code |
| `login.email_explain` | Enter the code we emailed you. |
| `login.expired` | This sign-in link has expired. Go back to the application and try again. |
| `login.forgot` | Forgot password? |
| `login.help` | Need help? |
| `login.no_account` | Don't have an account? |
| `login.no_flow` | Start signing in from the application you want to use. |
| `login.no_methods` | No sign-in methods are enabled. |
| `login.or` | or |
| `login.other_method` | Use another method |
| `login.passkey` | Sign in with a passkey |
| `login.password` | Password |
| `login.privacy` | Privacy |
| `login.reauth` | Confirm it's you to continue. |
| `login.recovery_code` | Use a recovery code |
| `login.register` | Create account |
| `login.resend` | Resend code |
| `login.send_code` | Send a code |
| `login.send_code_btn` | Send code |
| `login.signing_in_as` | Signing in as |
| `login.sms_explain` | Enter the code we texted you. |
| `login.submit` | Sign in |
| `login.terms` | Terms |
| `login.to_account` | to your account |
| `login.use_passkey` | Use a passkey |
| `login.use_password` | Use password |
| `login.username` | Email or username |
| `login.verify` | Verify |
| `login.verify_title` | Verify it's you |
| `recovery.explain` | Store these codes somewhere safe. Each can be used once if you lose your authenticator. |
| `recovery.saved` | I've saved them |
| `recovery.title` | Save your recovery codes |
| `register.back` | Back to sign in |
| `register.email` | Email |
| `register.family_name` | Last name |
| `register.given_name` | First name |
| `register.password` | Password |
| `register.password_hint` | At least 12 characters. |
| `register.submit` | Create account |
| `register.title` | Create your account |
| `reset.back` | Back to sign in |
| `reset.done` | Your password has been changed. You can sign in now. |
| `reset.hint` | Enter your email and we'll send you a link to reset your password. |
| `reset.new_password` | New password |
| `reset.send` | Send reset link |
| `reset.sent` | If an account exists for that address, we've sent a reset link. |
| `reset.submit` | Change password |
| `reset.title` | Reset your password |
| `verify.explain` | Confirm your email address to continue. |
| `verify.send` | Send code |
| `verify.sent` | We sent a code to your email. |
| `verify.title` | Verify your email |

The UI's source defines each key with its default text, as
`t("key", "default")` under [`ui/src`](../ui/src).

## Custom CSS

`custom_css` is added after the built-in stylesheet, so your rules win. The
simplest change is to override the theme's CSS variables:

```css
:root {
  --surface: #fffdf7;      /* cards, inputs */
  --border: #e7e1d2;
  --muted: #7c7466;        /* secondary text */
  --on-primary: #1c1917;   /* text on primary buttons, for a light --primary */
}
@media (prefers-color-scheme: dark) {
  :root { --surface: #1a1814; --border: #2f2a22; }
}
.auth-card { box-shadow: 0 10px 30px rgb(0 0 0 / 8%); }
.btn.primary { text-transform: uppercase; letter-spacing: .04em; }
```

| Variable | Used for |
|---|---|
| `--primary`, `--on-primary` | primary buttons and their text |
| `--accent` | links, focus rings, hover borders |
| `--bg`, `--surface` | the page and the cards and inputs on it |
| `--text`, `--muted` | text and secondary text |
| `--border` | borders |
| `--danger`, `--success`, `--warning` | messages and states |
| `--font`, `--mono`, `--radius` | fonts and corner radius |

On the sign-in pages, useful classes include `.auth-wrap` (the page),
`.auth-card` (the card), `.auth-foot` (the links under it), `.powered-by`,
`.method-list` (sign-in methods), `.divider`, `.btn`, `.btn.primary`,
`.alert` and `label.field`. Class names can change between releases. The
CSS variables are the stable part, so prefer them.

Custom CSS is refused with `400` if it could load a resource or run script:
- `url()`, `@import`, `image-set()` and similar functions;
- markup (`<style>`, `<script>`, `<!--`) and `javascript:`;
- backslash escapes;
- anything over 64 KiB.

Without these limits, a stylesheet could send page content (a CSRF token, say)
to another server. To show an image, use the logo and favicon fields.

While someone is impersonating a user, custom CSS is switched off. That way
it can't hide the impersonation banner.

## Your own UI

To go further than branding, build the UI yourself and have oauthz serve it.
oauthz serves whatever is in `OAUTHZ_UI_DIR` under `/ui`, and falls back to
`index.html` for unknown paths. The container image points `OAUTHZ_UI_DIR` at
`/usr/share/oauthz/ui`.

1. Change the app in [`ui/`](../ui) (React, TypeScript, Vite). For example,
   restructure the sign-in page, add pages or change the layout.
   `make ui-dev` runs it with live reload against a local server; see
   [BUILDING.md](BUILDING.md).
2. `npm run build` writes `ui/dist`.
3. Serve it: set `OAUTHZ_UI_DIR` to that directory, or build an image from
   the Dockerfile, which copies `ui/dist` into place.

Your UI must keep two things the server relies on:
- **`/ui/login?flow=<id>`** handles sign-in. The server sends browsers there
  to sign in. The page drives the flow through the
  [login flow API](API.md#login-flow-api) (`GET /login/flows/{id}`, then
  `POST /login/flows/{id}/<step>`).
- The flow and session cookies are bound to the oauthz host. So the UI must
  be served by oauthz on that host (or through a proxy on the same origin),
  not from another domain.

Without `OAUTHZ_UI_DIR`, oauthz uses a minimal built-in sign-in page at
`/login?flow=<id>`. That page has no branding, account pages or console.

Branding still applies to your own build if it keeps
[`ui/src/lib/branding.ts`](../ui/src/lib/branding.ts), which loads
`/api/v1/branding` and applies it.

The `custom_login_url` field (**Custom login page URL** in the console) is
stored, but the server doesn't use it yet: it doesn't send browsers to that
address. To change the sign-in page today, use your own build as described
above.

## Paths

The UI is served under `/ui` by default. To move it, for example to
`/console`, set `OAUTHZ_ROUTE_UI=/console` (or map it in `OAUTHZ_ROUTES`).
Links, redirects and cookies follow the new path, and the UI finds its API
through the same mapping. See Routes in [OPERATIONS.md](OPERATIONS.md#routes)
and the settings in [CONFIGURATION.md](CONFIGURATION.md).
