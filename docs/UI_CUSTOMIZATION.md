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

Branding is a set of optional fields. Set it in the admin console (**Sign-in → Login &
sessions → Branding** for the tenant, or an organization's **Branding** tab),
or through the management API:

```bash
curl -s -X PATCH -H "authorization: Bearer $PAT" -H 'content-type: application/json' \
  https://auth.example.com/api/v1/tenant -d @- <<'EOF'
{
  "branding": {
    "display_name": "Acme",
    "logo_url": "https://cdn.acme.example/logo.svg",
    "logo_dark_url": "https://cdn.acme.example/logo-white.svg",
    "logo_link_url": "https://acme.example/",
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
| `logo_link_url` | Link target for either logo variant or the default mark. Use an HTTP(S) URL or a path beginning with `/`. Leave it empty to inherit. The built-in target is `/`. |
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

Each layer overrides only the fields it sets. To inherit a field, leave it
out or send `null`: an empty string `""` is a value, and overrides the
parent's. The console sends `null` for empty inputs.
- `texts` merge key by key, so an organization can change one string and keep
  the tenant's others.
- `custom_css` accumulates: an organization's CSS comes after its parent's.
  The 64 KiB limit also applies to the combined stylesheet: if all layers
  together exceed it, none of the custom CSS is served.

An organization's look appears on its own host. A root organization has a
subdomain (`corp.acme.auth.example.com`); any organization, nested ones
included, can have a verified custom domain (`login.acme-emea.io`). See
Tenancy in [FEATURES.md](FEATURES.md). The UI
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

The UI goes through the user's languages in browser order. For each one it
uses an exact match (`pt-BR`) first, then the base language (`pt`). Only when
none of the user's languages has the key does it use `en`, then the built-in
English text. A user whose browser asks for `fr-CA` and then `de` therefore
sees your German text before your English text. A key you don't set keeps the built-in text,
so you can translate a few strings or all of them.

These keys cover the sign-in, registration, password reset, verification,
enrolment, recovery and consent pages. `method.<name>` labels the buttons
for choosing a second step, and `scope.<scope>` describes a permission on
the consent page; any other scope you define can be given a `scope.` text
too. The account pages and the admin
console are in English only.

| Key | Default text |
|---|---|
| `consent.allow` | Allow |
| `consent.as` | You are signed in as |
| `consent.details` | Requested permissions (label of the authorization details list) |
| `consent.deny` | Deny |
| `consent.wants` | wants to |
| `enroll.explain` | Your organization requires a second step when you sign in. Scan this code with an authenticator app, then enter the 6-digit code it shows. |
| `enroll.manual` | Can't scan? Enter the key manually |
| `enroll.submit` | Verify and continue |
| `enroll.title` | Set up two-step verification |
| `login.cancel` | Cancel and return to the application |
| `login.code` | Code |
| `login.code_sent` | If an account exists for this address, we sent it a code and a sign-in link. Enter the code, or open the link in this browser. |
| `login.code_sent_you` | We sent you a code. |
| `login.continue` | Continue |
| `login.continue_to` | to continue to |
| `login.denied` | You cannot sign in here. |
| `login.email` | Email |
| `login.email_code` | Email me a sign-in code |
| `login.email_explain` | We'll email a code to your verified address. |
| `login.expired` | This sign-in link has expired. Please start again from the application. |
| `login.forgot` | Forgot your password? |
| `login.help` | Help |
| `login.no_account` | No account? |
| `login.no_flow` | Start signing in from the application you want to use, or open your account. |
| `login.no_methods` | No sign-in method is available for your account. Contact your administrator. |
| `login.or` | or |
| `login.other_method` | or use |
| `login.passkey` | Sign in with a passkey |
| `login.password` | Password |
| `login.privacy` | Privacy |
| `login.reauth` | Please confirm it's you to continue. |
| `login.recovery_code` | Recovery code |
| `login.register` | Create one |
| `login.resend` | Send a new code |
| `login.send_code` | Email me a code |
| `login.send_code_btn` | Send code |
| `login.signing_in_as` | Signing in as |
| `login.sms_explain` | We'll text a code to your verified phone. |
| `login.submit` | Sign in |
| `login.terms` | Terms |
| `login.to_account` | Sign in to your account |
| `login.use_passkey` | Use your passkey |
| `login.use_password` | Use a password instead |
| `login.username` | Email or username |
| `login.verify` | Verify |
| `login.verify_title` | Verify it's you |
| `method.email_otp` | Code by email |
| `method.passkey` | Passkey or security key |
| `method.password` | Password |
| `method.recovery_code` | Recovery code |
| `method.sms_otp` | Code by text message |
| `method.totp` | Authenticator app |
| `recovery.explain` | If you lose your device, each of these codes signs you in once. Store them somewhere safe; they won't be shown again. |
| `recovery.saved` | I have saved these codes |
| `recovery.title` | Save your recovery codes |
| `register.back` | I already have an account |
| `register.email` | Email |
| `register.family_name` | Last name |
| `register.given_name` | First name |
| `register.password` | Password |
| `register.password_hint` | Use a long password you don't use anywhere else. |
| `register.submit` | Create account |
| `register.title` | Create your account |
| `reset.back` | Back to sign in |
| `reset.done` | Your password was changed. Sign in with the new one. |
| `reset.hint` | Use a long password you don't use anywhere else. |
| `reset.new_password` | New password |
| `reset.send` | Email me a code |
| `reset.sent` | If the account has a verified email address, we sent it a code. |
| `reset.submit` | Set new password |
| `reset.title` | Reset your password |
| `scope.email` | See your email address |
| `scope.oauthz:api` | Manage your account and organizations on your behalf |
| `scope.offline_access` | Stay signed in (refresh access while you are away) |
| `scope.openid` | Sign you in |
| `scope.phone` | See your phone number |
| `scope.profile` | See your name and profile picture |
| `verify.explain` | Confirm your email address to finish signing in. |
| `verify.send` | Send code |
| `verify.sent` | We sent a code to your email address. |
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
One build serves the whole instance, every tenant and organization; branding
still differs per tenant and organization on top of it.
oauthz serves whatever is in `OAUTHZ_UI_DIR` under `/ui`, and falls back to
`index.html` for unknown paths. The container image points `OAUTHZ_UI_DIR` at
`/usr/share/oauthz/ui`.

1. Change the app in [`ui/`](../ui) (React, TypeScript, Vite). For example,
   restructure the sign-in page, add pages or change the layout.
   `make ui-dev` runs it with live reload against a local server; see
   [BUILDING.md](BUILDING.md).
2. `make ui` (or `npm run build` in `ui/`) writes `ui/dist`.
3. Serve it: set `OAUTHZ_UI_DIR` to that directory, or build an image from
   the Dockerfile, which copies `ui/dist` into place.

Your UI must keep two things the server relies on:
- **`/ui/login?flow=<id>`** handles sign-in. The server sends browsers there
  to sign in. The page drives the flow through the
  [login flow API](API.md#login-flow-api) (`GET /login/flows/{id}`, then
  `POST /login/flows/{id}/<step>`).
- The flow and session cookies are bound to the oauthz host. So the UI must
  be served by oauthz on that host (or through a proxy on the same origin);
  for a single sign-in page on another domain, see
  [A login page on another origin](#a-login-page-on-another-origin).

Without `OAUTHZ_UI_DIR`, oauthz serves `./ui/dist` if it contains an
`index.html`. Only when neither exists does it use a minimal built-in sign-in
page at `/login?flow=<id>`. That page has no branding, account pages or console.

Branding still applies to your own build if it keeps
[`ui/src/lib/branding.ts`](../ui/src/lib/branding.ts), which loads
`/api/v1/branding` and applies it.

### A login page on another origin

A tenant can keep its sign-in page somewhere else, for example on its own
marketing site, by setting `custom_login_url` (**Custom login page URL** in
the tenant's branding). It must be an `https` URL (or `http://localhost` for
development) without a fragment, or a path on the oauthz host. Only the
tenant can set it: users belong to the whole tenant, so an organization must
not be able to collect their passwords on a page of its own.

Every sign-in, from `/oauth/authorize`, `/login/start` or the hosted login
page, then goes to

```
<custom_login_url>?flow=<id>&issuer=<issuer>#handle=<handle>
```

Your page:

1. Reads `flow` and `issuer` from the query and `handle` from the fragment
   (the fragment is never sent to a server, so it stays out of logs and
   `Referer` headers).
2. Calls `GET <issuer>/login/flows/<flow>` and `POST
   <issuer>/login/flows/<flow>/<step>` with the header
   `X-OAuthz-Flow-Handle: <handle>`, without credentials. CORS allows only
   the origin of `custom_login_url`.
3. When an answer has `"status": "complete"`, sends the browser to its
   `redirect_to` (`<issuer>/login/flows/<flow>/resume`).

oauthz shows a short "Continue as …" page there; when the user confirms,
it creates the session and redirects to the app. It finishes only for the
browser holding the flow's cookie, which was set before the browser left
for your page, and only after that browser's user confirmed the account: a
leaked handle can drive the steps, but can neither sign anyone in nor sign
a browser in to the handle holder's account. Once a handle has driven a
flow, no other way of finishing it (oauthz's own sign-in page included)
skips that confirmation.

Federation errors and form errors are shown on oauthz's own sign-in page.
A browser that comes back to oauthz with steps still to do (after
federation, for example) is sent on to your page with the same handle.

Passkeys cannot be completed from a custom page on another origin. oauthz
verifies a passkey ceremony only against its own issuer origin (and, when
the tenant sets a shared passkey domain, `https://` that domain); listing
your page's origin under WebAuthn related origins does not make oauthz
accept it. Leave passkeys to oauthz's own page, or host your custom page
on one of those origins.

## Paths

The UI is served under `/ui` by default. To move it, for example to
`/console`, set `OAUTHZ_ROUTE_UI=/console` (or map it in `OAUTHZ_ROUTES`).
Links, redirects and cookies follow the new path, and the UI finds its API
through the same mapping. See Routes in [OPERATIONS.md](OPERATIONS.md#routes)
and the settings in [CONFIGURATION.md](CONFIGURATION.md).
