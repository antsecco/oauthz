# @oauthz/react

Sign-in, sign-out and workspace controls for an oauthz SPA using
`react-oidc-context`.

```sh
npm install @oauthz/react react-oidc-context
```

GitHub releases also include a tarball installable with
`npm install ./oauthz-<version>-react-sdk.tgz`.

```tsx
import type { AuthProviderProps } from "react-oidc-context";
import { AuthProvider } from "react-oidc-context";
import { LoginButton, LogoutButton, RequireLogin, WorkspacePicker } from "@oauthz/react";

const config: AuthProviderProps = {
  authority: window.location.origin,
  client_id: "your oauthz SPA client ID",
  redirect_uri: window.location.origin,
  post_logout_redirect_uri: window.location.origin,
  scope: "openid profile email",
  onSigninCallback(user) {
    const state = user?.state as { returnTo?: string } | undefined;
    const target = new URL(state?.returnTo ?? "/", window.location.origin);
    const path = target.origin === window.location.origin
      ? target.pathname + target.search + target.hash
      : "/";
    window.history.replaceState({}, document.title, path);
  },
};

function AccountPage() {
  return (
    <RequireLogin loading={<p>Checking session…</p>}>
      <WorkspacePicker />
      <LogoutButton />
    </RequireLogin>
  );
}

// Mount once around your application's routes.
function App({ isAccountPage }: { isAccountPage: boolean }) {
  return <AuthProvider {...config}>
    {isAccountPage ? <AccountPage /> : <LoginButton />}
  </AuthProvider>;
}
```

- Register your callback and post-logout URL on a public SPA client. The
  OIDC provider handles Authorization Code with PKCE.
- `LoginButton` and `LogoutButton` accept standard button attributes and
  optional `args` forwarded to the provider's redirect methods.
- Put `RequireLogin` on protected routes. It checks UserInfo on entry and
  when the page comes back into view. A `401` or a definitive refresh
  rejection clears the local user. The guard starts sign-in for a signed-out
  user. Set `loading` or `renderError` to customize its pending or error
  state. Keep your public post-logout page outside the guard.
- `WorkspacePicker` uses the existing same-origin oauthz browser session.
  It reads eligible organizations and projects, saves changes on selection,
  and starts a new OAuth authorization to receive the changed claims. Use a
  tenant-level issuer and client to switch between organizations. For a
  remapped API, set `apiBase` to the management prefix. If an org host or
  explicit `org_id` sets a context, that context takes precedence.
- `RequireLogin` discovers the UserInfo endpoint from the issuer, or takes
  an explicit `userInfoUrl`. If the issuer is on a different origin, allow
  the app's origin in oauthz CORS settings for the UserInfo request.

## Workspace picker with Ant Design

Set `labels` to customize the captions and empty options. Pass
`renderSelect` to render your own controls. The picker renders the captions
and supplies each control's ID, current value, options, disabled state,
and change handler.

```tsx
import { Select } from "antd";
import { WorkspacePicker } from "@oauthz/react";

<WorkspacePicker
  labels={{
    organization: "Company",
    project: "Team",
    noOrganization: "No company",
    noProject: "No team",
  }}
  renderSelect={({ id, value, options, disabled, onChange }) => (
    <Select<string>
      id={id}
      value={value}
      options={options}
      disabled={disabled}
      onChange={onChange}
    />
  )}
/>
```

The renderer receives `kind` (`"organization"` or `"project"`) if the
two controls need different props. An empty string or `undefined` clears
the selection. When omitted, `renderSelect` uses a native select.
