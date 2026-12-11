import { StrictMode, useCallback, useEffect, useState } from "react";
import { createRoot } from "react-dom/client";
import { createBrowserRouter, Navigate, Outlet } from "react-router";
import { RouterProvider } from "react-router/dom";
import "./styles.css";
import { loadBranding } from "./lib/branding";
import { api, ApiError } from "./lib/api";
import { canAdmin, type Me, MeContext, useMe } from "./lib/me";
import { Alert, Loading } from "./components/ui";
import { ImpersonationBanner, ImpersonationBannerLoader } from "./components/Impersonation";
import Login from "./login/Login";
import Invite from "./login/Invite";
import Device from "./login/Device";
import Ciba from "./login/Ciba";
import Setup from "./setup/Setup";
import { pub, routes } from "./lib/routes";
import { accountRoutes, AccountShell } from "./account/Account";
import { consoleRoutes, ConsoleShell } from "./console/Console";

/** Loads `/api/v1/me` (redirecting to sign-in if there is no session). */
function Authed() {
  const [me, setMe] = useState<Me | null>(null);
  const [error, setError] = useState<string | null>(null);
  const reload = useCallback(() => {
    api
      .get<Me>("/api/v1/me")
      .then(setMe)
      .catch((e) => {
        if (!(e instanceof ApiError && e.status === 401)) setError((e as Error).message);
      });
  }, []);
  useEffect(reload, [reload]);
  if (error) return <div className="auth-wrap"><div className="auth-card"><Alert>{error}</Alert></div></div>;
  if (!me) return <Loading />;
  return (
    <MeContext.Provider value={{ me, reload }}>
      {me.impersonation ? <ImpersonationBanner imp={me.impersonation} /> : null}
      <Outlet />
    </MeContext.Provider>
  );
}

function Home() {
  const { me } = useMe();
  return <Navigate to={canAdmin(me) ? "/console" : "/account"} replace />;
}

/** The console is for people who administer something; others get their account. */
function ConsoleGate() {
  const { me } = useMe();
  return canAdmin(me) ? <ConsoleShell /> : <Navigate to="/account" replace />;
}

function NotFound() {
  return (
    <div className="auth-wrap">
      <div className="auth-card stack">
        <h1>Page not found</h1>
        <a className="btn primary" href={pub("/ui/")}>Go home</a>
      </div>
    </div>
  );
}

const router = createBrowserRouter(
  [
    {
      path: "/login",
      element: (
        <>
          <ImpersonationBannerLoader />
          <Login />
        </>
      ),
    },
    { path: "/invite", element: <Invite /> },
    { path: "/device", element: <Device /> },
    { path: "/ciba", element: <Ciba /> },
    { path: "/setup", element: <Setup /> },
    {
      element: <Authed />,
      children: [
        { index: true, element: <Home /> },
        { path: "/account", element: <AccountShell />, children: accountRoutes },
        { path: "/console", element: <ConsoleGate />, children: consoleRoutes },
      ],
    },
    { path: "*", element: <NotFound /> },
  ],
  { basename: routes.ui },
);

void loadBranding().then(() => {
  createRoot(document.getElementById("root")!).render(
    <StrictMode>
      <RouterProvider router={router} />
    </StrictMode>,
  );
});
