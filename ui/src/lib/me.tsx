import { createContext, useContext } from "react";

export interface MeOrg {
  id: string;
  name: string | null;
  slug: string | null;
  roles: string[];
  admin: boolean;
}

export interface Me {
  principal: { type?: string; id?: string } | string | null;
  tenant_id: string;
  token: { type: string; id?: string };
  user?: {
    id: string;
    username: string | null;
    email: string | null;
    email_verified: boolean;
    phone: string | null;
    phone_verified: boolean;
    display_name: string | null;
    given_name: string | null;
    family_name: string | null;
    locale: string | null;
    picture: string | null;
    state: string;
    created_at: string;
  };
  tenant?: { id: string; slug: string; name: string };
  permissions: { tenant_admin: boolean; audit: boolean; super_admin: boolean };
  orgs?: MeOrg[];
  mfa?: { totp: boolean; passkey: boolean; recovery_codes: boolean; password: boolean };
  session_id?: string | null;
}

export const MeContext = createContext<{ me: Me; reload: () => void } | null>(null);

export function useMe(): { me: Me; reload: () => void } {
  const v = useContext(MeContext);
  if (!v) throw new Error("useMe outside MeContext");
  return v;
}

/** The array under `key`, or the value itself when it is an array. */
export function items<T = any>(data: any, key: string): T[] {
  if (Array.isArray(data)) return data as T[];
  if (data && Array.isArray(data[key])) return data[key] as T[];
  return [];
}

export function displayName(u: { display_name?: string | null; given_name?: string | null; family_name?: string | null; email?: string | null; username?: string | null } | undefined | null): string {
  if (!u) return "";
  return u.display_name || [u.given_name, u.family_name].filter(Boolean).join(" ") || u.email || u.username || "";
}

export function canAdmin(me: Me): boolean {
  return me.permissions.tenant_admin || me.permissions.super_admin || me.permissions.audit || (me.orgs ?? []).some((o) => o.admin);
}
