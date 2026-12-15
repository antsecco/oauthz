// Compile-time checks of the generated types: `npm run typecheck` fails if any
// line marked @ts-expect-error compiles, or if a correct call does not.
import { it } from "node:test";
import type { Item, Oauthz, Result } from "../src/index.ts";

export async function typed(client: Oauthz) {
  const org = await client.api.orgsCreate({ body: { slug: "acme", name: "Acme" } });
  const id: string = org.id;
  await client.api.projectsCreateApp({ id, body: { name: "Shop", app_type: "spa", redirect_uris: ["https://shop.example/cb"] } });
  await client.api.orgsList();
  await client.call("orgsList", { query: { limit: 10 } });
  const page: Result<"orgsList"> = await client.api.orgsList({ query: { after: "x" } });
  const next: string | null = page.next;
  const app: Item<"projectsListApps"> = (await client.api.projectsListApps({ id })).apps[0];
  const name: string = app.name;
  void [next, name];
  // Patch fields take null to clear them.
  await client.api.projectsUpdateApp({ id, body: { description: null } });
  // User creation takes the user's names.
  await client.api.usersCreate({ body: { username: "alice", email: "alice@example.com" } });
  await client.api.usersCreate({ body: { username: "bob" } });
  await client.api.usersCreate({ body: { email: "carol@example.com" } });
  // Settings read can be edited and written back.
  const settings = await client.api.tenantGetSettings();
  await client.api.tenantPutSettings({ body: { ...settings, password_min_length: 12 } });
  // A bearer caller has no current browser session; impersonation names the actor.
  const sessions = await client.api.meSessions();
  const current: string | null = sessions.current;
  const actor: string | undefined = sessions.sessions[0].impersonated_by?.actor_id;
  void [current, actor];

  // @ts-expect-error a required body is missing
  await client.api.orgsCreate();
  // @ts-expect-error a required path parameter is missing
  await client.api.orgsGetOne({});
  // @ts-expect-error slug must be a string
  await client.api.orgsCreate({ body: { slug: 1, name: "Acme" } });
  const name2 = Math.random() > 0.5 ? ("orgsList" as const) : ("orgsCreate" as const);
  // @ts-expect-error one of the names needs arguments, so they cannot be left out
  await client.call(name2);
  // @ts-expect-error a user needs a username or an email
  await client.api.usersCreate({ body: { display_name: "Nobody" } });
  // @ts-expect-error the one name given cannot be null
  await client.api.usersCreate({ body: { username: null } });
  // @ts-expect-error unknown operation
  await client.call("orgsExplode");
  // @ts-expect-error orgsGetOne does not return a page
  client.paginate("orgsGetOne", { id });
  // @ts-expect-error deleting answers no body
  const gone: string = await client.api.orgsRemove({ id });
  void gone;
}

it("type checks", () => {});
