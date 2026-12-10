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

  // @ts-expect-error a required body is missing
  await client.api.orgsCreate();
  // @ts-expect-error a required path parameter is missing
  await client.api.orgsGetOne({});
  // @ts-expect-error slug must be a string
  await client.api.orgsCreate({ body: { slug: 1, name: "Acme" } });
  // @ts-expect-error unknown operation
  await client.call("orgsExplode");
  // @ts-expect-error orgsGetOne does not return a page
  client.paginate("orgsGetOne", { id });
  // @ts-expect-error deleting answers no body
  const gone: string = await client.api.orgsRemove({ id });
  void gone;
}

it("type checks", () => {});
