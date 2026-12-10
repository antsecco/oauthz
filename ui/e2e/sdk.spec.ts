import { expect, test } from "@playwright/test";
import { Oauthz, OauthzError } from "../../sdk/typescript/src/index.ts";
import { PAT } from "./helpers";

// The TypeScript SDK (sdk/typescript) against the running server: its
// generated paths, arguments and responses match what the API serves.
test("the TypeScript SDK manages orgs, projects and apps, pages through lists and surfaces problems", async () => {
  const baseUrl = test.info().project.use.baseURL!;
  const client = new Oauthz({ baseUrl, token: PAT() });

  const slug = `sdk${Date.now()}`;
  const org = await client.api.orgsCreate({ body: { slug, name: "SDK" } });
  expect(org.slug).toBe(slug);
  expect((await client.api.orgsGetOne({ id: org.id })).name).toBe("SDK");
  expect((await client.api.orgsUpdate({ id: org.id, body: { name: "SDK Inc" } })).name).toBe("SDK Inc");

  const project = await client.api.projectsCreateProject({ body: { org_id: org.id, slug: "sdk", name: "SDK" } });
  const names = ["One", "Two", "Three"];
  for (const name of names) {
    await client.api.projectsCreateApp({ id: project.id, body: { name, app_type: "spa", redirect_uris: ["https://sdk.example/cb"] } });
  }
  const seen: string[] = [];
  for await (const app of client.paginate("projectsListApps", { id: project.id, query: { limit: 2 } })) seen.push(app.name);
  expect(seen.toSorted()).toEqual(names.toSorted());

  const anonymous = new Oauthz({ baseUrl });
  const denied = await anonymous.api.orgsGetOne({ id: org.id }).catch((e: unknown) => e);
  expect(denied).toBeInstanceOf(OauthzError);
  expect((denied as OauthzError).status).toBe(401);

  await client.api.projectsDeleteProject({ id: project.id });
  expect(await client.api.orgsRemove({ id: org.id })).toBeUndefined();
  const gone = await client.api.orgsGetOne({ id: org.id }).catch((e: unknown) => e);
  expect((gone as OauthzError).status).toBe(404);
  expect((gone as OauthzError).code).toBe("not_found");
});
