//! SCIM 2.0 edge cases: discovery, every user attribute and PATCH form,
//! filters, groups (teams) and the errors each handler answers. The main
//! SCIM flow is in `http.rs` (`management_crud_teams_and_scim`).

#[path = "support/openapi.rs"]
mod openapi_check;
#[macro_use]
#[path = "support/harness.rs"]
mod harness;
use harness::*;

use axum::http::{Method, StatusCode};
use serde_json::{Value, json};

const PATCH: &str = "urn:ietf:params:scim:api:messages:2.0:PatchOp";

/// A SCIM client bound to one token.
struct Scim<'a> {
    app: &'a axum::Router,
    token: String,
}

impl Scim<'_> {
    async fn req(&self, m: Method, path: &str, body: Option<Value>) -> (StatusCode, Value) {
        call(self.app, m, BASE, &format!("/scim/v2{path}"), Some(&self.token), body).await
    }
    async fn get(&self, path: &str) -> (StatusCode, Value) {
        self.req(Method::GET, path, None).await
    }
    async fn patch(&self, path: &str, ops: Value) -> (StatusCode, Value) {
        self.req(Method::PATCH, path, Some(json!({"schemas": [PATCH], "Operations": ops}))).await
    }
}

async fn scim_token(app: &axum::Router, su: &str, org: Option<&str>) -> String {
    let body = match org {
        Some(o) => json!({"name": "idp", "org_id": o}),
        None => json!({"name": "idp"}),
    };
    let (s, t) = call(app, Method::POST, BASE, "/api/v1/scim-tokens", Some(su), Some(body)).await;
    assert_eq!(s, StatusCode::CREATED, "{t}");
    t["token"].as_str().unwrap().to_owned()
}

async fn org(app: &axum::Router, su: &str, slug: &str) -> String {
    let (s, o) = call(app, Method::POST, BASE, "/api/v1/orgs", Some(su), Some(json!({"slug": slug, "name": slug}))).await;
    assert_eq!(s, StatusCode::CREATED, "{o}");
    o["id"].as_str().unwrap().to_owned()
}

fn scim_type(v: &Value) -> &str {
    v["scimType"].as_str().unwrap_or_default()
}

#[tokio::test]
async fn scim_discovery_and_tenant_wide_users() {
    let Ctx { app, state, super_token, _guard: _g, .. } = skip_without_db!();
    let su = super_token.as_str();
    let c = Scim { app: &app, token: scim_token(&app, su, None).await };

    // Discovery documents.
    let (s, spc) = c.get("/ServiceProviderConfig").await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(spc["patch"]["supported"], true);
    assert_eq!(spc["bulk"]["supported"], false);
    let (_, rt) = c.get("/ResourceTypes").await;
    let ids: Vec<&str> = rt["Resources"].as_array().unwrap().iter().map(|r| r["id"].as_str().unwrap()).collect();
    assert_eq!(ids, ["User", "Group"]);
    assert!(rt["Resources"][0]["meta"]["location"].as_str().unwrap().ends_with("/scim/v2/ResourceTypes/User"));
    let (_, sch) = c.get("/Schemas").await;
    assert_eq!(sch["totalResults"], 2);
    assert!(sch["Resources"][0]["attributes"].as_array().unwrap().iter().any(|a| a["name"] == "phoneNumbers"));

    // No token, or a wrong one.
    assert_eq!(call(&app, Method::GET, BASE, "/scim/v2/Users", None, None).await.0, StatusCode::UNAUTHORIZED);
    assert_eq!(call(&app, Method::GET, BASE, "/scim/v2/Users", Some("oaz_scim_nope"), None).await.0, StatusCode::UNAUTHORIZED);

    // Create with every attribute; inactive users are created disabled.
    let (s, u) = c
        .req(
            Method::POST,
            "/Users",
            Some(json!({
                "schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"],
                "id": "ignored", "meta": {}, "password": "ignored",
                "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User": {"department": "ignored"},
                "userName": "ada", "externalId": "ext-ada", "displayName": "Ada L.",
                "name": {"givenName": "Ada", "familyName": "Lovelace"},
                "emails": [{"value": "other@example.com"}, {"value": "ada@example.com", "primary": true}],
                "phoneNumbers": [{"value": "+15550100"}], "preferredLanguage": "en-GB", "active": "False",
                "x-unknown": "ignored"
            })),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED, "{u}");
    let ada = u["id"].as_str().unwrap().to_owned();
    assert_eq!(u["userName"], "ada");
    assert_eq!(u["externalId"], "ext-ada");
    assert_eq!(u["displayName"], "Ada L.");
    assert_eq!(u["name"], json!({"givenName": "Ada", "familyName": "Lovelace"}));
    assert_eq!(u["emails"][0]["value"], "ada@example.com");
    assert_eq!(u["phoneNumbers"][0]["value"], "+15550100");
    assert_eq!(u["locale"], "en-GB");
    assert_eq!(u["active"], false);

    // Errors on create.
    let (s, e) = c.req(Method::POST, "/Users", Some(json!({"displayName": "no user name"}))).await;
    assert_eq!((s, scim_type(&e)), (StatusCode::BAD_REQUEST, "invalidValue"));
    let (s, e) = c.req(Method::POST, "/Users", Some(json!(["not", "an", "object"]))).await;
    assert_eq!((s, scim_type(&e)), (StatusCode::BAD_REQUEST, "invalidSyntax"));
    let (s, e) = c.req(Method::POST, "/Users", Some(json!({"userName": "ada"}))).await;
    assert_eq!((s, scim_type(&e)), (StatusCode::CONFLICT, "uniqueness"));
    let (s, e) = c.req(Method::POST, "/Users", Some(json!({"userName": "bob", "externalId": "ext-ada"}))).await;
    assert_eq!((s, scim_type(&e)), (StatusCode::CONFLICT, "uniqueness"), "{e}");
    let (s, e) = c.req(Method::POST, "/Users", Some(json!({"userName": "bob", "active": "maybe"}))).await;
    assert_eq!((s, scim_type(&e)), (StatusCode::BAD_REQUEST, "invalidValue"));
    let (s, e) = c.req(Method::POST, "/Users", Some(json!({"userName": "bad name!"}))).await;
    assert_eq!((s, scim_type(&e)), (StatusCode::BAD_REQUEST, "invalidValue"), "{e}");

    // Filters.
    for f in [
        "externalId eq \"ext-ada\"",
        "emails.value eq \"ada@example.com\"",
        "emails eq \"ada@example.com\"",
        "emails[type eq \"work\"].value eq \"ada@example.com\"",
        "userName EQ \"ada\"",
    ] {
        let (s, l) = c.get(&format!("/Users?filter={}", urlencoding(f))).await;
        assert_eq!(s, StatusCode::OK, "{f}: {l}");
        assert_eq!(l["totalResults"], 1, "{f}: {l}");
    }
    for f in
        ["displayName eq \"Ada\"", "userName", "userName eq", "userName co \"a\"", "userName eq ada", "emails[type eq \"home\"].value eq \"ada@example.com\""]
    {
        let (s, e) = c.get(&format!("/Users?filter={}", urlencoding(f))).await;
        assert_eq!((s, scim_type(&e)), (StatusCode::BAD_REQUEST, "invalidFilter"), "{f}");
    }
    let (_, l) = c.get("/Users?startIndex=0&count=0").await;
    assert_eq!(l["startIndex"], 1);
    assert_eq!(l["Resources"].as_array().map_or(0, Vec::len), 0);

    // Groups need an org-bound token.
    let (s, _) = c.get("/Groups").await;
    assert_eq!(s, StatusCode::FORBIDDEN);

    // PUT replaces: omitted attributes are cleared.
    let (s, e) = c.req(Method::PUT, &format!("/Users/{ada}"), Some(json!({"displayName": "x"}))).await;
    assert_eq!((s, scim_type(&e)), (StatusCode::BAD_REQUEST, "invalidValue"));
    let (s, u) = c.req(Method::PUT, &format!("/Users/{ada}"), Some(json!({"userName": "ada", "active": true}))).await;
    assert_eq!(s, StatusCode::OK, "{u}");
    assert_eq!(u["active"], true);
    for k in ["externalId", "displayName", "name", "phoneNumbers", "locale"] {
        assert!(u.get(k).is_none(), "{k} should be cleared: {u}");
    }
    assert_eq!(u["emails"][0]["value"], "ada@example.com", "the email is kept when the client omits it");

    // PATCH: every path form.
    let p = format!("/Users/{ada}");
    let (s, u) = c
        .patch(
            &p,
            json!([
                {"op": "add", "path": "name", "value": {"givenName": "Ada", "familyName": "King"}},
                {"op": "replace", "path": "phoneNumbers", "value": [{"value": "+15550101", "primary": true}]},
                {"op": "replace", "path": "emails[type eq \"work\"].value", "value": "ada.k@example.com"},
                {"op": "replace", "path": "locale", "value": "fr"},
                {"op": "replace", "path": "unknownAttribute", "value": 1},
                {"op": "Replace", "value": {"displayName": "Countess", "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User": {}}}
            ]),
        )
        .await;
    assert_eq!(s, StatusCode::OK, "{u}");
    assert_eq!(u["name"]["familyName"], "King");
    assert_eq!(u["phoneNumbers"][0]["value"], "+15550101");
    assert_eq!(u["emails"][0]["value"], "ada.k@example.com");
    assert_eq!(u["displayName"], "Countess");
    let (_, u) = c
        .patch(
            &p,
            json!([
                {"op": "replace", "path": "phoneNumbers[type eq \"work\"].value", "value": "+15550102"},
                {"op": "replace", "path": "emails.value", "value": "ada2@example.com"}
            ]),
        )
        .await;
    assert_eq!(u["phoneNumbers"][0]["value"], "+15550102");
    assert_eq!(u["emails"][0]["value"], "ada2@example.com");
    let (_, u) = c.patch(&p, json!([{"op": "replace", "path": "phoneNumbers.value", "value": "+15550103"}])).await;
    assert_eq!(u["phoneNumbers"][0]["value"], "+15550103");
    let (s, u) = c.patch(&p, json!([{"op": "remove", "path": "name"}, {"op": "remove", "path": "phoneNumbers"}, {"op": "remove", "path": "emails"}])).await;
    assert_eq!(s, StatusCode::OK, "{u}");
    assert!(u.get("name").is_none() && u.get("phoneNumbers").is_none() && u.get("emails").is_none(), "{u}");
    // A userName that is an email becomes the email.
    let (_, u) = c.patch(&p, json!([{"op": "replace", "path": "userName", "value": "ada@lovelace.test"}])).await;
    assert_eq!(u["userName"], "ada@lovelace.test");
    assert_eq!(u["emails"][0]["value"], "ada@lovelace.test");

    // PATCH errors.
    let (s, e) = c.req(Method::PATCH, &p, Some(json!({"schemas": ["urn:wrong"], "Operations": []}))).await;
    assert_eq!((s, scim_type(&e)), (StatusCode::BAD_REQUEST, "invalidSyntax"));
    let (s, e) = c.req(Method::PATCH, &p, Some(json!({"schemas": [PATCH]}))).await;
    assert_eq!((s, scim_type(&e)), (StatusCode::BAD_REQUEST, "invalidSyntax"));
    for (ops, ty) in [
        (json!([{"op": "remove", "path": "userName"}]), "mutability"),
        (json!([{"op": "remove", "path": "active"}]), "mutability"),
        (json!([{"op": "remove"}]), "noTarget"),
        (json!([{"op": "move", "path": "displayName"}]), "invalidSyntax"),
        (json!([{"op": "add", "value": "not an object"}]), "invalidValue"),
    ] {
        let (s, e) = c.patch(&p, ops.clone()).await;
        assert_eq!((s, scim_type(&e)), (StatusCode::BAD_REQUEST, ty), "{ops}");
    }

    // Unknown and malformed ids.
    assert_eq!(c.get("/Users/not-an-id").await.0, StatusCode::NOT_FOUND);
    let (s, u) = c.get(&p).await;
    assert_eq!((s, u["userName"].as_str()), (StatusCode::OK, Some("ada@lovelace.test")));

    // Renaming onto another user's userName conflicts.
    let (_, bob) = c.req(Method::POST, "/Users", Some(json!({"userName": "bob"}))).await;
    let (s, e) =
        c.patch(&format!("/Users/{}", bob["id"].as_str().unwrap()), json!([{"op": "replace", "path": "userName", "value": "ada@lovelace.test"}])).await;
    assert_eq!((s, scim_type(&e)), (StatusCode::CONFLICT, "uniqueness"), "{e}");

    // Platform administrators can be neither changed nor deleted through SCIM.
    let (_, root) = c.req(Method::POST, "/Users", Some(json!({"userName": "root"}))).await;
    let root = root["id"].as_str().unwrap().to_owned();
    // The API refuses this grant; write the tuple directly.
    let (_, ctx) = call(&app, Method::GET, BASE, "/api/v1/context", Some(su), None).await;
    sqlx::query("INSERT INTO relation_tuples (tenant_id, object_type, object_id, relation, subject_type, subject_id) VALUES ($1, 'system', 'platform', 'super_admin', 'user', $2)")
        .bind(ctx["tenant_id"].as_str().unwrap())
        .bind(&root)
        .execute(&state.db)
        .await
        .unwrap();
    let (s, _) = c.patch(&format!("/Users/{root}"), json!([{"op": "replace", "path": "displayName", "value": "pwned"}])).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let (s, _) = c.req(Method::DELETE, &format!("/Users/{root}"), None).await;
    assert_eq!(s, StatusCode::FORBIDDEN);

    // Tenant-wide tokens delete the account.
    let (s, _) = c.req(Method::DELETE, &p, None).await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    let (s, e) = c.get(&p).await;
    assert_eq!(s, StatusCode::NOT_FOUND, "{e}");
}

#[tokio::test]
async fn scim_groups_and_org_bound_tokens() {
    let Ctx { app, super_token, _guard: _g, .. } = skip_without_db!();
    let su = super_token.as_str();
    let eu = org(&app, su, "eu").await;
    let us = org(&app, su, "us").await;
    let c = Scim { app: &app, token: scim_token(&app, su, Some(&eu)).await };
    let other = Scim { app: &app, token: scim_token(&app, su, Some(&us)).await };

    let mut ids = vec![];
    for n in ["u1", "u2", "u3"] {
        let (s, u) = c.req(Method::POST, "/Users", Some(json!({"userName": n}))).await;
        assert_eq!(s, StatusCode::CREATED, "{u}");
        ids.push(u["id"].as_str().unwrap().to_owned());
    }
    let (u1, u2, u3) = (&ids[0], &ids[1], &ids[2]);
    let (_, outsider) = other.req(Method::POST, "/Users", Some(json!({"userName": "outsider"}))).await;
    let outsider = outsider["id"].as_str().unwrap().to_owned();
    // Users of another org are invisible.
    assert_eq!(c.get(&format!("/Users/{outsider}")).await.0, StatusCode::NOT_FOUND);

    // Slugs: names without letters fall back to "group"; clashes get a suffix.
    let (s, g1) = c.req(Method::POST, "/Groups", Some(json!({"displayName": "!!", "externalId": "g-1", "members": [{"value": u1}]}))).await;
    assert_eq!(s, StatusCode::CREATED, "{g1}");
    let (s, g2) = c.req(Method::POST, "/Groups", Some(json!({"displayName": "Group"}))).await;
    assert_eq!(s, StatusCode::CREATED, "{g2}");
    let (s, g3) = c.req(Method::POST, "/Groups", Some(json!({"displayName": "group"}))).await;
    assert_eq!(s, StatusCode::CREATED, "{g3}");
    let (g1, g2, g3) = (g1["id"].as_str().unwrap().to_owned(), g2["id"].as_str().unwrap().to_owned(), g3["id"].as_str().unwrap().to_owned());
    let (_, teams) = call(&app, Method::GET, BASE, &format!("/api/v1/teams?org_id={eu}"), Some(su), None).await;
    let mut slugs: Vec<&str> = teams["teams"].as_array().unwrap().iter().map(|t| t["slug"].as_str().unwrap()).collect();
    slugs.sort_unstable();
    assert_eq!(slugs, ["group", "group-2", "group-3"]);

    // Create errors.
    let (s, e) = c.req(Method::POST, "/Groups", Some(json!({"members": []}))).await;
    assert_eq!((s, scim_type(&e)), (StatusCode::BAD_REQUEST, "invalidValue"));
    let (s, e) = c.req(Method::POST, "/Groups", Some(json!({"displayName": "x", "members": "u1"}))).await;
    assert_eq!((s, scim_type(&e)), (StatusCode::BAD_REQUEST, "invalidValue"));
    let (s, e) = c.req(Method::POST, "/Groups", Some(json!({"displayName": "x", "members": [{"display": "no value"}]}))).await;
    assert_eq!((s, scim_type(&e)), (StatusCode::BAD_REQUEST, "invalidValue"));
    let (s, e) = c.req(Method::POST, "/Groups", Some(json!({"displayName": "x", "members": [{"value": outsider}]}))).await;
    assert_eq!((s, scim_type(&e)), (StatusCode::BAD_REQUEST, "invalidValue"));

    // List, filter and page.
    let (_, l) = c.get("/Groups").await;
    assert_eq!(l["totalResults"], 3);
    let (_, l) = c.get(&format!("/Groups?filter={}", urlencoding("displayName eq \"GROUP\""))).await;
    assert_eq!(l["totalResults"], 2);
    let (_, l) = c.get(&format!("/Groups?filter={}", urlencoding("externalId eq \"g-1\""))).await;
    assert_eq!(l["Resources"][0]["id"], g1.as_str());
    assert_eq!(l["Resources"][0]["members"][0]["value"], u1.as_str());
    let (s, e) = c.get(&format!("/Groups?filter={}", urlencoding("members eq \"x\""))).await;
    assert_eq!((s, scim_type(&e)), (StatusCode::BAD_REQUEST, "invalidFilter"));
    let (_, l) = c.get("/Groups?startIndex=2&count=1").await;
    assert_eq!((l["startIndex"].as_i64(), l["Resources"].as_array().unwrap().len()), (Some(2), 1));

    // Get; other orgs' groups and malformed ids are not found.
    let (s, g) = c.get(&format!("/Groups/{g1}")).await;
    assert_eq!((s, g["externalId"].as_str()), (StatusCode::OK, Some("g-1")));
    assert_eq!(other.get(&format!("/Groups/{g1}")).await.0, StatusCode::NOT_FOUND);
    assert_eq!(c.get("/Groups/nope").await.0, StatusCode::NOT_FOUND);

    // PUT replaces name, externalId and members.
    let gp = format!("/Groups/{g1}");
    let (s, e) = c.req(Method::PUT, &gp, Some(json!({"members": []}))).await;
    assert_eq!((s, scim_type(&e)), (StatusCode::BAD_REQUEST, "invalidValue"));
    let (s, g) = c.req(Method::PUT, &gp, Some(json!({"displayName": "Renamed", "members": [{"value": u2}, {"value": u3}]}))).await;
    assert_eq!(s, StatusCode::OK, "{g}");
    assert_eq!(g["displayName"], "Renamed");
    assert!(g.get("externalId").is_none());
    let members = |g: &Value| {
        let mut m: Vec<String> = g["members"].as_array().unwrap().iter().map(|m| m["value"].as_str().unwrap().to_owned()).collect();
        m.sort();
        m
    };
    let sorted = |v: &[&String]| {
        let mut v: Vec<String> = v.iter().map(|s| (*s).clone()).collect();
        v.sort();
        v
    };
    assert_eq!(members(&g), sorted(&[u2, u3]));

    // PATCH: members, name and externalId in every form.
    let (s, g) = c.patch(&gp, json!([{"op": "add", "path": "members", "value": [{"value": u1}]}])).await;
    assert_eq!(s, StatusCode::OK, "{g}");
    assert_eq!(members(&g), sorted(&[u1, u2, u3]));
    let (_, g) = c.patch(&gp, json!([{"op": "remove", "path": "members", "value": [{"value": u2}]}])).await;
    assert_eq!(members(&g), sorted(&[u1, u3]));
    let (_, g) = c.patch(&gp, json!([{"op": "remove", "path": format!("members[value eq \"{u3}\"]")}])).await;
    assert_eq!(members(&g), sorted(&[u1]));
    let (_, g) = c.patch(&gp, json!([{"op": "replace", "path": "members", "value": [{"value": u2}]}])).await;
    assert_eq!(members(&g), sorted(&[u2]));
    let (_, g) = c.patch(&gp, json!([{"op": "remove", "path": "members"}])).await;
    assert!(members(&g).is_empty());
    let (_, g) = c
        .patch(
            &gp,
            json!([
                {"op": "replace", "path": "displayName", "value": "Patched"},
                {"op": "add", "path": "externalId", "value": "g-9"}
            ]),
        )
        .await;
    assert_eq!((g["displayName"].as_str(), g["externalId"].as_str()), (Some("Patched"), Some("g-9")));
    let (_, g) = c.patch(&gp, json!([{"op": "add", "value": {"displayName": "Pathless", "externalId": null, "members": [{"value": u1}]}}])).await;
    assert_eq!(g["displayName"], "Pathless");
    assert!(g.get("externalId").is_none());
    assert_eq!(members(&g), sorted(&[u1]));
    let (_, g) = c.patch(&gp, json!([{"op": "add", "value": {"members": [{"value": u2}]}}])).await;
    assert_eq!(members(&g), sorted(&[u1, u2]));
    let (_, g) = c.patch(&gp, json!([{"op": "replace", "value": {"members": [{"value": u3}]}}])).await;
    assert_eq!(members(&g), sorted(&[u3]));
    let (_, g) = c.patch(&gp, json!([{"op": "replace", "value": {"displayName": "Members kept"}}])).await;
    assert_eq!((g["displayName"].as_str(), members(&g)), (Some("Members kept"), sorted(&[u3])));
    for (ops, ty) in [
        (json!([{"op": "replace", "path": "displayName", "value": ""}]), "invalidValue"),
        (json!([{"op": "remove", "path": "members[display eq \"x\"]"}]), "invalidPath"),
        (json!([{"op": "replace", "value": 1}]), "invalidValue"),
        (json!([{"op": "remove", "path": "displayName"}]), "invalidSyntax"),
    ] {
        let (s, e) = c.patch(&gp, ops.clone()).await;
        assert_eq!((s, scim_type(&e)), (StatusCode::BAD_REQUEST, ty), "{ops}");
    }

    // Org-bound tokens remove the user from the org and its teams; the
    // account stays.
    let (s, _) = c.req(Method::DELETE, &format!("/Users/{u3}"), None).await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    assert_eq!(c.get(&format!("/Users/{u3}")).await.0, StatusCode::NOT_FOUND);
    let (s, _) = call(&app, Method::GET, BASE, &format!("/api/v1/users/{u3}"), Some(su), None).await;
    assert_eq!(s, StatusCode::OK);
    let (_, g) = c.get(&gp).await;
    assert!(members(&g).is_empty(), "{g}");

    // Groups are deleted.
    for g in [&g1, &g2, &g3] {
        assert_eq!(c.req(Method::DELETE, &format!("/Groups/{g}"), None).await.0, StatusCode::NO_CONTENT);
    }
    assert_eq!(c.get(&gp).await.0, StatusCode::NOT_FOUND);
}

fn urlencoding(s: &str) -> String {
    url::form_urlencoded::byte_serialize(s.as_bytes()).collect()
}

/// Requests the SCIM endpoints take as they come: an unknown host, a
/// lower-case bearer scheme, a PATCH that changes one name part or the
/// locale alone, and an account with neither username nor email.
#[tokio::test]
async fn scim_requests_at_the_edges() {
    let Ctx { app, state, super_token, _guard: _g, .. } = skip_without_db!();
    let token = scim_token(&app, &super_token, None).await;
    let c = Scim { app: &app, token: token.clone() };

    let auth = |scheme: &str| vec![("authorization", format!("{scheme} {token}"))];
    // A host that resolves to no tenant (here: there is no default one).
    let default: String = sqlx::query_scalar("SELECT id FROM tenants WHERE is_default").fetch_one(&state.db).await.unwrap();
    sqlx::query("UPDATE tenants SET is_default = false").execute(&state.db).await.unwrap();
    assert_eq!(hraw(&app, Method::GET, "nowhere.example", "/scim/v2/Users", &auth("Bearer"), None).await.status, StatusCode::NOT_FOUND);
    sqlx::query("UPDATE tenants SET is_default = true WHERE id = $1").bind(default).execute(&state.db).await.unwrap();
    assert_eq!(hraw(&app, Method::GET, BASE, "/scim/v2/Users", &auth("bearer"), None).await.status, StatusCode::OK);

    let (s, u) = c
        .req(
            Method::POST,
            "/Users",
            Some(json!({"schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"], "userName": "zed", "name": {"givenName": "Zed", "familyName": "Old"}})),
        )
        .await;
    assert_eq!(s, StatusCode::CREATED, "{u}");
    let p = format!("/Users/{}", u["id"].as_str().unwrap());
    let (s, u) = c.patch(&p, json!([{"op": "replace", "path": "name.familyName", "value": "New"}])).await;
    assert_eq!(s, StatusCode::OK, "{u}");
    assert_eq!(u["name"], json!({"givenName": "Zed", "familyName": "New"}));
    let (s, u) = c.patch(&p, json!([{"op": "replace", "path": "locale", "value": "de"}])).await;
    assert_eq!(s, StatusCode::OK, "{u}");
    assert_eq!((u["locale"].as_str(), u["name"]["familyName"].as_str()), (Some("de"), Some("New")));

    // The user name falls back to the email, then to the ID.
    sqlx::query("UPDATE users SET username = NULL, email = 'zed@example.com' WHERE username = 'zed'").execute(&state.db).await.unwrap();
    assert_eq!(c.get(&p).await.1["userName"], "zed@example.com");
    sqlx::query("UPDATE users SET email = NULL WHERE email = 'zed@example.com'").execute(&state.db).await.unwrap();
    let (_, u) = c.get(&p).await;
    assert_eq!(u["userName"], u["id"]);
}

/// An org-bound token's confinement check walks every relationship of the
/// user: a userset reached along two paths and two relations on one object
/// are followed once and still confine; a user with more relationships than
/// the walk follows is treated as not confined.
#[tokio::test]
async fn confinement_walks_the_relationship_graph() {
    let Ctx { app, state, super_token, _guard: _g, .. } = skip_without_db!();
    let su = super_token.as_str();
    let eu = org(&app, su, "eu").await;
    let c = Scim { app: &app, token: scim_token(&app, su, Some(&eu)).await };
    let (s, u) = c.req(Method::POST, "/Users", Some(json!({"userName": "walker"}))).await;
    assert_eq!(s, StatusCode::CREATED, "{u}");
    let uid = u["id"].as_str().unwrap().to_owned();
    let mut teams = vec![];
    for slug in ["a", "b"] {
        let (s, t) = call(&app, Method::POST, BASE, "/api/v1/teams", Some(su), Some(json!({"org_id": eu, "slug": slug, "name": slug}))).await;
        assert_eq!(s, StatusCode::CREATED, "{t}");
        teams.push(t["id"].as_str().unwrap().to_owned());
    }
    let (a, b) = (&teams[0], &teams[1]);
    let writes = json!({"writes": [
        format!("org:{eu}#admin@user:{uid}"),
        format!("team:{a}#member@user:{uid}"),
        format!("team:{b}#member@user:{uid}"),
        format!("team:{b}#member@team:{a}#member"),
    ]});
    let (s, e) = call(&app, Method::POST, BASE, "/api/v1/authz/tuples", Some(su), Some(writes)).await;
    assert_eq!(s, StatusCode::OK, "{e}");
    let rename = |given: &'static str| json!([{"op": "replace", "path": "name.givenName", "value": given}]);
    let (s, e) = c.patch(&format!("/Users/{uid}"), rename("Wanda")).await;
    assert_eq!(s, StatusCode::OK, "still confined to eu: {e}");
    assert_eq!(e["name"]["givenName"], "Wanda");

    sqlx::query(
        "INSERT INTO relation_tuples (tenant_id, object_type, object_id, relation, subject_type, subject_id, subject_relation)
         SELECT t.id, 'org', $1, 'r' || g, 'user', $2, '' FROM tenants t, generate_series(1, 2001) g WHERE t.is_default",
    )
    .bind(&eu)
    .bind(&uid)
    .execute(&state.db)
    .await
    .unwrap();
    let (s, e) = c.patch(&format!("/Users/{uid}"), rename("Walter")).await;
    assert!(s.is_client_error(), "too many relationships to prove confinement: {s} {e}");
    let (_, u) = c.get(&format!("/Users/{uid}")).await;
    assert_eq!(u["name"]["givenName"], "Wanda");
}
