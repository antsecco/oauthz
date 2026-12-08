use std::sync::Arc;

use oauthz_authz::{Engine, MemoryStore, ObjectRef, Schema, SubjectRef, Tuple, platform_schema};

fn t(s: &str) -> Tuple {
    s.parse().unwrap()
}
fn o(s: &str) -> ObjectRef {
    s.parse().unwrap()
}
fn s(x: &str) -> SubjectRef {
    x.parse().unwrap()
}

async fn engine(schema: Schema, tuples: &[&str]) -> Engine<MemoryStore> {
    let e = Engine::new(Arc::new(schema), MemoryStore::new());
    let ts: Vec<Tuple> = tuples.iter().map(|x| t(x)).collect();
    e.write(&ts, &[]).await.unwrap();
    e
}

#[tokio::test]
async fn nested_org_inheritance() {
    let e = engine(
        platform_schema(),
        &[
            "tenant:t1#admin@user:root",
            "org:acme#tenant@tenant:t1",
            "org:acme#owner@user:alice",
            "org:emea#parent@org:acme",
            "org:emea#tenant@tenant:t1",
            "org:de#parent@org:emea",
            "org:emea#admin@team:ops#member",
            "team:ops#org@org:emea",
            "team:ops#member@user:bob",
            "org:de#member@user:carol",
        ],
    )
    .await;

    // Owner of root org owns and administers every descendant.
    assert!(e.check(&o("org:de"), "owner", &s("user:alice")).await.unwrap());
    assert!(e.check(&o("org:de"), "can_manage", &s("user:alice")).await.unwrap());
    // Team-granted admin applies to emea and its children, not to the parent.
    assert!(e.check(&o("org:emea"), "admin", &s("user:bob")).await.unwrap());
    assert!(e.check(&o("org:de"), "admin", &s("user:bob")).await.unwrap());
    assert!(!e.check(&o("org:acme"), "admin", &s("user:bob")).await.unwrap());
    // Plain membership doesn't propagate up.
    assert!(e.check(&o("org:de"), "can_view", &s("user:carol")).await.unwrap());
    assert!(!e.check(&o("org:emea"), "can_view", &s("user:carol")).await.unwrap());
    // Tenant admin administers orgs linked to the tenant.
    assert!(e.check(&o("org:acme"), "admin", &s("user:root")).await.unwrap());
    // Userset subject: the ops team's members as a group.
    assert!(e.check(&o("org:emea"), "admin", &s("team:ops#member")).await.unwrap());

    let mut managed = e.list_objects("org", "can_manage", &s("user:bob")).await.unwrap();
    managed.sort();
    assert_eq!(managed, vec![o("org:de"), o("org:emea")]);
}

#[tokio::test]
async fn projects_and_apps() {
    let e =
        engine(platform_schema(), &["org:acme#admin@user:alice", "project:web#org@org:acme", "project:web#viewer@user:dave", "app:spa#project@project:web"])
            .await;
    assert!(e.check(&o("app:spa"), "admin", &s("user:alice")).await.unwrap());
    assert!(e.check(&o("app:spa"), "viewer", &s("user:dave")).await.unwrap());
    assert!(!e.check(&o("app:spa"), "admin", &s("user:dave")).await.unwrap());
}

#[tokio::test]
async fn wildcard_intersection_exclusion() {
    let schema = Schema::parse(
        r#"
        type user
        type doc
          relation public: [user:*]
          relation owner: [user]
          relation approved: [user]
          relation banned: [user]
          relation viewer: (public or owner) but not banned
          relation publisher: owner and approved
        "#,
    )
    .unwrap();
    let e = engine(schema, &["doc:a#public@user:*", "doc:a#banned@user:eve", "doc:a#owner@user:ann", "doc:a#approved@user:ann", "doc:a#owner@user:max"]).await;
    assert!(e.check(&o("doc:a"), "viewer", &s("user:anyone")).await.unwrap());
    assert!(!e.check(&o("doc:a"), "viewer", &s("user:eve")).await.unwrap());
    assert!(e.check(&o("doc:a"), "publisher", &s("user:ann")).await.unwrap());
    assert!(!e.check(&o("doc:a"), "publisher", &s("user:max")).await.unwrap());
}

#[tokio::test]
async fn cycles_terminate() {
    let e = engine(platform_schema(), &["team:a#member@team:b#member", "team:b#member@team:a#member", "team:b#member@user:x"]).await;
    assert!(e.check(&o("team:a"), "member", &s("user:x")).await.unwrap());
    assert!(!e.check(&o("team:a"), "member", &s("user:y")).await.unwrap());

    let e = engine(platform_schema(), &["org:a#parent@org:b", "org:b#parent@org:a"]).await;
    assert!(!e.check(&o("org:a"), "admin", &s("user:y")).await.unwrap());
}

#[tokio::test]
async fn rejects_invalid_tuples() {
    let e = engine(platform_schema(), &[]).await;
    for bad in [
        "org:a#nope@user:x",         // unknown relation
        "org:a#owner@team:x#member", // usersets not allowed for owner
        "org:a#parent@user:x",       // wrong type
        "org:a#admin@user:*",        // wildcard not allowed
        "org:a#can_manage@user:x",   // computed-only relation
    ] {
        assert!(e.write(&[t(bad)], &[]).await.is_err(), "{bad}");
    }
}

#[tokio::test]
async fn delete_revokes() {
    let e = engine(platform_schema(), &["org:a#member@user:x"]).await;
    assert!(e.check(&o("org:a"), "member", &s("user:x")).await.unwrap());
    e.write(&[], &[t("org:a#member@user:x")]).await.unwrap();
    assert!(!e.check(&o("org:a"), "member", &s("user:x")).await.unwrap());
}

#[tokio::test]
async fn custom_roles_import_impersonation_and_admin() {
    let e = engine(
        platform_schema(),
        &[
            "tenant:t1#admin@user:root",
            "org:acme#tenant@tenant:t1",
            "org:emea#parent@org:acme",
            "org:emea#tenant@tenant:t1",
            // A tenant role "support" importing impersonator + auditor, held by a team.
            "role:support#tenant@tenant:t1",
            "tenant:t1#impersonator@role:support#assignee",
            "tenant:t1#auditor@role:support#assignee",
            "role:support#assignee@team:helpdesk#member",
            "team:helpdesk#member@user:sam",
            // An org role importing impersonator on acme.
            "role:acme-help#org@org:acme",
            "org:acme#impersonator@role:acme-help#assignee",
            "role:acme-help#assignee@user:olga",
            // An org role importing admin.
            "role:acme-admins#org@org:acme",
            "org:acme#admin@role:acme-admins#assignee",
            "role:acme-admins#assignee@sa:bot",
        ],
    )
    .await;
    let yes = |obj: &str, rel: &str, sub: &str| {
        let e = &e;
        let (obj, rel, sub) = (o(obj), rel.to_owned(), s(sub));
        async move { e.check(&obj, &rel, &sub).await.unwrap() }
    };
    // Tenant-level impersonation reaches every org; admins do not hold it implicitly.
    assert!(yes("tenant:t1", "can_impersonate", "user:sam").await);
    assert!(yes("org:emea", "can_impersonate", "user:sam").await);
    assert!(yes("tenant:t1", "can_view_audit", "user:sam").await);
    assert!(!yes("tenant:t1", "can_manage", "user:sam").await);
    assert!(!yes("tenant:t1", "can_impersonate", "user:root").await, "admin ≠ impersonator");
    assert!(!yes("org:acme", "can_impersonate", "user:root").await);
    assert!(yes("tenant:t1", "can_view_audit", "user:root").await, "admins are auditors");
    // Org-level impersonation flows down the tree but not up.
    assert!(yes("org:acme", "can_impersonate", "user:olga").await);
    assert!(yes("org:emea", "can_impersonate", "user:olga").await);
    assert!(!yes("tenant:t1", "can_impersonate", "user:olga").await);
    assert!(yes("org:emea", "can_view", "user:olga").await, "impersonators see the org");
    assert!(!yes("org:emea", "can_manage", "user:olga").await);
    // Roles can import admin too.
    assert!(yes("org:emea", "can_manage", "sa:bot").await);
    assert!(!yes("org:acme", "can_impersonate", "sa:bot").await);
    // Platform: super admins always impersonate; others need the grant.
    let p = engine(platform_schema(), &["system:platform#super_admin@user:su", "system:platform#impersonator@user:ops"]).await;
    assert!(p.check(&o("system:platform"), "can_impersonate", &s("user:su")).await.unwrap());
    assert!(p.check(&o("system:platform"), "can_impersonate", &s("user:ops")).await.unwrap());
    assert!(!p.check(&o("system:platform"), "super_admin", &s("user:ops")).await.unwrap());
}

/// `list_objects` (reverse expansion) agrees with checking every object,
/// on random tuple sets over the platform schema and a schema with
/// wildcards, intersections and exclusions.
#[tokio::test]
async fn list_objects_matches_brute_force() {
    let extra = Schema::parse(
        r#"
        type user
        type folder
          relation parent: [folder]
          relation owner: [user]
          relation viewer: [user, user:*] or owner or viewer from parent
        type doc
          relation folder: [folder]
          relation owner: [user]
          relation approved: [user]
          relation banned: [user]
          relation viewer: (owner or viewer from folder) but not banned
          relation publisher: owner and approved
        "#,
    )
    .unwrap();
    let mut seed: u64 = 0x2545_f491_4f6c_dd1d;
    let mut next = move |n: usize| {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        (seed % n as u64) as usize
    };
    let mut found = 0;
    for schema in [platform_schema(), extra] {
        for _round in 0..12 {
            let e = Engine::new(Arc::new(schema.clone()), MemoryStore::new());
            let ids = ["a", "b", "c"];
            let mut direct: Vec<(String, String)> = Vec::new();
            for (ty, td) in &schema.types {
                for (rel, rw) in &td.relations {
                    if !rw.direct_allowed().is_empty() {
                        direct.push((ty.clone(), rel.clone()));
                    }
                }
            }
            for _ in 0..40 {
                let (ty, rel) = &direct[next(direct.len())];
                let allowed = schema.relation(ty, rel).unwrap().direct_allowed();
                let a = allowed[next(allowed.len())];
                let subj_id = if a.wildcard { "*" } else { ids[next(3)] };
                let subj = match &a.relation {
                    Some(r) => format!("{}:{subj_id}#{r}", a.subject_type),
                    None => format!("{}:{subj_id}", a.subject_type),
                };
                let tuple: Tuple = format!("{ty}:{}#{rel}@{subj}", ids[next(3)]).parse().unwrap();
                let _ = e.write(&[tuple], &[]).await;
            }
            let mut subjects: Vec<SubjectRef> = Vec::new();
            for (ty, td) in &schema.types {
                for id in ids {
                    subjects.push(s(&format!("{ty}:{id}")));
                    for rel in td.relations.keys() {
                        subjects.push(s(&format!("{ty}:{id}#{rel}")));
                    }
                }
            }
            for (ty, td) in &schema.types {
                for rel in td.relations.keys() {
                    for sub in &subjects {
                        let mut got = e.list_objects(ty, rel, sub).await.unwrap();
                        got.sort();
                        let mut want = Vec::new();
                        for id in ids {
                            let obj = o(&format!("{ty}:{id}"));
                            if e.check(&obj, rel, sub).await.unwrap() {
                                want.push(obj);
                            }
                        }
                        found += got.len();
                        assert_eq!(got, want, "{ty}#{rel} for {sub}");
                    }
                }
            }
        }
    }
    assert!(found > 500, "the random tuples grant something: {found}");
}

/// Refusals and edge cases of the engine and the in-memory store.
#[tokio::test]
async fn limits_and_edges() {
    // A chain of usersets longer than the depth limit is refused, not followed forever.
    let schema = Schema::parse("type user\ntype group\n  relation member: [user, group#member]").unwrap();
    let depth = oauthz_authz::engine::DEFAULT_MAX_DEPTH as usize + 2;
    let chain: Vec<String> = (0..depth).map(|i| format!("group:g{i}#member@group:g{}#member", i + 1)).collect();
    let refs: Vec<&str> = chain.iter().map(String::as_str).collect();
    let e = engine(schema.clone(), &refs).await;
    let err = e.check(&o("group:g0"), "member", &s("user:x")).await.unwrap_err();
    assert!(matches!(err, oauthz_authz::AuthzError::DepthExceeded(_)), "{err:?}");

    // Listing an unknown relation is refused.
    let err = e.list_objects("group", "nope", &s("user:x")).await.unwrap_err();
    assert!(matches!(err, oauthz_authz::AuthzError::UnknownRelation { .. }), "{err:?}");

    // A subject reaching more than the listing limit is refused instead of listed.
    let wide: Vec<Tuple> = (0..=oauthz_authz::engine::MAX_LIST_REACH).map(|i| t(&format!("group:w{i}#member@user:x"))).collect();
    let big = Engine::new(Arc::new(schema), MemoryStore::new());
    big.write(&wide, &[]).await.unwrap();
    let err = big.list_objects("group", "member", &s("user:x")).await.unwrap_err();
    assert!(matches!(err, oauthz_authz::AuthzError::TooBroad(_)), "{err:?}");

    // A tupleset that admits a type without the computed relation skips those objects.
    let schema = Schema::parse(
        "type user\ntype box\ntype folder\n  relation viewer: [user]\ntype doc\n  relation parent: [folder, box]\n  relation viewer: viewer from parent",
    )
    .unwrap();
    let e = engine(schema, &["doc:d#parent@box:b", "doc:d#parent@folder:f", "folder:f#viewer@user:x"]).await;
    assert!(e.check(&o("doc:d"), "viewer", &s("user:x")).await.unwrap());
    assert!(!e.check(&o("doc:d"), "viewer", &s("user:y")).await.unwrap());

    // Deleting one subject of a relation keeps the others.
    let e = engine(platform_schema(), &["org:a#member@user:x", "org:a#member@user:y"]).await;
    e.write(&[], &[t("org:a#member@user:x")]).await.unwrap();
    assert!(!e.check(&o("org:a"), "member", &s("user:x")).await.unwrap());
    assert!(e.check(&o("org:a"), "member", &s("user:y")).await.unwrap());
}
