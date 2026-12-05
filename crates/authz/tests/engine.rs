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
    assert!(
        e.check(&o("org:de"), "owner", &s("user:alice"))
            .await
            .unwrap()
    );
    assert!(
        e.check(&o("org:de"), "can_manage", &s("user:alice"))
            .await
            .unwrap()
    );
    // Team-granted admin applies to emea and its children, not to the parent.
    assert!(
        e.check(&o("org:emea"), "admin", &s("user:bob"))
            .await
            .unwrap()
    );
    assert!(
        e.check(&o("org:de"), "admin", &s("user:bob"))
            .await
            .unwrap()
    );
    assert!(
        !e.check(&o("org:acme"), "admin", &s("user:bob"))
            .await
            .unwrap()
    );
    // Plain membership doesn't propagate up.
    assert!(
        e.check(&o("org:de"), "can_view", &s("user:carol"))
            .await
            .unwrap()
    );
    assert!(
        !e.check(&o("org:emea"), "can_view", &s("user:carol"))
            .await
            .unwrap()
    );
    // Tenant admin administers orgs linked to the tenant.
    assert!(
        e.check(&o("org:acme"), "admin", &s("user:root"))
            .await
            .unwrap()
    );
    // Userset subject: the ops team's members as a group.
    assert!(
        e.check(&o("org:emea"), "admin", &s("team:ops#member"))
            .await
            .unwrap()
    );

    let mut managed = e
        .list_objects("org", "can_manage", &s("user:bob"))
        .await
        .unwrap();
    managed.sort();
    assert_eq!(managed, vec![o("org:de"), o("org:emea")]);
}

#[tokio::test]
async fn projects_and_apps() {
    let e = engine(
        platform_schema(),
        &[
            "org:acme#admin@user:alice",
            "project:web#org@org:acme",
            "project:web#viewer@user:dave",
            "app:spa#project@project:web",
        ],
    )
    .await;
    assert!(
        e.check(&o("app:spa"), "admin", &s("user:alice"))
            .await
            .unwrap()
    );
    assert!(
        e.check(&o("app:spa"), "viewer", &s("user:dave"))
            .await
            .unwrap()
    );
    assert!(
        !e.check(&o("app:spa"), "admin", &s("user:dave"))
            .await
            .unwrap()
    );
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
    let e = engine(
        schema,
        &[
            "doc:a#public@user:*",
            "doc:a#banned@user:eve",
            "doc:a#owner@user:ann",
            "doc:a#approved@user:ann",
            "doc:a#owner@user:max",
        ],
    )
    .await;
    assert!(
        e.check(&o("doc:a"), "viewer", &s("user:anyone"))
            .await
            .unwrap()
    );
    assert!(
        !e.check(&o("doc:a"), "viewer", &s("user:eve"))
            .await
            .unwrap()
    );
    assert!(
        e.check(&o("doc:a"), "publisher", &s("user:ann"))
            .await
            .unwrap()
    );
    assert!(
        !e.check(&o("doc:a"), "publisher", &s("user:max"))
            .await
            .unwrap()
    );
}

#[tokio::test]
async fn cycles_terminate() {
    let e = engine(
        platform_schema(),
        &[
            "team:a#member@team:b#member",
            "team:b#member@team:a#member",
            "team:b#member@user:x",
        ],
    )
    .await;
    assert!(e.check(&o("team:a"), "member", &s("user:x")).await.unwrap());
    assert!(!e.check(&o("team:a"), "member", &s("user:y")).await.unwrap());

    let e = engine(
        platform_schema(),
        &["org:a#parent@org:b", "org:b#parent@org:a"],
    )
    .await;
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
