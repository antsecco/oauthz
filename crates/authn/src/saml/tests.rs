//! Cross-checks against fixtures signed with libxml2's exclusive C14N
//! (`scripts/saml-fixtures.py`).

use super::*;

fn fixture(name: &str) -> String {
    std::fs::read_to_string(format!("{}/testdata/saml/{name}", env!("CARGO_MANIFEST_DIR"))).unwrap()
}

fn keys() -> Vec<Key> {
    vec![key_from_certificate(&fixture("idp-rsa.pem")).unwrap(), key_from_certificate(&fixture("idp-ec.pem")).unwrap()]
}

fn at(s: &str) -> OffsetDateTime {
    OffsetDateTime::parse(s, &Rfc3339).unwrap()
}

fn check_with(name: &str, f: impl FnOnce(&mut Expect<'_>)) -> Result<Assertion, SamlError> {
    let keys = keys();
    let mut e = Expect {
        idp_entity_id: "https://idp.example.test/metadata",
        sp_entity_id: "https://sp.example.test/login/saml/idp1",
        acs_url: "https://sp.example.test/login/saml/acs",
        request_id: "_req123",
        keys: &keys,
        now: at("2026-01-01T00:01:00Z"),
    };
    f(&mut e);
    validate_response(&fixture(name), &e)
}

fn check(name: &str) -> Result<Assertion, SamlError> {
    check_with(name, |_| {})
}

#[test]
fn accepts_signed_assertion() {
    let a = check("valid-assertion-signed.xml").unwrap();
    assert_eq!(a.id, "_asrt1");
    assert_eq!(a.name_id, "alice@example.test");
    assert_eq!(a.name_id_format.as_deref(), Some(NAMEID_EMAIL));
    assert_eq!(a.session_index.as_deref(), Some("_sess1"));
    assert_eq!(a.attribute("displayName"), Some("Alice & Co <Example>"));
    assert_eq!(a.attributes.iter().find(|(n, _)| n == "groups").unwrap().1, vec!["admins", "staff"]);
    assert_eq!(a.expires_at, at("2026-01-01T00:05:00Z"));
}

#[test]
fn accepts_signed_response_with_default_namespaces_and_ecdsa() {
    let a = check("valid-response-signed-ec.xml").unwrap();
    assert_eq!(a.name_id, "u-42");
    assert_eq!(a.attribute("mail"), Some("bob@example.test"));
}

#[test]
fn accepts_both_signed_sha512() {
    check("valid-both-signed.xml").unwrap();
}

#[test]
fn every_signature_present_must_verify() {
    assert!(matches!(check("both-signed-response-tampered.xml"), Err(SamlError::Signature(_))));
}

#[test]
fn comments_do_not_truncate_values() {
    // Comments are not signed; the value read is the whole text.
    let a = check("comment-in-nameid.xml").unwrap();
    assert_eq!(a.name_id, "alice@example.test.evil.test");
}

#[test]
fn rejects_tampering_wrapping_and_bad_signatures() {
    for (name, want) in [
        ("tampered-nameid.xml", "digest mismatch"),
        ("wrapped-extensions.xml", "exactly one assertion"),
        ("wrapped-object.xml", "duplicate ID"),
        ("wrong-key.xml", "does not verify"),
        ("sha1.xml", "unsupported signature algorithm"),
        ("unsigned.xml", "neither the response nor the assertion is signed"),
        ("dtd.xml", "not well-formed"),
    ] {
        let err = check(name).unwrap_err().to_string();
        assert!(err.contains(want), "{name}: {err}");
    }
}

#[test]
fn rejects_wrong_context() {
    type Tweak = Box<dyn Fn(&mut Expect<'_>)>;
    let cases: Vec<(&str, Tweak)> = vec![
        ("Issuer", Box::new(|e| e.idp_entity_id = "https://other.test")),
        ("audience", Box::new(|e| e.sp_entity_id = "https://other.test")),
        ("Destination", Box::new(|e| e.acs_url = "https://other.test/acs")),
        ("does not answer", Box::new(|e| e.request_id = "_other")),
        ("expired", Box::new(|e| e.now = at("2026-01-01T00:06:01Z"))),
        ("not valid yet", Box::new(|e| e.now = at("2025-12-31T23:57:00Z"))),
    ];
    for (want, f) in cases {
        let err = check_with("valid-assertion-signed.xml", f).unwrap_err().to_string();
        assert!(err.contains(want), "{want}: {err}");
    }
    // Clock skew is tolerated.
    check_with("valid-assertion-signed.xml", |e| e.now = at("2026-01-01T00:05:30Z")).unwrap();
}

#[test]
fn wrong_key_type_is_not_tried() {
    let ec_only = vec![key_from_certificate(&fixture("idp-ec.pem")).unwrap()];
    let err = check_with("valid-assertion-signed.xml", |e| e.keys = Box::leak(ec_only.clone().into_boxed_slice())).unwrap_err();
    assert!(matches!(err, SamlError::Signature(_)));
}

#[test]
fn canonical_form_matches_libxml2() {
    // libxml2 produced the digest over this exact subtree; recomputing it
    // with our canonicalizer is what makes the valid fixtures pass. Spot
    // check the namespace handling of a nested element explicitly too.
    let xml = fixture("valid-assertion-signed.xml");
    let doc = roxmltree::Document::parse(&xml).unwrap();
    let nid = doc.descendants().find(|n| n.tag_name().name() == "NameID").unwrap();
    assert_eq!(
        c14n::canonicalize(nid, None, &[]),
        r#"<saml:NameID xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" Format="urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress">alice@example.test</saml:NameID>"#
    );
}

#[test]
fn authn_request_round_trips_through_redirect_binding() {
    use std::io::Read as _;
    let xml = authn_request("_r1", "https://sp/x", "https://sp/acs", "https://idp/sso?a=1", at("2026-01-01T00:00:00.5Z"));
    assert!(xml.contains(r#"IssueInstant="2026-01-01T00:00:00Z""#));
    let url = url::Url::parse(&redirect_url("https://idp/sso?a=1", &xml, "relay").unwrap()).unwrap();
    let q: std::collections::HashMap<_, _> = url.query_pairs().collect();
    assert_eq!(q["a"], "1");
    assert_eq!(q["RelayState"], "relay");
    let mut out = String::new();
    flate2::read::DeflateDecoder::new(STANDARD.decode(q["SAMLRequest"].as_bytes()).unwrap().as_slice()).read_to_string(&mut out).unwrap();
    assert_eq!(out, xml);
    roxmltree::Document::parse(&xml).unwrap();
    roxmltree::Document::parse(&sp_metadata("https://sp/x?a&b", "https://sp/acs")).unwrap();
}

#[test]
fn parses_idp_metadata() {
    let cert: String = fixture("idp-rsa.pem").lines().filter(|l| !l.starts_with("-----")).collect();
    let md = format!(
        r#"<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" xmlns:ds="http://www.w3.org/2000/09/xmldsig#" entityID="https://idp.example.test/metadata">
  <md:IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
    <md:KeyDescriptor use="encryption"><ds:KeyInfo><ds:X509Data><ds:X509Certificate>AAAA</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor>
    <md:KeyDescriptor use="signing"><ds:KeyInfo><ds:X509Data><ds:X509Certificate>
{cert}
    </ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor>
    <md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="https://idp.example.test/post"/>
    <md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="https://idp.example.test/sso"/>
  </md:IDPSSODescriptor>
</md:EntityDescriptor>"#
    );
    let m = parse_idp_metadata(&md).unwrap();
    assert_eq!(m.entity_id, "https://idp.example.test/metadata");
    assert_eq!(m.sso_url, "https://idp.example.test/sso");
    assert_eq!(m.certificates, vec![cert.clone()]);
    key_from_certificate(&m.certificates[0]).unwrap();
}
