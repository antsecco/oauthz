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
        sp_key: None,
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
    let url = url::Url::parse(&redirect_url("https://idp/sso?a=1", "SAMLRequest", &xml, Some("relay"), None).unwrap()).unwrap();
    let q: std::collections::HashMap<_, _> = url.query_pairs().collect();
    assert_eq!(q["a"], "1");
    assert_eq!(q["RelayState"], "relay");
    let mut out = String::new();
    flate2::read::DeflateDecoder::new(STANDARD.decode(q["SAMLRequest"].as_bytes()).unwrap().as_slice()).read_to_string(&mut out).unwrap();
    assert_eq!(out, xml);
    roxmltree::Document::parse(&xml).unwrap();
    roxmltree::Document::parse(&sp_metadata("https://sp/x?a&b", "https://sp/acs", None, None)).unwrap();
    let md = sp_metadata("https://sp/x", "https://sp/acs", Some("MIIB"), Some("https://sp/slo?a&b"));
    let doc = roxmltree::Document::parse(&md).unwrap();
    assert!(md.contains(r#"AuthnRequestsSigned="true""#));
    assert_eq!(doc.descendants().filter(|n| n.tag_name().name() == "KeyDescriptor").count(), 2);
    assert_eq!(doc.descendants().find(|n| n.tag_name().name() == "SingleLogoutService").unwrap().attribute("Location"), Some("https://sp/slo?a&b"));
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
    <md:SingleLogoutService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="https://idp.example.test/slo-post"/>
    <md:SingleLogoutService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="https://idp.example.test/slo" ResponseLocation="https://idp.example.test/slo-resp"/>
    <md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="https://idp.example.test/sso"/>
  </md:IDPSSODescriptor>
</md:EntityDescriptor>"#
    );
    let m = parse_idp_metadata(&md).unwrap();
    assert_eq!(m.entity_id, "https://idp.example.test/metadata");
    assert_eq!(m.sso_url, "https://idp.example.test/sso");
    assert_eq!(m.certificates, vec![cert.clone()]);
    assert_eq!(m.slo_url.as_deref(), Some("https://idp.example.test/slo"));
    assert_eq!(m.slo_response_url.as_deref(), Some("https://idp.example.test/slo-resp"));
    key_from_certificate(&m.certificates[0]).unwrap();
}

// --- Encrypted assertions --------------------------------------------------

fn pem_der(pem: &str) -> Vec<u8> {
    STANDARD.decode(pem.lines().filter(|l| !l.starts_with("-----")).collect::<String>()).unwrap()
}

fn sp_key() -> SpKey {
    SpKey::from_parts(&pem_der(&fixture("test-sp-key.pem")), pem_der(&fixture("test-sp.pem"))).unwrap()
}

fn check_enc(name: &str) -> Result<Assertion, SamlError> {
    let key = sp_key();
    let keys = keys();
    let e = Expect {
        idp_entity_id: "https://idp.example.test/metadata",
        sp_entity_id: "https://sp.example.test/login/saml/idp1",
        acs_url: "https://sp.example.test/login/saml/acs",
        request_id: "_req123",
        keys: &keys,
        sp_key: Some(&key),
        now: at("2026-01-01T00:01:00Z"),
    };
    validate_response(&fixture(name), &e)
}

#[test]
fn decrypts_gcm_assertion_with_its_own_signature() {
    let a = check_enc("enc-gcm-assertion-signed.xml").unwrap();
    assert_eq!(a.name_id, "alice@example.test");
    assert_eq!(a.attribute("displayName"), Some("Alice & Co <Example>"));
}

#[test]
fn decrypts_cbc_assertion_under_a_signed_response() {
    // Unsigned assertion; the response signature covers the ciphertext.
    let a = check_enc("enc-cbc-response-signed.xml").unwrap();
    assert_eq!(a.id, "_asrt1");
    assert_eq!(a.session_index.as_deref(), Some("_sess1"));
}

#[test]
fn refuses_bad_encrypted_assertions() {
    assert!(matches!(check_enc("enc-response-signed-tampered.xml"), Err(SamlError::Signature(_))));
    assert!(matches!(check_enc("enc-unsigned.xml"), Err(SamlError::Signature(_))));
    let e = check_enc("enc-rsa15.xml").unwrap_err();
    assert!(e.to_string().contains("v1.5"), "{e}");
    // Wrong recipient key and tampered ciphertext give the same error.
    let other = check_enc("enc-other-key.xml").unwrap_err();
    let tampered = check_enc("enc-tampered.xml").unwrap_err();
    assert_eq!(other, tampered);
    assert!(matches!(other, SamlError::Invalid(_)));
    let e = check_enc("enc-extra-element.xml").unwrap_err();
    assert!(e.to_string().contains("single assertion"), "{e}");
    // Without an SP key an encrypted assertion cannot be read.
    let e = check("enc-gcm-assertion-signed.xml").unwrap_err();
    assert!(matches!(e, SamlError::Config(_)), "{e}");
}

// --- HTTP-Redirect signatures and Single Logout ------------------------------

const SLO: &str = "https://sp.example.test/login/saml/idp1/slo";

#[test]
fn reads_an_idp_signed_logout_request() {
    let q = fixture("slo-request.query");
    let m = read_redirect(q.trim(), &keys(), true).unwrap();
    assert!(m.signed);
    assert_eq!(m.param, "SAMLRequest");
    assert_eq!(m.relay_state.as_deref(), Some("idp relay/&="));
    let r = slo::parse_logout_request(&m.xml, "https://idp.example.test/metadata", SLO, at("2026-01-01T00:01:00Z")).unwrap();
    assert_eq!(r.id, "_lr1");
    assert_eq!(r.name_id, "alice@example.test");
    assert_eq!(r.session_indexes, vec!["_sess1"]);
    // Expired, wrong destination, wrong issuer.
    assert!(slo::parse_logout_request(&m.xml, "https://idp.example.test/metadata", SLO, at("2026-01-01T00:07:00Z")).is_err());
    assert!(slo::parse_logout_request(&m.xml, "https://idp.example.test/metadata", "https://sp.example.test/other", at("2026-01-01T00:01:00Z")).is_err());
    assert!(slo::parse_logout_request(&m.xml, "https://other.example.test", SLO, at("2026-01-01T00:01:00Z")).is_err());
}

#[test]
fn refuses_tampered_or_unsigned_redirects() {
    let q = fixture("slo-request.query");
    let q = q.trim();
    // A changed RelayState breaks the signature.
    let tampered = q.replace("RelayState=idp", "RelayState=evil");
    assert!(matches!(read_redirect(&tampered, &keys(), true), Err(SamlError::Signature(_))));
    // Another key does not verify it.
    let other = vec![key_from_certificate(&fixture("other-rsa.pem")).unwrap()];
    assert!(matches!(read_redirect(q, &other, true), Err(SamlError::Signature(_))));
    // Without the signature: refused when required, read otherwise.
    let unsigned: String = q.split('&').filter(|p| !p.starts_with("SigAlg=") && !p.starts_with("Signature=")).collect::<Vec<_>>().join("&");
    assert!(matches!(read_redirect(&unsigned, &keys(), true), Err(SamlError::Signature(_))));
    assert!(!read_redirect(&unsigned, &keys(), false).unwrap().signed);
    // Half a signature, or a repeated parameter.
    let half: String = q.split('&').filter(|p| !p.starts_with("Signature=")).collect::<Vec<_>>().join("&");
    assert!(read_redirect(&half, &keys(), false).is_err());
    assert!(read_redirect(&format!("{q}&RelayState=x"), &keys(), false).is_err());
}

#[test]
fn signed_redirect_round_trips() {
    let key = sp_key();
    let sp_cert = vec![key_from_certificate(&fixture("test-sp.pem")).unwrap()];
    let now = at("2026-01-01T00:00:00Z");
    let xml = slo::logout_request("_out1", "https://sp/x", "https://idp/slo", "alice@example.test", Some(NAMEID_EMAIL), Some("_s1"), now);
    let url = redirect_url("https://idp/slo?tenant=a", "SAMLRequest", &xml, Some("r&1"), Some(&key)).unwrap();
    let query = url.split_once('?').unwrap().1;
    let m = read_redirect(query, &sp_cert, true).unwrap();
    assert_eq!(m.xml, xml);
    assert_eq!(m.relay_state.as_deref(), Some("r&1"));
    // The IdP's view of a LogoutResponse from this SP, and our parser.
    let resp = slo::logout_response("_resp9", "https://idp.example.test/metadata", SLO, "_out1", PROTOCOL_SUCCESS, now);
    assert_eq!(slo::parse_logout_response(&resp, "https://idp.example.test/metadata", SLO, "_out1", now).unwrap(), PROTOCOL_SUCCESS);
    assert!(slo::parse_logout_response(&resp, "https://idp.example.test/metadata", SLO, "_other", now).is_err());
    let partial = slo::logout_response("_resp9", "https://idp.example.test/metadata", SLO, "_out1", slo::PARTIAL_LOGOUT, now);
    assert_eq!(slo::parse_logout_response(&partial, "https://idp.example.test/metadata", SLO, "_out1", now).unwrap(), slo::PARTIAL_LOGOUT);
}

const PROTOCOL_SUCCESS: &str = "urn:oasis:names:tc:SAML:2.0:status:Success";
