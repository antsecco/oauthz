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
        aes256_only: false,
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
    roxmltree::Document::parse(&sp_metadata("https://sp/x?a&b", "https://sp/acs", None, None, false)).unwrap();
    let md = sp_metadata("https://sp/x", "https://sp/acs", Some("MIIB"), Some("https://sp/slo?a&b"), false);
    assert!(md.contains("xmlenc11#aes128-gcm") && md.contains("xmlenc11#aes256-gcm"));
    let strict = sp_metadata("https://sp/x", "https://sp/acs", Some("MIIB"), None, true);
    assert!(!strict.contains("aes128") && strict.contains("xmlenc11#aes256-gcm") && strict.contains("xmlenc#aes256-cbc"));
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
        aes256_only: false,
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

// --- Messages built and signed here ------------------------------------------
//
// The libxml2 fixtures cannot be changed without re-signing them, so the
// checks behind the signature are exercised with responses built here and
// signed with the test SP key, which stands in for the IdP's.

const DS: &str = dsig::DSIG_NS;
const EXC: &str = "http://www.w3.org/2001/10/xml-exc-c14n#";
const ENVELOPED: &str = "http://www.w3.org/2000/09/xmldsig#enveloped-signature";
const DIGEST_SHA256: &str = "http://www.w3.org/2001/04/xmlenc#sha256";
const IDP: &str = "https://idp.example.test/metadata";
const SP: &str = "https://sp.example.test/login/saml/idp1";
const ACS: &str = "https://sp.example.test/login/saml/acs";

fn sp_cert_keys() -> Vec<Key> {
    vec![key_from_certificate(&fixture("test-sp.pem")).unwrap()]
}

/// Signs the element with `ID="{id}"`: the signature takes the place of the
/// `<!--sig:{id}-->` marker. `tweak` may change the signature element
/// before its SignedInfo is signed.
fn sign_with(xml: &str, id: &str, tweak: impl FnOnce(String) -> String) -> String {
    let marker = format!("<!--sig:{id}-->");
    let bare = xml.replace(&marker, "");
    let doc = roxmltree::Document::parse(&bare).unwrap();
    let el = doc.descendants().find(|n| n.attribute("ID") == Some(id)).unwrap();
    let digest = STANDARD.encode(aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, c14n::canonicalize(el, None, &[]).as_bytes()));
    let sig = format!(
        r##"<ds:Signature xmlns:ds="{DS}"><ds:SignedInfo><ds:CanonicalizationMethod Algorithm="{EXC}"/><ds:SignatureMethod Algorithm="{}"/><ds:Reference URI="#{id}"><ds:Transforms><ds:Transform Algorithm="{ENVELOPED}"/><ds:Transform Algorithm="{EXC}"/></ds:Transforms><ds:DigestMethod Algorithm="{DIGEST_SHA256}"/><ds:DigestValue>{digest}</ds:DigestValue></ds:Reference></ds:SignedInfo><ds:SignatureValue>SIGVALUE</ds:SignatureValue></ds:Signature>"##,
        dsig::RSA_SHA256
    );
    let signed = xml.replace(&marker, &tweak(sig));
    let doc = roxmltree::Document::parse(&signed).unwrap();
    let Some(si) = doc.descendants().find(|n| n.tag_name().name() == "SignedInfo" && n.descendants().any(|r| r.attribute("URI") == Some(&format!("#{id}"))))
    else {
        return signed;
    };
    let value = STANDARD.encode(sp_key().sign(c14n::canonicalize(si, None, &[]).as_bytes()).unwrap());
    signed.replacen("SIGVALUE", &value, 1)
}

fn sign(xml: &str, id: &str) -> String {
    sign_with(xml, id, |s| s)
}

const ASSERTION: &str = r#"<saml:Assertion ID="_a" Version="2.0" IssueInstant="2026-01-01T00:00:00Z"><saml:Issuer>https://idp.example.test/metadata</saml:Issuer><!--sig:_a--><saml:Subject><saml:NameID Format="urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress">alice@example.test</saml:NameID><saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer"><saml:SubjectConfirmationData NotOnOrAfter="2026-01-01T00:05:00Z" Recipient="https://sp.example.test/login/saml/acs" InResponseTo="_req123"/></saml:SubjectConfirmation></saml:Subject><saml:Conditions NotBefore="2025-12-31T23:59:00Z" NotOnOrAfter="2026-01-01T00:10:00Z"><saml:AudienceRestriction><saml:Audience>https://sp.example.test/login/saml/idp1</saml:Audience></saml:AudienceRestriction></saml:Conditions><saml:AuthnStatement AuthnInstant="2026-01-01T00:00:00Z" SessionIndex="_s" SessionNotOnOrAfter="2026-01-01T08:00:00Z"/><saml:AttributeStatement><saml:Attribute Name="mail"><saml:AttributeValue>alice@example.test</saml:AttributeValue></saml:Attribute></saml:AttributeStatement></saml:Assertion>"#;

/// A response around `assertion`, not yet signed.
fn response(assertion: &str) -> String {
    format!(
        r#"<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_r" Version="2.0" IssueInstant="2026-01-01T00:00:00Z" Destination="{ACS}" InResponseTo="_req123"><!--sig:_r--><saml:Issuer>{IDP}</saml:Issuer><samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status>{assertion}</samlp:Response>"#
    )
}

/// The default response, changed by `from` → `to`, its assertion signed.
fn signed_with(from: &str, to: &str) -> String {
    let xml = response(ASSERTION);
    assert!(from.is_empty() || xml.contains(from), "{from}");
    sign(&if from.is_empty() { xml } else { xml.replacen(from, to, 1) }, "_a")
}

fn built_with(xml: &str, f: impl FnOnce(&mut Expect<'_>)) -> Result<Assertion, SamlError> {
    let keys = sp_cert_keys();
    let key = sp_key();
    let mut e = Expect {
        idp_entity_id: IDP,
        sp_entity_id: SP,
        acs_url: ACS,
        request_id: "_req123",
        keys: &keys,
        sp_key: Some(&key),
        aes256_only: false,
        now: at("2026-01-01T00:01:00Z"),
    };
    f(&mut e);
    validate_response(xml, &e)
}

fn built(xml: &str) -> Result<Assertion, SamlError> {
    built_with(xml, |_| {})
}

fn refused(xml: &str, want: &str) {
    let err = built(xml).unwrap_err().to_string();
    assert!(err.contains(want), "want {want:?}, got {err:?}");
}

#[test]
fn built_responses_are_accepted() {
    let a = built(&signed_with("", "")).unwrap();
    assert_eq!((a.id.as_str(), a.name_id.as_str(), a.session_index.as_deref()), ("_a", "alice@example.test", Some("_s")));
    assert_eq!(a.attribute("mail"), Some("alice@example.test"));
    assert_eq!(a.expires_at, at("2026-01-01T00:05:00Z"), "the confirmation ends before the conditions");
    // Signed on the response alone, too.
    built(&sign(&response(&ASSERTION.replace("<!--sig:_a-->", "")), "_r")).unwrap();
}

#[test]
fn response_and_assertion_fields_are_checked_behind_the_signature() {
    refused(&signed_with(r#"ID="_r" Version="2.0""#, r#"ID="_r" Version="1.1""#), "unsupported SAML version");
    refused(&signed_with(r#"ID="_a" Version="2.0""#, r#"ID="_a" Version="1.1""#), "unsupported assertion version");
    refused(
        &signed_with(
            r#"<samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/>"#,
            r#"<samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Requester"/><samlp:StatusMessage>no &amp; such user</samlp:StatusMessage>"#,
        ),
        "(urn:oasis:names:tc:SAML:2.0:status:Requester) no & such user",
    );
    refused(&signed_with(r#"<samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status>"#, ""), "(no status)");
    refused(
        &signed_with(&format!("<saml:Issuer>{IDP}</saml:Issuer><!--sig:_a-->"), "<saml:Issuer>https://other.test</saml:Issuer><!--sig:_a-->"),
        "unexpected assertion Issuer",
    );
    refused(&signed_with(&format!("<saml:Issuer>{IDP}</saml:Issuer><!--sig:_a-->"), "<!--sig:_a-->"), "unexpected assertion Issuer");
    refused(&signed_with(&format!("<saml:AudienceRestriction><saml:Audience>{SP}</saml:Audience></saml:AudienceRestriction>"), ""), "no audience restriction");
    refused(&signed_with(">alice@example.test</saml:NameID>", "> </saml:NameID>"), "empty NameID");
    refused(&signed_with(r#"SessionNotOnOrAfter="2026-01-01T08:00:00Z""#, r#"SessionNotOnOrAfter="2025-12-31T23:59:30Z""#), "the IdP session has ended");
    // Encrypted pieces inside a plain assertion are refused before anything else.
    refused(
        &response(&ASSERTION.replace(
            r#"<saml:NameID Format="urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress">alice@example.test</saml:NameID>"#,
            "<saml:EncryptedID/>",
        )),
        "encrypted NameIDs",
    );
    // Without a configured certificate nothing verifies.
    let err = built_with(&signed_with("", ""), |e| e.keys = &[]).unwrap_err();
    assert!(matches!(err, SamlError::Config(_)), "{err}");
}

#[test]
fn only_a_matching_bearer_confirmation_counts() {
    let good = r#"<saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer"><saml:SubjectConfirmationData NotOnOrAfter="2026-01-01T00:05:00Z""#;
    let others = format!(
        r#"<saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:holder-of-key"><saml:SubjectConfirmationData NotOnOrAfter="2026-01-01T00:09:00Z" Recipient="{ACS}" InResponseTo="_req123"/></saml:SubjectConfirmation><saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer"/><saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer"><saml:SubjectConfirmationData Recipient="{ACS}" InResponseTo="_req123"/></saml:SubjectConfirmation><saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer"><saml:SubjectConfirmationData NotOnOrAfter="2026-01-01T00:09:00Z" Recipient="https://other.test/acs" InResponseTo="_req123"/></saml:SubjectConfirmation><saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer"><saml:SubjectConfirmationData NotBefore="2026-01-01T00:08:00Z" NotOnOrAfter="2026-01-01T00:09:00Z" Recipient="{ACS}" InResponseTo="_req123"/></saml:SubjectConfirmation>{good}"#
    );
    // The ones before are skipped; the last, ending at 00:05, is the one used.
    let a = built(&signed_with(good, &others)).unwrap();
    assert_eq!(a.expires_at, at("2026-01-01T00:05:00Z"));
    // On their own, none of them confirms the subject.
    let alone = others.trim_end_matches(good).to_owned();
    let xml = response(ASSERTION);
    let start = xml.find("<saml:SubjectConfirmation ").unwrap();
    let end = xml.find("</saml:Subject>").unwrap();
    let only_others = sign(&format!("{}{}{}", &xml[..start], alone, &xml[end..]), "_a");
    refused(&only_others, "no bearer subject confirmation");
}

#[test]
fn attributes_without_a_name_are_skipped() {
    let a = built(&signed_with(
        r#"<saml:Attribute Name="mail">"#,
        r#"<saml:Attribute FriendlyName="x"><saml:AttributeValue>v</saml:AttributeValue></saml:Attribute><saml:Attribute Name="mail">"#,
    ))
    .unwrap();
    assert_eq!(a.attributes, vec![("mail".to_owned(), vec!["alice@example.test".to_owned()])]);
}

#[test]
fn oversized_and_foreign_documents_are_refused() {
    let big = "x".repeat(MAX_RESPONSE_BYTES + 1);
    refused(&big, "response too large");
    assert!(decode_post(&"A".repeat(MAX_RESPONSE_BYTES * 4 / 3 + 8)).unwrap_err().to_string().contains("response too large"));
    assert_eq!(decode_post(&STANDARD.encode("<x/>")).unwrap(), "<x/>");
    refused(r#"<samlp:LogoutRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol"/>"#, "the root element is not samlp:Response");
}

// --- Signature structure -----------------------------------------------------

#[test]
fn signature_structure_is_narrow() {
    let ok = response(ASSERTION);
    let tweaked = |f: &dyn Fn(String) -> String| built(&sign_with(&ok, "_a", f));
    let refused_by = |f: &dyn Fn(String) -> String, want: &str| {
        let err = tweaked(f).unwrap_err().to_string();
        assert!(err.contains(want), "want {want:?}, got {err:?}");
    };
    // Comments may stand anywhere in it.
    tweaked(&|s| s.replace("<ds:SignedInfo>", "<!--c--><ds:SignedInfo><!--c-->")).unwrap();
    refused_by(&|s| format!("{s}{s}"), "more than one signature");
    refused_by(&|s| s.replace("<ds:SignedInfo>", "junk<ds:SignedInfo>"), "unexpected content in ds:Signature");
    refused_by(&|s| s.replace("<ds:SignedInfo>", "<?pi x?><ds:SignedInfo>"), "unexpected content in ds:Signature");
    refused_by(&|s| s.replace("<ds:SignatureMethod", "<ds:Foo/><ds:SignatureMethod"), "unexpected content in ds:SignedInfo");
    refused_by(&|s| s.replace("</ds:Signature>", "<ds:SignatureValue>AA==</ds:SignatureValue></ds:Signature>"), "exactly one SignedInfo and SignatureValue");
    refused_by(
        &|s| {
            s.replace(
                &format!(r#"<ds:CanonicalizationMethod Algorithm="{EXC}"/>"#),
                r#"<ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#WithComments"/>"#,
            )
        },
        "exclusive C14N without comments",
    );
    refused_by(
        &|s| {
            let r = &s[s.find("<ds:Reference").unwrap()..s.find("</ds:SignedInfo>").unwrap()];
            s.replace(r, &format!("{r}{r}"))
        },
        "exactly one Reference",
    );
    refused_by(&|s| s.replace(r##"URI="#_a""##, r##"URI="#_other""##), "does not point at the signed element");
    refused_by(
        &|s| {
            let t = &s[s.find("<ds:Transforms>").unwrap()..s.find("<ds:DigestMethod").unwrap()];
            s.replace(t, "")
        },
        "transforms must be enveloped-signature then exclusive C14N",
    );
    refused_by(&|s| s.replace(DIGEST_SHA256, "http://www.w3.org/2000/09/xmldsig#sha1"), "unsupported digest algorithm");

    // A signature handed in with an element it does not envelope.
    let xml = sign(&sign(&ok, "_a"), "_r");
    let doc = roxmltree::Document::parse(&xml).unwrap();
    let resp = doc.root_element();
    let assertion = resp.children().find(|n| n.tag_name().name() == "Assertion").unwrap();
    let inner = dsig::signature_of(assertion).unwrap().unwrap();
    let err = dsig::verify(resp, inner, &sp_cert_keys()).unwrap_err();
    assert!(err.to_string().contains("not enveloped"), "{err}");
    dsig::verify(resp, dsig::signature_of(resp).unwrap().unwrap(), &sp_cert_keys()).unwrap();
    // SHA-1 is refused for raw (redirect) signatures too.
    let err = dsig::verify_raw("http://www.w3.org/2000/09/xmldsig#rsa-sha1", b"x", b"y", &sp_cert_keys()).unwrap_err();
    assert!(err.to_string().contains("SHA-1"), "{err}");
}

#[test]
fn only_rsa_and_p256_certificates_are_accepted() {
    for (name, want) in [("idp-p384.pem", "only P-256"), ("idp-ed25519.pem", "must be RSA or EC P-256")] {
        let err = key_from_certificate(&fixture(name)).unwrap_err();
        assert!(matches!(&err, SamlError::Config(m) if m.contains(want)), "{name}: {err}");
    }
    assert!(key_from_certificate("not base64!").is_err());
    assert!(key_from_certificate("AAAA").is_err());
}

// --- Canonicalization edge cases ---------------------------------------------

#[test]
fn canonicalization_escapes_and_processing_instructions() {
    let xml = r#"<a xmlns:x="urn:x" xml:lang="en" b="x&lt;y">1 &lt; 2 &amp;&#xD;3 &gt; 0<?keep it?><?bare?><!--dropped--></a>"#;
    let doc = roxmltree::Document::parse(xml).unwrap();
    assert_eq!(c14n::canonicalize(doc.root_element(), None, &[]), r#"<a b="x&lt;y" xml:lang="en">1 &lt; 2 &amp;&#xD;3 &gt; 0<?keep it?><?bare?></a>"#);
    // An inclusive prefix is rendered where it is bound, and skipped where it is not.
    assert_eq!(
        c14n::canonicalize(doc.root_element(), None, &["x".into(), "y".into()]),
        r#"<a xmlns:x="urn:x" b="x&lt;y" xml:lang="en">1 &lt; 2 &amp;&#xD;3 &gt; 0<?keep it?><?bare?></a>"#
    );
}

// --- Encrypted assertions built here ----------------------------------------

const XENC: &str = xmlenc::XENC_NS;
const MGF1P: &str = "http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p";

fn wrap_key(alg: &'static aws_lc_rs::rsa::OaepAlgorithm, cek: &[u8]) -> String {
    let der = pem_der(&fixture("test-sp.pem"));
    let (_, cert) = x509_parser::parse_x509_certificate(&der).unwrap();
    let pk = aws_lc_rs::rsa::OaepPublicEncryptingKey::new(aws_lc_rs::rsa::PublicEncryptingKey::from_der(cert.public_key().raw).unwrap()).unwrap();
    let mut out = vec![0u8; pk.ciphertext_size()];
    STANDARD.encode(pk.encrypt(alg, cek, &mut out, None).unwrap())
}

fn gcm(cek: &[u8], plain: &[u8]) -> String {
    use aws_lc_rs::aead::{AES_128_GCM, AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
    let k = LessSafeKey::new(UnboundKey::new(if cek.len() == 16 { &AES_128_GCM } else { &AES_256_GCM }, cek).unwrap());
    let mut body = plain.to_vec();
    k.seal_in_place_append_tag(Nonce::assume_unique_for_key([7; 12]), Aad::empty(), &mut body).unwrap();
    STANDARD.encode([&[7u8; 12][..], &body].concat())
}

/// AES-CBC over `padded` (already a whole number of blocks).
fn cbc(cek: &[u8], padded: &[u8]) -> String {
    use aws_lc_rs::cipher::{AES_128, AES_192, AES_256, EncryptingKey, EncryptionContext, UnboundCipherKey};
    use aws_lc_rs::iv::FixedLength;
    let alg = match cek.len() {
        16 => &AES_128,
        24 => &AES_192,
        _ => &AES_256,
    };
    let mut body = padded.to_vec();
    EncryptingKey::cbc(UnboundCipherKey::new(alg, cek).unwrap())
        .unwrap()
        .less_safe_encrypt(&mut body, EncryptionContext::Iv128(FixedLength::from([3u8; 16])))
        .unwrap();
    STANDARD.encode([&[3u8; 16][..], &body].concat())
}

/// ISO 10126 padding as XML Encryption uses it.
fn pad(plain: &[u8]) -> Vec<u8> {
    let n = 16 - plain.len() % 16;
    let mut out = plain.to_vec();
    out.extend(std::iter::repeat_n(0xAA, n - 1));
    out.push(n as u8);
    out
}

fn encrypted_key(id: &str, method: &str, wrapped: &str) -> String {
    format!(
        r#"<xenc:EncryptedKey xmlns:xenc="{XENC}" Id="{id}">{method}<xenc:CipherData><xenc:CipherValue>{wrapped}</xenc:CipherValue></xenc:CipherData></xenc:EncryptedKey>"#
    )
}

fn oaep_method(alg: &str, inner: &str) -> String {
    format!(r#"<xenc:EncryptionMethod Algorithm="{alg}">{inner}</xenc:EncryptionMethod>"#)
}

fn encrypted_data(alg: &str, key_info: &str, cipher: &str) -> String {
    format!(
        r#"<xenc:EncryptedData xmlns:xenc="{XENC}" Type="http://www.w3.org/2001/04/xmlenc#Element"><xenc:EncryptionMethod Algorithm="{alg}"/>{key_info}<xenc:CipherData><xenc:CipherValue>{cipher}</xenc:CipherValue></xenc:CipherData></xenc:EncryptedData>"#
    )
}

fn key_info(inner: &str) -> String {
    format!(r#"<ds:KeyInfo xmlns:ds="{DS}">{inner}</ds:KeyInfo>"#)
}

/// A response carrying `inner` as its EncryptedAssertion's content.
fn enc_response(inner: &str) -> String {
    response(&format!("<saml:EncryptedAssertion>{inner}</saml:EncryptedAssertion>"))
}

/// The default assertion, signed, as plaintext to encrypt.
fn signed_assertion() -> String {
    let xml = signed_with("", "");
    xml[xml.find("<saml:Assertion ").unwrap()..xml.find("</samlp:Response>").unwrap()].to_owned()
}

fn with_key(alg: &str, cipher: &str, cek_wrapped: &str) -> String {
    enc_response(&encrypted_data(alg, &key_info(&encrypted_key("_ek", &oaep_method(MGF1P, ""), cek_wrapped)), cipher))
}

#[test]
fn every_content_algorithm_decrypts() {
    use aws_lc_rs::rsa::OAEP_SHA1_MGF1SHA1;
    let plain = signed_assertion();
    for (alg, len, gcm_mode) in [
        ("http://www.w3.org/2009/xmlenc11#aes128-gcm", 16, true),
        ("http://www.w3.org/2009/xmlenc11#aes256-gcm", 32, true),
        ("http://www.w3.org/2001/04/xmlenc#aes128-cbc", 16, false),
        ("http://www.w3.org/2001/04/xmlenc#aes192-cbc", 24, false),
        ("http://www.w3.org/2001/04/xmlenc#aes256-cbc", 32, false),
    ] {
        let cek = vec![9u8; len];
        let cipher = if gcm_mode { gcm(&cek, plain.as_bytes()) } else { cbc(&cek, &pad(plain.as_bytes())) };
        let a = built(&with_key(alg, &cipher, &wrap_key(&OAEP_SHA1_MGF1SHA1, &cek)));
        assert_eq!(a.map(|a| a.name_id), Ok("alice@example.test".to_owned()), "{alg}");
    }
}

#[test]
fn strict_policy_accepts_only_256_bit_content_keys() {
    use aws_lc_rs::rsa::OAEP_SHA1_MGF1SHA1;
    let plain = signed_assertion();
    for (alg, len, gcm_mode, ok) in [
        ("http://www.w3.org/2009/xmlenc11#aes128-gcm", 16, true, false),
        ("http://www.w3.org/2001/04/xmlenc#aes128-cbc", 16, false, false),
        ("http://www.w3.org/2001/04/xmlenc#aes192-cbc", 24, false, false),
        ("http://www.w3.org/2009/xmlenc11#aes256-gcm", 32, true, true),
        ("http://www.w3.org/2001/04/xmlenc#aes256-cbc", 32, false, true),
    ] {
        let cek = vec![7u8; len];
        let cipher = if gcm_mode { gcm(&cek, plain.as_bytes()) } else { cbc(&cek, &pad(plain.as_bytes())) };
        let r = built_with(&with_key(alg, &cipher, &wrap_key(&OAEP_SHA1_MGF1SHA1, &cek)), |e| e.aes256_only = true);
        match r {
            Ok(a) => assert!(ok && a.name_id == "alice@example.test", "{alg}"),
            Err(e) => assert!(!ok && e.to_string().contains("needs 256-bit content encryption"), "{alg}: {e}"),
        }
    }
}

#[test]
fn key_transport_variants() {
    use aws_lc_rs::rsa::{OAEP_SHA1_MGF1SHA1, OAEP_SHA256_MGF1SHA256, OAEP_SHA512_MGF1SHA512};
    const OAEP11: &str = "http://www.w3.org/2009/xmlenc11#rsa-oaep";
    let plain = signed_assertion();
    let cek = [5u8; 16];
    let cipher = gcm(&cek, plain.as_bytes());
    let gcm128 = "http://www.w3.org/2009/xmlenc11#aes128-gcm";
    let digest = |d: &str| format!(r#"<ds:DigestMethod xmlns:ds="{DS}" Algorithm="{d}"/>"#);
    let mgf = |m: &str| format!(r#"<xenc11:MGF xmlns:xenc11="http://www.w3.org/2009/xmlenc11#" Algorithm="{m}"/>"#);
    let with_method = |method: String, wrapped: String| enc_response(&encrypted_data(gcm128, &key_info(&encrypted_key("_ek", &method, &wrapped)), &cipher));
    // XML-Enc 1.1 rsa-oaep: SHA-1 by default, SHA-256 and SHA-512 with their own MGF1.
    built(&with_method(oaep_method(OAEP11, ""), wrap_key(&OAEP_SHA1_MGF1SHA1, &cek))).unwrap();
    let s256 = format!("{}{}", digest("http://www.w3.org/2001/04/xmlenc#sha256"), mgf("http://www.w3.org/2009/xmlenc11#mgf1sha256"));
    built(&with_method(oaep_method(OAEP11, &s256), wrap_key(&OAEP_SHA256_MGF1SHA256, &cek))).unwrap();
    let s512 = format!("{}{}", digest("http://www.w3.org/2001/04/xmlenc#sha512"), mgf("http://www.w3.org/2009/xmlenc11#mgf1sha512"));
    built(&with_method(oaep_method(OAEP11, &s512), wrap_key(&OAEP_SHA512_MGF1SHA512, &cek))).unwrap();
    // Refused before any decryption.
    let w = wrap_key(&OAEP_SHA1_MGF1SHA1, &cek);
    let mixed = format!("{}{}", digest("http://www.w3.org/2001/04/xmlenc#sha256"), mgf("http://www.w3.org/2009/xmlenc11#mgf1sha512"));
    refused(&with_method(oaep_method(OAEP11, &mixed), w.clone()), "unsupported RSA-OAEP digest/MGF combination");
    refused(&with_method(oaep_method(MGF1P, r#"<xenc:OAEPparams>AA==</xenc:OAEPparams>"#), w.clone()), "OAEPparams are not supported");
    refused(&with_method(oaep_method("urn:unknown", ""), w.clone()), "unsupported key transport algorithm");
    refused(&with_method(oaep_method(MGF1P, &digest("http://www.w3.org/2001/04/xmlenc#sha256")), w.clone()), "unsupported key transport algorithm");
    // A key of the wrong length for the algorithm is no key.
    refused(&with_key("http://www.w3.org/2009/xmlenc11#aes256-gcm", &cipher, &w), "could not be decrypted");
}

#[test]
fn encrypted_keys_are_found_by_reference_or_as_siblings() {
    use aws_lc_rs::rsa::OAEP_SHA1_MGF1SHA1;
    let plain = signed_assertion();
    let cek = [6u8; 32];
    let cipher = gcm(&cek, plain.as_bytes());
    let alg = "http://www.w3.org/2009/xmlenc11#aes256-gcm";
    let ek = encrypted_key("_ek", &oaep_method(MGF1P, ""), &wrap_key(&OAEP_SHA1_MGF1SHA1, &cek));
    let decoy = encrypted_key("_decoy", &oaep_method(MGF1P, ""), &wrap_key(&OAEP_SHA1_MGF1SHA1, &[1u8; 32]));
    // A RetrievalMethod of another type is ignored; the typed one names the key.
    let refs = key_info(
        r##"<ds:RetrievalMethod URI="#_decoy" Type="urn:other"/><ds:RetrievalMethod URI="#_ek" Type="http://www.w3.org/2001/04/xmlenc#EncryptedKey"/><ds:RetrievalMethod/>"##,
    );
    built(&enc_response(&format!("{}{decoy}{ek}", encrypted_data(alg, &refs, &cipher)))).unwrap();
    // No KeyInfo: the sibling keys are tried.
    built(&enc_response(&format!("{}{ek}", encrypted_data(alg, "", &cipher)))).unwrap();
    // No key at all.
    refused(&enc_response(&encrypted_data(alg, "", &cipher)), "no EncryptedKey for the encrypted assertion");
}

#[test]
fn malformed_ciphertexts_give_one_error() {
    use aws_lc_rs::rsa::OAEP_SHA1_MGF1SHA1;
    let gcm128 = "http://www.w3.org/2009/xmlenc11#aes128-gcm";
    let cbc128 = "http://www.w3.org/2001/04/xmlenc#aes128-cbc";
    let cek = [4u8; 16];
    let w = wrap_key(&OAEP_SHA1_MGF1SHA1, &cek);
    let plain = signed_assertion();
    let mut zero_pad = plain.as_bytes().to_vec();
    zero_pad.extend(std::iter::repeat_n(0u8, 16 - zero_pad.len() % 16));
    let mut over_pad = zero_pad.clone();
    *over_pad.last_mut().unwrap() = 17;
    for xml in [
        with_key(gcm128, &STANDARD.encode([0u8; 27]), &w),
        with_key(cbc128, &STANDARD.encode([0u8; 40]), &w),
        with_key(cbc128, &STANDARD.encode([0u8; 16]), &w),
        with_key(cbc128, &cbc(&cek, &zero_pad), &w),
        with_key(cbc128, &cbc(&cek, &over_pad), &w),
        with_key(gcm128, &gcm(&cek, &[0xff, 0xfe]), &w),
    ] {
        let err = built(&xml).unwrap_err();
        assert_eq!(err, SamlError::invalid("the encrypted assertion could not be decrypted with this service's key"));
    }
}

#[test]
fn encrypted_assertion_structure_is_checked() {
    use aws_lc_rs::rsa::OAEP_SHA1_MGF1SHA1;
    let plain = signed_assertion();
    let cek = [8u8; 16];
    let gcm128 = "http://www.w3.org/2009/xmlenc11#aes128-gcm";
    let ok =
        encrypted_data(gcm128, &key_info(&encrypted_key("_ek", &oaep_method(MGF1P, ""), &wrap_key(&OAEP_SHA1_MGF1SHA1, &cek))), &gcm(&cek, plain.as_bytes()));
    built(&enc_response(&ok)).unwrap();
    let other = ok.replace(r#"Id="_ek""#, r#"Id="_ek2""#);
    refused(&enc_response(&format!("{ok}{other}")), "more than one EncryptedData");
    refused(&enc_response(&ok.replace("xmlenc#Element", "xmlenc#Content")), "the encrypted data is not an element");
    refused(&enc_response(&ok.replace(gcm128, "http://www.w3.org/2001/04/xmlenc#tripledes-cbc")), "unsupported content encryption algorithm");
    // One encrypted assertion and nothing else; directly in the response.
    let both = response(&format!("<saml:EncryptedAssertion>{ok}</saml:EncryptedAssertion><saml:Assertion/>"));
    refused(&both, "exactly one assertion");
    let two = response(&format!("<saml:EncryptedAssertion>{ok}</saml:EncryptedAssertion><saml:EncryptedAssertion>{other}</saml:EncryptedAssertion>"));
    refused(&two, "exactly one assertion");
    let nested = response(&format!(r#"<x:wrap xmlns:x="urn:x"><saml:EncryptedAssertion>{ok}</saml:EncryptedAssertion></x:wrap>"#));
    refused(&nested, "not a direct child of the response");
    // A response signed over the ciphertext still needs a certificate to check it.
    let unsigned_plain = plain.replace(&plain[plain.find("<ds:Signature").unwrap()..plain.find("</ds:Signature>").unwrap() + 15], "");
    let outer = enc_response(&encrypted_data(
        gcm128,
        &key_info(&encrypted_key("_ek", &oaep_method(MGF1P, ""), &wrap_key(&OAEP_SHA1_MGF1SHA1, &cek))),
        &gcm(&cek, unsigned_plain.as_bytes()),
    ));
    let outer = sign(&outer, "_r");
    built(&outer).unwrap();
    let err = built_with(&outer, |e| e.keys = &[]).unwrap_err();
    assert!(matches!(err, SamlError::Config(_)), "{err}");
}

// --- Redirect binding and Single Logout edge cases ---------------------------

#[test]
fn redirect_reader_limits() {
    let q = fixture("slo-request.query");
    let q = q.trim();
    let msg = q.split('&').find(|p| p.starts_with("SAMLRequest=")).unwrap();
    let err = read_redirect(&format!("{q}&{}", msg.replace("SAMLRequest", "SAMLResponse")), &keys(), false).unwrap_err();
    assert!(err.to_string().contains("more than one SAML message"), "{err}");
    let err = read_redirect(q, &[], true).unwrap_err();
    assert!(matches!(err, SamlError::Config(_)), "{err}");
    // A message that inflates past the limit.
    let big = "a".repeat(MAX_RESPONSE_BYTES + 10);
    let url = redirect_url("https://sp/slo", "SAMLRequest", &big, None, None).unwrap();
    let err = read_redirect(url.split_once('?').unwrap().1, &[], false).unwrap_err();
    assert!(err.to_string().contains("message too large"), "{err}");
}

#[test]
fn logout_messages_are_checked() {
    let now = at("2026-01-01T00:00:00Z");
    let lr = slo::logout_request("_l", IDP, SLO, "alice@example.test", None, None, now);
    let r = slo::parse_logout_request(&lr, IDP, SLO, now).unwrap();
    assert!(r.session_indexes.is_empty());
    let err = |res: Result<_, SamlError>| res.map(|_| ()).unwrap_err().to_string();
    assert!(err(slo::parse_logout_request(&lr.replace(r#"Version="2.0""#, r#"Version="1.0""#), IDP, SLO, now)).contains("unsupported SAML version"));
    assert!(err(slo::parse_logout_request(&lr, IDP, SLO, at("2026-01-01T01:00:00Z"))).contains("too old or from the future"));
    assert!(err(slo::parse_logout_request(&lr, IDP, SLO, at("2025-12-31T23:50:00Z"))).contains("too old or from the future"));
    let start = lr.find("<saml:NameID").unwrap();
    let end = lr.find("</saml:NameID>").unwrap() + "</saml:NameID>".len();
    let encrypted = format!("{}<saml:EncryptedID/>{}", &lr[..start], &lr[end..]);
    assert!(err(slo::parse_logout_request(&encrypted, IDP, SLO, now)).contains("encrypted NameIDs are not supported"));
    let resp = slo::logout_response("_lr", IDP, SLO, "_l", PROTOCOL_SUCCESS, now);
    assert!(err(slo::parse_logout_request(&resp, IDP, SLO, now)).contains("not a LogoutRequest"));
    assert!(slo::parse_logout_response(&lr, IDP, SLO, "_l", now).unwrap_err().to_string().contains("not a LogoutResponse"));
}

#[test]
fn metadata_without_a_signing_certificate_is_refused() {
    let md = r#"<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" entityID="https://idp"><md:IDPSSODescriptor><md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="https://idp/sso"/></md:IDPSSODescriptor></md:EntityDescriptor>"#;
    let err = parse_idp_metadata(md).unwrap_err();
    assert!(err.to_string().contains("no signing certificate"), "{err}");
}

// --- Missing pieces ------------------------------------------------------------

#[test]
fn signatures_missing_a_piece_are_refused() {
    let ok = response(ASSERTION);
    let refused_by = |f: &dyn Fn(String) -> String, want: &str| {
        let err = built(&sign_with(&ok, "_a", f)).unwrap_err().to_string();
        assert!(err.contains(want), "want {want:?}, got {err:?}");
    };
    let cut = |s: &str, from: &str, to: &str| {
        let i = s.find(from).unwrap();
        let j = s[i..].find(to).unwrap() + i + to.len();
        format!("{}{}", &s[..i], &s[j..])
    };
    refused_by(&|s| cut(&s, "<ds:CanonicalizationMethod", "/>"), "missing CanonicalizationMethod");
    refused_by(&|s| cut(&s, "<ds:SignatureMethod", "/>"), "missing SignatureMethod");
    refused_by(&|s| cut(&s, "<ds:Reference", "</ds:Reference>"), "missing Reference");
    refused_by(&|s| cut(&s, "<ds:DigestMethod", "/>"), "missing DigestMethod");
    refused_by(
        &|s| s.replace(&format!(r#"<ds:SignatureMethod Algorithm="{}"/>"#, dsig::RSA_SHA256), "<ds:SignatureMethod/>"),
        "ds:SignatureMethod has no Algorithm",
    );
    refused_by(&|s| s.replace("<ds:DigestValue>", "<ds:DigestValue>!!"), "invalid base64 in signature");
    // A signature on an element without an ID cannot point at it.
    let no_id = sign(&ok, "_a").replacen(r#"<saml:Assertion ID="_a" "#, "<saml:Assertion ", 1);
    refused(&no_id, "the signed element has no ID");
}

#[test]
fn assertions_missing_a_piece_are_refused() {
    let without = |from: &str, to: &str| {
        let xml = response(ASSERTION);
        let i = xml.find(from).unwrap();
        let j = xml[i..].find(to).unwrap() + i + to.len();
        sign(&format!("{}{}", &xml[..i], &xml[j..]), "_a")
    };
    refused(&without("<saml:Conditions", "</saml:Conditions>"), "the assertion has no Conditions");
    refused(&without("<saml:Subject>", "</saml:Subject>"), "the assertion has no Subject");
    refused(&without("<saml:NameID", "</saml:NameID>"), "the subject has no NameID");
    refused(&without("<saml:AuthnStatement", "/>"), "the assertion has no AuthnStatement");
    refused(&signed_with(r#"NotOnOrAfter="2026-01-01T00:10:00Z""#, r#"NotOnOrAfter="soon""#), "NotOnOrAfter is not a valid time");
    // Signed on the response: an assertion without an ID, or not where it belongs.
    let plain = ASSERTION.replace("<!--sig:_a-->", "");
    refused(&sign(&response(&plain.replacen(r#" ID="_a""#, "", 1)), "_r"), "the assertion has no ID");
    let nested = response(&format!("<samlp:Extensions>{plain}</samlp:Extensions>"));
    refused(&sign(&nested, "_r"), "not a direct child of the response");
}

#[test]
fn encrypted_assertions_missing_a_piece_are_refused() {
    use aws_lc_rs::rsa::OAEP_SHA1_MGF1SHA1;
    let gcm128 = "http://www.w3.org/2009/xmlenc11#aes128-gcm";
    let cek = [2u8; 16];
    let ek = encrypted_key("_ek", &oaep_method(MGF1P, ""), &wrap_key(&OAEP_SHA1_MGF1SHA1, &cek));
    let ok = encrypted_data(gcm128, &key_info(&ek), &gcm(&cek, signed_assertion().as_bytes()));
    built(&enc_response(&ok)).unwrap();
    refused(&enc_response(""), "EncryptedAssertion without EncryptedData");
    refused(&enc_response(&ok.replace(&format!(r#"<xenc:EncryptionMethod Algorithm="{gcm128}"/>"#), "")), "EncryptedData without EncryptionMethod");
    let i = ok.rfind("<xenc:CipherData>").unwrap();
    let j = ok.rfind("</xenc:CipherData>").unwrap() + "</xenc:CipherData>".len();
    refused(&enc_response(&format!("{}{}", &ok[..i], &ok[j..])), "without CipherData/CipherValue");
    let bad = format!("{}<xenc:CipherData><xenc:CipherValue>!!</xenc:CipherValue></xenc:CipherData>{}", &ok[..i], &ok[j..]);
    refused(&enc_response(&bad), "CipherValue is not base64");
    refused(&enc_response(&ok.replace(&oaep_method(MGF1P, ""), "")), "EncryptedKey without EncryptionMethod");
}

#[test]
fn posted_and_redirected_messages_must_decode() {
    assert!(decode_post("!!!").unwrap_err().to_string().contains("not base64"));
    assert!(decode_post(&STANDARD.encode([0xff, 0xfe])).unwrap_err().to_string().contains("not UTF-8"));
    let err = |q: &str| read_redirect(q, &keys(), false).unwrap_err().to_string();
    assert!(err("RelayState=x").contains("no SAMLRequest or SAMLResponse"));
    assert!(err("SAMLRequest=!!").contains("SAMLRequest is not base64"));
    assert!(err(&format!("SAMLResponse={}", STANDARD.encode("not deflated"))).contains("not DEFLATE-compressed"));
    assert!(err(&format!("SAMLRequest=AA&SigAlg={}&Signature=!!", form_encode(dsig::RSA_SHA256))).contains("Signature is not base64"));
}

#[test]
fn logout_messages_missing_a_piece_are_refused() {
    let now = at("2026-01-01T00:00:00Z");
    let lr = slo::logout_request("_l", IDP, SLO, "alice@example.test", None, None, now);
    let err = |xml: &str| slo::parse_logout_request(xml, IDP, SLO, now).unwrap_err().to_string();
    let issue = r#"IssueInstant="2026-01-01T00:00:00Z""#;
    assert!(lr.contains(issue));
    assert!(err(&lr.replace(issue, "")).contains("no IssueInstant"));
    assert!(err(&lr.replace(r#"ID="_l" "#, "")).contains("the logout request has no ID"));
    assert!(err(&lr.replace(">alice@example.test<", "><")).contains("the logout request has no NameID"));
    let resp = slo::logout_response("_lr", IDP, SLO, "_l", PROTOCOL_SUCCESS, now);
    let i = resp.find("<samlp:Status>").unwrap();
    let j = resp.find("</samlp:Status>").unwrap() + "</samlp:Status>".len();
    let no_status = format!("{}{}", &resp[..i], &resp[j..]);
    assert!(slo::parse_logout_response(&no_status, IDP, SLO, "_l", now).unwrap_err().to_string().contains("no status"));
}

#[test]
fn metadata_missing_a_piece_is_refused() {
    const MD: &str = "urn:oasis:names:tc:SAML:2.0:metadata";
    for (xml, want) in [
        ("<x".to_owned(), "not well-formed XML"),
        (r#"<!DOCTYPE x [<!ENTITY a "b">]><x/>"#.to_owned(), "not well-formed XML"),
        ("<x/>".to_owned(), "no EntityDescriptor"),
        (format!(r#"<md:EntityDescriptor xmlns:md="{MD}" entityID="https://idp"/>"#), "no IDPSSODescriptor"),
        (
            format!(
                r#"<md:EntityDescriptor xmlns:md="{MD}" entityID="https://idp"><md:IDPSSODescriptor><md:SingleSignOnService Binding="{HTTP_POST}" Location="https://idp/sso"/></md:IDPSSODescriptor></md:EntityDescriptor>"#
            ),
            "no HTTP-Redirect SingleSignOnService",
        ),
    ] {
        let err = parse_idp_metadata(&xml).unwrap_err().to_string();
        assert!(err.contains(want), "{want}: {err}");
    }
}
