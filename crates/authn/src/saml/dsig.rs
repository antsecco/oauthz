//! Narrow XML-DSig verification for SAML: one enveloped signature over one
//! element, checked against keys from configured certificates.
//!
//! What is accepted, and nothing else:
//! - `SignedInfo` canonicalized with exclusive C14N (no comments);
//! - `rsa-sha256`, `rsa-sha512` or `ecdsa-sha256` (P-256) signatures;
//! - exactly one `Reference`, whose URI is `#` + the ID of the element
//!   that directly contains the signature;
//! - transforms: `enveloped-signature` followed by exclusive C14N;
//! - `sha256` or `sha512` digests.
//!
//! `KeyInfo` is ignored: the verification key always comes from the IdP
//! configuration, never from the message.

use aws_lc_rs::digest;
use aws_lc_rs::signature::{self, UnparsedPublicKey, VerificationAlgorithm};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use roxmltree::Node;

use super::{SamlError, c14n};

pub const DSIG_NS: &str = "http://www.w3.org/2000/09/xmldsig#";
const EXC_C14N: &str = "http://www.w3.org/2001/10/xml-exc-c14n#";
const ENVELOPED: &str = "http://www.w3.org/2000/09/xmldsig#enveloped-signature";
pub const RSA_SHA256: &str = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256";
const RSA_SHA512: &str = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha512";
const ECDSA_SHA256: &str = "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256";
const SHA256: &str = "http://www.w3.org/2001/04/xmlenc#sha256";
const SHA512: &str = "http://www.w3.org/2001/04/xmlenc#sha512";

const OID_RSA: &str = "1.2.840.113549.1.1.1";
const OID_EC: &str = "1.2.840.10045.2.1";
const OID_P256: &str = "1.2.840.10045.3.1.7";

/// A verification key taken from an IdP certificate.
#[derive(Debug, Clone)]
pub enum Key {
    /// PKCS#1 `RSAPublicKey`.
    Rsa(Vec<u8>),
    /// Uncompressed P-256 point.
    P256(Vec<u8>),
}

/// Parses a PEM (or bare base64 DER) X.509 certificate into its key.
/// Validity dates are not enforced: SAML metadata certificates are
/// commonly self-signed and long expired, and trust comes from the
/// configuration, not from a CA.
pub fn key_from_certificate(pem_or_b64: &str) -> Result<Key, SamlError> {
    let body: String = pem_or_b64.lines().filter(|l| !l.starts_with("-----")).flat_map(|l| l.chars()).filter(|c| !c.is_whitespace()).collect();
    let der = STANDARD.decode(body).map_err(|_| SamlError::config("certificate is not valid base64/PEM"))?;
    let (_, cert) = x509_parser::parse_x509_certificate(&der).map_err(|_| SamlError::config("certificate is not valid X.509"))?;
    let spki = cert.public_key();
    let alg = spki.algorithm.algorithm.to_id_string();
    let bits = spki.subject_public_key.data.to_vec();
    match alg.as_str() {
        OID_RSA => Ok(Key::Rsa(bits)),
        OID_EC => {
            let curve = spki.algorithm.parameters.as_ref().and_then(|p| p.as_oid().ok()).map(|o| o.to_id_string());
            if curve.as_deref() != Some(OID_P256) {
                return Err(SamlError::config("only P-256 EC certificates are supported"));
            }
            Ok(Key::P256(bits))
        }
        _ => Err(SamlError::config("certificate key must be RSA or EC P-256")),
    }
}

fn ds_child<'a, 'i>(n: Node<'a, 'i>, name: &str) -> Option<Node<'a, 'i>> {
    n.children().find(|c| c.is_element() && c.tag_name().namespace() == Some(DSIG_NS) && c.tag_name().name() == name)
}

fn ds_children<'a, 'i>(n: Node<'a, 'i>, name: &'a str) -> impl Iterator<Item = Node<'a, 'i>> + 'a {
    n.children().filter(move |c| c.is_element() && c.tag_name().namespace() == Some(DSIG_NS) && c.tag_name().name() == name)
}

/// Elements other than whitespace text and the listed ds children are refused.
fn only_children(n: Node<'_, '_>, allowed: &[&str]) -> Result<(), SamlError> {
    for c in n.children() {
        let ok = match c.node_type() {
            roxmltree::NodeType::Element => c.tag_name().namespace() == Some(DSIG_NS) && allowed.contains(&c.tag_name().name()),
            roxmltree::NodeType::Text => c.text().unwrap_or_default().trim().is_empty(),
            roxmltree::NodeType::Comment => true,
            _ => false,
        };
        if !ok {
            return Err(SamlError::signature(format!("unexpected content in ds:{}", n.tag_name().name())));
        }
    }
    Ok(())
}

fn algorithm<'a>(n: Node<'a, '_>) -> Result<&'a str, SamlError> {
    n.attribute("Algorithm").ok_or_else(|| SamlError::signature(format!("ds:{} has no Algorithm", n.tag_name().name())))
}

/// The `InclusiveNamespaces` PrefixList of a c14n method or transform.
fn inclusive_prefixes(n: Node<'_, '_>) -> Vec<String> {
    n.children()
        .find(|c| c.is_element() && c.tag_name().namespace() == Some(EXC_C14N) && c.tag_name().name() == "InclusiveNamespaces")
        .and_then(|c| c.attribute("PrefixList"))
        .map(|l| l.split_ascii_whitespace().map(str::to_owned).collect())
        .unwrap_or_default()
}

fn b64(s: &str) -> Result<Vec<u8>, SamlError> {
    let clean: String = s.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    STANDARD.decode(clean).map_err(|_| SamlError::signature("invalid base64 in signature"))
}

/// The enveloped signature directly inside `signed`, if any.
pub fn signature_of<'a, 'i>(signed: Node<'a, 'i>) -> Result<Option<Node<'a, 'i>>, SamlError> {
    let mut sigs = ds_children(signed, "Signature");
    let first = sigs.next();
    if sigs.next().is_some() {
        return Err(SamlError::signature("more than one signature on one element"));
    }
    Ok(first)
}

/// Verifies the enveloped signature `sig` over `signed` (its parent) with
/// any of `keys`.
pub fn verify(signed: Node<'_, '_>, sig: Node<'_, '_>, keys: &[Key]) -> Result<(), SamlError> {
    if sig.parent() != Some(signed) {
        return Err(SamlError::signature("the signature is not enveloped by the signed element"));
    }
    let id = signed.attribute("ID").ok_or_else(|| SamlError::signature("the signed element has no ID"))?;
    only_children(sig, &["SignedInfo", "SignatureValue", "KeyInfo", "Object"])?;
    if ds_children(sig, "SignedInfo").count() != 1 || ds_children(sig, "SignatureValue").count() != 1 {
        return Err(SamlError::signature("a signature needs exactly one SignedInfo and SignatureValue"));
    }
    let si = ds_child(sig, "SignedInfo").ok_or_else(|| SamlError::signature("missing SignedInfo"))?;
    only_children(si, &["CanonicalizationMethod", "SignatureMethod", "Reference"])?;
    let cm = ds_child(si, "CanonicalizationMethod").ok_or_else(|| SamlError::signature("missing CanonicalizationMethod"))?;
    if algorithm(cm)? != EXC_C14N {
        return Err(SamlError::signature("SignedInfo must use exclusive C14N without comments"));
    }
    let sm = algorithm(ds_child(si, "SignatureMethod").ok_or_else(|| SamlError::signature("missing SignatureMethod"))?)?;
    let mut refs = ds_children(si, "Reference");
    let reference = refs.next().ok_or_else(|| SamlError::signature("missing Reference"))?;
    if refs.next().is_some() {
        return Err(SamlError::signature("exactly one Reference is allowed"));
    }
    if reference.attribute("URI") != Some(&format!("#{id}")) {
        return Err(SamlError::signature("the Reference does not point at the signed element"));
    }
    only_children(reference, &["Transforms", "DigestMethod", "DigestValue"])?;
    let transforms: Vec<Node> = match ds_child(reference, "Transforms") {
        Some(t) => {
            only_children(t, &["Transform"])?;
            ds_children(t, "Transform").collect()
        }
        None => vec![],
    };
    let algs = transforms.iter().map(|t| algorithm(*t)).collect::<Result<Vec<_>, _>>()?;
    if algs != [ENVELOPED, EXC_C14N] {
        return Err(SamlError::signature("transforms must be enveloped-signature then exclusive C14N"));
    }
    let incl = inclusive_prefixes(transforms[1]);
    let dm = algorithm(ds_child(reference, "DigestMethod").ok_or_else(|| SamlError::signature("missing DigestMethod"))?)?;
    let digest_alg = match dm {
        SHA256 => &digest::SHA256,
        SHA512 => &digest::SHA512,
        _ => return Err(SamlError::signature("unsupported digest algorithm")),
    };
    let expected = b64(ds_child(reference, "DigestValue").and_then(|d| d.text()).unwrap_or_default())?;
    let canonical = c14n::canonicalize(signed, Some(sig), &incl);
    let actual = digest::digest(digest_alg, canonical.as_bytes());
    if actual.as_ref() != expected.as_slice() {
        return Err(SamlError::signature("digest mismatch: the signed content was changed"));
    }
    if !matches!(sm, RSA_SHA256 | RSA_SHA512 | ECDSA_SHA256) {
        return Err(SamlError::signature("unsupported signature algorithm (SHA-1 is refused)"));
    }
    let signed_info = c14n::canonicalize(si, None, &inclusive_prefixes(cm));
    let value = b64(ds_child(sig, "SignatureValue").and_then(|v| v.text()).unwrap_or_default())?;
    verify_raw(sm, signed_info.as_bytes(), &value, keys)
}

/// Verifies a raw signature (`sig_alg` an XML-DSig algorithm URI) over
/// `data` with any of `keys`; used by the HTTP-Redirect binding, which signs
/// the query string. SHA-1 is refused.
pub fn verify_raw(sig_alg: &str, data: &[u8], value: &[u8], keys: &[Key]) -> Result<(), SamlError> {
    if !matches!(sig_alg, RSA_SHA256 | RSA_SHA512 | ECDSA_SHA256) {
        return Err(SamlError::signature("unsupported signature algorithm (SHA-1 is refused)"));
    }
    let ok = keys.iter().any(|k| {
        let (alg, key): (&'static dyn VerificationAlgorithm, &[u8]) = match (sig_alg, k) {
            (RSA_SHA256, Key::Rsa(k)) => (&signature::RSA_PKCS1_2048_8192_SHA256, k),
            (RSA_SHA512, Key::Rsa(k)) => (&signature::RSA_PKCS1_2048_8192_SHA512, k),
            (ECDSA_SHA256, Key::P256(k)) => (&signature::ECDSA_P256_SHA256_FIXED, k),
            _ => return false,
        };
        UnparsedPublicKey::new(alg, key).verify(data, value).is_ok()
    });
    if !ok {
        return Err(SamlError::signature("the signature does not verify with the configured certificate"));
    }
    Ok(())
}
