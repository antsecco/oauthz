#!/usr/bin/env python3
"""Generates the SAML test fixtures in crates/authn/testdata/saml.

The fixtures are signed independently of the Rust code: canonicalization is
libxml2's exclusive C14N (through lxml) and signing uses `cryptography`. The
Rust verifier must accept the valid fixtures and refuse the others, which
cross-checks its canonicalizer against a second implementation.

Keys are generated fresh on each run and thrown away; only the certificates
are kept. Requires: python3 -m pip install lxml cryptography
"""

import base64
import copy
import datetime
import hashlib
import os
import sys

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
import urllib.parse
import zlib
from cryptography.x509.oid import NameOID
from lxml import etree

OUT = os.path.join(os.path.dirname(__file__), "..", "crates", "authn", "testdata", "saml")
P = "urn:oasis:names:tc:SAML:2.0:protocol"
A = "urn:oasis:names:tc:SAML:2.0:assertion"
DS = "http://www.w3.org/2000/09/xmldsig#"
EXC = "http://www.w3.org/2001/10/xml-exc-c14n#"
IDP = "https://idp.example.test/metadata"
SP = "https://sp.example.test/login/saml/idp1"
ACS = "https://sp.example.test/login/saml/acs"
REQ = "_req123"
SLO = "https://sp.example.test/login/saml/idp1/slo"
XENC = "http://www.w3.org/2001/04/xmlenc#"
XENC11 = "http://www.w3.org/2009/xmlenc11#"

ALGS = {
    "rsa-sha256": ("http://www.w3.org/2001/04/xmldsig-more#rsa-sha256", hashes.SHA256()),
    "rsa-sha512": ("http://www.w3.org/2001/04/xmldsig-more#rsa-sha512", hashes.SHA512()),
    "rsa-sha1": ("http://www.w3.org/2000/09/xmldsig#rsa-sha1", hashes.SHA1()),
    "ecdsa-sha256": ("http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256", hashes.SHA256()),
}
DIGESTS = {
    "sha256": ("http://www.w3.org/2001/04/xmlenc#sha256", hashlib.sha256),
    "sha512": ("http://www.w3.org/2001/04/xmlenc#sha512", hashlib.sha512),
}


def cert_for(key, cn):
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    now = datetime.datetime(2025, 1, 1, tzinfo=datetime.timezone.utc)
    c = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(1)
        .not_valid_before(now)
        .not_valid_after(now + datetime.timedelta(days=3650))
        .sign(key, hashes.SHA256())
    )
    return c.public_bytes(serialization.Encoding.PEM).decode()


def response(prefixed=True):
    """A response with one assertion, as text (so whitespace is realistic)."""
    if prefixed:
        return f"""<samlp:Response xmlns:samlp="{P}" xmlns:saml="{A}" ID="_resp1" Version="2.0" IssueInstant="2026-01-01T00:00:00Z" Destination="{ACS}" InResponseTo="{REQ}">
  <saml:Issuer>{IDP}</saml:Issuer>
  <samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status>
  <saml:Assertion xmlns:xs="http://www.w3.org/2001/XMLSchema" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" ID="_asrt1" Version="2.0" IssueInstant="2026-01-01T00:00:00Z">
    <saml:Issuer>{IDP}</saml:Issuer>
    <saml:Subject>
      <saml:NameID Format="urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress">alice@example.test</saml:NameID>
      <saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer">
        <saml:SubjectConfirmationData NotOnOrAfter="2026-01-01T00:05:00Z" Recipient="{ACS}" InResponseTo="{REQ}"/>
      </saml:SubjectConfirmation>
    </saml:Subject>
    <saml:Conditions NotBefore="2025-12-31T23:59:00Z" NotOnOrAfter="2026-01-01T00:05:00Z">
      <saml:AudienceRestriction><saml:Audience>{SP}</saml:Audience></saml:AudienceRestriction>
    </saml:Conditions>
    <saml:AuthnStatement AuthnInstant="2026-01-01T00:00:00Z" SessionIndex="_sess1">
      <saml:AuthnContext><saml:AuthnContextClassRef>urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport</saml:AuthnContextClassRef></saml:AuthnContext>
    </saml:AuthnStatement>
    <saml:AttributeStatement>
      <saml:Attribute Name="email"><saml:AttributeValue xsi:type="xs:string">alice@example.test</saml:AttributeValue></saml:Attribute>
      <saml:Attribute Name="displayName"><saml:AttributeValue xsi:type="xs:string">Alice &amp; Co &lt;Example&gt;</saml:AttributeValue></saml:Attribute>
      <saml:Attribute Name="groups"><saml:AttributeValue xsi:type="xs:string">admins</saml:AttributeValue><saml:AttributeValue xsi:type="xs:string">staff</saml:AttributeValue></saml:Attribute>
    </saml:AttributeStatement>
  </saml:Assertion>
</samlp:Response>"""
    # Default namespaces, as some IdPs emit them.
    return f"""<Response xmlns="{P}" ID="_resp1" Version="2.0" IssueInstant="2026-01-01T00:00:00Z" Destination="{ACS}" InResponseTo="{REQ}">
<Issuer xmlns="{A}">{IDP}</Issuer>
<Status><StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></Status>
<Assertion xmlns="{A}" ID="_asrt1" Version="2.0" IssueInstant="2026-01-01T00:00:00Z">
<Issuer>{IDP}</Issuer>
<Subject><NameID Format="urn:oasis:names:tc:SAML:2.0:nameid-format:persistent">u-42</NameID>
<SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer"><SubjectConfirmationData NotOnOrAfter="2026-01-01T00:05:00Z" Recipient="{ACS}" InResponseTo="{REQ}"/></SubjectConfirmation></Subject>
<Conditions NotOnOrAfter="2026-01-01T00:05:00Z"><AudienceRestriction><Audience>{SP}</Audience></AudienceRestriction></Conditions>
<AuthnStatement AuthnInstant="2026-01-01T00:00:00Z"/>
<AttributeStatement><Attribute Name="mail"><AttributeValue>bob@example.test</AttributeValue></Attribute></AttributeStatement>
</Assertion>
</Response>"""


def c14n(el, prefixes=None):
    return etree.tostring(el, method="c14n", exclusive=True, with_comments=False, inclusive_ns_prefixes=prefixes)


def sign(el, key, alg="rsa-sha256", digest="sha256", prefixes=None):
    """Adds an enveloped signature to `el`, after its Issuer."""
    sig_uri, h = ALGS[alg]
    dig_uri, dig = DIGESTS[digest]
    value = base64.b64encode(dig(c14n(el, prefixes)).digest()).decode()
    incl = f'<ec:InclusiveNamespaces xmlns:ec="{EXC}" PrefixList="{" ".join(prefixes)}"/>' if prefixes else ""
    sig = etree.fromstring(
        f"""<ds:Signature xmlns:ds="{DS}"><ds:SignedInfo><ds:CanonicalizationMethod Algorithm="{EXC}"/><ds:SignatureMethod Algorithm="{sig_uri}"/><ds:Reference URI="#{el.get("ID")}"><ds:Transforms><ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/><ds:Transform Algorithm="{EXC}">{incl}</ds:Transform></ds:Transforms><ds:DigestMethod Algorithm="{dig_uri}"/><ds:DigestValue>{value}</ds:DigestValue></ds:Reference></ds:SignedInfo><ds:SignatureValue/><ds:KeyInfo><ds:X509Data><ds:X509Certificate>ignored</ds:X509Certificate></ds:X509Data></ds:KeyInfo></ds:Signature>"""
    )
    # No whitespace after the signature: the enveloped-signature transform
    # removes only the element, so the digest above (taken before the
    # signature existed) must not differ by an extra text node.
    el[0].addnext(sig)
    si = sig[0]
    data = c14n(si)
    if isinstance(key, rsa.RSAPrivateKey):
        raw = key.sign(data, padding.PKCS1v15(), h)
    else:
        r, s = decode_dss_signature(key.sign(data, ec.ECDSA(h)))
        raw = r.to_bytes(32, "big") + s.to_bytes(32, "big")
    sig.find(f"{{{DS}}}SignatureValue").text = base64.b64encode(raw).decode()


def assertion_of(root):
    return root.find(f"{{{A}}}Assertion")


def write(name, root_or_text):
    text = root_or_text if isinstance(root_or_text, str) else etree.tostring(root_or_text).decode()
    with open(os.path.join(OUT, name), "w") as f:
        f.write(text)


def encrypt_assertion(doc, sp_key_pub, data_alg="aes256-gcm", key_alg="mgf1p", key_inside=True, extra=b""):
    """Replaces the assertion of `doc` with an EncryptedAssertion for the SP key."""
    a = assertion_of(doc)
    plain = etree.tostring(a) + extra
    size = 16 if "128" in data_alg else 32
    cek = os.urandom(size)
    if data_alg.endswith("gcm"):
        iv = os.urandom(12)
        ct = iv + AESGCM(cek).encrypt(iv, plain, None)
        data_uri = XENC11 + data_alg
    else:
        iv = os.urandom(16)
        n = 16 - len(plain) % 16
        padded = plain + os.urandom(n - 1) + bytes([n])
        enc = Cipher(algorithms.AES(cek), modes.CBC(iv)).encryptor()
        ct = iv + enc.update(padded) + enc.finalize()
        data_uri = XENC + data_alg
    if key_alg == "mgf1p":
        wrapped = sp_key_pub.encrypt(cek, padding.OAEP(mgf=padding.MGF1(hashes.SHA1()), algorithm=hashes.SHA1(), label=None))
        method = f'<xenc:EncryptionMethod Algorithm="{XENC}rsa-oaep-mgf1p"><ds:DigestMethod xmlns:ds="{DS}" Algorithm="http://www.w3.org/2000/09/xmldsig#sha1"/></xenc:EncryptionMethod>'
    elif key_alg == "oaep256":
        wrapped = sp_key_pub.encrypt(cek, padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None))
        method = f'<xenc:EncryptionMethod Algorithm="{XENC11}rsa-oaep"><ds:DigestMethod xmlns:ds="{DS}" Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><xenc11:MGF xmlns:xenc11="{XENC11}" Algorithm="{XENC11}mgf1sha256"/></xenc:EncryptionMethod>'
    else:
        wrapped = sp_key_pub.encrypt(cek, padding.PKCS1v15())
        method = f'<xenc:EncryptionMethod Algorithm="{XENC}rsa-1_5"/>'
    b64 = lambda b: base64.b64encode(b).decode()
    ek = f'<xenc:EncryptedKey xmlns:xenc="{XENC}" Id="_ek1">{method}<xenc:CipherData><xenc:CipherValue>{b64(wrapped)}</xenc:CipherValue></xenc:CipherData></xenc:EncryptedKey>'
    ki = ek if key_inside else f'<ds:RetrievalMethod URI="#_ek1" Type="{XENC}EncryptedKey"/>'
    outside = "" if key_inside else ek
    xml = f"""<saml:EncryptedAssertion xmlns:saml="{A}"><xenc:EncryptedData xmlns:xenc="{XENC}" Id="_ed1" Type="{XENC}Element"><xenc:EncryptionMethod Algorithm="{data_uri}"/><ds:KeyInfo xmlns:ds="{DS}">{ki}</ds:KeyInfo><xenc:CipherData><xenc:CipherValue>{b64(ct)}</xenc:CipherValue></xenc:CipherData></xenc:EncryptedData>{outside}</saml:EncryptedAssertion>"""
    el = etree.fromstring(xml)
    el.tail = a.tail
    doc.replace(a, el)
    return doc


def signed_redirect(param, xml, relay, key):
    """An HTTP-Redirect query string, signed with RSA-SHA256."""
    c = zlib.compressobj(9, zlib.DEFLATED, -15)
    deflated = c.compress(xml.encode()) + c.flush()
    q = f"{param}={urllib.parse.quote_plus(base64.b64encode(deflated).decode())}"
    q += f"&RelayState={urllib.parse.quote_plus(relay)}"
    q += f"&SigAlg={urllib.parse.quote_plus(ALGS['rsa-sha256'][0])}"
    sig = key.sign(q.encode(), padding.PKCS1v15(), hashes.SHA256())
    return q + f"&Signature={urllib.parse.quote_plus(base64.b64encode(sig).decode())}"


def main():
    os.makedirs(OUT, exist_ok=True)
    rsa_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    ec_key = ec.generate_private_key(ec.SECP256R1())
    other = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    write("idp-rsa.pem", cert_for(rsa_key, "idp rsa"))
    write("idp-ec.pem", cert_for(ec_key, "idp ec"))
    write("other-rsa.pem", cert_for(other, "someone else"))
    # A TEST-ONLY IdP key the HTTP tests sign responses with (nothing trusts
    # it outside those tests).
    test_key = ec.generate_private_key(ec.SECP256R1())
    write("test-idp.pem", cert_for(test_key, "oauthz http tests"))
    write(
        "test-idp-key.pem",
        test_key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()).decode(),
    )

    # Valid: assertion signed (RSA), with an InclusiveNamespaces list.
    doc = etree.fromstring(response())
    sign(assertion_of(doc), rsa_key, prefixes=["xs", "xsi"])
    write("valid-assertion-signed.xml", doc)
    base = doc

    # Valid: response signed (ECDSA), default namespaces.
    doc = etree.fromstring(response(prefixed=False))
    sign(doc, ec_key, alg="ecdsa-sha256")
    write("valid-response-signed-ec.xml", doc)

    # Valid: both signed, SHA-512.
    doc = etree.fromstring(response())
    sign(assertion_of(doc), rsa_key, alg="rsa-sha512", digest="sha512")
    sign(doc, rsa_key, alg="rsa-sha512", digest="sha512")
    write("valid-both-signed.xml", doc)

    # Valid signature, but the response signature is broken: must fail.
    bad = copy.deepcopy(doc)
    bad.set("Destination", ACS + "?x")
    write("both-signed-response-tampered.xml", bad)

    # A comment inside the NameID, signed by the IdP (an account named
    # alice@example.test.evil.test): the value read must be the whole text,
    # not the part before the comment.
    doc = etree.fromstring(response())
    nid = assertion_of(doc).find(f"{{{A}}}Subject/{{{A}}}NameID")
    c = etree.Comment(" x ")
    c.tail = ".evil.test"
    nid.append(c)
    sign(assertion_of(doc), rsa_key)
    write("comment-in-nameid.xml", doc)

    # Tampered: NameID changed after signing.
    doc = copy.deepcopy(base)
    assertion_of(doc).find(f"{{{A}}}Subject/{{{A}}}NameID").text = "mallory@example.test"
    write("tampered-nameid.xml", doc)

    # Wrapping 1: an unsigned evil assertion first, the signed one hidden
    # in samlp:Extensions.
    doc = copy.deepcopy(base)
    signed = assertion_of(doc)
    evil = copy.deepcopy(signed)
    evil.set("ID", "_evil")
    evil.remove(evil.find(f"{{{DS}}}Signature"))
    evil.find(f"{{{A}}}Subject/{{{A}}}NameID").text = "mallory@example.test"
    ext = etree.SubElement(doc, f"{{{P}}}Extensions")
    doc.remove(signed)
    ext.append(signed)
    doc.insert(1, ext)
    doc.append(evil)
    write("wrapped-extensions.xml", doc)

    # Wrapping 2: the signed assertion moved inside the evil one's
    # signature Object, the evil one taking its place.
    doc = copy.deepcopy(base)
    signed = assertion_of(doc)
    evil = copy.deepcopy(signed)
    evil.find(f"{{{A}}}Subject/{{{A}}}NameID").text = "mallory@example.test"
    obj = etree.SubElement(evil.find(f"{{{DS}}}Signature"), f"{{{DS}}}Object")
    obj.append(copy.deepcopy(signed))
    doc.replace(signed, evil)
    write("wrapped-object.xml", doc)

    # Signed with a key that is not configured.
    doc = etree.fromstring(response())
    sign(assertion_of(doc), other)
    write("wrong-key.xml", doc)

    # SHA-1 signature.
    doc = etree.fromstring(response())
    sign(assertion_of(doc), rsa_key, alg="rsa-sha1")
    write("sha1.xml", doc)

    # Unsigned.
    write("unsigned.xml", response())

    # A DTD with an entity.
    write(
        "dtd.xml",
        '<!DOCTYPE r [<!ENTITY x "boom">]>' + etree.tostring(base).decode().replace("alice@example.test</saml:NameID>", "&x;</saml:NameID>", 1),
    )

    # Encrypted assertions, for a TEST-ONLY SP key.
    sp_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    write("test-sp.pem", cert_for(sp_key, "oauthz test sp"))
    write(
        "test-sp-key.pem",
        sp_key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()).decode(),
    )
    doc = etree.fromstring(response())
    sign(assertion_of(doc), rsa_key, prefixes=["xs", "xsi"])
    signed_base = copy.deepcopy(doc)
    write("enc-gcm-assertion-signed.xml", encrypt_assertion(doc, sp_key.public_key()))

    doc = etree.fromstring(response())
    encrypt_assertion(doc, sp_key.public_key(), data_alg="aes128-cbc", key_alg="oaep256", key_inside=False)
    sign(doc, ec_key, alg="ecdsa-sha256")
    write("enc-cbc-response-signed.xml", doc)
    bad = copy.deepcopy(doc)
    bad.set("Destination", ACS + "?x")
    write("enc-response-signed-tampered.xml", bad)

    write("enc-rsa15.xml", encrypt_assertion(copy.deepcopy(signed_base), sp_key.public_key(), key_alg="rsa15"))
    write("enc-unsigned.xml", encrypt_assertion(etree.fromstring(response()), sp_key.public_key()))
    write("enc-other-key.xml", encrypt_assertion(copy.deepcopy(signed_base), other.public_key()))
    doc = encrypt_assertion(copy.deepcopy(signed_base), sp_key.public_key())
    cv = doc.find(f".//{{{XENC}}}EncryptedData/{{{XENC}}}CipherData/{{{XENC}}}CipherValue")
    raw = bytearray(base64.b64decode(cv.text))
    raw[40] ^= 1
    cv.text = base64.b64encode(bytes(raw)).decode()
    write("enc-tampered.xml", doc)
    # The plaintext smuggles a second element in after the assertion.
    extra = f'<samlp:Status xmlns:samlp="{P}"><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status>'.encode()
    write("enc-extra-element.xml", encrypt_assertion(copy.deepcopy(signed_base), sp_key.public_key(), extra=extra))

    # Single Logout: a LogoutRequest from the IdP, signed in the query.
    logout = f"""<samlp:LogoutRequest xmlns:samlp="{P}" xmlns:saml="{A}" ID="_lr1" Version="2.0" IssueInstant="2026-01-01T00:00:00Z" Destination="{SLO}" NotOnOrAfter="2026-01-01T00:05:00Z"><saml:Issuer>{IDP}</saml:Issuer><saml:NameID Format="urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress">alice@example.test</saml:NameID><samlp:SessionIndex>_sess1</samlp:SessionIndex></samlp:LogoutRequest>"""
    write("slo-request.query", signed_redirect("SAMLRequest", logout, "idp relay/&=", rsa_key))
    print("wrote fixtures to", os.path.normpath(OUT), file=sys.stderr)


if __name__ == "__main__":
    main()
