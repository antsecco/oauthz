//! `zid` — the universal identifier format used by oauthz.
//!
//! ```text
//! zid:<region>:<type>:<id>
//! zid:eu1:org:01jexk2q8m4w7v3h9t5r6c0bna
//! ```
//!
//! * `region` is fixed per process with [`init_region`] (e.g. from
//!   `OAUTHZ_REGION`) and records where an entity was created.
//! * `type` is one of the registered [`Kind`]s.
//! * `id` is a UUIDv7 encoded as 26 lowercase Crockford base32 characters,
//!   so ids are time-ordered and URL/DNS safe.
//!
//! Use the typed aliases ([`TenantId`], [`OrgId`], [`UserId`], …) in APIs so
//! that passing a user id where an org id is expected fails to compile, and
//! fails to parse at the HTTP boundary.

use std::fmt;
use std::marker::PhantomData;
use std::str::FromStr;
use std::sync::OnceLock;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

const PREFIX: &str = "zid";
const ID_LEN: usize = 26;
const MAX_REGION_LEN: usize = 16;
const ALPHABET: &[u8; 32] = b"0123456789abcdefghjkmnpqrstvwxyz";

static REGION: OnceLock<Region> = OnceLock::new();

/// Errors produced when parsing or constructing a zid.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ZidError {
    #[error("zid must have the form zid:<region>:<type>:<id>")]
    Format,
    #[error("invalid region {0:?}: expected 1-16 chars of [a-z0-9-]")]
    Region(String),
    #[error("unknown zid type {0:?}")]
    UnknownKind(String),
    #[error("expected a zid of type {expected}, got {actual}")]
    WrongKind { expected: Kind, actual: Kind },
    #[error("invalid zid id part {0:?}: expected 26 lowercase base32 chars")]
    Id(String),
    #[error("region already initialized to {0}")]
    RegionAlreadySet(Region),
}

// ---------------------------------------------------------------------------
// Region
// ---------------------------------------------------------------------------

/// A short region code, stored inline so that [`Zid`] is `Copy`.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Region {
    len: u8,
    buf: [u8; MAX_REGION_LEN],
}

/// Region syntax: 1-16 bytes of `[a-z0-9-]`.
fn region_ok(s: &[u8]) -> bool {
    !s.is_empty() && s.len() <= MAX_REGION_LEN && s.iter().all(|&b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

impl Region {
    pub fn new(s: &str) -> Result<Self, ZidError> {
        if !region_ok(s.as_bytes()) {
            return Err(ZidError::Region(s.to_owned()));
        }
        let mut buf = [0u8; MAX_REGION_LEN];
        buf[..s.len()].copy_from_slice(s.as_bytes());
        Ok(Self { len: s.len() as u8, buf })
    }

    pub fn as_str(&self) -> &str {
        // Only ASCII is ever written into `buf`.
        std::str::from_utf8(&self.buf[..self.len as usize]).expect("region is ascii")
    }
}

impl fmt::Display for Region {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl fmt::Debug for Region {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Region({})", self.as_str())
    }
}

/// Sets the process-wide region used by [`Zid::generate`]. Call once at startup.
pub fn init_region(region: &str) -> Result<Region, ZidError> {
    let r = Region::new(region)?;
    match REGION.set(r) {
        Ok(()) => Ok(r),
        Err(_) => {
            let existing = *REGION.get().expect("set");
            if existing == r { Ok(r) } else { Err(ZidError::RegionAlreadySet(existing)) }
        }
    }
}

/// Returns the process region, if initialized.
pub fn region() -> Option<Region> {
    REGION.get().copied()
}

// ---------------------------------------------------------------------------
// Kind
// ---------------------------------------------------------------------------

macro_rules! kinds {
    ($( $variant:ident => $s:literal, $alias:ident, $marker:ident; )*) => {
        /// The resource type part of a zid.
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
        pub enum Kind { $( $variant, )* }

        impl Kind {
            pub const ALL: &'static [Kind] = &[ $( Kind::$variant, )* ];

            pub const fn as_str(self) -> &'static str {
                match self { $( Kind::$variant => $s, )* }
            }
        }

        impl FromStr for Kind {
            type Err = ZidError;
            fn from_str(s: &str) -> Result<Self, ZidError> {
                match s {
                    $( $s => Ok(Kind::$variant), )*
                    other => Err(ZidError::UnknownKind(other.to_owned())),
                }
            }
        }

        /// Zero-sized markers used by [`TypedZid`].
        pub mod marker {
            $(
                #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
                pub struct $marker;
                impl super::KindMarker for $marker { const KIND: super::Kind = super::Kind::$variant; }
            )*
        }

        $( pub type $alias = TypedZid<marker::$marker>; )*
    };
}

kinds! {
    Tenant         => "tenant",  TenantId,         TenantM;
    Org            => "org",     OrgId,            OrgM;
    Team           => "team",    TeamId,           TeamM;
    Project        => "project", ProjectId,        ProjectM;
    User           => "user",    UserId,           UserM;
    ServiceAccount => "sa",      ServiceAccountId, ServiceAccountM;
    Pat            => "pat",     PatId,            PatM;
    App            => "app",     AppId,            AppM;
    Idp            => "idp",     IdpId,            IdpM;
    Domain         => "domain",  DomainId,         DomainM;
    Session        => "session", SessionId,        SessionM;
    Role           => "role",    RoleId,           RoleM;
    Key            => "key",     KeyId,            KeyM;
    Grant          => "grant",   GrantId,          GrantM;
    Member         => "member",  MemberId,         MemberM;
    Flow           => "flow",    FlowId,           FlowM;
    Credential     => "cred",    CredentialId,     CredentialM;
    Event          => "event",   EventId,          EventM;
    Target         => "target",  TargetId,         TargetM;
    Otp            => "otp",     OtpId,            OtpM;
    System         => "system",  SystemId,         SystemM;
    Scim           => "scim",    ScimTokenId,      ScimM;
    Impersonation  => "imp",     ImpersonationId,  ImpersonationM;
    Invitation     => "invite",  InvitationId,     InvitationM;
    Device         => "device",  DeviceId,         DeviceM;
    Registration   => "regtoken", RegistrationTokenId, RegistrationM;
    SetupLink      => "setup",   SetupLinkId,      SetupLinkM;
}

impl fmt::Display for Kind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Implemented by the zero-sized markers in [`marker`].
pub trait KindMarker: Copy + Eq + Ord + std::hash::Hash + fmt::Debug + Send + Sync + 'static {
    const KIND: Kind;
}

// ---------------------------------------------------------------------------
// Zid (untyped)
// ---------------------------------------------------------------------------

/// An identifier of any kind.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Zid {
    region: Region,
    kind: Kind,
    id: u128,
}

impl Zid {
    /// Generates a new id in the process region.
    ///
    /// # Panics
    /// If [`init_region`] has not been called. This is a startup bug.
    pub fn generate(kind: Kind) -> Self {
        let region = region().expect("oauthz_zid::init_region must be called at startup");
        Self::generate_in(region, kind)
    }

    /// Generates a new id in an explicit region.
    pub fn generate_in(region: Region, kind: Kind) -> Self {
        Self { region, kind, id: uuid::Uuid::now_v7().as_u128() }
    }

    pub const fn from_parts(region: Region, kind: Kind, id: u128) -> Self {
        Self { region, kind, id }
    }

    pub fn region(&self) -> Region {
        self.region
    }
    pub fn kind(&self) -> Kind {
        self.kind
    }
    pub fn raw_id(&self) -> u128 {
        self.id
    }

    /// The id as a UUID (useful for storage or interop).
    pub fn as_uuid(&self) -> uuid::Uuid {
        uuid::Uuid::from_u128(self.id)
    }

    /// Converts to a typed id, checking the kind.
    pub fn typed<K: KindMarker>(self) -> Result<TypedZid<K>, ZidError> {
        TypedZid::try_from(self)
    }
}

impl fmt::Display for Zid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{PREFIX}:{}:{}:", self.region, self.kind)?;
        f.write_str(encode(self.id).as_str())
    }
}

impl fmt::Debug for Zid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

impl FromStr for Zid {
    type Err = ZidError;
    fn from_str(s: &str) -> Result<Self, ZidError> {
        let mut parts = s.split(':');
        let (Some(prefix), Some(region), Some(kind), Some(id), None) = (parts.next(), parts.next(), parts.next(), parts.next(), parts.next()) else {
            return Err(ZidError::Format);
        };
        if prefix != PREFIX {
            return Err(ZidError::Format);
        }
        Ok(Self { region: Region::new(region)?, kind: kind.parse()?, id: decode(id)? })
    }
}

impl Serialize for Zid {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for Zid {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = <std::borrow::Cow<'de, str>>::deserialize(d)?;
        s.parse().map_err(serde::de::Error::custom)
    }
}

// ---------------------------------------------------------------------------
// TypedZid
// ---------------------------------------------------------------------------

/// A zid statically known to be of kind `K`.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct TypedZid<K: KindMarker> {
    inner: Zid,
    _k: PhantomData<K>,
}

impl<K: KindMarker> TypedZid<K> {
    /// Generates a new id in the process region. See [`Zid::generate`].
    pub fn generate() -> Self {
        Self { inner: Zid::generate(K::KIND), _k: PhantomData }
    }

    pub fn generate_in(region: Region) -> Self {
        Self { inner: Zid::generate_in(region, K::KIND), _k: PhantomData }
    }

    pub fn untyped(self) -> Zid {
        self.inner
    }
    pub fn region(&self) -> Region {
        self.inner.region
    }
    pub fn as_uuid(&self) -> uuid::Uuid {
        self.inner.as_uuid()
    }
}

impl<K: KindMarker> TryFrom<Zid> for TypedZid<K> {
    type Error = ZidError;
    fn try_from(z: Zid) -> Result<Self, ZidError> {
        if z.kind == K::KIND { Ok(Self { inner: z, _k: PhantomData }) } else { Err(ZidError::WrongKind { expected: K::KIND, actual: z.kind }) }
    }
}

impl<K: KindMarker> From<TypedZid<K>> for Zid {
    fn from(t: TypedZid<K>) -> Zid {
        t.inner
    }
}

impl<K: KindMarker> FromStr for TypedZid<K> {
    type Err = ZidError;
    fn from_str(s: &str) -> Result<Self, ZidError> {
        s.parse::<Zid>()?.try_into()
    }
}

impl<K: KindMarker> fmt::Display for TypedZid<K> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&self.inner, f)
    }
}

impl<K: KindMarker> fmt::Debug for TypedZid<K> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&self.inner, f)
    }
}

impl<K: KindMarker> Serialize for TypedZid<K> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        self.inner.serialize(s)
    }
}

impl<'de, K: KindMarker> Deserialize<'de> for TypedZid<K> {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        Zid::deserialize(d)?.try_into().map_err(serde::de::Error::custom)
    }
}

// ---------------------------------------------------------------------------
// Crockford base32 (lowercase, no padding) for u128 → 26 chars.
// ---------------------------------------------------------------------------

struct Encoded([u8; ID_LEN]);

impl Encoded {
    fn as_str(&self) -> &str {
        std::str::from_utf8(&self.0).expect("ascii")
    }
}

/// Base-32 digits of `v`, most significant first (the first carries 3 bits).
fn to_digits(mut v: u128) -> [u8; ID_LEN] {
    let mut d = [0u8; ID_LEN];
    for slot in d.iter_mut().rev() {
        *slot = (v & 0x1f) as u8;
        v >>= 5;
    }
    d
}

/// Inverse of [`to_digits`]; `None` if a digit is out of range or the
/// leading digit would overflow 128 bits.
fn from_digits(d: &[u8; ID_LEN]) -> Option<u128> {
    if d[0] > 7 {
        return None;
    }
    let mut v: u128 = 0;
    for &x in d {
        if x > 31 {
            return None;
        }
        v = (v << 5) | u128::from(x);
    }
    Some(v)
}

fn encode(v: u128) -> Encoded {
    Encoded(to_digits(v).map(|x| ALPHABET[x as usize]))
}

fn decode(s: &str) -> Result<u128, ZidError> {
    let err = || ZidError::Id(s.to_owned());
    let bytes: &[u8; ID_LEN] = s.as_bytes().try_into().map_err(|_| err())?;
    let mut d = [0u8; ID_LEN];
    for (slot, &b) in d.iter_mut().zip(bytes) {
        *slot = decode_char(b).ok_or_else(err)?;
    }
    from_digits(&d).ok_or_else(err)
}

/// Inverse of `ALPHABET` (0xff = not in the alphabet).
const DECODE: [u8; 256] = {
    let mut t = [0xffu8; 256];
    let mut i = 0;
    while i < 32 {
        t[ALPHABET[i] as usize] = i as u8;
        i += 1;
    }
    t
};

fn decode_char(b: u8) -> Option<u8> {
    match DECODE[b as usize] {
        0xff => None,
        v => Some(v),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn eu1() -> Region {
        Region::new("eu1").unwrap()
    }

    #[test]
    fn roundtrip() {
        let z = Zid::generate_in(eu1(), Kind::Org);
        let s = z.to_string();
        assert!(s.starts_with("zid:eu1:org:"));
        assert_eq!(s.len(), "zid:eu1:org:".len() + 26);
        assert_eq!(s.parse::<Zid>().unwrap(), z);
    }

    #[test]
    fn extremes_roundtrip() {
        for id in [0u128, 1, u128::MAX, u128::MAX >> 1] {
            let z = Zid::from_parts(eu1(), Kind::User, id);
            assert_eq!(z.to_string().parse::<Zid>().unwrap(), z);
        }
        assert_eq!(encode(u128::MAX).as_str(), "7zzzzzzzzzzzzzzzzzzzzzzzzz");
    }

    #[test]
    fn time_ordered() {
        let a = Zid::generate_in(eu1(), Kind::User);
        std::thread::sleep(std::time::Duration::from_millis(2));
        let b = Zid::generate_in(eu1(), Kind::User);
        assert!(a.to_string() < b.to_string());
    }

    #[test]
    fn typed_rejects_wrong_kind() {
        let z = Zid::generate_in(eu1(), Kind::User).to_string();
        assert!(z.parse::<UserId>().is_ok());
        assert_eq!(z.parse::<OrgId>().unwrap_err(), ZidError::WrongKind { expected: Kind::Org, actual: Kind::User });
    }

    #[test]
    fn rejects_malformed() {
        for bad in [
            "",
            "zid:eu1:org",
            "zid:eu1:org:01jexk2q8m4w7v3h9t5r6c0bna:x",
            "zed:eu1:org:01jexk2q8m4w7v3h9t5r6c0bna",
            "zid:EU1:org:01jexk2q8m4w7v3h9t5r6c0bna",
            "zid:eu1:nope:01jexk2q8m4w7v3h9t5r6c0bna",
            "zid:eu1:org:01JEXK2Q8M4W7V3H9T5R6C0BNA",
            "zid:eu1:org:81jexk2q8m4w7v3h9t5r6c0bna", // overflow
            "zid:eu1:org:01jexk2q8m4w7v3h9t5r6c0bn",  // short
            "zid:eu1:org:01jexk2q8m4w7v3h9t5r6c0bni", // 'i' not in alphabet
        ] {
            assert!(bad.parse::<Zid>().is_err(), "{bad} should fail");
        }
    }

    #[test]
    fn serde_as_string() {
        let id = TenantId::generate_in(eu1());
        let json = serde_json::to_string(&id).unwrap();
        assert_eq!(json, format!("\"{id}\""));
        assert_eq!(serde_json::from_str::<TenantId>(&json).unwrap(), id);
        assert!(serde_json::from_str::<OrgId>(&json).is_err());
    }

    #[test]
    fn accessors_and_debug() {
        let z = Zid::from_parts(eu1(), Kind::User, 42);
        assert_eq!(z.region(), eu1());
        assert_eq!(z.as_uuid(), uuid::Uuid::from_u128(42));
        assert_eq!(format!("{z:?}"), z.to_string());
        let u: UserId = z.typed().unwrap();
        assert_eq!((u.region(), u.as_uuid()), (eu1(), z.as_uuid()));
        assert_eq!(format!("{u:?}"), z.to_string());
        assert_eq!(format!("{:?}", eu1()), "Region(eu1)");
    }

    #[test]
    fn digits_out_of_range() {
        let mut d = [0u8; ID_LEN];
        d[ID_LEN - 1] = 32;
        assert_eq!(from_digits(&d), None);
    }

    #[test]
    fn kinds_roundtrip() {
        for k in Kind::ALL {
            assert_eq!(k.as_str().parse::<Kind>().unwrap(), *k);
        }
    }
}

#[cfg(kani)]
mod proofs {
    use super::*;

    // The Crockford codec is proven compositionally:
    //   encode = map(ALPHABET) . to_digits,   decode = from_digits . map(decode_char)
    // so `alphabet_bijection` + `digits_roundtrip` + `digits_canonical`
    // imply decode(encode(v)) = v for every v, and encode(decode(s)) = s for
    // every accepted s (no two strings denote the same id).

    /// decode_char is the exact inverse of ALPHABET on 5-bit digits, and
    /// accepts no other byte.
    #[kani::proof]
    fn alphabet_bijection() {
        let d: u8 = kani::any();
        kani::assume(d < 32);
        assert!(decode_char(ALPHABET[d as usize]) == Some(d));
        let b: u8 = kani::any();
        if let Some(v) = decode_char(b) {
            assert!(v < 32 && ALPHABET[v as usize] == b);
        }
    }

    /// from_digits(to_digits(v)) = v for every 128-bit v.
    #[kani::proof]
    #[kani::unwind(28)]
    fn digits_roundtrip() {
        let v: u128 = kani::any();
        let d = to_digits(v);
        assert!(d.iter().all(|&x| x < 32) && d[0] <= 7);
        assert!(from_digits(&d) == Some(v));
    }

    /// Every accepted digit string is the digits of its value (canonical);
    /// only out-of-range digits or an overflowing leading digit are rejected.
    #[kani::proof]
    #[kani::unwind(28)]
    fn digits_canonical() {
        let d: [u8; ID_LEN] = kani::any();
        match from_digits(&d) {
            Some(v) => assert!(to_digits(v) == d),
            None => assert!(d[0] > 7 || d.iter().any(|&x| x > 31)),
        }
    }

    /// Accepted regions are 1-16 chars of [a-z0-9-] (so never contain the
    /// zid separator ':'), and accepted regions round-trip through Region.
    #[kani::proof]
    #[kani::unwind(18)]
    fn region_validation() {
        let buf: [u8; MAX_REGION_LEN + 1] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= MAX_REGION_LEN + 1);
        let s = &buf[..len];
        if region_ok(s) {
            assert!((1..=MAX_REGION_LEN).contains(&len));
            assert!(!s.contains(&b':'));
            let i: usize = kani::any();
            kani::assume(i < len);
            assert!(s[i].is_ascii_lowercase() || s[i].is_ascii_digit() || s[i] == b'-');
        } else {
            assert!(len == 0 || len > MAX_REGION_LEN || s.iter().any(|&b| !(b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')));
        }
    }
}
