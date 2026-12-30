//! A prefix that can live in a value type.
//!
//! Keys and query arguments are `ipnet::IpNet` (or `Ipv4Net` / `Ipv6Net`), which need no
//! archive support: a trie archives its topology, not its keys, and rebuilds a key from
//! the path when a query returns it. A value is different: `rkyv` archives every value,
//! and `ipnet` has no `rkyv` feature, so a value type cannot hold an `IpNet` field.
//!
//! [`Prefix`] is the type to put there. It holds the network address and the prefix
//! length, both of which `rkyv` already archives, converts to and from `IpNet`,
//! `Ipv4Net` and `Ipv6Net`, and is itself a [`SnapValue`] (`snap.prefix:v1`), so it can
//! be the value type of an object directly or a field of a `#[snap_value]` struct.
//!
//! ```
//! use bgpkit_snap::{ipnet::IpNet, Prefix};
//!
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! let net: IpNet = "10.1.2.0/24".parse()?;
//! let prefix = Prefix::from(net);
//! assert_eq!(prefix.to_ipnet(), net);
//! assert_eq!(prefix.to_string(), "10.1.2.0/24");
//! # Ok(())
//! # }
//! ```

use std::fmt;
use std::net::IpAddr;
use std::str::FromStr;

use ipnet::{AddrParseError, IpNet, Ipv4Net, Ipv6Net, PrefixLenError};

use crate::SnapValue;

/// A canonical IPv4 or IPv6 prefix: a network address and a prefix length.
///
/// "Canonical" means the address is the network address with host bits zero, and the
/// prefix length fits the family (0 to 32 for IPv4, 0 to 128 for IPv6). Every way of
/// constructing a `Prefix` here produces a canonical value, so two spellings of the same
/// prefix (`10.1.2.3/8` and `10.0.0.0/8`) are equal and converting back to `IpNet` cannot
/// fail.
///
/// The type implements `rkyv`'s archive traits and [`SnapValue`] (`snap.prefix:v1`), so
/// it can be stored as a value type directly or as a field of a `#[snap_value]` struct.
/// The archive check enforces the same rule the constructors do (host bits zero, a length
/// the family allows), so a `Prefix` decoded from an object is always valid: an object
/// whose value claims an IPv4 `/33` or `10.1.2.3/8` is refused when it is opened rather
/// than decoded into nonsense.
///
/// The archived form has the same accessors (`addr`, `prefix_len`, `to_ipnet`, ...), so
/// the zero-copy queries on a `Snapshot<Prefix>` answer without deserializing the value.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Hash, rkyv::Archive, rkyv::Serialize, rkyv::Deserialize,
)]
#[rkyv(derive(Debug))]
#[rkyv(bytecheck(verify))]
pub struct Prefix {
    addr: IpAddr,
    prefix_len: u8,
}

impl Prefix {
    /// A canonical prefix from an address and a prefix length.
    ///
    /// Host bits in `addr` are cleared, so `10.1.2.3` with length 8 is `10.0.0.0/8`. A
    /// length that does not fit the family (above 32 for IPv4, above 128 for IPv6) is
    /// refused.
    pub fn new(addr: IpAddr, prefix_len: u8) -> Result<Self, PrefixLenError> {
        Ok(Self::from(IpNet::new(addr, prefix_len)?.trunc()))
    }

    /// The network address: host bits are zero.
    pub const fn addr(&self) -> IpAddr {
        self.addr
    }

    /// The prefix length in bits.
    pub const fn prefix_len(&self) -> u8 {
        self.prefix_len
    }

    /// Whether this is an IPv4 prefix.
    pub const fn is_ipv4(&self) -> bool {
        matches!(self.addr, IpAddr::V4(_))
    }

    /// Whether this is an IPv6 prefix.
    pub const fn is_ipv6(&self) -> bool {
        matches!(self.addr, IpAddr::V6(_))
    }

    /// The same prefix as an `IpNet`.
    pub fn to_ipnet(&self) -> IpNet {
        (*self).into()
    }

    /// The same prefix as an `Ipv4Net`, or `None` when this is an IPv6 prefix.
    pub fn to_ipv4(&self) -> Option<Ipv4Net> {
        match self.to_ipnet() {
            IpNet::V4(net) => Some(net),
            IpNet::V6(_) => None,
        }
    }

    /// The same prefix as an `Ipv6Net`, or `None` when this is an IPv4 prefix.
    pub fn to_ipv6(&self) -> Option<Ipv6Net> {
        match self.to_ipnet() {
            IpNet::V4(_) => None,
            IpNet::V6(net) => Some(net),
        }
    }
}

impl From<IpNet> for Prefix {
    /// The canonical form of `net`: host bits cleared, prefix length kept.
    fn from(net: IpNet) -> Self {
        let net = net.trunc();
        let (addr, prefix_len) = match net {
            IpNet::V4(n) => (IpAddr::V4(n.addr()), n.prefix_len()),
            IpNet::V6(n) => (IpAddr::V6(n.addr()), n.prefix_len()),
        };
        Self { addr, prefix_len }
    }
}

impl From<Ipv4Net> for Prefix {
    fn from(net: Ipv4Net) -> Self {
        Self::from(IpNet::V4(net))
    }
}

impl From<Ipv6Net> for Prefix {
    fn from(net: Ipv6Net) -> Self {
        Self::from(IpNet::V6(net))
    }
}

impl From<Prefix> for IpNet {
    fn from(prefix: Prefix) -> Self {
        // a `Prefix` carries a length its family allows: the constructors check it, and
        // the archive check rejects any other value when an object is opened, so this
        // assertion cannot fire on a `Prefix` that exists
        IpNet::new_assert(prefix.addr, prefix.prefix_len)
    }
}

impl fmt::Display for Prefix {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&IpNet::from(*self), f)
    }
}

impl FromStr for Prefix {
    type Err = AddrParseError;

    /// Parse `addr/len`; the result is canonical, so `10.1.2.3/8` is `10.0.0.0/8`.
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Ok(Self::from(s.parse::<IpNet>()?))
    }
}

impl SnapValue for Prefix {
    const TYPE_ID: &str = "snap.prefix:v1";
}

impl ArchivedPrefix {
    /// The network address as an `IpAddr`; host bits are zero.
    pub const fn addr(&self) -> IpAddr {
        self.addr.as_ipaddr()
    }

    /// The prefix length in bits.
    pub const fn prefix_len(&self) -> u8 {
        self.prefix_len
    }

    /// Whether this is an IPv4 prefix.
    pub const fn is_ipv4(&self) -> bool {
        matches!(self.addr, rkyv::net::ArchivedIpAddr::V4(_))
    }

    /// Whether this is an IPv6 prefix.
    pub const fn is_ipv6(&self) -> bool {
        matches!(self.addr, rkyv::net::ArchivedIpAddr::V6(_))
    }

    /// The same prefix as an `IpNet`.
    pub fn to_ipnet(&self) -> IpNet {
        // the archive check accepted only lengths its family allows, so this cannot fire
        IpNet::new_assert(self.addr(), self.prefix_len)
    }

    /// The same prefix as an `Ipv4Net`, or `None` when this is an IPv6 prefix.
    pub fn to_ipv4(&self) -> Option<Ipv4Net> {
        match self.to_ipnet() {
            IpNet::V4(net) => Some(net),
            IpNet::V6(_) => None,
        }
    }

    /// The same prefix as an `Ipv6Net`, or `None` when this is an IPv4 prefix.
    pub fn to_ipv6(&self) -> Option<Ipv6Net> {
        match self.to_ipnet() {
            IpNet::V4(_) => None,
            IpNet::V6(net) => Some(net),
        }
    }
}

impl fmt::Display for ArchivedPrefix {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&self.to_ipnet(), f)
    }
}

/// A prefix in an archive is not canonical: host bits are set, or the length does not
/// fit the family.
///
/// Only a hand-built archive can carry such a value: the constructors refuse it, and
/// this check refuses the object at open.
#[derive(Debug)]
struct NotCanonicalPrefix;

impl fmt::Display for NotCanonicalPrefix {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a prefix in the archive is not canonical")
    }
}

impl std::error::Error for NotCanonicalPrefix {}

// The archived form can be produced from bytes rather than through a constructor, so the
// canonicality rule is checked while an object is validated: an IPv4 value claiming `/33`
// or `10.1.2.3/8` makes the open fail instead of decoding into a `Prefix` that breaks
// `addr()`'s and `to_ipnet()`'s contract.
#[allow(unsafe_code)]
// SAFETY: `verify` accepts exactly the values the constructors produce: a prefix length
// in the family's range and an address whose host bits are zero. It inspects only the
// two decoded fields.
unsafe impl<C> rkyv::bytecheck::Verify<C> for ArchivedPrefix
where
    C: rkyv::rancor::Fallible + ?Sized,
    C::Error: rkyv::rancor::Source,
{
    fn verify(&self, _context: &mut C) -> Result<(), C::Error> {
        let canonical = IpNet::new(self.addr(), self.prefix_len)
            .map(|net| net.addr() == net.network())
            .unwrap_or(false);
        if !canonical {
            return Err(rkyv::rancor::Source::new(NotCanonicalPrefix));
        }
        Ok(())
    }
}

impl serde::Serialize for Prefix {
    /// A prefix is a string in every format: `"10.0.0.0/8"`.
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> serde::Deserialize<'de> for Prefix {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_str(PrefixVisitor)
    }
}

struct PrefixVisitor;

impl serde::de::Visitor<'_> for PrefixVisitor {
    type Value = Prefix;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a prefix such as 10.0.0.0/8 or 2001:db8::/32")
    }

    fn visit_str<E: serde::de::Error>(self, value: &str) -> Result<Prefix, E> {
        value.parse().map_err(E::custom)
    }
}
