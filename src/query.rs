//! The prefix queries, written once over a pair of archived tries.
//!
//! `Snapshot` reads its two archived tries out of the object's sections; `ProfileTrie`
//! holds the two archives of a profile section. Both answer the same queries, so the
//! answers come from this one implementation and the two views cannot drift apart.

use std::net::IpAddr;

use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use prefix_trie::rkyv::ArchivedPrefixMap;
use prefix_trie::{AsView, TrieView};

use crate::{AddressCounts, Count, SnapValue};

/// The IPv4 and IPv6 archived tries, either of which may be absent.
///
/// A writer always emits both family sections now, but objects written before that rule
/// exist, and a profile section is read with the same tolerance: an absent family has no
/// entries, it is not an error.
pub(crate) struct Tries<'a, U: SnapValue> {
    pub(crate) v4: Option<&'a ArchivedPrefixMap<Ipv4Net, U>>,
    pub(crate) v6: Option<&'a ArchivedPrefixMap<Ipv6Net, U>>,
}

impl<'a, U: SnapValue> Tries<'a, U> {
    /// How many prefixes the two tries hold together.
    pub(crate) fn len(&self) -> usize {
        self.v4.map(|m| m.len()).unwrap_or(0) + self.v6.map(|m| m.len()).unwrap_or(0)
    }

    /// The value stored exactly at `prefix`, with no ancestor fallback.
    pub(crate) fn get_exact(&self, prefix: IpNet) -> Option<&'a U::Archived> {
        match prefix {
            IpNet::V4(p) => self.v4.and_then(|m| m.get(&p)),
            IpNet::V6(p) => self.v6.and_then(|m| m.get(&p)),
        }
    }

    /// Whether an entry is stored exactly at `prefix`.
    pub(crate) fn contains_key(&self, prefix: IpNet) -> bool {
        match prefix {
            IpNet::V4(p) => self.v4.is_some_and(|m| m.contains_key(&p)),
            IpNet::V6(p) => self.v6.is_some_and(|m| m.contains_key(&p)),
        }
    }

    /// Longest-prefix match for a single address.
    pub(crate) fn search(&self, addr: IpAddr) -> Option<(IpNet, &'a U::Archived)> {
        match addr {
            IpAddr::V4(a) => {
                let p = Ipv4Net::new(a, 32).ok()?;
                let (lpm, value) = self.v4?.get_lpm(&p)?;
                Some((IpNet::V4(lpm), value))
            }
            IpAddr::V6(a) => {
                let p = Ipv6Net::new(a, 128).ok()?;
                let (lpm, value) = self.v6?.get_lpm(&p)?;
                Some((IpNet::V6(lpm), value))
            }
        }
    }

    /// Longest prefix that covers `prefix`, and its value.
    ///
    /// `prefix` is a prefix, not an address: for one address use `search`, which
    /// builds the `/32` or `/128` for you.
    pub(crate) fn lpm(&self, prefix: IpNet) -> Option<(IpNet, &'a U::Archived)> {
        match prefix {
            IpNet::V4(p) => {
                let (lpm, value) = self.v4?.get_lpm(&p)?;
                Some((IpNet::V4(lpm), value))
            }
            IpNet::V6(p) => {
                let (lpm, value) = self.v6?.get_lpm(&p)?;
                Some((IpNet::V6(lpm), value))
            }
        }
    }

    /// The least specific stored entry covering `prefix`.
    pub(crate) fn spm(&self, prefix: IpNet) -> Option<(IpNet, &'a U::Archived)> {
        match prefix {
            IpNet::V4(p) => self
                .v4
                .and_then(|m| m.get_spm(&p))
                .map(|(k, v)| (IpNet::V4(k), v)),
            IpNet::V6(p) => self
                .v6
                .and_then(|m| m.get_spm(&p))
                .map(|(k, v)| (IpNet::V6(k), v)),
        }
    }

    /// Whether any stored entry covers `prefix`.
    pub(crate) fn is_covered(&self, prefix: IpNet) -> bool {
        match prefix {
            IpNet::V4(p) => self.v4.is_some_and(|m| m.is_covered(&p)),
            IpNet::V6(p) => self.v6.is_some_and(|m| m.is_covered(&p)),
        }
    }

    /// Whether `prefix` is covered by an aggregate entry, that is a stored
    /// prefix carrying its whole subtree.
    pub(crate) fn is_covered_in_aggregate(&self, prefix: IpNet) -> bool {
        match prefix {
            IpNet::V4(p) => self.v4.is_some_and(|m| m.is_covered_in_aggregate(&p)),
            IpNet::V6(p) => self.v6.is_some_and(|m| m.is_covered_in_aggregate(&p)),
        }
    }

    /// Every entry, IPv4 first then IPv6, in trie order.
    pub(crate) fn iter(&self) -> Box<dyn Iterator<Item = (IpNet, &'a U::Archived)> + 'a> {
        let v4 = self
            .v4
            .into_iter()
            .flat_map(|m| m.iter())
            .map(|(p, v)| (IpNet::V4(p), v));
        let v6 = self
            .v6
            .into_iter()
            .flat_map(|m| m.iter())
            .map(|(p, v)| (IpNet::V6(p), v));
        Box::new(v4.chain(v6))
    }

    /// Every entry at or after `prefix` in trie order, within `prefix`'s family;
    /// an IPv4 start does not continue into the IPv6 trie.
    pub(crate) fn iter_from(
        &self,
        prefix: IpNet,
        inclusive: bool,
    ) -> Box<dyn Iterator<Item = (IpNet, &'a U::Archived)> + 'a> {
        match prefix {
            IpNet::V4(p) => {
                let it = self
                    .v4
                    .into_iter()
                    .flat_map(move |m| m.iter_from(&p, inclusive))
                    .map(|(k, v)| (IpNet::V4(k), v));
                Box::new(it)
            }
            IpNet::V6(p) => {
                let it = self
                    .v6
                    .into_iter()
                    .flat_map(move |m| m.iter_from(&p, inclusive))
                    .map(|(k, v)| (IpNet::V6(k), v));
                Box::new(it)
            }
        }
    }

    /// Every value, IPv4 first then IPv6.
    pub(crate) fn values(&self) -> Box<dyn Iterator<Item = &'a U::Archived> + 'a> {
        let v4 = self.v4.into_iter().flat_map(|m| m.values());
        let v6 = self.v6.into_iter().flat_map(|m| m.values());
        Box::new(v4.chain(v6))
    }

    /// How many addresses the entries cover, per family.
    pub(crate) fn address_counts(&self) -> AddressCounts {
        let count = |m: Option<Option<u128>>| match m {
            None => Count::NoEntries,
            Some(None) => Count::All,
            Some(Some(n)) => Count::Exact(n),
        };
        AddressCounts {
            v4: count(self.v4.map(|m| m.address_count().map(u128::from))),
            v6: count(self.v6.map(|m| m.address_count())),
        }
    }

    /// The prefixes that cover `prefix`, each with its value.
    pub(crate) fn cover(&self, prefix: IpNet) -> Vec<(IpNet, &'a U::Archived)> {
        match prefix {
            IpNet::V4(p) => self
                .v4
                .map(|m| m.cover(&p).map(|(k, v)| (IpNet::V4(k), v)).collect())
                .unwrap_or_default(),
            IpNet::V6(p) => self
                .v6
                .map(|m| m.cover(&p).map(|(k, v)| (IpNet::V6(k), v)).collect())
                .unwrap_or_default(),
        }
    }

    /// The prefix itself when it is stored, plus everything under it, in trie
    /// order. A query for a block that is not stored returns only what is under
    /// it, never a sibling.
    ///
    /// The query prefix is read as its network address, and every key returned is a
    /// key the object contains: a query for `10.1.2.3/16` answers for `10.1.0.0/16`
    /// and returns that key, never the caller's spelling of it.
    pub(crate) fn children(&self, prefix: IpNet) -> Vec<(IpNet, &'a U::Archived)> {
        let mut out: Vec<(IpNet, &'a U::Archived)> = Vec::new();
        match prefix {
            IpNet::V4(p) => {
                let p = p.trunc();
                let Some(map) = self.v4 else { return out };
                if let Some((k, v)) = map.get_key_value(&p) {
                    out.push((IpNet::V4(k), v));
                }
                if let Some(view) = map.view_at(&p) {
                    for (k, v) in view.iter() {
                        if k != p {
                            out.push((IpNet::V4(k), v));
                        }
                    }
                }
            }
            IpNet::V6(p) => {
                let p = p.trunc();
                let Some(map) = self.v6 else { return out };
                if let Some((k, v)) = map.get_key_value(&p) {
                    out.push((IpNet::V6(k), v));
                }
                if let Some(view) = map.view_at(&p) {
                    for (k, v) in view.iter() {
                        if k != p {
                            out.push((IpNet::V6(k), v));
                        }
                    }
                }
            }
        }
        out
    }
}
