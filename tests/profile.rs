//! A second trie in one object, with its own value type.
#![cfg(feature = "derive")]

use bgpkit_snap::profile::TrieSection;
use bgpkit_snap::{snap_value, ExtraSection, Opts, Snapshot, Writer};

#[snap_value("test.origin:v1")]
#[derive(Debug, PartialEq)]
struct Origin(u32);

#[snap_value("test.first-seen:v1")]
#[derive(Debug, PartialEq)]
struct FirstSeen(u64);

fn build(with_side: bool) -> Vec<u8> {
    let mut w: Writer<Origin> = Writer::new();
    w.insert("10.0.0.0/8".parse().unwrap(), Origin(64512))
        .unwrap();
    w.insert("192.0.2.0/24".parse().unwrap(), Origin(64513))
        .unwrap();

    let mut side = TrieSection::<FirstSeen>::new();
    side.insert("10.0.0.0/8".parse().unwrap(), FirstSeen(1_763_164_800))
        .unwrap();
    side.insert("10.1.0.0/16".parse().unwrap(), FirstSeen(1_763_165_000))
        .unwrap();
    side.insert("2001:db8::/32".parse().unwrap(), FirstSeen(1_763_166_000))
        .unwrap();
    let body = side.to_bytes().unwrap();

    let extras: Vec<ExtraSection> = if with_side {
        vec![ExtraSection {
            id: 16,
            kind: *b"SEEN",
            required: false,
            bytes: &body,
        }]
    } else {
        Vec::new()
    };
    w.finish(&Opts {
        created_at: 1_763_164_800,
        stream: None,
        window: None,
        extras: &extras,
    })
    .unwrap()
}

/// A object whose main trie carries `main` and whose section 16 carries `side`.
fn object_with_side<U: bgpkit_snap::SnapValue>(
    main: &[(&str, Origin)],
    side_entries: &[(&str, U)],
) -> Vec<u8> {
    let mut w: Writer<Origin> = Writer::new();
    for (text, value) in main {
        w.insert(text.parse().unwrap(), Origin(value.0)).unwrap();
    }
    let mut side = TrieSection::<U>::new();
    for (text, value) in side_entries {
        side.insert(text.parse().unwrap(), value.clone()).unwrap();
    }
    let body = side.to_bytes().unwrap();
    let extras = [ExtraSection {
        id: 16,
        kind: *b"SEEN",
        required: false,
        bytes: &body,
    }];
    w.finish(&Opts {
        created_at: 1_763_164_800,
        stream: None,
        window: None,
        extras: &extras,
    })
    .unwrap()
}

#[test]
fn a_second_trie_with_its_own_value_type_is_queryable() {
    let bytes = build(true);
    let snap: Snapshot<Origin> = Snapshot::from_bytes(&bytes).unwrap();

    let side = snap
        .section_trie::<FirstSeen>(16)
        .expect("the section is a trie")
        .expect("the section exists");
    assert_eq!(side.len(), 3);

    // longest-prefix match inside the second trie
    let (prefix, seen) = side.lpm("10.1.2.3/32".parse().unwrap()).unwrap().unwrap();
    assert_eq!(prefix, "10.1.0.0/16".parse::<ipnet::IpNet>().unwrap());
    assert_eq!(seen, FirstSeen(1_763_165_000));

    // and IPv6 in the same section
    let (prefix, seen) = side
        .lpm("2001:db8::1/128".parse().unwrap())
        .unwrap()
        .unwrap();
    assert_eq!(prefix, "2001:db8::/32".parse::<ipnet::IpNet>().unwrap());
    assert_eq!(seen, FirstSeen(1_763_166_000));

    // the main trie still answers with its own type
    let main = snap.lpm("10.1.2.3/32".parse().unwrap()).unwrap();
    assert_eq!(main.0, "10.0.0.0/8".parse::<ipnet::IpNet>().unwrap());

    // exact lookup, and a miss
    assert_eq!(
        side.get_exact("10.0.0.0/8".parse().unwrap()).unwrap(),
        Some(FirstSeen(1_763_164_800))
    );
    assert_eq!(
        side.get_exact("172.16.0.0/12".parse().unwrap()).unwrap(),
        None
    );
}

#[test]
fn a_section_that_is_not_the_type_asked_for_is_refused() {
    let bytes = build(true);
    let snap: Snapshot<Origin> = Snapshot::from_bytes(&bytes).unwrap();
    // the section holds FirstSeen values, so asking for another type must not be a
    // panic or a reinterpretation of the bytes
    let wrong = snap.section_trie::<Origin>(16);
    assert!(
        wrong.is_err(),
        "a section cannot be read as a type it was not written with"
    );
}

#[test]
fn an_object_without_the_section_reports_none() {
    let bytes = build(false);
    let snap: Snapshot<Origin> = Snapshot::from_bytes(&bytes).unwrap();
    assert!(snap.section_trie::<FirstSeen>(16).unwrap().is_none());
}

#[test]
fn a_section_value_runs_its_canonicalize_hook() {
    // the main writer canonicalizes every value; a section that skipped the hook would
    // write an order-dependent object for a type whose bytes depend on insertion order
    #[snap_value("test.sorted:v1", canonicalize = sort)]
    #[derive(Debug, PartialEq)]
    struct Sorted(Vec<u32>);

    fn sort(v: &mut Sorted) {
        v.0.sort_unstable();
    }

    let mut w: Writer<Origin> = Writer::new();
    w.insert("10.0.0.0/8".parse().unwrap(), Origin(1)).unwrap();
    let mut side = TrieSection::<Sorted>::new();
    side.insert("10.0.0.0/8".parse().unwrap(), Sorted(vec![9, 3, 7]))
        .unwrap();
    let body = side.to_bytes().unwrap();
    let extras = [ExtraSection {
        id: 16,
        kind: *b"SORT",
        required: false,
        bytes: &body,
    }];
    let bytes = w
        .finish(&Opts {
            created_at: 1_763_164_800,
            stream: None,
            window: None,
            extras: &extras,
        })
        .unwrap();
    let snap: Snapshot<Origin> = Snapshot::from_bytes(&bytes).unwrap();
    let side = snap.section_trie::<Sorted>(16).unwrap().unwrap();
    assert_eq!(
        side.get_exact("10.0.0.0/8".parse().unwrap()).unwrap(),
        Some(Sorted(vec![3, 7, 9]))
    );
}

/// The same entries in the main trie and in a profile section, with every query asked of
/// both (issue #3): both views share one implementation, so the answers must match.
///
/// The fixture includes two sibling halves that tile a parent with no ancestor entry
/// (`192.168.0.0/16`, `2001:db9::/32`), so `is_covered` and `is_covered_in_aggregate`
/// answer differently there and a delegation that confused them would fail.
#[test]
fn a_profile_trie_answers_every_query_the_main_trie_answers() {
    let entries = [
        ("10.0.0.0/8", 1u32),
        ("10.1.0.0/16", 2),
        ("10.1.2.0/24", 3),
        ("10.2.0.0/16", 4),
        ("192.0.2.0/24", 5),
        ("192.168.0.0/17", 9),
        ("192.168.128.0/17", 10),
        ("2001:db8::/32", 6),
        ("2001:db8:1::/48", 7),
        ("2001:db8:1:2::/64", 8),
        ("2001:db9::/33", 11),
        ("2001:db9:8000::/33", 12),
    ];

    let mut w: Writer<Origin> = Writer::new();
    let mut side = TrieSection::<Origin>::new();
    for (text, value) in entries {
        let prefix = text.parse().unwrap();
        w.insert(prefix, Origin(value)).unwrap();
        side.insert(prefix, Origin(value)).unwrap();
    }
    let body = side.to_bytes().unwrap();
    let extras = [ExtraSection {
        id: 16,
        kind: *b"SEEN",
        required: false,
        bytes: &body,
    }];
    let bytes = w
        .finish(&Opts {
            created_at: 1_763_164_800,
            stream: None,
            window: None,
            extras: &extras,
        })
        .unwrap();
    let snap: Snapshot<Origin> = Snapshot::from_bytes(&bytes).unwrap();
    let side = snap
        .section_trie::<Origin>(16)
        .unwrap()
        .expect("the section exists");
    let main = snap.owned();

    let prefixes = [
        "10.0.0.0/8",
        "10.1.0.0/16",
        "10.1.2.0/24",
        "10.1.2.128/25",
        "10.1.2.3/16",
        "10.2.0.0/16",
        "10.3.0.0/16",
        "192.0.2.0/24",
        "192.168.0.0/16",
        "192.168.0.0/17",
        "192.168.128.0/17",
        "192.169.0.0/16",
        "172.16.0.0/12",
        "2001:db8::/32",
        "2001:db8:1::/48",
        "2001:db8:1:2::/64",
        "2001:db8:1:1::/64",
        "2001:db8:2::/48",
        "2001:db9::/32",
        "2001:db9::/33",
        "2001:db9:8000::/33",
        "2001:dba::/32",
    ];
    for text in prefixes {
        let p: ipnet::IpNet = text.parse().unwrap();
        assert_eq!(
            main.get_exact(p).unwrap(),
            side.get_exact(p).unwrap(),
            "get_exact {text}"
        );
        assert_eq!(
            snap.contains_key(p),
            side.contains_key(p),
            "contains_key {text}"
        );
        assert_eq!(main.lpm(p).unwrap(), side.lpm(p).unwrap(), "lpm {text}");
        assert_eq!(main.spm(p).unwrap(), side.spm(p).unwrap(), "spm {text}");
        assert_eq!(
            main.cover(p).unwrap(),
            side.cover(p).unwrap(),
            "cover {text}"
        );
        assert_eq!(
            main.children(p).unwrap(),
            side.children(p).unwrap(),
            "children {text}"
        );
        assert_eq!(
            main.iter_from(p, true).unwrap(),
            side.iter_from(p, true).unwrap(),
            "iter_from(true) {text}"
        );
        assert_eq!(
            main.iter_from(p, false).unwrap(),
            side.iter_from(p, false).unwrap(),
            "iter_from(false) {text}"
        );
        assert_eq!(snap.is_covered(p), side.is_covered(p), "is_covered {text}");
        assert_eq!(
            snap.is_covered_in_aggregate(p),
            side.is_covered_in_aggregate(p),
            "is_covered_in_aggregate {text}"
        );
    }
    // the two sibling pairs must distinguish the two coverage questions, or the
    // comparison above would let a confused delegation pass
    let tiled_v4: ipnet::IpNet = "192.168.0.0/16".parse().unwrap();
    assert!(!snap.is_covered(tiled_v4));
    assert!(snap.is_covered_in_aggregate(tiled_v4));
    let tiled_v6: ipnet::IpNet = "2001:db9::/32".parse().unwrap();
    assert!(!snap.is_covered(tiled_v6));
    assert!(snap.is_covered_in_aggregate(tiled_v6));

    let addresses = [
        "10.1.2.9",
        "10.5.5.5",
        "192.0.2.1",
        "192.168.1.1",
        "11.0.0.1",
        "2001:db8:1:2::9",
        "2001:db8:9::1",
        "2001:db9::1",
    ];
    for text in addresses {
        let addr: std::net::IpAddr = text.parse().unwrap();
        assert_eq!(
            main.search(addr).unwrap(),
            side.search(addr).unwrap(),
            "search {text}"
        );
    }

    assert_eq!(main.iter().unwrap(), side.iter().unwrap(), "iter");
    assert_eq!(main.values().unwrap(), side.values().unwrap(), "values");
    assert_eq!(main.len(), side.len());
    assert_eq!(snap.len(), side.len());
    assert_eq!(snap.address_counts(), side.address_counts());
    assert!(!side.is_empty());
}

#[test]
fn an_empty_section_answers_like_an_empty_object() {
    use bgpkit_snap::{AddressCounts, Count};

    let bytes = object_with_side::<Origin>(&[("10.0.0.0/8", Origin(1))], &[]);
    let snap: Snapshot<Origin> = Snapshot::from_bytes(&bytes).unwrap();
    let side = snap.section_trie::<Origin>(16).unwrap().unwrap();

    assert!(side.is_empty());
    assert_eq!(side.len(), 0);
    assert!(!side.contains_key("10.0.0.0/8".parse().unwrap()));
    assert!(!side.is_covered("10.0.0.0/8".parse().unwrap()));
    assert!(!side.is_covered_in_aggregate("10.0.0.0/8".parse().unwrap()));
    assert_eq!(side.get_exact("10.0.0.0/8".parse().unwrap()).unwrap(), None);
    assert_eq!(side.lpm("10.0.0.0/8".parse().unwrap()).unwrap(), None);
    assert_eq!(side.spm("10.0.0.0/8".parse().unwrap()).unwrap(), None);
    assert_eq!(side.search("10.0.0.1".parse().unwrap()).unwrap(), None);
    assert!(side
        .cover("10.0.0.0/8".parse().unwrap())
        .unwrap()
        .is_empty());
    assert!(side
        .children("10.0.0.0/8".parse().unwrap())
        .unwrap()
        .is_empty());
    assert!(side.iter().unwrap().is_empty());
    assert!(side
        .iter_from("10.0.0.0/8".parse().unwrap(), true)
        .unwrap()
        .is_empty());
    assert_eq!(
        side.address_counts(),
        AddressCounts {
            v4: Count::Exact(0),
            v6: Count::Exact(0)
        }
    );
    // the main trie still holds its own entry
    assert_eq!(snap.len(), 1);
}

#[test]
fn default_routes_cover_both_families_end_to_end() {
    use bgpkit_snap::{AddressCounts, Count};

    let entries = [("0.0.0.0/0", 1u32), ("::/0", 2)];
    let mut w: Writer<Origin> = Writer::new();
    let mut section = TrieSection::<Origin>::new();
    for (text, value) in entries {
        let prefix = text.parse().unwrap();
        w.insert(prefix, Origin(value)).unwrap();
        section.insert(prefix, Origin(value)).unwrap();
    }
    let body = section.to_bytes().unwrap();
    let extras = [ExtraSection {
        id: 16,
        kind: *b"SEEN",
        required: false,
        bytes: &body,
    }];
    let bytes = w
        .finish(&Opts {
            created_at: 1_763_164_800,
            stream: None,
            window: None,
            extras: &extras,
        })
        .unwrap();
    let snap: Snapshot<Origin> = Snapshot::from_bytes(&bytes).unwrap();
    let side = snap.section_trie::<Origin>(16).unwrap().unwrap();

    let all = AddressCounts {
        v4: Count::All,
        v6: Count::All,
    };
    assert_eq!(snap.address_counts(), all);
    assert_eq!(side.address_counts(), all);
    let probe: ipnet::IpNet = "1.2.3.4/32".parse().unwrap();
    assert_eq!(
        snap.owned().spm(probe).unwrap(),
        side.spm(probe).unwrap(),
        "a default route is the shortest-prefix match"
    );
    assert_eq!(
        side.spm(probe).unwrap(),
        Some(("0.0.0.0/0".parse().unwrap(), Origin(1)))
    );
    let probe6: ipnet::IpNet = "2001:db8::1/128".parse().unwrap();
    assert_eq!(snap.owned().spm(probe6).unwrap(), side.spm(probe6).unwrap());
    assert_eq!(
        side.spm(probe6).unwrap(),
        Some(("::/0".parse().unwrap(), Origin(2)))
    );
}

#[test]
fn a_value_the_type_refuses_is_an_error_not_a_missing_entry() {
    use bgpkit_snap::rkyv;

    // a Deserialize that refuses one value: the entry is present in the section, so any
    // query that has to decode it reports `Error::BadValue`, exactly like
    // `Snapshot::owned()`; it must never read as an absent prefix, and an ancestor that
    // does decode must not silently replace it
    #[derive(Clone, Debug, PartialEq, rkyv::Archive, rkyv::Serialize)]
    struct Flaky(u32);
    impl bgpkit_snap::SnapValue for Flaky {
        const TYPE_ID: &str = "test.profile-flaky:v1";
    }
    impl rkyv::Deserialize<Flaky, rkyv::api::high::HighDeserializer<rkyv::rancor::Error>>
        for ArchivedFlaky
    {
        fn deserialize(
            &self,
            _d: &mut rkyv::api::high::HighDeserializer<rkyv::rancor::Error>,
        ) -> Result<Flaky, rkyv::rancor::Error> {
            if self.0.to_native() == 0 {
                return Err(rkyv::rancor::Source::new(std::io::Error::other("refused")));
            }
            Ok(Flaky(self.0.to_native()))
        }
    }

    let entries = [
        ("10.0.0.0/8", Flaky(1)),
        ("10.1.0.0/16", Flaky(0)),
        ("10.2.0.0/16", Flaky(2)),
        ("192.0.2.0/24", Flaky(0)),
    ];
    let mut w: Writer<Flaky> = Writer::new();
    let mut section = TrieSection::<Flaky>::new();
    for (text, value) in &entries {
        let prefix = text.parse().unwrap();
        w.insert(prefix, value.clone()).unwrap();
        section.insert(prefix, value.clone()).unwrap();
    }
    let body = section.to_bytes().unwrap();
    let extras = [ExtraSection {
        id: 16,
        kind: *b"FLKY",
        required: false,
        bytes: &body,
    }];
    let bytes = w
        .finish(&Opts {
            created_at: 1_763_164_800,
            stream: None,
            window: None,
            extras: &extras,
        })
        .unwrap();
    let snap: Snapshot<Flaky> = Snapshot::from_bytes(&bytes).unwrap();
    let side = snap.section_trie::<Flaky>(16).unwrap().unwrap();
    let main = snap.owned();

    // the entry is present, whatever its value cannot do
    assert_eq!(side.len(), 4);
    assert!(side.contains_key("10.1.0.0/16".parse().unwrap()));
    assert!(snap.contains_key("10.1.0.0/16".parse().unwrap()));

    // a query that has to decode the refusing value fails, like the owned view
    let probe: ipnet::IpNet = "10.1.2.0/24".parse().unwrap();
    assert!(matches!(side.lpm(probe), Err(bgpkit_snap::Error::BadValue)));
    assert!(matches!(main.lpm(probe), Err(bgpkit_snap::Error::BadValue)));
    assert!(matches!(
        side.search("10.1.2.1".parse().unwrap()),
        Err(bgpkit_snap::Error::BadValue)
    ));
    assert!(matches!(
        side.get_exact("10.1.0.0/16".parse().unwrap()),
        Err(bgpkit_snap::Error::BadValue)
    ));
    assert!(matches!(
        side.cover(probe),
        Err(bgpkit_snap::Error::BadValue)
    ));
    assert!(matches!(
        side.children("10.0.0.0/8".parse().unwrap()),
        Err(bgpkit_snap::Error::BadValue)
    ));
    assert!(matches!(side.iter(), Err(bgpkit_snap::Error::BadValue)));
    assert!(matches!(side.values(), Err(bgpkit_snap::Error::BadValue)));
    assert!(matches!(
        side.iter_from("10.0.0.0/8".parse().unwrap(), true),
        Err(bgpkit_snap::Error::BadValue)
    ));
    assert!(matches!(main.values(), Err(bgpkit_snap::Error::BadValue)));

    // the shortest-prefix match is the /8, which decodes: both views return it
    assert_eq!(side.spm(probe).unwrap(), main.spm(probe).unwrap());
    assert_eq!(
        side.spm(probe).unwrap(),
        Some(("10.0.0.0/8".parse().unwrap(), Flaky(1)))
    );
    // and when the shortest covering prefix is the refusing entry, `spm` fails too
    let refused_spm: ipnet::IpNet = "192.0.2.128/25".parse().unwrap();
    assert!(matches!(
        side.spm(refused_spm),
        Err(bgpkit_snap::Error::BadValue)
    ));
    assert!(matches!(
        main.spm(refused_spm),
        Err(bgpkit_snap::Error::BadValue)
    ));
    // and an entry that decodes is answered by both views
    assert_eq!(
        side.get_exact("10.2.0.0/16".parse().unwrap()).unwrap(),
        Some(Flaky(2))
    );
    assert_eq!(
        side.get_exact("10.2.0.0/16".parse().unwrap()).unwrap(),
        main.get_exact("10.2.0.0/16".parse().unwrap()).unwrap()
    );
}
