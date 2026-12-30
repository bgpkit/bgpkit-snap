//! A second trie in one object, with its own value type.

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
    let (prefix, seen) = side.lpm("10.1.2.3/32".parse().unwrap()).unwrap();
    assert_eq!(prefix, "10.1.0.0/16".parse::<ipnet::IpNet>().unwrap());
    assert_eq!(seen, FirstSeen(1_763_165_000));

    // and IPv6 in the same section
    let (prefix, seen) = side.lpm("2001:db8::1/128".parse().unwrap()).unwrap();
    assert_eq!(prefix, "2001:db8::/32".parse::<ipnet::IpNet>().unwrap());
    assert_eq!(seen, FirstSeen(1_763_166_000));

    // the main trie still answers with its own type
    let main = snap.lpm("10.1.2.3/32".parse().unwrap()).unwrap();
    assert_eq!(main.0, "10.0.0.0/8".parse::<ipnet::IpNet>().unwrap());

    // exact lookup, and a miss
    assert_eq!(
        side.get_exact("10.0.0.0/8".parse().unwrap()),
        Some(FirstSeen(1_763_164_800))
    );
    assert_eq!(side.get_exact("172.16.0.0/12".parse().unwrap()), None);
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
        side.get_exact("10.0.0.0/8".parse().unwrap()),
        Some(Sorted(vec![3, 7, 9]))
    );
}

/// The same entries in the main trie and in a profile section, with every query asked of
/// both (issue #3): the two views share one implementation, so the answers must match.
#[test]
fn a_profile_trie_answers_every_query_the_main_trie_answers() {
    let entries = [
        ("10.0.0.0/8", 1u32),
        ("10.1.0.0/16", 2),
        ("10.1.2.0/24", 3),
        ("10.2.0.0/16", 4),
        ("192.0.2.0/24", 5),
        ("2001:db8::/32", 6),
        ("2001:db8:1::/48", 7),
        ("2001:db8:1:2::/64", 8),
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
        "172.16.0.0/12",
        "2001:db8::/32",
        "2001:db8:1::/48",
        "2001:db8:1:2::/64",
        "2001:db8:1:1::/64",
        "2001:db8:2::/48",
        "2001:db9::/32",
    ];
    for text in prefixes {
        let p: ipnet::IpNet = text.parse().unwrap();
        assert_eq!(
            main.get_exact(p).unwrap(),
            side.get_exact(p),
            "get_exact {text}"
        );
        assert_eq!(
            snap.contains_key(p),
            side.contains_key(p),
            "contains_key {text}"
        );
        assert_eq!(main.lpm(p).unwrap(), side.lpm(p), "lpm {text}");
        assert_eq!(main.spm(p).unwrap(), side.spm(p), "spm {text}");
        assert_eq!(main.cover(p).unwrap(), side.cover(p), "cover {text}");
        assert_eq!(
            main.children(p).unwrap(),
            side.children(p),
            "children {text}"
        );
        assert_eq!(
            main.iter_from(p, true).unwrap(),
            side.iter_from(p, true),
            "iter_from(true) {text}"
        );
        assert_eq!(
            main.iter_from(p, false).unwrap(),
            side.iter_from(p, false),
            "iter_from(false) {text}"
        );
        assert_eq!(snap.is_covered(p), side.is_covered(p), "is_covered {text}");
        assert_eq!(
            snap.is_covered_in_aggregate(p),
            side.is_covered_in_aggregate(p),
            "is_covered_in_aggregate {text}"
        );
    }

    let addresses = [
        "10.1.2.9",
        "10.5.5.5",
        "192.0.2.1",
        "11.0.0.1",
        "2001:db8:1:2::9",
        "2001:db8:9::1",
        "2001:db9::1",
    ];
    for text in addresses {
        let addr: std::net::IpAddr = text.parse().unwrap();
        assert_eq!(
            main.search(addr).unwrap(),
            side.search(addr),
            "search {text}"
        );
    }

    assert_eq!(main.iter().unwrap(), side.iter(), "iter");
    assert_eq!(main.len(), side.len());
    assert_eq!(snap.len(), side.len());
    assert_eq!(snap.address_counts(), side.address_counts());
    assert!(!side.is_empty());
}
