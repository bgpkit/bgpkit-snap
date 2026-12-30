//! The read API a caller actually reaches for, exercised on one object.
//!
//! These are the prefix_trie operations forwarded by `Snapshot` plus the
//! conveniences a consumer asked for: a path instead of a `&str`, and an owned view
//! instead of archived values.

use std::path::Path;

use bgpkit_snap::{AddressCounts, Count, Opts, SnapValue, Snapshot, Writer};

#[derive(Clone, rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)]
struct V(u32);

impl SnapValue for V {
    const TYPE_ID: &str = "test.api:v1";
}

fn build(path: &Path) -> Snapshot<V> {
    let mut w: Writer<V> = Writer::new();
    for (p, v) in [
        ("10.0.0.0/8", 1u32),
        ("10.1.0.0/16", 2),
        ("10.1.2.0/24", 3),
        ("192.0.2.0/24", 4),
        ("2001:db8::/32", 5),
        ("2001:db8:1::/48", 6),
    ] {
        w.insert(p.parse().unwrap(), V(v))
            .expect("canonical prefix");
    }
    let written = w
        .finish_to(path, &Opts::now())
        .expect("finish_to writes the object");
    assert!(written > 0);
    // a path, not a string: this is the whole point of the signature change
    Snapshot::open(path).expect("open takes a Path")
}

#[test]
fn the_prefix_trie_read_api_is_available_without_matching_on_family() {
    let dir = std::env::temp_dir().join(format!("snap-api-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("api.snap");
    let snap = build(&path);

    // exact
    assert_eq!(
        snap.get_exact("10.1.0.0/16".parse().unwrap())
            .map(|v| v.0.to_native()),
        Some(2)
    );
    assert!(snap.get_exact("10.2.0.0/16".parse().unwrap()).is_none());
    assert!(snap.contains_key("192.0.2.0/24".parse().unwrap()));
    assert!(!snap.contains_key("192.0.2.128/25".parse().unwrap()));
    assert_eq!(
        snap.lpm("2001:db8:1::/48".parse().unwrap())
            .map(|(p, v)| (p.to_string(), v.0.to_native())),
        Some(("2001:db8:1::/48".to_string(), 6))
    );

    // longest and least specific covering prefix, key and value together
    assert_eq!(
        snap.lpm("10.1.2.128/25".parse().unwrap())
            .map(|(p, _)| p.to_string()),
        Some("10.1.2.0/24".to_string())
    );
    assert_eq!(
        snap.spm("10.1.2.0/24".parse().unwrap())
            .map(|(p, _)| p.to_string()),
        Some("10.0.0.0/8".to_string())
    );

    // coverage
    assert!(snap.is_covered("10.9.9.0/24".parse().unwrap()));
    assert!(!snap.is_covered("11.0.0.0/8".parse().unwrap()));
    // the aggregate form asks whether the whole range is tiled by entries, which
    // 10.0.0.0/8 plus its two descendants is, and 11.0.0.0/8 is not
    assert!(snap.is_covered_in_aggregate("10.0.0.0/8".parse().unwrap()));
    assert!(!snap.is_covered_in_aggregate("11.0.0.0/8".parse().unwrap()));

    // iteration
    let all: Vec<String> = snap.keys().map(|p| p.to_string()).collect();
    assert_eq!(all.len(), 6, "every key is walked");
    assert!(all.contains(&"2001:db8:1::/48".to_string()));

    let from: Vec<String> = snap
        .iter_from("10.1.0.0/16".parse().unwrap(), true)
        .map(|(p, _)| p.to_string())
        .collect();
    // iter_from walks the trie from that point on, so it starts at the prefix
    // and continues past the subtree; the subtree itself is `children`
    assert_eq!(from.first().map(String::as_str), Some("10.1.0.0/16"));
    assert!(from.contains(&"10.1.2.0/24".to_string()), "{from:?}");

    // the cover of a prefix, which is what "who announced this" needs
    let cover: Vec<String> = snap
        .cover("10.1.2.0/24".parse().unwrap())
        .into_iter()
        .map(|(p, _)| p.to_string())
        .collect();
    assert!(cover.contains(&"10.1.0.0/16".to_string()), "{cover:?}");

    // values, and the address counts
    assert_eq!(snap.values().count(), 6);
    // the /8 plus the disjoint /24: entries are summed with overlaps counted once
    let counts = snap.address_counts();
    assert_eq!(counts.v4, Count::Exact(16_777_472), "one /8 plus one /24");
    assert_eq!(
        counts.v6,
        Count::Exact(79_228_162_514_264_337_593_543_950_336)
    );
    // every object the writer produces carries both family sections, so an empty object
    // reports "present, covering nothing" rather than "no such family". `NoEntries` still
    // exists for objects written before that rule.
    let empty = Snapshot::<V>::from_bytes(&build_empty()).unwrap();
    assert_eq!(
        empty.address_counts(),
        AddressCounts {
            v4: Count::Exact(0),
            v6: Count::Exact(0)
        },
        "an empty family is present and covers nothing"
    );

    // owned values: the same queries, without naming the archived type
    let owned = snap.owned();
    assert_eq!(
        owned
            .get_exact("10.1.2.0/24".parse().unwrap())
            .unwrap()
            .map(|v| v.0),
        Some(3)
    );
    let hit = owned
        .search(std::net::IpAddr::V4("10.1.2.9".parse().unwrap()))
        .unwrap()
        .expect("10.1.2.9 is inside the tree");
    assert_eq!(
        (hit.0.to_string(), hit.1 .0),
        ("10.1.2.0/24".to_string(), 3)
    );
    // and it covers the queries the old *_owned pair did not
    // the covering entries of 10.1.2.0/24 are the /8, the /16 and itself
    assert_eq!(
        owned.cover("10.1.2.0/24".parse().unwrap()).unwrap().len(),
        3
    );
    assert_eq!(
        owned.children("10.0.0.0/8".parse().unwrap()).unwrap().len(),
        3
    );
    assert_eq!(owned.iter().unwrap().len(), 6);
    assert_eq!(owned.values().unwrap().len(), 6);
    assert_eq!(owned.len(), 6);

    std::fs::remove_dir_all(&dir).ok();
}

/// An object with no entries at all, for the "no family" case.
fn build_empty() -> Vec<u8> {
    let w: Writer<V> = Writer::new();
    w.finish(&Opts::now()).unwrap()
}

#[test]
fn an_aligned_buffer_opens_without_copying() {
    use bgpkit_snap::header::HEADER_LEN;
    use bgpkit_snap::{Entry, Validator};

    let mut w: Writer<V> = Writer::new();
    w.insert("10.0.0.0/8".parse().unwrap(), V(1)).unwrap();
    let bytes = w.finish(&Opts::now()).unwrap();

    let mut aligned = bgpkit_snap::rkyv::util::AlignedVec::with_capacity(bytes.len());
    aligned.extend_from_slice(&bytes);
    let base = aligned.as_ptr() as usize;
    let snap: Snapshot<V> = Snapshot::from_aligned(aligned).expect("an aligned object opens");
    assert_eq!(snap.len(), 1);
    // the table bytes sit at `base + HEADER_LEN` in the buffer that was passed in; if
    // `from_aligned` had copied the buffer this pointer would be somewhere else
    assert_eq!(
        snap.table_bytes().as_ptr() as usize,
        base + HEADER_LEN,
        "from_aligned must keep the buffer it was handed"
    );

    // the validator-carrying form reads the same buffer the same way
    struct Nothing;
    impl Validator for Nothing {
        fn knows(&self, _entry: &Entry) -> bool {
            false
        }
    }
    let mut aligned = bgpkit_snap::rkyv::util::AlignedVec::with_capacity(bytes.len());
    aligned.extend_from_slice(&bytes);
    let base = aligned.as_ptr() as usize;
    let snap: Snapshot<V> = Snapshot::from_aligned_with(aligned, &Nothing).expect("opens");
    assert_eq!(
        snap.table_bytes().as_ptr() as usize,
        base + HEADER_LEN,
        "from_aligned_with must keep the buffer it was handed"
    );
}

#[test]
fn a_cloned_snapshot_shares_the_object_and_outlives_the_file() {
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<Snapshot<V>>();

    let dir = std::env::temp_dir().join(format!("snap-api-clone-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("clone.snap");
    let snap = build(&path);
    let shared = snap.clone();
    assert_eq!(shared.content_id(), snap.content_id());
    assert_eq!(shared.len(), snap.len());

    // a reader keeps the object it opened: replacing the file does not change it
    let mut w: Writer<V> = Writer::new();
    w.insert("172.16.0.0/12".parse().unwrap(), V(9)).unwrap();
    w.finish_to(&path, &Opts::now()).unwrap();
    drop(snap);

    // the clone still answers from the bytes it was opened with
    assert_eq!(shared.len(), 6);
    assert!(shared.get_exact("10.1.0.0/16".parse().unwrap()).is_some());
    assert!(shared.get_exact("172.16.0.0/12".parse().unwrap()).is_none());
    let reopened: Snapshot<V> = Snapshot::open(&path).unwrap();
    assert_eq!(reopened.len(), 1);

    std::fs::remove_dir_all(&dir).ok();
}

#[cfg(unix)]
#[test]
fn read_aligned_reads_a_fifo_stream() {
    use std::io::Write;
    use std::process::Command;

    let dir = std::env::temp_dir().join(format!("snap-api-fifo-{}", std::process::id()));
    std::fs::remove_dir_all(&dir).ok();
    std::fs::create_dir_all(&dir).unwrap();
    let fifo = dir.join("in.fifo");
    let made = Command::new("mkfifo").arg(&fifo).status().expect("mkfifo");
    assert!(made.success());

    let mut w: Writer<V> = Writer::new();
    w.insert("10.0.0.0/8".parse().unwrap(), V(1)).unwrap();
    let bytes = w.finish(&Opts::now()).unwrap();

    // a stream that ends before the declared length is refused, not returned short
    let data = bytes[..bytes.len() - 10].to_vec();
    let path = fifo.clone();
    let writer = std::thread::spawn(move || {
        let mut f = std::fs::OpenOptions::new().write(true).open(&path).unwrap();
        f.write_all(&data).unwrap();
    });
    let got = bgpkit_snap::read_aligned(&fifo);
    writer.join().unwrap();
    assert!(
        matches!(got, Err(bgpkit_snap::Error::Truncated { .. })),
        "a stream shorter than its header claims must be refused, got {got:?}"
    );

    // a stream that runs past the declared length is refused after one extra byte
    let mut data = bytes.clone();
    data.extend_from_slice(&[0u8; 16]);
    let path = fifo.clone();
    let writer = std::thread::spawn(move || {
        let mut f = std::fs::OpenOptions::new().write(true).open(&path).unwrap();
        // the reader stops one byte past the declared length, so the tail may see EPIPE
        let _ = f.write_all(&data);
    });
    let got = bgpkit_snap::read_aligned(&fifo);
    writer.join().unwrap();
    assert!(
        matches!(got, Err(bgpkit_snap::Error::Truncated { .. })),
        "a stream longer than its header claims must be refused, got {got:?}"
    );

    // an exact-length stream opens as the object it carries
    let path = fifo.clone();
    let data = bytes.clone();
    let writer = std::thread::spawn(move || {
        let mut f = std::fs::OpenOptions::new().write(true).open(&path).unwrap();
        f.write_all(&data).unwrap();
    });
    let aligned = bgpkit_snap::read_aligned(&fifo).expect("an exact-length stream reads");
    writer.join().unwrap();
    let snap: Snapshot<V> = Snapshot::from_aligned(aligned).expect("the stream is an object");
    assert_eq!(snap.len(), 1);

    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn the_query_answers_themselves_are_pinned() {
    let dir = std::env::temp_dir().join(format!("snap-api-pinned-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("pinned.snap");
    let snap = build(&path);

    // IPv4 `iter_from` exclusive starts after the prefix
    let after: Vec<String> = snap
        .iter_from("10.1.0.0/16".parse().unwrap(), false)
        .map(|(p, _)| p.to_string())
        .collect();
    assert_eq!(after, vec!["10.1.2.0/24", "192.0.2.0/24"]);

    // IPv6 answers on their own, not only equal to another view
    let after6: Vec<String> = snap
        .iter_from("2001:db8::/32".parse().unwrap(), false)
        .map(|(p, _)| p.to_string())
        .collect();
    assert_eq!(after6, vec!["2001:db8:1::/48"]);
    assert_eq!(
        snap.spm("2001:db8:1::/48".parse().unwrap())
            .map(|(p, _)| p.to_string()),
        Some("2001:db8::/32".to_string())
    );
    let cover6: Vec<String> = snap
        .cover("2001:db8:1::/48".parse().unwrap())
        .into_iter()
        .map(|(p, _)| p.to_string())
        .collect();
    assert_eq!(cover6, vec!["2001:db8::/32", "2001:db8:1::/48"]);
    let children6: Vec<String> = snap
        .children("2001:db8::/32".parse().unwrap())
        .into_iter()
        .map(|(p, _)| p.to_string())
        .collect();
    assert_eq!(children6, vec!["2001:db8::/32", "2001:db8:1::/48"]);
    assert!(snap.contains_key("2001:db8:1::/48".parse().unwrap()));
    assert!(!snap.contains_key("2001:db8:2::/48".parse().unwrap()));
    assert!(snap.is_covered("2001:db8:9::/48".parse().unwrap()));
    assert!(!snap.is_covered("2001:db9::/48".parse().unwrap()));

    std::fs::remove_dir_all(&dir).ok();
}
