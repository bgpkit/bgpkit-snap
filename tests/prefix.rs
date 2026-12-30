//! `Prefix`: the archive-friendly prefix value type (issue #4).
//!
//! A key or query argument is `ipnet::IpNet`, which needs no archive support because a
//! trie stores topology rather than keys. A value is archived by `rkyv`, and `ipnet` has
//! no `rkyv` feature, so a value type needs this crate's `Prefix` instead.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use bgpkit_snap::header::{ENTRY_LEN, HEADER_LEN};
use bgpkit_snap::ipnet::{IpNet, Ipv4Net, Ipv6Net};
use bgpkit_snap::{Header, Opts, Prefix, SnapValue, Snapshot, Writer};

#[test]
fn conversions_round_trip_for_both_families() {
    let v4: IpNet = "10.1.2.0/24".parse().unwrap();
    let p = Prefix::from(v4);
    assert_eq!(p.addr(), IpAddr::V4(Ipv4Addr::new(10, 1, 2, 0)));
    assert_eq!(p.prefix_len(), 24);
    assert!(p.is_ipv4());
    assert!(!p.is_ipv6());
    assert_eq!(p.to_ipnet(), v4);
    assert_eq!(IpNet::from(p), v4);
    assert_eq!(p.to_ipv4(), Some("10.1.2.0/24".parse::<Ipv4Net>().unwrap()));
    assert_eq!(p.to_ipv6(), None);

    let v6: IpNet = "2001:db8::/32".parse().unwrap();
    let p = Prefix::from(v6);
    assert_eq!(
        p.addr(),
        IpAddr::V6("2001:db8::".parse::<Ipv6Addr>().unwrap())
    );
    assert_eq!(p.prefix_len(), 32);
    assert!(p.is_ipv6());
    assert!(!p.is_ipv4());
    assert_eq!(p.to_ipnet(), v6);
    assert_eq!(IpNet::from(p), v6);
    assert_eq!(
        p.to_ipv6(),
        Some("2001:db8::/32".parse::<Ipv6Net>().unwrap())
    );
    assert_eq!(p.to_ipv4(), None);

    assert_eq!(
        Prefix::from("192.0.2.0/24".parse::<Ipv4Net>().unwrap()).to_string(),
        "192.0.2.0/24"
    );
    assert_eq!(
        Prefix::from("2001:db8:1::/48".parse::<Ipv6Net>().unwrap()).to_string(),
        "2001:db8:1::/48"
    );
}

#[test]
fn a_prefix_is_canonical_whatever_the_spelling() {
    let host_bits: IpNet = "10.1.2.3/16".parse().unwrap();
    assert_eq!(
        Prefix::from(host_bits),
        Prefix::from("10.1.0.0/16".parse::<IpNet>().unwrap())
    );
    assert_eq!(Prefix::from(host_bits).to_string(), "10.1.0.0/16");

    let parsed: Prefix = "10.1.2.3/8".parse().unwrap();
    assert_eq!(parsed.to_string(), "10.0.0.0/8");

    let built = Prefix::new(IpAddr::V4(Ipv4Addr::new(10, 1, 2, 3)), 16).unwrap();
    assert_eq!(built.to_string(), "10.1.0.0/16");
    assert_eq!(
        built.to_ipnet(),
        "10.1.0.0/16".parse::<IpNet>().unwrap(),
        "the stored address is the network address"
    );
}

#[test]
fn a_prefix_length_that_does_not_fit_the_family_is_refused() {
    assert!(Prefix::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 33).is_err());
    assert!(Prefix::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 129).is_err());
    assert!(Prefix::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0).is_ok());
    assert!(Prefix::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 128).is_ok());
    assert!("not a prefix".parse::<Prefix>().is_err());
    assert!(
        "10.0.0.0".parse::<Prefix>().is_err(),
        "a length is required"
    );
}

#[test]
fn a_prefix_is_a_value_type() {
    assert_eq!(Prefix::TYPE_ID, "snap.prefix:v1");
    let mut w: Writer<Prefix> = Writer::new();
    w.insert(
        "10.0.0.0/8".parse().unwrap(),
        Prefix::from("10.0.0.0/8".parse::<IpNet>().unwrap()),
    )
    .unwrap();
    w.insert(
        "2001:db8::/32".parse().unwrap(),
        Prefix::from("2001:db8:2::/48".parse::<IpNet>().unwrap()),
    )
    .unwrap();
    let bytes = w.finish(&Opts::now()).unwrap();
    let snap: Snapshot<Prefix> = Snapshot::from_bytes(&bytes).unwrap();

    // the zero-copy query answers with the archived form, whose accessors read it
    // without deserializing
    let (_, archived) = snap.lpm("10.1.2.3/32".parse().unwrap()).unwrap();
    assert!(archived.is_ipv4());
    assert!(!archived.is_ipv6());
    assert_eq!(archived.addr(), "10.0.0.0".parse::<IpAddr>().unwrap());
    assert_eq!(archived.prefix_len(), 8);
    assert_eq!(archived.to_ipnet(), "10.0.0.0/8".parse::<IpNet>().unwrap());
    assert_eq!(archived.to_ipv4(), Some("10.0.0.0/8".parse().unwrap()));
    assert_eq!(archived.to_ipv6(), None);
    assert_eq!(archived.to_string(), "10.0.0.0/8");

    let (_, archived) = snap.lpm("2001:db8::1/128".parse().unwrap()).unwrap();
    assert!(archived.is_ipv6());
    assert!(!archived.is_ipv4());
    assert_eq!(archived.addr(), "2001:db8:2::".parse::<IpAddr>().unwrap());
    assert_eq!(archived.prefix_len(), 48);
    assert_eq!(
        archived.to_ipnet(),
        "2001:db8:2::/48".parse::<IpNet>().unwrap()
    );
    assert_eq!(archived.to_ipv6(), Some("2001:db8:2::/48".parse().unwrap()));
    assert_eq!(archived.to_ipv4(), None);
    assert_eq!(archived.to_string(), "2001:db8:2::/48");

    let (_, value) = snap
        .owned()
        .search("10.1.2.3".parse().unwrap())
        .unwrap()
        .expect("10.1.2.3 is covered");
    assert_eq!(value.to_string(), "10.0.0.0/8");

    let (_, value) = snap
        .owned()
        .search("2001:db8::1".parse().unwrap())
        .unwrap()
        .expect("the IPv6 entry is found");
    assert_eq!(value.to_string(), "2001:db8:2::/48");
}

#[cfg(feature = "derive")]
#[test]
fn a_prefix_inside_a_value_type_round_trips() {
    use bgpkit_snap::snap_value;

    #[snap_value("test.prefix-record:v1")]
    #[derive(Debug, PartialEq)]
    struct Record {
        network: Prefix,
        covers: Vec<Prefix>,
        origin: u32,
    }

    let record = Record {
        network: Prefix::from("10.1.0.0/16".parse::<IpNet>().unwrap()),
        covers: vec![
            Prefix::from("10.1.2.0/24".parse::<IpNet>().unwrap()),
            Prefix::from("2001:db8::/32".parse::<IpNet>().unwrap()),
        ],
        origin: 64512,
    };
    let mut w: Writer<Record> = Writer::new();
    w.insert("10.0.0.0/8".parse().unwrap(), record).unwrap();
    let bytes = w.finish(&Opts::now()).unwrap();

    let snap: Snapshot<Record> = Snapshot::from_bytes(&bytes).unwrap();
    let (_, stored) = snap
        .owned()
        .lpm("10.1.2.3/32".parse().unwrap())
        .unwrap()
        .expect("the /16 is under 10.0.0.0/8");
    assert_eq!(stored.origin, 64512);
    assert_eq!(stored.covers.len(), 2);
    assert_eq!(stored.covers[0].to_string(), "10.1.2.0/24");
    assert_eq!(stored.covers[1].to_string(), "2001:db8::/32");
}

#[test]
fn serde_reads_and_writes_a_prefix_as_a_string() {
    let p = Prefix::from("2001:db8::/32".parse::<IpNet>().unwrap());
    let json = serde_json::to_string(&p).unwrap();
    assert_eq!(json, "\"2001:db8::/32\"");
    let back: Prefix = serde_json::from_str(&json).unwrap();
    assert_eq!(back, p);

    // host bits are canonicalized on the way in
    let parsed: Prefix = serde_json::from_str("\"10.1.2.3/8\"").unwrap();
    assert_eq!(parsed.to_string(), "10.0.0.0/8");
    assert!(serde_json::from_str::<Prefix>("\"10.0.0.0\"").is_err());
}

/// The archived bytes of a valid `Prefix`.
fn archived(s: &str) -> Vec<u8> {
    rkyv::to_bytes::<rkyv::rancor::Error>(&s.parse::<Prefix>().unwrap())
        .unwrap()
        .to_vec()
}

/// The one byte index where two archive layouts of the same type differ.
fn diff_at(a: &str, b: &str) -> usize {
    let (a, b) = (archived(a), archived(b));
    assert_eq!(a.len(), b.len());
    let diffs: Vec<usize> = a
        .iter()
        .zip(b.iter())
        .enumerate()
        .filter(|(_, (x, y))| x != y)
        .map(|(i, _)| i)
        .collect();
    assert_eq!(
        diffs.len(),
        1,
        "the two prefixes should differ in one byte: {diffs:?}"
    );
    diffs[0]
}

/// Recompute the content id and the header crc of an object whose body changed in place.
fn reseal(bytes: &mut [u8]) {
    let h = Header::parse(&bytes[..HEADER_LEN]).unwrap();
    let table_end = HEADER_LEN + h.section_table_len as usize;
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"bgpkit-snap-v4\0");
    hasher.update(&bytes[..148]);
    hasher.update(&bytes[HEADER_LEN..table_end]);
    let mut cursor = table_end;
    for i in 0..h.section_count as usize {
        let len_at = HEADER_LEN + i * ENTRY_LEN + 8;
        let len = u64::from_le_bytes(bytes[len_at..len_at + 8].try_into().unwrap()) as usize;
        while !cursor.is_multiple_of(16) {
            cursor += 1;
        }
        hasher.update(&bytes[cursor..cursor + len]);
        cursor += len;
    }
    bytes[156..188].copy_from_slice(hasher.finalize().as_bytes());
    let crc = crc32c::crc32c(&bytes[..188]);
    bytes[188..192].copy_from_slice(&crc.to_le_bytes());
}

/// An object holding one `Prefix` value under `10.0.0.0/8`, and where its archived value
/// bytes start in the file.
fn snapshot_with(value: Prefix) -> (Vec<u8>, usize) {
    let mut w: Writer<Prefix> = Writer::new();
    w.insert("10.0.0.0/8".parse().unwrap(), value).unwrap();
    let bytes = w.finish(&Opts::now()).unwrap();
    let needle = rkyv::to_bytes::<rkyv::rancor::Error>(&value)
        .unwrap()
        .to_vec();
    let hits: Vec<usize> = bytes
        .windows(needle.len())
        .enumerate()
        .filter(|(_, window)| *window == needle.as_slice())
        .map(|(i, _)| i)
        .collect();
    assert_eq!(hits.len(), 1, "the archived value appears once: {hits:?}");
    (bytes, hits[0])
}

#[test]
fn an_archived_prefix_that_is_not_canonical_is_refused() {
    use bgpkit_snap::prefix::ArchivedPrefix;
    use bgpkit_snap::rkyv;

    // the exact boundaries each family allows validate
    for valid in [
        "10.0.0.0/0",
        "10.0.0.0/32",
        "10.0.0.1/32",
        "::/0",
        "2001:db8::/128",
        "2001:db8::1/128",
    ] {
        let bytes = archived(valid);
        assert!(
            rkyv::access::<ArchivedPrefix, rkyv::rancor::Error>(&bytes).is_ok(),
            "{valid} is a valid prefix"
        );
    }

    // a length that does not fit the family, for both families
    let mut v4_too_long = archived("10.0.0.0/8");
    let v4_len_at = diff_at("10.0.0.0/8", "10.0.0.0/24");
    v4_too_long[v4_len_at] = 33;
    assert!(
        rkyv::access::<ArchivedPrefix, rkyv::rancor::Error>(&v4_too_long).is_err(),
        "an IPv4 prefix length above 32 must be refused"
    );

    let mut v6_too_long = archived("2001:db8::/32");
    let v6_len_at = diff_at("2001:db8::/32", "2001:db8::/48");
    v6_too_long[v6_len_at] = 129;
    assert!(
        rkyv::access::<ArchivedPrefix, rkyv::rancor::Error>(&v6_too_long).is_err(),
        "an IPv6 prefix length above 128 must be refused"
    );

    // host bits set: a length that fits, an address that is not the network address
    let mut v4_host_bits = archived("10.0.0.0/8");
    let v4_addr_at = diff_at("10.0.0.0/32", "10.0.0.1/32");
    v4_host_bits[v4_addr_at] = 3;
    assert!(
        rkyv::access::<ArchivedPrefix, rkyv::rancor::Error>(&v4_host_bits).is_err(),
        "an IPv4 prefix with host bits set must be refused"
    );

    let mut v6_host_bits = archived("2001:db8::/48");
    let v6_addr_at = diff_at("2001:db8::/128", "2001:db8::1/128");
    v6_host_bits[v6_addr_at] = 1;
    assert!(
        rkyv::access::<ArchivedPrefix, rkyv::rancor::Error>(&v6_host_bits).is_err(),
        "an IPv6 prefix with host bits set must be refused"
    );

    // prefix length 0 still requires the all-zero network address
    let mut v4_default = archived("0.0.0.0/0");
    let v4_addr_at = diff_at("0.0.0.0/32", "0.0.0.1/32");
    v4_default[v4_addr_at] = 1;
    assert!(
        rkyv::access::<ArchivedPrefix, rkyv::rancor::Error>(&v4_default).is_err(),
        "a /0 with a nonzero address must be refused"
    );

    let mut v6_default = archived("::/0");
    let v6_addr_at = diff_at("::/128", "::1/128");
    v6_default[v6_addr_at] = 1;
    assert!(
        rkyv::access::<ArchivedPrefix, rkyv::rancor::Error>(&v6_default).is_err(),
        "an IPv6 /0 with a nonzero address must be refused"
    );
}

#[test]
fn a_snapshot_holding_a_forged_prefix_is_refused_at_open() {
    let v4_len_at = diff_at("10.0.0.0/8", "10.0.0.0/24");
    let v4_addr_at = diff_at("10.0.0.0/32", "10.0.0.1/32");
    let v6_len_at = diff_at("2001:db8::/32", "2001:db8::/48");
    let v6_addr_at = diff_at("2001:db8::/128", "2001:db8::1/128");

    let (base, at) = snapshot_with(Prefix::from("10.0.0.0/8".parse::<IpNet>().unwrap()));
    // the untouched object opens
    assert!(Snapshot::<Prefix>::from_bytes(&base).is_ok());

    // IPv4 length above 32
    let mut too_long = base.clone();
    too_long[at + v4_len_at] = 33;
    reseal(&mut too_long);
    assert!(
        matches!(
            Snapshot::<Prefix>::from_bytes(&too_long),
            Err(bgpkit_snap::Error::BadArchive(_))
        ),
        "a value claiming an IPv4 /33 must fail the open"
    );

    // IPv4 host bits set (10.0.0.3/8)
    let mut host_bits = base.clone();
    host_bits[at + v4_addr_at] = 3;
    reseal(&mut host_bits);
    assert!(
        matches!(
            Snapshot::<Prefix>::from_bytes(&host_bits),
            Err(bgpkit_snap::Error::BadArchive(_))
        ),
        "a value carrying 10.0.0.3/8 must fail the open"
    );

    // IPv6 length above 128
    let (v6_base, v6_at) = snapshot_with(Prefix::from("2001:db8::/32".parse::<IpNet>().unwrap()));
    assert!(Snapshot::<Prefix>::from_bytes(&v6_base).is_ok());
    let mut v6_too_long = v6_base.clone();
    v6_too_long[v6_at + v6_len_at] = 129;
    reseal(&mut v6_too_long);
    assert!(
        matches!(
            Snapshot::<Prefix>::from_bytes(&v6_too_long),
            Err(bgpkit_snap::Error::BadArchive(_))
        ),
        "a value claiming an IPv6 /129 must fail the open"
    );

    // IPv6 host bits set (2001:db8::1/32)
    let mut v6_host_bits = v6_base.clone();
    v6_host_bits[v6_at + v6_addr_at] = 1;
    reseal(&mut v6_host_bits);
    assert!(
        matches!(
            Snapshot::<Prefix>::from_bytes(&v6_host_bits),
            Err(bgpkit_snap::Error::BadArchive(_))
        ),
        "a value carrying 2001:db8::1/32 must fail the open"
    );
}
