//! `Prefix`: the archive-friendly prefix value type (issue #4).
//!
//! A key or query argument is `ipnet::IpNet`, which needs no archive support because a
//! trie stores topology rather than keys. A value is archived by `rkyv`, and `ipnet` has
//! no `rkyv` feature, so a value type needs this crate's `Prefix` instead.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use bgpkit_snap::ipnet::{IpNet, Ipv4Net, Ipv6Net};
use bgpkit_snap::{snap_value, Opts, Prefix, SnapValue, Snapshot, Writer};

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
        Prefix::from("198.51.100.0/24".parse::<IpNet>().unwrap()),
    )
    .unwrap();
    let bytes = w.finish(&Opts::now()).unwrap();
    let snap: Snapshot<Prefix> = Snapshot::from_bytes(&bytes).unwrap();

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
    assert_eq!(value.to_string(), "198.51.100.0/24");
}

#[test]
fn a_prefix_inside_a_value_type_round_trips() {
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

#[test]
fn an_archived_prefix_with_an_impossible_length_is_refused() {
    use bgpkit_snap::prefix::ArchivedPrefix;
    use bgpkit_snap::rkyv;

    let valid = rkyv::to_bytes::<rkyv::rancor::Error>(
        &Prefix::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 0)), 8).unwrap(),
    )
    .unwrap();
    assert!(
        rkyv::access::<ArchivedPrefix, rkyv::rancor::Error>(&valid).is_ok(),
        "a prefix the constructor built validates"
    );

    // the archived form is the address followed by the length byte; an IPv4 value
    // claiming /33 is not a prefix and must fail validation
    let mut forged = valid.to_vec();
    let last = forged.last_mut().expect("the length byte is last");
    assert_eq!(*last, 8);
    *last = 33;
    assert!(
        rkyv::access::<ArchivedPrefix, rkyv::rancor::Error>(&forged).is_err(),
        "an IPv4 prefix length above 32 must be refused at validation"
    );
}
