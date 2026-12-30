//! bgpkit-snap v4: an immutable container for prefix tries.
//!
//! The container owns framing, identity and integrity. It knows nothing about
//! what a trie holds beyond the value type's `TYPE_ID`, and nothing about what a
//! client section means. See `docs/format.md`.

#![deny(missing_docs)]
// The only unsafe in this crate is the two archived-trie accessors, which read bytes
// `open` already byte-checked; everything else must stay safe.
#![deny(unsafe_code)]

use std::fmt;
use std::sync::Arc;

use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use prefix_trie::rkyv::ArchivedPrefixMap;
use prefix_trie::PrefixMap;
use rkyv::rancor::Error as RkyvError;

/// The address types this crate takes and returns, re-exported so a caller cannot
/// end up on another version of `ipnet` than the one in its signatures. Unlike the
/// archive re-export this one is complete: no macro expands `::ipnet::` paths.
pub use ipnet;

/// The archived trie types `Snapshot::v4`/`v6` return, re-exported so a caller that
/// names them does not have to pin this crate's `prefix-trie` version itself.
pub use prefix_trie;

/// The archive library this crate builds value types on, re-exported so a
/// caller can name the same version in a signature.
///
/// It does not remove the dependency: `#[derive(rkyv::Archive)]` expands to paths
/// rooted at `rkyv`, so a crate that derives needs `rkyv` in its own manifest even
/// though this re-export exists.
pub use rkyv;
use rkyv::util::AlignedVec;
use std::io::{Read, Write};

pub mod header;
pub mod journal;
pub mod prefix;
pub mod profile;
mod query;

pub use header::{
    Entry, Header, StreamRef, ENTRY_LEN, FLAG_STREAM, FLAG_WINDOW, HEADER_LEN, ID_V4, ID_V6,
    KIND_PAYLOAD, KIND_V4, KIND_V6,
};
pub use prefix::Prefix;

use query::Tries;

/// The serializer `rkyv::to_bytes` builds, so the value bound can name it.
pub type HighSer<'a> =
    rkyv::api::high::HighSerializer<AlignedVec, rkyv::ser::allocator::ArenaHandle<'a>, RkyvError>;

/// The developer guide ships inside the crate so its examples are doctests: a
/// signature change breaks `cargo test --doc` instead of leaving the page wrong.
/// The module is private, so the guide is not rendered in the API docs.
#[doc = include_str!("../docs/bgpkit-snap-developer-guide.md")]
mod guide {}

// ---------------------------------------------------------------- errors

/// Every way this crate refuses.
///
/// `#[non_exhaustive]`: a new refusal is a change to the crate, not to the caller's
/// match, so a caller needs a catch-all arm.
#[derive(Debug)]
#[non_exhaustive]
pub enum Error {
    /// An operating-system call failed; `source()` gives the original.
    Io(std::io::Error),
    /// The first eight bytes are not this container's magic.
    BadMagic,
    /// The layout version in the header is not one this build reads.
    BadVersion(u16),
    /// A header field is out of range or contradicts another.
    BadHeader(&'static str),
    /// The header's checksum does not match its contents.
    BadHeaderCrc,
    /// The file ends before the structure it declares.
    Truncated {
        /// Bytes the structure needs.
        need: usize,
        /// Bytes present.
        have: usize,
    },
    /// The section table is not a table this format allows.
    BadSectionTable(&'static str),
    /// Section ids are not strictly ascending, or a section is missing.
    SectionOrder,
    /// The object carries a required section this reader does not implement.
    UnknownRequiredSection(u16),
    /// A section's four-byte kind tag does not belong to its id.
    BadSectionKind(u16),
    /// The object holds another value type than the one this reader asked for.
    TypeMismatch {
        /// `TYPE_ID` recorded in the header.
        expected: String,
        /// `TYPE_ID` of the reader.
        found: String,
    },
    /// The content id in the header does not match the bytes.
    ContentId,
    /// Another writer holds this journal's lock. Retry later; this is not damage.
    Locked,
    /// A caller-supplied option is not something a writer can emit.
    BadOpts(&'static str),
    /// A section id the caller supplied is not usable here.
    BadSectionId(u16),
    /// A prefix the caller supplied has host bits set.
    BadPrefix(String),
    /// A section's body is not a valid archive of the type this reader asked for.
    BadArchive(u16),
    /// The directory or object was written under a different configuration than the
    /// one this call was made with, and adopting it would reinterpret the bytes.
    ConfigMismatch(String),
    /// A value could not be encoded, or an archived value could not be decoded.
    BadValue,
    /// A journal record or its state is not a record this build can act on.
    BadRecord(&'static str),
    /// The object a journal was attached to is gone or is no longer that object. A
    /// journal is a log of changes to one object, so this is not damage to the log:
    /// point the journal at the object it was attached to, or the log means nothing.
    BaseLost(String),
    /// Records were lost: the next sequence number on disk is not the expected one.
    SequenceGap {
        /// The sequence number the journal expected next.
        expected: u64,
        /// The sequence number the segment holds.
        found: u64,
    },
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Io(e) => write!(f, "io: {e}"),
            Error::BadMagic => write!(f, "not a snap object"),
            Error::BadVersion(v) => write!(f, "unsupported format version {v}"),
            Error::BadHeader(why) => write!(f, "bad header: {why}"),
            Error::BadHeaderCrc => write!(f, "header crc mismatch"),
            Error::Truncated { need, have } => write!(f, "truncated: need {need}, have {have}"),
            Error::BadSectionTable(why) => write!(f, "bad section table: {why}"),
            Error::SectionOrder => write!(f, "sections are not in ascending id order"),
            Error::UnknownRequiredSection(id) => write!(
                f,
                "section {id} is required but this reader does not know it; \
                 open the object with a validator that implements it"
            ),
            Error::BadSectionKind(id) => write!(f, "section {id} has an unexpected kind tag"),
            Error::TypeMismatch { expected, found } => {
                write!(
                    f,
                    "value type mismatch: expected {expected}, found {found:?}"
                )
            }
            Error::ContentId => write!(f, "content id mismatch"),
            Error::Locked => write!(f, "another writer holds this journal"),
            Error::BadOpts(what) => write!(f, "bad writer option: {what}"),
            Error::BadSectionId(id) => write!(f, "section id {id} cannot be used here"),
            Error::BadPrefix(p) => write!(f, "prefix {p} has host bits set"),
            Error::BadArchive(id) => {
                write!(f, "section {id} is not an archive of this value type")
            }
            Error::ConfigMismatch(why) => write!(f, "{why}"),
            Error::BadValue => write!(f, "value could not be decoded"),
            Error::BadRecord(what) => write!(f, "journal record: {what}"),
            Error::BaseLost(what) => write!(f, "journal base: {what}"),
            Error::SequenceGap { expected, found } => {
                write!(
                    f,
                    "journal sequence gap: expected {expected}, found {found}"
                )
            }
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Error::Io(e) => Some(e),
            _ => None,
        }
    }
}

impl From<std::io::Error> for Error {
    fn from(e: std::io::Error) -> Self {
        Error::Io(e)
    }
}

// ---------------------------------------------------------------- coverage

/// How much of an address space a tree's entries cover.
///
/// A tuple of options could not tell "this family has no entries" from "this family
/// is covered end to end" (an IPv6 tree holding `::/0` covers 2^128 addresses, which
/// does not fit in the count).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Count {
    /// The tree holds no entry for this family.
    NoEntries,
    /// The whole address space is claimed.
    All,
    /// That many distinct addresses are covered; overlapping entries count once.
    Exact(u128),
}

impl Count {
    /// The number of addresses covered, when it is a number. `All` is the whole
    /// space, which no `u128` holds for IPv6; `NoEntries` is zero.
    pub fn exact(self) -> Option<u128> {
        match self {
            Count::NoEntries => Some(0),
            Count::Exact(n) => Some(n),
            Count::All => None,
        }
    }
}

impl std::fmt::Display for Count {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Count::NoEntries => f.write_str("0"),
            Count::Exact(n) => write!(f, "{n}"),
            Count::All => f.write_str("all"),
        }
    }
}

/// The answer to `Snapshot::address_counts`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AddressCounts {
    /// Coverage of the IPv4 tree.
    pub v4: Count,
    /// Coverage of the IPv6 tree.
    pub v6: Count,
}

// ---------------------------------------------------------------- values

/// The one-attribute way to make a value type: it adds `rkyv`'s derives for you.
#[cfg(feature = "derive")]
pub use bgpkit_snap_derive::snap_value;
/// The derive, re-exported so a caller writes `bgpkit_snap::SnapValue` for both the
/// trait and `#[derive(SnapValue)]`. The macro lives in a namespace of its own, so the
/// name is not taken twice.
#[cfg(feature = "derive")]
pub use bgpkit_snap_derive::SnapValue;

/// A value type that can live in a trie.
///
/// `#[derive(SnapValue)]` only writes the id; the archive impls come from `rkyv`. The
/// diagnostics below say that once, where the compiler would otherwise print rkyv's
/// strategy types.
#[diagnostic::on_unimplemented(
    message = "`{Self}` cannot be stored in a snapshot",
    label = "not a value type",
    note = "a value type needs `Clone`, rkyv's `Archive` and `Serialize`, and `SnapValue` for its id:",
    note = "#[derive(Clone, rkyv::Archive, rkyv::Serialize, rkyv::Deserialize, bgpkit_snap::SnapValue)]",
    note = "#[snap(type_id = \"your.type:v1\")]"
)]
pub trait SnapValue: rkyv::Archive + Clone + for<'a> rkyv::Serialize<HighSer<'a>> {
    /// Stable identifier, e.g. `snap.u32:v1`.
    ///
    /// At most 31 bytes of printable ASCII, no space, quote or backslash, and not
    /// empty: it is stored verbatim in the header and compared on every open, so a
    /// value that cannot round-trip through those bytes is rejected at `finish`.
    const TYPE_ID: &'static str;

    /// Bring the value into canonical form before it is written. The default is
    /// a no-op; override it when the value has an order that does not come from
    /// its own fields.
    fn canonicalize(&mut self) {}
}

impl SnapValue for u8 {
    const TYPE_ID: &str = "snap.u8:v1";
}

impl SnapValue for u16 {
    const TYPE_ID: &str = "snap.u16:v1";
}

impl SnapValue for u32 {
    const TYPE_ID: &str = "snap.u32:v1";
}

impl SnapValue for u64 {
    const TYPE_ID: &str = "snap.u64:v1";
}

impl SnapValue for u128 {
    const TYPE_ID: &str = "snap.u128:v1";
}

/// Decode a value from archived bytes, used by the journal.
pub trait Codec: SnapValue + Sized {
    /// Encode a value the way this container stores it.
    fn encode(value: &Self) -> Result<Vec<u8>, Error>;
    /// Decode a value that was stored this way.
    fn decode(bytes: &[u8]) -> Result<Self, Error>;
}

impl<T> Codec for T
where
    T: SnapValue,
    T::Archived: for<'a> rkyv::bytecheck::CheckBytes<rkyv::api::high::HighValidator<'a, RkyvError>>
        + rkyv::Deserialize<T, rkyv::api::high::HighDeserializer<RkyvError>>,
{
    fn encode(value: &Self) -> Result<Vec<u8>, Error> {
        rkyv::to_bytes::<RkyvError>(value)
            .map(|b| b.to_vec())
            .map_err(|_| Error::BadValue)
    }

    fn decode(bytes: &[u8]) -> Result<Self, Error> {
        rkyv::from_bytes::<T, RkyvError>(bytes).map_err(|_| Error::BadValue)
    }
}

// ---------------------------------------------------------------- writer

/// The identity of the tree a journal writes.
///
/// A journal refuses a checkpoint that belongs to another tree, so the id is what
/// stops two feeds from writing into one directory. `from_name` exists because
/// hand-writing sixteen bytes is the kind of detail a caller gets wrong silently.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct TreeId([u8; 16]);

impl TreeId {
    /// The id as the sixteen bytes a header carries.
    pub const fn from_bytes(bytes: [u8; 16]) -> Self {
        Self(bytes)
    }

    /// A stable id for a human name: the first 16 bytes of its BLAKE3 hash.
    ///
    /// The same name always gives the same id, so a service that starts with
    /// `TreeId::from_name("wayback-roas")` reopens its own journal and a typo in
    /// the name gives a different journal instead of silently adopting this one.
    pub fn from_name(name: &str) -> Self {
        let mut out = [0u8; 16];
        out.copy_from_slice(&blake3::hash(name.as_bytes()).as_bytes()[..16]);
        Self(out)
    }

    /// The same sixteen bytes, for a caller comparing it with a header.
    pub const fn as_bytes(&self) -> &[u8; 16] {
        &self.0
    }
}

impl From<[u8; 16]> for TreeId {
    fn from(bytes: [u8; 16]) -> Self {
        Self(bytes)
    }
}

impl std::fmt::Display for TreeId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        for b in self.0 {
            write!(f, "{b:02x}")?;
        }
        Ok(())
    }
}

/// One section the caller supplies next to the tries: an arena, a sidecar, any
/// bytes the profile owns. `id` is 16 or higher, `kind` is a four-byte tag, and
/// `required` makes a reader that does not implement the id refuse the object.
#[derive(Clone, Copy)]
pub struct ExtraSection<'a> {
    /// Section id; 16 or higher for a profile section.
    pub id: u16,
    /// Four-byte kind tag a validator can branch on.
    pub kind: [u8; 4],
    /// A reader that does not implement this id must refuse the object.
    pub required: bool,
    /// The section body, exactly as it will be written.
    pub bytes: &'a [u8],
}

/// Everything a writer declares about the object.
pub struct Opts<'a> {
    /// unix seconds UTC, written into the header. `created_at` is deliberately
    /// outside the content id, so this is provenance rather than identity.
    pub created_at: i64,
    /// Stream coordinates, written as given: `Writer::finish` sets the flag and stores
    /// the `tree_id`, `generation` and `base_seq` the caller passed. A journal
    /// overwrites them with its own, because a checkpoint belongs to that stream.
    pub stream: Option<StreamRef>,
    /// Coverage claim, `(first_ts, last_ts)` in unix seconds.
    pub window: Option<(i64, i64)>,
    /// Sections your profile owns; the tries and the id are the writer's.
    pub extras: &'a [ExtraSection<'a>],
}

impl Opts<'_> {
    /// The options most writers want: the current time, no window, no extras.
    ///
    /// There is no `Default`: a default would have to invent a creation time, and
    /// an invented one is a valid header with false provenance.
    pub fn now() -> Self {
        Self {
            created_at: chrono::Utc::now().timestamp(),
            stream: None,
            window: None,
            extras: &[],
        }
    }
}

/// Builds one object in memory, then writes it in one piece.
///
/// A writer is not a store: it holds the whole tree, so a build larger than RAM is
/// out of scope by design.
pub struct Writer<T: SnapValue> {
    v4: PrefixMap<Ipv4Net, T>,
    v6: PrefixMap<Ipv6Net, T>,
}

impl<T: SnapValue> Default for Writer<T> {
    fn default() -> Self {
        Self::new()
    }
}

impl<T: SnapValue> Writer<T> {
    /// An empty writer.
    pub fn new() -> Self {
        Self {
            v4: PrefixMap::new(),
            v6: PrefixMap::new(),
        }
    }

    /// Store `value` under `prefix`, replacing any value already there.
    ///
    /// The prefix must be canonical (`addr() == network()`); a prefix with host
    /// bits set is refused with `Error::BadPrefix` in every build, because silently
    /// storing it under its network address would make the key you asked for and
    /// the key you get back differ.
    pub fn insert(&mut self, prefix: IpNet, mut value: T) -> Result<(), Error> {
        if prefix.addr() != prefix.network() {
            // storing it under its network address would make the key you asked
            // for and the key you get back differ, and two inputs would collide
            return Err(Error::BadPrefix(prefix.to_string()));
        }
        value.canonicalize();
        match prefix {
            IpNet::V4(p) => {
                self.v4.insert(p, value);
            }
            IpNet::V6(p) => {
                self.v6.insert(p, value);
            }
        }
        Ok(())
    }

    /// Insert many entries, stopping at the first prefix that is refused.
    ///
    /// `Writer` deliberately does not implement `Extend`: a set that silently
    /// drops the entries it could not store is worse than a loop that stops.
    pub fn insert_many(
        &mut self,
        entries: impl IntoIterator<Item = (IpNet, T)>,
    ) -> Result<(), Error> {
        for (prefix, value) in entries {
            self.insert(prefix, value)?;
        }
        Ok(())
    }

    /// How many prefixes the writer holds.
    pub fn len(&self) -> usize {
        self.v4.len() + self.v6.len()
    }

    /// Whether the writer holds nothing.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Build the object. The caller writes the returned bytes wherever it likes.
    pub fn finish(self, opts: &Opts<'_>) -> Result<Vec<u8>, Error> {
        let created_at = opts.created_at;

        let v4_bytes = rkyv::to_bytes::<RkyvError>(&self.v4).map_err(|_| Error::BadValue)?;
        let v6_bytes = rkyv::to_bytes::<RkyvError>(&self.v6).map_err(|_| Error::BadValue)?;

        // sections in ascending id order, each starting on a 16-byte boundary
        let mut sections: Vec<(Entry, &[u8])> = Vec::new();
        // both family sections are written even when a family holds nothing: an object
        // whose shape depends on its contents makes every client carry the "which
        // families are in this file" question. A reader still has to accept a missing
        // family, because objects written before this rule exist.
        sections.push((
            Entry {
                id: ID_V4,
                kind: KIND_V4,
                required: false,
                len: v4_bytes.len() as u64,
            },
            &v4_bytes,
        ));
        sections.push((
            Entry {
                id: ID_V6,
                kind: KIND_V6,
                required: false,
                len: v6_bytes.len() as u64,
            },
            &v6_bytes,
        ));
        // the counts section carries no data the tries need, so it stays optional: a
        // reader that does not know it skips it, and one that does can report the entry
        // count without decoding a value
        let counts = header::Counts {
            entries: self.len() as u64,
            v4: self.v4.len() as u64,
            v6: self.v6.len() as u64,
        };
        let counts_bytes = counts.encode();
        sections.push((
            Entry {
                id: header::ID_STATS,
                kind: header::KIND_STATS,
                required: false,
                len: header::STATS_LEN as u64,
            },
            &counts_bytes,
        ));

        let mut extras: Vec<&ExtraSection<'_>> = opts.extras.iter().collect();
        extras.sort_by_key(|e| e.id);
        for extra in extras {
            if extra.id < header::FIRST_PROFILE_ID {
                return Err(Error::BadHeader("extra section id is below 16"));
            }
            // the family kinds live at ids 2 and 3 and nowhere else, so an extra
            // claiming one would build an object the reader refuses
            if extra.kind == KIND_V4 || extra.kind == KIND_V6 {
                return Err(Error::BadHeader("extra section uses a family kind"));
            }
            if sections.iter().any(|(e, _)| e.id == extra.id) {
                return Err(Error::BadHeader("duplicate section id"));
            }
            sections.push((
                Entry {
                    id: extra.id,
                    kind: extra.kind,
                    required: extra.required,
                    len: extra.bytes.len() as u64,
                },
                extra.bytes,
            ));
        }
        sections.sort_by_key(|(e, _)| e.id);

        let table_len = sections.len() * ENTRY_LEN;
        let mut body: Vec<u8> = Vec::new();
        let mut table: Vec<u8> = Vec::with_capacity(table_len);
        for (entry, bytes) in &sections {
            while !(HEADER_LEN + table_len + body.len()).is_multiple_of(16) {
                body.push(0);
            }
            table.extend_from_slice(&entry.encode());
            body.extend_from_slice(bytes);
        }
        let file_len = (HEADER_LEN + table_len + body.len()) as u64;

        let mut type_id = [0u8; 32];
        let id_bytes = T::TYPE_ID.as_bytes();
        if id_bytes.is_empty() {
            return Err(Error::BadHeader("type id is empty"));
        }
        if id_bytes.len() > 31 {
            return Err(Error::BadHeader("type id is longer than 31 bytes"));
        }
        type_id[..id_bytes.len()].copy_from_slice(id_bytes);

        let (flags, tree_id, generation, base_seq) = match opts.stream {
            Some(s) => (FLAG_STREAM, s.tree_id, s.generation, s.base_seq),
            None => (0, [0u8; 16], [0u8; 16], 0),
        };
        let (flags, window) = match opts.window {
            Some((from, to)) => (flags | FLAG_WINDOW, [from, to]),
            None => (flags, [0, 0]),
        };

        let mut head = Header {
            flags,
            tree_id,
            generation,
            base_seq,
            type_id,
            file_len,
            section_count: sections.len() as u32,
            section_table_len: table_len as u32,
            window,
            created_at,
            content_id: [0u8; 32],
        };
        // the hash covers header[0..HASH_END]; content_id cannot hash itself, so
        // it is filled in after the first encode
        let mut prefix = head.encode();
        let mut h = blake3::Hasher::new();
        h.update(b"bgpkit-snap-v4\0");
        h.update(&prefix[..header::HASH_END]);
        h.update(&table);
        for (_, bytes) in &sections {
            h.update(bytes);
        }
        head.content_id = *h.finalize().as_bytes();

        let mut out = Vec::with_capacity(file_len as usize);
        prefix = head.encode();
        // a writer must not produce an object its own reader rejects: the
        // semantic rules live in Header::parse, so run them on the bytes here
        Header::parse(&prefix)?;
        out.extend_from_slice(&prefix);
        out.extend_from_slice(&table);
        out.extend_from_slice(&body);
        debug_assert_eq!(out.len() as u64, file_len);
        Ok(out)
    }

    /// Build the object and write it to `path` in one call, returning the number
    /// of bytes written. The file is written beside the target and renamed, so a
    /// reader never sees a half-written object.
    pub fn finish_to(
        self,
        path: impl AsRef<std::path::Path>,
        opts: &Opts<'_>,
    ) -> Result<u64, Error> {
        let bytes = self.finish(opts)?;
        let path = path.as_ref();
        // one temp name per call: two writers to one path must not share a temp
        static NEXT_TEMP: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let n = NEXT_TEMP.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let tmp = path.with_extension(format!("snap.{}.{n}.tmp", std::process::id()));
        let written = (|| -> std::io::Result<()> {
            let mut f = std::fs::File::create(&tmp)?;
            f.write_all(&bytes)?;
            f.sync_all()
        })();
        if let Err(e) = written {
            // the caller's existing object is still where it was; a temp file left
            // here would sit beside it forever
            let _ = std::fs::remove_file(&tmp);
            return Err(Error::Io(e));
        }
        if let Err(e) = std::fs::rename(&tmp, path) {
            // a complete object left beside the target would sit there forever
            let _ = std::fs::remove_file(&tmp);
            return Err(Error::Io(e));
        }
        if let Some(dir) = path.parent() {
            let _ = std::fs::File::open(dir).and_then(|d| d.sync_all());
        }
        Ok(bytes.len() as u64)
    }
}

// ---------------------------------------------------------------- merge

/// How many entries an object records, without naming a value type.
///
/// The writer records this in section 4 precisely so the number survives a reader that
/// does not know `T`: a trie's node layout depends on the value type, so counting from the
/// bytes needs the type, while reading three `u64`s does not. An object written before the
/// section existed answers `None`.
pub fn recorded_counts(raw: &[u8]) -> Result<Option<header::Counts>, Error> {
    let header = Header::parse(raw)?;
    header.check_layout(raw.len())?;
    let table_end = HEADER_LEN + header.section_table_len as usize;
    let sections = parse_sections(raw, &header, table_end)?;
    Ok(sections
        .iter()
        .find(|s| s.entry.id == header::ID_STATS)
        .and_then(|s| header::Counts::parse(&raw[s.offset..s.offset + s.len])))
}

/// The section table and each section's range in the file.
///
/// Split out of the typed reader because nothing here needs the value type: the layout,
/// the padding and the id/kind pairing are properties of the container, and a caller that
/// only wants the counts should not have to name a value type to get them.
fn parse_sections(raw: &[u8], header: &Header, table_end: usize) -> Result<Vec<SectionRef>, Error> {
    let table = &raw[HEADER_LEN..table_end];
    let mut sections: Vec<SectionRef> = Vec::new();
    let mut cursor = table_end;
    let mut prev_id = 0u16;
    for i in 0..header.section_count as usize {
        let entry = Entry::parse(&table[i * ENTRY_LEN..(i + 1) * ENTRY_LEN])?;
        if entry.id <= prev_id && i > 0 {
            return Err(Error::SectionOrder);
        }
        // every section starts at the next 16-byte boundary at or after the
        // previous end, so the offset is computed and never stored
        while !cursor.is_multiple_of(16) {
            let Some(byte) = raw.get(cursor) else {
                return Err(Error::Truncated {
                    need: cursor + 1,
                    have: raw.len(),
                });
            };
            if *byte != 0 {
                return Err(Error::BadSectionTable("padding is not zero"));
            }
            cursor += 1;
        }
        let len = entry.len as usize;
        let Some(end) = cursor.checked_add(len) else {
            return Err(Error::BadSectionTable("section length overflows"));
        };
        if end > raw.len() {
            return Err(Error::Truncated {
                need: end,
                have: raw.len(),
            });
        }
        sections.push(SectionRef {
            entry,
            offset: cursor,
            len,
        });
        prev_id = entry.id;
        cursor = end;
    }
    if cursor != raw.len() {
        return Err(Error::BadSectionTable("sections do not end the file"));
    }

    for SectionRef { entry, len, .. } in &sections {
        if entry.id == header::ID_STATS && *len != header::STATS_LEN {
            return Err(Error::BadSectionTable(
                "count section is not the fixed 32 bytes",
            ));
        }
    }

    // the family sections must be the kind they claim, which is the guard
    // against reading an IPv4 archive as IPv6
    for SectionRef { entry, .. } in &sections {
        match entry.id {
            ID_V4 if entry.kind != KIND_V4 => return Err(Error::BadSectionKind(entry.id)),
            ID_V6 if entry.kind != KIND_V6 => return Err(Error::BadSectionKind(entry.id)),
            header::ID_STATS if entry.kind != header::KIND_STATS => {
                return Err(Error::BadSectionKind(entry.id))
            }
            _ => {}
        }
        // and the reverse: a family kind lives at its normative id, so an
        // object cannot dodge a reader by putting it somewhere else
        match entry.kind {
            KIND_V4 if entry.id != ID_V4 => return Err(Error::BadSectionKind(entry.id)),
            KIND_V6 if entry.id != ID_V6 => return Err(Error::BadSectionKind(entry.id)),
            header::KIND_STATS if entry.id != header::ID_STATS => {
                return Err(Error::BadSectionKind(entry.id))
            }
            _ => {}
        }
    }
    Ok(sections)
}

impl<T: SnapValue> Snapshot<T> {
    /// Merge several objects into one, later inputs winning where they hold the same
    /// prefix.
    ///
    /// This is what a daily merge is: build one object per collector or per hour,
    /// then fold them. "Overlap" means the same key: a later `/8` and an earlier
    /// `/16` are different entries and both survive, because a merge cannot know
    /// whether you meant one to cover the other.
    ///
    /// What a merge refuses, and why:
    ///
    /// - an input carrying a section of its own (id 16 or above). The values may
    ///   point into that section, and a merged object that drops it would open
    ///   cleanly while its handles pointed at nothing.
    /// - `opts.extras`, for the same reason; a profile builds its own object.
    ///
    /// The stream coordinates are dropped: several streams are not one stream. A
    /// window is claimed only when every input declares one and the intervals form a
    /// continuous chain; disjoint inputs claim nothing, because a single `window`
    /// is a validity claim over its whole span.
    pub fn merge_last_wins(inputs: &[&Snapshot<T>], opts: &Opts<'_>) -> Result<Vec<u8>, Error>
    where
        T::Archived: rkyv::Deserialize<T, rkyv::api::high::HighDeserializer<RkyvError>>,
    {
        Self::merge_with(inputs, opts, |_, _, later| Some(later))
    }

    /// The same, with `combine` deciding a collision on the same prefix.
    ///
    /// `combine(prefix, earlier, later)` returns the value to keep, or `None` to
    /// leave the prefix out of the result *of this fold*. That is not a withdrawal:
    /// absence in a later input never reaches `combine`, and a third input holding
    /// the prefix puts it back. A tombstone would have to be a value the caller
    /// understands, which is what a value type is for.
    ///
    /// Both values are owned: a merge that has to look at two archived values and
    /// then write one cannot avoid building at least one of them. The prefix is
    /// passed because a resolution that depends on the key (interning a handle into
    /// a rebuilt arena, say) cannot be written without it.
    pub fn merge_with(
        inputs: &[&Snapshot<T>],
        opts: &Opts<'_>,
        mut combine: impl FnMut(IpNet, T, T) -> Option<T>,
    ) -> Result<Vec<u8>, Error>
    where
        T::Archived: rkyv::Deserialize<T, rkyv::api::high::HighDeserializer<RkyvError>>,
    {
        if !opts.extras.is_empty() {
            return Err(Error::BadOpts(
                "a merge cannot carry a caller section: merge refuses inputs that hold \
                 sections of their own, so there is nothing to keep it consistent with",
            ));
        }
        for snap in inputs {
            for entry in snap.entries() {
                if entry.id >= crate::header::FIRST_PROFILE_ID {
                    return Err(Error::BadOpts(
                        "a merge cannot take an object that carries its own section: the \
                         values may point into it, and the merged object would not have it",
                    ));
                }
            }
        }

        let mut merged: std::collections::HashMap<IpNet, T> = std::collections::HashMap::new();
        for snap in inputs {
            for (prefix, value) in snap.iter() {
                let value =
                    rkyv::deserialize::<T, RkyvError>(value).map_err(|_| Error::BadValue)?;
                match merged.remove(&prefix) {
                    None => {
                        merged.insert(prefix, value);
                    }
                    Some(earlier) => {
                        if let Some(next) = combine(prefix, earlier, value) {
                            merged.insert(prefix, next);
                        }
                    }
                }
            }
        }

        let window = match opts.window {
            Some(w) => Some(w),
            None => Self::covers_one_span(inputs),
        };

        let mut writer = Writer::<T>::new();
        writer.insert_many(merged)?;
        let opts = Opts {
            created_at: opts.created_at,
            stream: None,
            window,
            extras: &[],
        };
        writer.finish(&opts)
    }

    /// The union of the inputs' windows, or `None` when they do not form one
    /// continuous span.
    ///
    /// `window` says "this value is valid across this range", so two inputs covering
    /// `(100,200)` and `(300,400)` cannot claim `(100,400)`: nobody observed the
    /// hole between them.
    fn covers_one_span(inputs: &[&Snapshot<T>]) -> Option<(i64, i64)> {
        if inputs.is_empty() {
            return None;
        }
        let mut spans = Vec::with_capacity(inputs.len());
        for snap in inputs {
            spans.push(snap.header().window()?);
        }
        spans.sort_unstable();
        let (mut from, mut to) = spans[0];
        for (a, b) in spans.into_iter().skip(1) {
            if a > to {
                return None;
            }
            to = to.max(b);
            from = from.min(a);
        }
        Some((from, to))
    }
}

// ---------------------------------------------------------------- owned view

/// The same queries `Snapshot` answers, returning values you own.
///
/// `snap.lpm(..)` hands back `&T::Archived`, which is the point of the format but
/// forces every caller to name the archived type. `snap.owned()` answers the same
/// questions with `T`. Both views exist for every value-returning query, which is
/// what a pair of `*_owned` methods got wrong: they covered two queries out of five.
pub struct Owned<'a, T: SnapValue> {
    snap: &'a Snapshot<T>,
}

impl<T: SnapValue> Snapshot<T> {
    /// Every value-returning query, with the value deserialized.
    pub fn owned(&self) -> Owned<'_, T> {
        Owned { snap: self }
    }
}

impl<T: SnapValue> Owned<'_, T>
where
    T::Archived: rkyv::Deserialize<T, rkyv::api::high::HighDeserializer<RkyvError>>,
{
    /// A value whose `Deserialize` refuses is an error, not an absence: returning
    /// `None` would make `len()` disagree with `iter().count()` and hide a broken
    /// value type behind a lookup miss.
    fn decode(value: &T::Archived) -> Result<T, Error> {
        rkyv::deserialize::<T, RkyvError>(value).map_err(|_| Error::BadValue)
    }

    /// How many prefixes the object holds.
    ///
    /// The table's section count is `entries().len()`; this is the same number
    /// `Snapshot::len` gives, because an owned view holds no sections of its own.
    pub fn len(&self) -> usize {
        self.snap.len()
    }

    /// Whether the object holds no prefixes.
    pub fn is_empty(&self) -> bool {
        self.snap.is_empty()
    }

    /// The entry stored exactly at `prefix`.
    pub fn get_exact(&self, prefix: IpNet) -> Result<Option<T>, Error> {
        match self.snap.get_exact(prefix) {
            Some(value) => Ok(Some(Self::decode(value)?)),
            None => Ok(None),
        }
    }

    /// The most specific stored entry covering `addr`.
    pub fn search(&self, addr: std::net::IpAddr) -> Result<Option<(IpNet, T)>, Error> {
        match self.snap.search(addr) {
            Some((prefix, value)) => Ok(Some((prefix, Self::decode(value)?))),
            None => Ok(None),
        }
    }

    /// The most specific stored entry covering `prefix`.
    pub fn lpm(&self, prefix: IpNet) -> Result<Option<(IpNet, T)>, Error> {
        match self.snap.lpm(prefix) {
            Some((prefix, value)) => Ok(Some((prefix, Self::decode(value)?))),
            None => Ok(None),
        }
    }

    /// The least specific stored entry covering `prefix`.
    pub fn spm(&self, prefix: IpNet) -> Result<Option<(IpNet, T)>, Error> {
        match self.snap.spm(prefix) {
            Some((prefix, value)) => Ok(Some((prefix, Self::decode(value)?))),
            None => Ok(None),
        }
    }

    /// Every stored entry covering `prefix`, in trie order (least specific first).
    pub fn cover(&self, prefix: IpNet) -> Result<Vec<(IpNet, T)>, Error> {
        self.snap
            .cover(prefix)
            .into_iter()
            .map(|(p, v)| Ok((p, Self::decode(v)?)))
            .collect()
    }

    /// `prefix` itself when stored, plus every stored entry under it.
    pub fn children(&self, prefix: IpNet) -> Result<Vec<(IpNet, T)>, Error> {
        self.snap
            .children(prefix)
            .into_iter()
            .map(|(p, v)| Ok((p, Self::decode(v)?)))
            .collect()
    }

    /// The whole object, IPv4 then IPv6.
    ///
    /// Materialised, unlike the archived view: an owned value has to be built, so a
    /// lazy iterator would only move that allocation into the loop body.
    pub fn iter(&self) -> Result<Vec<(IpNet, T)>, Error> {
        self.snap
            .iter()
            .map(|(p, v)| Ok((p, Self::decode(v)?)))
            .collect()
    }

    /// The values alone, IPv4 then IPv6. Materialised, like `iter`.
    pub fn values(&self) -> Result<Vec<T>, Error> {
        self.snap.values().map(|v| Self::decode(v)).collect()
    }

    /// Entries at or after `prefix` in trie order, within `prefix`'s family.
    pub fn iter_from(&self, prefix: IpNet, inclusive: bool) -> Result<Vec<(IpNet, T)>, Error> {
        self.snap
            .iter_from(prefix, inclusive)
            .map(|(p, v)| Ok((p, Self::decode(v)?)))
            .collect()
    }
}

// ---------------------------------------------------------------- reader

/// One section as a validator sees it: the table row and where its bytes are.
#[derive(Debug, Clone, Copy)]
pub struct SectionRef {
    /// The table row: id, kind, required flag and body length.
    pub entry: Entry,
    /// Byte offset of the section body in the whole object.
    pub offset: usize,
    /// Length of the section body.
    pub len: usize,
}

/// What a validator may inspect when an object is opened.
pub struct SnapshotView<'a> {
    /// The parsed header: type, identity, stream coordinates, coverage window.
    pub header: &'a Header,
    /// One row per section, in table order.
    pub sections: &'a [SectionRef],
    bytes: &'a [u8],
    table: &'a [u8],
}

impl SnapshotView<'_> {
    /// The raw bytes of section `id`, exactly as written.
    pub fn section_bytes(&self, id: u16) -> Option<&[u8]> {
        self.sections
            .iter()
            .find(|s| s.entry.id == id)
            .map(|s| &self.bytes[s.offset..s.offset + s.len])
    }

    /// The table entry for section `id`: its id, kind, required flag and length.
    /// `knows` only runs for required sections, so a profile that also wants to
    /// check the kind of an optional one does it here.
    pub fn entry(&self, id: u16) -> Option<&Entry> {
        self.sections
            .iter()
            .find(|s| s.entry.id == id)
            .map(|s| &s.entry)
    }

    /// Raw table bytes, for a reader that only wants to enumerate sections.
    pub fn table(&self) -> &[u8] {
        self.table
    }
}

/// Container-level verification that needs no value type: header, layout,
/// section table, trailing bytes and the content id. What it cannot check is
/// that a section body is a valid archive of its declared type; a reader with
/// the type does that on open.
pub fn verify_bytes(raw: &[u8]) -> Result<Header, Error> {
    let header = Header::parse(raw)?;
    header.check_layout(raw.len())?;

    let table_start = HEADER_LEN;
    let table_end = table_start + header.section_table_len as usize;
    let table = &raw[table_start..table_end];

    let mut cursor = table_end;
    let mut prev_id = 0u16;
    for i in 0..header.section_count as usize {
        let entry = Entry::parse(&table[i * ENTRY_LEN..(i + 1) * ENTRY_LEN])?;
        if entry.id <= prev_id && i > 0 {
            return Err(Error::SectionOrder);
        }
        match entry.id {
            ID_V4 if entry.kind != KIND_V4 => return Err(Error::BadSectionKind(entry.id)),
            ID_V6 if entry.kind != KIND_V6 => return Err(Error::BadSectionKind(entry.id)),
            _ => {}
        }
        match entry.kind {
            KIND_V4 if entry.id != ID_V4 => return Err(Error::BadSectionKind(entry.id)),
            KIND_V6 if entry.id != ID_V6 => return Err(Error::BadSectionKind(entry.id)),
            _ => {}
        }
        while !cursor.is_multiple_of(16) {
            // untrusted bytes: the alignment walk must not run off the end of the
            // file, which a crafted object can aim at
            let Some(byte) = raw.get(cursor) else {
                return Err(Error::Truncated {
                    need: cursor + 1,
                    have: raw.len(),
                });
            };
            if *byte != 0 {
                return Err(Error::BadSectionTable("padding is not zero"));
            }
            cursor += 1;
        }
        let Some(end) = cursor.checked_add(entry.len as usize) else {
            return Err(Error::BadSectionTable("section length overflows"));
        };
        if end > raw.len() {
            return Err(Error::Truncated {
                need: end,
                have: raw.len(),
            });
        }
        cursor = end;
        prev_id = entry.id;
    }
    if cursor != raw.len() {
        return Err(Error::BadSectionTable("sections do not end the file"));
    }

    let mut h = blake3::Hasher::new();
    h.update(b"bgpkit-snap-v4\0");
    h.update(&raw[..header::HASH_END]);
    h.update(table);
    let mut cursor = table_end;
    for i in 0..header.section_count as usize {
        let entry = Entry::parse(&table[i * ENTRY_LEN..(i + 1) * ENTRY_LEN])?;
        while !cursor.is_multiple_of(16) {
            cursor += 1;
        }
        if cursor + entry.len as usize > raw.len() {
            return Err(Error::Truncated {
                need: cursor + entry.len as usize,
                have: raw.len(),
            });
        }
        h.update(&raw[cursor..cursor + entry.len as usize]);
        cursor += entry.len as usize;
    }
    if h.finalize().as_bytes() != &header.content_id {
        return Err(Error::ContentId);
    }
    Ok(header)
}

/// Profile-side validation, run once at open before any value is handed out.
pub trait Validator {
    /// Does this validator implement the section behind `entry`? A required
    /// section that nobody knows is refused with its id.
    fn knows(&self, _entry: &Entry) -> bool {
        false
    }

    /// Cross-section checks (for example handle ranges) run here.
    fn validate(&self, _view: &SnapshotView<'_>) -> Result<(), Error> {
        Ok(())
    }
}

struct NoValidator;
impl Validator for NoValidator {}

/// An immutable object, validated once and then queried in memory.
///
/// The bytes are owned, not memory-mapped: `open` reads the file once, straight into the
/// aligned buffer the archives are read from (no intermediate copy, so peak memory during
/// open is roughly the file size), checks the container and both trie archives, and hands
/// back something that answers lookups without further parsing. A mapped file that is
/// changed in place would be undefined behaviour under the archived tries, so there is
/// no mapped path and the bytes stay a private copy.
///
/// `Clone` is O(1): a clone is one reference-count bump that shares the whole object
/// (bytes, header and section table), so a snapshot is an immutable shared handle. Clone
/// it to share one object across threads or tasks (or keep it in an `Arc` if the readers
/// swap the whole `Snapshot` for a newer object).
pub struct Snapshot<T: SnapValue> {
    inner: Arc<Inner<T>>,
}

/// Everything a `Snapshot` shares with its clones.
struct Inner<T: SnapValue> {
    bytes: AlignedVec,
    header: Header,
    sections: Vec<SectionRef>,
    table_range: (usize, usize),
    _t: std::marker::PhantomData<T>,
}

impl<T: SnapValue> Clone for Snapshot<T> {
    /// Share the object: `clone` is O(1) and copies nothing.
    fn clone(&self) -> Self {
        Self {
            inner: Arc::clone(&self.inner),
        }
    }
}

impl<T: SnapValue> fmt::Debug for Snapshot<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Snapshot")
            .field("content_id", &self.inner.header.content_id_hex())
            .field("sections", &self.inner.sections.len())
            .finish()
    }
}

/// Read a whole file into the aligned buffer a snapshot is read from.
///
/// This is the reader `Snapshot::open` and `open_with` use: the 192-byte header is read
/// and checked first, so a file that is not a snap object, or whose declared length
/// disagrees with its size, is refused before anything as large as the declared object is
/// allocated; the rest is then read straight into the aligned buffer (`std::fs::read`
/// would build a `Vec` first and the reader would then copy it in), so the object is
/// held once rather than twice. A non-regular input (a pipe, a device) is read too,
/// bounded by the declared length.
///
/// `Snapshot::from_aligned` takes the result without copying it again. A tool that wants
/// the container checks and the typed check over one read of the file reads with this,
/// runs [`verify_bytes`] and [`recorded_counts`] on it, and hands it to `from_aligned`.
///
/// ```
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// use bgpkit_snap::{read_aligned, verify_bytes};
/// # let dir = std::env::temp_dir().join(format!("snap-read-aligned-{}", std::process::id()));
/// # std::fs::create_dir_all(&dir)?;
/// # let path = dir.join("t.snap");
/// # let mut w: bgpkit_snap::Writer<u32> = bgpkit_snap::Writer::new();
/// # w.insert("10.0.0.0/8".parse()?, 1)?;
/// # w.finish_to(&path, &bgpkit_snap::Opts::now())?;
/// let bytes = read_aligned(&path)?;
/// let header = verify_bytes(&bytes)?;
/// # let _ = header;
/// # std::fs::remove_dir_all(&dir).ok();
/// # Ok(())
/// # }
/// ```
pub fn read_aligned(path: impl AsRef<std::path::Path>) -> Result<AlignedVec, Error> {
    let mut file = std::fs::File::open(path.as_ref())?;
    let mut head = [0u8; HEADER_LEN];
    let got = read_up_to(&mut file, &mut head)?;
    let header = Header::parse(&head[..got])?;

    let declared = usize::try_from(header.file_len)
        .map_err(|_| Error::BadHeader("file length does not fit this platform"))?;
    let regular_len = file
        .metadata()
        .ok()
        .filter(|m| m.file_type().is_file())
        .map(|m| m.len());
    if let Some(actual) = regular_len {
        if actual != header.file_len {
            // the declared length and the size on disk disagree; the reader refuses the
            // object either way, and refusing here does not allocate the declared size
            // first
            return Err(Error::Truncated {
                need: declared,
                have: usize::try_from(actual).unwrap_or(usize::MAX),
            });
        }
    }
    // a table the header itself says cannot fit is refused before the size it claims is
    // allocated
    header.check_layout(declared)?;
    if declared > AlignedVec::<16>::MAX_CAPACITY {
        return Err(Error::BadHeader(
            "file length is larger than this reader can hold",
        ));
    }

    let mut aligned = if regular_len.is_some() {
        AlignedVec::with_capacity(declared)
    } else {
        AlignedVec::new()
    };
    aligned.extend_from_slice(&head[..got]);

    // never read past one byte over the declared length: a growing file or a stream
    // cannot make this buffer grow without bound
    let extra = declared.saturating_add(1).saturating_sub(got);
    aligned.extend_from_reader(&mut (&mut file).take(extra as u64))?;
    if aligned.len() != declared {
        return Err(Error::Truncated {
            need: declared,
            have: aligned.len(),
        });
    }
    Ok(aligned)
}

/// Read up to `buf.len()` bytes, stopping at end of file; returns how many were read.
fn read_up_to(file: &mut std::fs::File, buf: &mut [u8]) -> Result<usize, Error> {
    let mut got = 0;
    while got < buf.len() {
        match file.read(&mut buf[got..]) {
            Ok(0) => break,
            Ok(n) => got += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(Error::Io(e)),
        }
    }
    Ok(got)
}

impl<T: SnapValue> Snapshot<T> {
    /// Read and validate an object from a path.
    ///
    /// The file is read once, straight into the aligned buffer, so opening holds one copy
    /// of the object in memory (peak memory during open is roughly the file size). The
    /// container and both trie archives are validated before this returns.
    pub fn open(path: impl AsRef<std::path::Path>) -> Result<Self, Error>
    where
        T::Archived:
            for<'a> rkyv::bytecheck::CheckBytes<rkyv::api::high::HighValidator<'a, RkyvError>>,
    {
        Self::from_aligned_with(read_aligned(path.as_ref())?, &NoValidator)
    }

    /// The same, for a profile whose sections this reader implements.
    pub fn open_with(
        path: impl AsRef<std::path::Path>,
        validator: &dyn Validator,
    ) -> Result<Self, Error>
    where
        T::Archived:
            for<'a> rkyv::bytecheck::CheckBytes<rkyv::api::high::HighValidator<'a, RkyvError>>,
    {
        Self::from_aligned_with(read_aligned(path.as_ref())?, validator)
    }

    /// Validate an object already in memory.
    ///
    /// `from_bytes` copies `raw` into the 16-byte-aligned buffer the archives require. To
    /// avoid that copy, read the file with `open` or hand an already aligned buffer to
    /// `from_aligned`.
    pub fn from_bytes(raw: &[u8]) -> Result<Self, Error>
    where
        T::Archived:
            for<'a> rkyv::bytecheck::CheckBytes<rkyv::api::high::HighValidator<'a, RkyvError>>,
    {
        Self::from_bytes_with(raw, &NoValidator)
    }

    /// The same, for a profile whose sections this reader implements.
    pub fn from_bytes_with(raw: &[u8], validator: &dyn Validator) -> Result<Self, Error>
    where
        T::Archived:
            for<'a> rkyv::bytecheck::CheckBytes<rkyv::api::high::HighValidator<'a, RkyvError>>,
    {
        // check the header before copying: a slice that is not a snap object is refused
        // without an allocation as large as the input
        let header = Header::parse(raw)?;
        header.check_layout(raw.len())?;
        let mut aligned = AlignedVec::with_capacity(raw.len());
        aligned.extend_from_slice(raw);
        Self::from_aligned_with(aligned, validator)
    }

    /// Validate an object whose bytes are already in an aligned buffer, without copying.
    pub fn from_aligned(bytes: AlignedVec) -> Result<Self, Error>
    where
        T::Archived:
            for<'a> rkyv::bytecheck::CheckBytes<rkyv::api::high::HighValidator<'a, RkyvError>>,
    {
        Self::from_aligned_with(bytes, &NoValidator)
    }

    /// The same, for a profile whose sections this reader implements.
    pub fn from_aligned_with(aligned: AlignedVec, validator: &dyn Validator) -> Result<Self, Error>
    where
        T::Archived:
            for<'a> rkyv::bytecheck::CheckBytes<rkyv::api::high::HighValidator<'a, RkyvError>>,
    {
        let header = Header::parse(&aligned)?;
        header.check_layout(aligned.len())?;

        let table_start = HEADER_LEN;
        let table_end = table_start + header.section_table_len as usize;
        let table = &aligned[table_start..table_end];

        let sections = parse_sections(&aligned, &header, table_end)?;

        // identity: header prefix, table, every section
        let mut h = blake3::Hasher::new();
        h.update(b"bgpkit-snap-v4\0");
        h.update(&aligned[..header::HASH_END]);
        h.update(table);
        for SectionRef {
            offset: off, len, ..
        } in &sections
        {
            h.update(&aligned[*off..*off + *len]);
        }
        if *h.finalize().as_bytes() != header.content_id {
            return Err(Error::ContentId);
        }

        let declared = header.type_id_str();
        if declared != T::TYPE_ID {
            return Err(Error::TypeMismatch {
                expected: T::TYPE_ID.to_string(),
                found: declared,
            });
        }

        let snap = Snapshot {
            inner: Arc::new(Inner {
                bytes: aligned,
                header,
                sections,
                table_range: (table_start, table_end),
                _t: std::marker::PhantomData,
            }),
        };

        let view = snap.view();
        for SectionRef { entry, .. } in &snap.inner.sections {
            let known = matches!(entry.id, ID_V4 | ID_V6 | header::ID_STATS);
            if entry.required && !known && !validator.knows(entry) {
                return Err(Error::UnknownRequiredSection(entry.id));
            }
        }
        snap.validate_archives()?;
        validator.validate(&view)?;
        Ok(snap)
    }

    /// The table bytes, for a reader that wants to list sections without
    /// touching the body.
    pub fn table_bytes(&self) -> &[u8] {
        let inner = &self.inner;
        &inner.bytes[inner.table_range.0..inner.table_range.1]
    }

    /// The section table, in file order.
    pub fn entries(&self) -> Vec<Entry> {
        self.inner.sections.iter().map(|s| s.entry).collect()
    }

    /// The parsed header, including the claims `open` verified.
    pub fn header(&self) -> &Header {
        &self.inner.header
    }

    /// The content id as hex: what names this object's content, not its provenance.
    pub fn content_id(&self) -> String {
        self.inner.header.content_id_hex()
    }

    /// The raw bytes of a section, exactly as written.
    pub fn section_bytes(&self, id: u16) -> Option<&[u8]> {
        self.inner
            .sections
            .iter()
            .find(|s| s.entry.id == id)
            .map(|s| &self.inner.bytes[s.offset..s.offset + s.len])
    }

    /// What a `Validator` is handed: the header, the section table and the raw
    /// bytes, after the container and both trie archives have been checked.
    pub fn view(&self) -> SnapshotView<'_> {
        let inner = &self.inner;
        SnapshotView {
            header: &inner.header,
            sections: &inner.sections,
            bytes: inner.bytes.as_slice(),
            table: &inner.bytes[inner.table_range.0..inner.table_range.1],
        }
    }

    fn validate_archives(&self) -> Result<(), Error>
    where
        T::Archived:
            for<'a> rkyv::bytecheck::CheckBytes<rkyv::api::high::HighValidator<'a, RkyvError>>,
    {
        let inner = &self.inner;
        for SectionRef {
            entry,
            offset: off,
            len,
        } in &inner.sections
        {
            let slice = &inner.bytes[*off..*off + *len];
            match entry.id {
                ID_V4 => {
                    rkyv::access::<ArchivedPrefixMap<Ipv4Net, T>, RkyvError>(slice)
                        .map_err(|_| Error::BadArchive(ID_V4))?;
                }
                ID_V6 => {
                    rkyv::access::<ArchivedPrefixMap<Ipv6Net, T>, RkyvError>(slice)
                        .map_err(|_| Error::BadArchive(ID_V6))?;
                }
                _ => {}
            }
        }
        Ok(())
    }

    /// The IPv4 trie, if the object has one.
    ///
    /// # Safety of the unchecked access
    ///
    /// The bytes were checked by `validate_archives` during `from_bytes`, and this
    /// method is only reachable through a value that construction produced. Doing the
    /// checked access here instead would re-validate the whole archive on every
    /// lookup.
    #[allow(unsafe_code)]
    pub fn v4(&self) -> Option<&ArchivedPrefixMap<Ipv4Net, T>> {
        // SAFETY: see the doc comment; the archive was byte-checked at open.
        self.section_bytes(ID_V4)
            .map(|s| unsafe { rkyv::access_unchecked::<ArchivedPrefixMap<Ipv4Net, T>>(s) })
    }

    /// The IPv6 trie, if the object has one. Same unchecked access as `v4`.
    #[allow(unsafe_code)]
    pub fn v6(&self) -> Option<&ArchivedPrefixMap<Ipv6Net, T>> {
        // SAFETY: see `v4`; the archive was byte-checked at open.
        self.section_bytes(ID_V6)
            .map(|s| unsafe { rkyv::access_unchecked::<ArchivedPrefixMap<Ipv6Net, T>>(s) })
    }

    /// The two archived tries this object holds.
    fn tries(&self) -> Tries<'_, T> {
        Tries {
            v4: self.v4(),
            v6: self.v6(),
        }
    }

    /// How many prefixes the object holds.
    pub fn len(&self) -> usize {
        self.tries().len()
    }

    /// Whether the object holds nothing.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Longest-prefix match for a single address.
    pub fn search(&self, addr: std::net::IpAddr) -> Option<(IpNet, &T::Archived)> {
        self.tries().search(addr)
    }

    /// Longest prefix that covers `prefix`, and its value.
    ///
    /// `prefix` is a prefix, not an address: for one address use `search`, which
    /// builds the `/32` or `/128` for you.
    pub fn lpm(&self, prefix: IpNet) -> Option<(IpNet, &T::Archived)> {
        self.tries().lpm(prefix)
    }

    // ---- the read side of prefix_trie, with IpNet keys ----
    //
    // A snapshot holds two tries, one per family. These forward the map's own
    // read API so a caller does not have to match on the family and hold two
    // code paths for every query. The queries themselves live in `query.rs`, shared
    // with `ProfileTrie`, so the two views answer from one implementation.

    /// The value stored exactly at `prefix`, with no ancestor fallback.
    pub fn get_exact(&self, prefix: IpNet) -> Option<&T::Archived> {
        self.tries().get_exact(prefix)
    }

    /// Whether an entry is stored exactly at `prefix`.
    pub fn contains_key(&self, prefix: IpNet) -> bool {
        self.tries().contains_key(prefix)
    }

    /// The least specific stored entry covering `prefix`.
    pub fn spm(&self, prefix: IpNet) -> Option<(IpNet, &T::Archived)> {
        self.tries().spm(prefix)
    }

    /// Whether any stored entry covers `prefix`.
    pub fn is_covered(&self, prefix: IpNet) -> bool {
        self.tries().is_covered(prefix)
    }

    /// Whether `prefix` is covered by an aggregate entry, that is a stored
    /// prefix carrying its whole subtree.
    pub fn is_covered_in_aggregate(&self, prefix: IpNet) -> bool {
        self.tries().is_covered_in_aggregate(prefix)
    }

    /// Every entry, IPv4 first then IPv6, in trie order.
    pub fn iter(&self) -> Box<dyn Iterator<Item = (IpNet, &T::Archived)> + '_> {
        self.tries().iter()
    }

    /// Every key, IPv4 first then IPv6.
    pub fn keys(&self) -> Box<dyn Iterator<Item = IpNet> + '_> {
        Box::new(self.iter().map(|(p, _)| p))
    }

    /// Every entry at or after `prefix` in trie order, within `prefix`'s family;
    /// an IPv4 start does not continue into the IPv6 trie. Use `iter()` for both.
    pub fn iter_from(
        &self,
        prefix: IpNet,
        inclusive: bool,
    ) -> Box<dyn Iterator<Item = (IpNet, &T::Archived)> + '_> {
        self.tries().iter_from(prefix, inclusive)
    }

    /// Every value, IPv4 first then IPv6.
    pub fn values(&self) -> Box<dyn Iterator<Item = &T::Archived> + '_> {
        self.tries().values()
    }

    /// How many addresses the entries cover, per family.
    pub fn address_counts(&self) -> AddressCounts {
        self.tries().address_counts()
    }

    /// The prefixes that cover `prefix`, each with its value.
    pub fn cover(&self, prefix: IpNet) -> Vec<(IpNet, &T::Archived)> {
        self.tries().cover(prefix)
    }

    /// The prefix itself when it is stored, plus everything under it, in trie
    /// order. A query for a block that is not stored returns only what is under
    /// it, never a sibling.
    ///
    /// The query prefix is read as its network address, and every key returned is a
    /// key the object contains: a query for `10.1.2.3/16` answers for `10.1.0.0/16`
    /// and returns that key, never the caller's spelling of it.
    pub fn children(&self, prefix: IpNet) -> Vec<(IpNet, &T::Archived)> {
        self.tries().children(prefix)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_clone_shares_the_same_bytes() {
        let mut w: Writer<u32> = Writer::new();
        w.insert("10.0.0.0/8".parse().unwrap(), 1).unwrap();
        let bytes = w.finish(&Opts::now()).unwrap();
        let snap: Snapshot<u32> = Snapshot::from_bytes(&bytes).unwrap();
        let clone = snap.clone();
        assert!(
            Arc::ptr_eq(&snap.inner, &clone.inner),
            "a clone must share the whole object instead of copying it"
        );
        assert_eq!(clone.len(), 1);
    }
}
