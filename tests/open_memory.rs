//! Opening a snapshot from disk holds one copy of the object, not two (issue #2).
//!
//! A counting global allocator measures the peak bytes allocated above the test's
//! baseline while `Snapshot::open` runs. The old path built a `Vec` with `fs::read` and
//! then copied it into an aligned buffer, so its peak was twice the file size; the
//! single-copy path peaks at about the file size. A file or slice that is not a snap
//! object is refused before anything as large as its input is allocated.

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering};

use bgpkit_snap::header::HEADER_LEN;
use bgpkit_snap::Header;

struct Counting;

static CURRENT: AtomicUsize = AtomicUsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);

// SAFETY: forwards every call to the system allocator and only adds bookkeeping.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let ptr = unsafe { System.alloc(layout) };
        if !ptr.is_null() {
            let now = CURRENT.fetch_add(layout.size(), Ordering::Relaxed) + layout.size();
            PEAK.fetch_max(now, Ordering::Relaxed);
        }
        ptr
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        CURRENT.fetch_sub(layout.size(), Ordering::Relaxed);
        unsafe { System.dealloc(ptr, layout) };
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        let before = CURRENT.load(Ordering::Relaxed);
        let new_ptr = unsafe { System.realloc(ptr, layout, new_size) };
        if !new_ptr.is_null() {
            // while `realloc` runs, the old and the new buffer can both be live
            PEAK.fetch_max(before + new_size, Ordering::Relaxed);
            CURRENT.store(before - layout.size() + new_size, Ordering::Relaxed);
            PEAK.fetch_max(before - layout.size() + new_size, Ordering::Relaxed);
        }
        new_ptr
    }
}

#[global_allocator]
static ALLOCATOR: Counting = Counting;

/// Run `f` and return the peak bytes allocated above the current live total.
fn peak_growth<R>(f: impl FnOnce() -> R) -> (R, usize) {
    let baseline = CURRENT.load(Ordering::Relaxed);
    PEAK.store(baseline, Ordering::Relaxed);
    let result = f();
    (result, PEAK.load(Ordering::Relaxed) - baseline)
}

#[derive(Clone, rkyv::Archive, rkyv::Serialize, rkyv::Deserialize)]
struct V([u64; 8]);

impl bgpkit_snap::SnapValue for V {
    const TYPE_ID: &str = "test.open-memory:v1";
}

#[test]
fn opening_a_snapshot_holds_one_copy_of_the_object() {
    let dir = std::env::temp_dir().join(format!("snap-open-memory-{}", std::process::id()));
    std::fs::remove_dir_all(&dir).ok();
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("big.snap");

    // enough entries and bytes per value that the object is megabytes: the old double
    // copy peaked at about twice the file size, which the bound below separates from one
    // copy
    let mut w: bgpkit_snap::Writer<V> = bgpkit_snap::Writer::new();
    for a in 0..=255u32 {
        for b in 0..=255u32 {
            let prefix = format!("10.{a}.{b}.0/24").parse().unwrap();
            let v = (a << 8) | b;
            w.insert(prefix, V([v as u64; 8])).unwrap();
        }
    }
    let file_len = w.finish_to(&path, &bgpkit_snap::Opts::now()).unwrap() as usize;
    assert!(file_len > 2_000_000, "the fixture must be big: {file_len}");

    let (snap, growth) =
        peak_growth(|| bgpkit_snap::Snapshot::<V>::open(&path).expect("the object opens"));
    assert!(
        growth <= file_len + file_len / 8,
        "open allocated {growth} bytes for a {file_len}-byte object: that is more than one copy"
    );
    assert_eq!(snap.len(), 65_536);
    drop(snap);

    // a file that is not a snap object is refused before its size is allocated: the
    // header is read and checked first
    let zeros = dir.join("zeros.bin");
    std::fs::write(&zeros, vec![0u8; 1 << 20]).unwrap();
    let (refused, growth) = peak_growth(|| bgpkit_snap::Snapshot::<V>::open(&zeros));
    assert!(
        matches!(refused, Err(bgpkit_snap::Error::BadMagic)),
        "a file of zeros is not an object"
    );
    assert!(
        growth < 4096,
        "a non-object file allocated {growth} bytes before it was refused"
    );

    // a huge sparse file is refused at its magic bytes, not by trying to allocate its size
    let sparse = dir.join("sparse.bin");
    let f = std::fs::File::create(&sparse).unwrap();
    f.set_len(1u64 << 40).unwrap();
    drop(f);
    let (refused, growth) = peak_growth(|| bgpkit_snap::Snapshot::<V>::open(&sparse));
    assert!(
        matches!(refused, Err(bgpkit_snap::Error::BadMagic)),
        "a sparse file of zeros is not an object"
    );
    assert!(
        growth < 4096,
        "a 1 TiB sparse file allocated {growth} bytes before it was refused"
    );

    // the same for a slice that is not an object: `from_bytes` checks the header before
    // copying the slice into an aligned buffer
    let junk = vec![0u8; 1 << 20];
    let (refused, growth) = peak_growth(|| bgpkit_snap::Snapshot::<V>::from_bytes(&junk));
    assert!(
        matches!(refused, Err(bgpkit_snap::Error::BadMagic)),
        "a slice of zeros is not an object"
    );
    assert!(
        growth < 4096,
        "from_bytes allocated {growth} bytes before it refused a non-object slice"
    );

    // a non-regular stream is not preallocated at its declared size, and a declared
    // length too large for an aligned buffer is a bad header
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::process::Command;

        let fifo = dir.join("stream.fifo");
        let made = Command::new("mkfifo").arg(&fifo).status().expect("mkfifo");
        assert!(made.success());

        let mut head = Header::parse(&std::fs::read(&path).unwrap()[..HEADER_LEN]).unwrap();
        head.section_count = 0;
        head.section_table_len = 0;
        head.file_len = 16 << 20;
        let raw = head.encode().to_vec();
        let path = fifo.clone();
        let writer = std::thread::spawn(move || {
            let mut f = std::fs::OpenOptions::new().write(true).open(&path).unwrap();
            f.write_all(&raw).unwrap();
        });
        let (refused, growth) = peak_growth(|| bgpkit_snap::read_aligned(&fifo));
        writer.join().unwrap();
        assert!(
            matches!(refused, Err(bgpkit_snap::Error::Truncated { .. })),
            "a stream claiming 16 MiB that ends after its header is truncated: {refused:?}"
        );
        assert!(
            growth < 4096,
            "a short stream claiming 16 MiB allocated {growth} bytes"
        );

        head.file_len = u64::MAX;
        let raw = head.encode().to_vec();
        let path = fifo.clone();
        let writer = std::thread::spawn(move || {
            let mut f = std::fs::OpenOptions::new().write(true).open(&path).unwrap();
            f.write_all(&raw).unwrap();
        });
        let (refused, growth) = peak_growth(|| bgpkit_snap::read_aligned(&fifo));
        writer.join().unwrap();
        assert!(
            matches!(refused, Err(bgpkit_snap::Error::BadHeader(_))),
            "a declared length beyond an aligned buffer is a bad header: {refused:?}"
        );
        assert!(
            growth < 4096,
            "a huge declared length allocated {growth} bytes before it was refused"
        );
    }

    // a valid header whose declared length disagrees with the file on disk is refused
    // before the declared size is allocated
    let bytes = std::fs::read(&path).unwrap();
    let cut = bytes.len() - 10;
    let short = dir.join("short.snap");
    std::fs::write(&short, &bytes[..cut]).unwrap();
    let (refused, growth) = peak_growth(|| bgpkit_snap::Snapshot::<V>::open(&short));
    assert!(
        matches!(refused, Err(bgpkit_snap::Error::Truncated { .. })),
        "a file shorter than its header claims is truncated"
    );
    assert!(
        growth < 4096,
        "a truncated file allocated {growth} bytes before it was refused"
    );

    // and a file with bytes past the declared length is refused the same way, also
    // before the declared size is allocated
    let mut long = bytes.clone();
    long.extend_from_slice(&[0u8; 10]);
    let long_path = dir.join("long.snap");
    std::fs::write(&long_path, &long).unwrap();
    let (refused, growth) = peak_growth(|| bgpkit_snap::Snapshot::<V>::open(&long_path));
    assert!(
        matches!(refused, Err(bgpkit_snap::Error::Truncated { .. })),
        "a file with trailing bytes past the declared length is refused"
    );
    assert!(
        growth < 4096,
        "an overlong file allocated {growth} bytes before it was refused"
    );

    // the same through `from_bytes`: the header and layout are checked before the copy
    let (refused, growth) = peak_growth(|| bgpkit_snap::Snapshot::<V>::from_bytes(&bytes[..cut]));
    assert!(
        matches!(refused, Err(bgpkit_snap::Error::Truncated { .. })),
        "a slice shorter than its header claims is truncated"
    );
    assert!(
        growth < 4096,
        "from_bytes allocated {growth} bytes before it refused a truncated slice"
    );

    // a header whose table could not fit the file is refused before its declared size
    // is allocated: same file length, same crc, a table that disagrees with its count
    let mut broken = Header::parse(&bytes[..HEADER_LEN]).unwrap();
    broken.section_count = 0;
    broken.section_table_len = 64;
    let mut bogus = broken.encode().to_vec();
    bogus.extend_from_slice(&bytes[HEADER_LEN..]);
    let bogus_path = dir.join("bogus-table.snap");
    std::fs::write(&bogus_path, &bogus).unwrap();
    let (refused, growth) = peak_growth(|| bgpkit_snap::Snapshot::<V>::open(&bogus_path));
    assert!(
        matches!(refused, Err(bgpkit_snap::Error::BadHeader(_))),
        "a table that disagrees with its count is a bad header: {refused:?}"
    );
    assert!(
        growth < 4096,
        "a bogus-layout file allocated {growth} bytes before it was refused"
    );

    std::fs::remove_dir_all(&dir).ok();
}
