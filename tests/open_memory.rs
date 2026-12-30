//! Opening a snapshot from disk holds one copy of the object, not two (issue #2).
//!
//! A counting global allocator measures the peak bytes allocated above the test's
//! baseline while `Snapshot::open` runs. The old path built a `Vec` with `fs::read` and
//! then copied it into an aligned buffer, so its peak was twice the file size; the
//! single-copy path peaks at about the file size.

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering};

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
        let new_ptr = unsafe { System.realloc(ptr, layout, new_size) };
        if !new_ptr.is_null() {
            CURRENT.fetch_sub(layout.size(), Ordering::Relaxed);
            let now = CURRENT.fetch_add(new_size, Ordering::Relaxed) + new_size;
            PEAK.fetch_max(now, Ordering::Relaxed);
        }
        new_ptr
    }
}

#[global_allocator]
static ALLOCATOR: Counting = Counting;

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

    let baseline = CURRENT.load(Ordering::Relaxed);
    PEAK.store(baseline, Ordering::Relaxed);
    let snap: bgpkit_snap::Snapshot<V> = bgpkit_snap::Snapshot::open(&path).unwrap();
    let growth = PEAK.load(Ordering::Relaxed) - baseline;

    assert!(
        growth <= file_len + file_len / 8,
        "open allocated {growth} bytes for a {file_len}-byte object: that is more than one copy"
    );
    assert_eq!(snap.len(), 65_536);
    drop(snap);
    std::fs::remove_dir_all(&dir).ok();
}
