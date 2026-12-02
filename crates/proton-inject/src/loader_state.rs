// Validation of shared x64 loader-list heads without private module layouts.

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ListNode {
    pub address: usize,
    pub next: usize,
    pub previous: usize,
}

#[derive(Clone, Debug)]
pub(crate) struct LoaderList {
    pub head: usize,
    pub first: usize,
    pub last: usize,
    pub nodes: Vec<ListNode>,
    pub end: usize,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct PointerWrite {
    pub address: usize,
    pub expected: usize,
    pub value: usize,
}

/// Repair copied heads that share the canonical chains or their unchanged prefixes.
pub(crate) fn shared_list_repairs(
    original: &[LoaderList; 3],
    copied: &[LoaderList; 3],
) -> Option<Vec<PointerWrite>> {
    let mut heads = Vec::with_capacity(6);
    for list in original.iter().chain(copied) {
        if list.head == 0
            || list.head % 8 != 0
            || list.head.checked_add(8).is_none()
            || heads.contains(&list.head)
        {
            return None;
        }
        heads.push(list.head);
    }

    let mut repairs = Vec::new();
    let mut shared = false;
    let mut seen = Vec::new();
    for (real, copy) in original.iter().zip(copied) {
        let pair = [real.head, copy.head];
        if !pair.contains(&real.end) || !pair.contains(&copy.end) {
            return None;
        }
        if real.nodes.is_empty() {
            if !copy.nodes.is_empty()
                || !pair.contains(&real.first)
                || !pair.contains(&real.last)
                || !pair.contains(&copy.first)
                || !pair.contains(&copy.last)
                || real.end != real.first
                || copy.end != copy.first
            {
                return None;
            }
            shared |= real.first == copy.head
                || real.last == copy.head
                || copy.first == real.head
                || copy.last == real.head;
            add_repair(&mut repairs, real.head, real.first, real.head);
            add_repair(&mut repairs, real.head + 8, real.last, real.head);
            continue;
        }

        // The canonical reverse chain may include modules appended after the copy.
        if copy.nodes.is_empty()
            || real.nodes.get(..copy.nodes.len()) != Some(copy.nodes.as_slice())
            || copy.end != copy.nodes.last()?.next
            || copy.last != copy.nodes.last()?.address
        {
            return None;
        }
        let first = real.nodes.first()?.address;
        let last = real.nodes.last()?.address;
        if real.first != first || copy.first != first || real.last != last {
            return None;
        }
        add_repair(
            &mut repairs,
            first + 8,
            real.nodes.first()?.previous,
            real.head,
        );
        for (index, node) in real.nodes.iter().enumerate() {
            if node.address == 0
                || node.address % 8 != 0
                || node.address.checked_add(8).is_none()
                || heads.contains(&node.address)
                || seen.contains(&node.address)
            {
                return None;
            }
            seen.push(node.address);
            let next = real
                .nodes
                .get(index + 1)
                .map_or(real.head, |node| node.address);
            if node.next != next && !(node.address == copy.last && node.next == copy.head) {
                return None;
            }
            if (index == 0 && !pair.contains(&node.previous))
                || (index != 0 && node.previous != real.nodes[index - 1].address)
            {
                return None;
            }
            add_repair(&mut repairs, node.address, node.next, next);
        }
        shared = true;
    }
    shared.then_some(repairs)
}

/// Query a complete, non-null heap-handle array without a fixed capacity.
pub(crate) fn snapshot_heaps(mut query: impl FnMut(&mut [usize]) -> u32) -> Option<Box<[usize]>> {
    let required = query(&mut []);
    if required == 0 {
        return None;
    }
    let mut heaps = Vec::new();
    heaps.try_reserve_exact(required as usize).ok()?;
    heaps.resize(required as usize, 0usize);
    let count = query(&mut heaps);
    if count == 0 || count > required || heaps[..count as usize].contains(&0) {
        return None;
    }
    heaps.truncate(count as usize);
    Some(heaps.into_boxed_slice())
}

/// PEB fields that decide whether a repair has any work.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct PebView {
    pub ldr: usize,
    pub process_heap: usize,
    pub heaps: usize,
    pub heap_count: u32,
    pub heap_capacity: u32,
}

/// A published heap array.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct HeapArray {
    pub pointer: usize,
    pub count: u32,
    pub capacity: u32,
}

/// Whether repairing `current` would leave every field unchanged. `original`
/// is the original PEB when the thread runs on a copy. `current_table` is the
/// published array only while it still matches the process heap set, and
/// `owned` tells helper arrays from foreign ones.
pub(crate) fn repair_is_noop(
    current: &PebView,
    original: Option<&PebView>,
    current_table: Option<HeapArray>,
    owned: impl Fn(usize) -> bool,
) -> bool {
    if current.ldr == 0 {
        return true;
    }
    if original.is_some_and(|original| original.ldr != 0 && original.ldr != current.ldr) {
        return false;
    }
    if current.process_heap == 0 {
        return true;
    }
    let settled = |view: &PebView| {
        current_table.is_some_and(|table| {
            view.heaps == table.pointer
                && view.heap_count == table.count
                && view.heap_capacity == table.capacity
        }) || (view.heaps != 0 && !owned(view.heaps))
    };
    settled(current) && original.is_none_or(settled)
}

/// Tracks whether the published heap array still matches the process heap
/// set, given that heap guards report every creation and destruction.
pub(crate) struct HeapEpoch {
    observed: AtomicBool,
    changes: AtomicUsize,
    synced: AtomicUsize,
}

impl HeapEpoch {
    pub const fn new() -> Self {
        Self {
            observed: AtomicBool::new(false),
            changes: AtomicUsize::new(0),
            synced: AtomicUsize::new(usize::MAX),
        }
    }

    /// Both heap guards are active; earlier snapshots are discarded.
    pub fn observe(&self) {
        self.changes.fetch_add(1, Ordering::AcqRel);
        self.observed.store(true, Ordering::Release);
    }

    /// A heap was created or destroyed.
    pub fn changed(&self) {
        self.changes.fetch_add(1, Ordering::AcqRel);
    }

    /// Read before taking a heap snapshot; pass to `synced` once the
    /// published array matches that snapshot.
    pub fn begin(&self) -> usize {
        self.changes.load(Ordering::Acquire)
    }

    pub fn synced(&self, epoch: usize) {
        self.synced.store(epoch, Ordering::Release);
    }

    /// No heap was created or destroyed since the last matching snapshot.
    pub fn is_current(&self) -> bool {
        self.observed.load(Ordering::Acquire)
            && self.synced.load(Ordering::Acquire) == self.changes.load(Ordering::Acquire)
    }
}

fn add_repair(repairs: &mut Vec<PointerWrite>, address: usize, expected: usize, value: usize) {
    if expected != value {
        repairs.push(PointerWrite {
            address,
            expected,
            value,
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn shared_lists(crossed: bool) -> ([LoaderList; 3], [LoaderList; 3]) {
        let original = std::array::from_fn(|index| {
            let head = 0x1000 + index * 0x10;
            let other = 0x2000 + index * 0x10;
            let first = 0x3000 + index * 0x10;
            let last = 0x4000 + index * 0x10;
            LoaderList {
                head,
                first,
                last,
                nodes: vec![
                    ListNode {
                        address: first,
                        next: last,
                        previous: if crossed { other } else { head },
                    },
                    ListNode {
                        address: last,
                        next: if crossed { other } else { head },
                        previous: first,
                    },
                ],
                end: if crossed { other } else { head },
            }
        });
        let copied = std::array::from_fn(|index| LoaderList {
            head: 0x2000 + index * 0x10,
            ..original[index].clone()
        });
        (original, copied)
    }

    #[test]
    fn accepts_copied_heads_without_rewriting_healthy_module_links() {
        let (real, copy) = shared_lists(false);
        assert_eq!(shared_list_repairs(&real, &copy), Some(vec![]));
    }

    #[test]
    fn repairs_both_anchors_of_shared_chains() {
        let (real, copy) = shared_lists(true);
        let repairs = shared_list_repairs(&real, &copy).unwrap();
        assert_eq!(repairs.len(), 6);
        for (index, pair) in repairs.chunks_exact(2).enumerate() {
            assert_eq!(
                pair[0],
                PointerWrite {
                    address: 0x3008 + index * 0x10,
                    expected: copy[index].head,
                    value: real[index].head
                }
            );
            assert_eq!(
                pair[1],
                PointerWrite {
                    address: 0x4000 + index * 0x10,
                    expected: copy[index].head,
                    value: real[index].head
                }
            );
        }
    }

    #[test]
    fn preserves_modules_appended_to_the_canonical_reverse_chain() {
        let (mut real, copy) = shared_lists(true);
        for list in &mut real {
            let old_last = list.nodes.last().unwrap().address;
            let added = old_last + 0x10000;
            list.nodes.push(ListNode {
                address: added,
                previous: old_last,
                next: list.head,
            });
            list.last = added;
        }
        let repairs = shared_list_repairs(&real, &copy).unwrap();
        for (index, list) in real.iter().enumerate() {
            assert!(repairs.contains(&PointerWrite {
                address: copy[index].last,
                expected: copy[index].head,
                value: list.last,
            }));
        }
        let mut unrelated = copy.clone();
        unrelated[1].nodes[0].address += 0x100000;
        assert!(shared_list_repairs(&real, &unrelated).is_none());
    }

    #[test]
    fn preserves_independent_module_views() {
        let (real, mut copy) = shared_lists(false);
        for list in &mut copy {
            for node in &mut list.nodes {
                node.address += 0x10000;
                node.next += 0x10000;
                node.previous += 0x10000;
            }
            list.first += 0x10000;
            list.last += 0x10000;
            list.end = list.head;
        }
        assert!(shared_list_repairs(&real, &copy).is_none());
    }

    #[test]
    fn preserves_views_with_additional_private_modules() {
        let (real, mut copy) = shared_lists(false);
        copy[0].nodes.insert(
            0,
            ListNode {
                address: 0x5000,
                next: copy[0].first,
                previous: copy[0].head,
            },
        );
        copy[0].first = 0x5000;
        assert!(shared_list_repairs(&real, &copy).is_none());
    }

    #[test]
    fn rejects_inconsistent_snapshots_and_backlinks() {
        let (mut real, mut copy) = shared_lists(false);
        copy[1].nodes[0].next = 0x1234;
        assert!(shared_list_repairs(&real, &copy).is_none());
        copy[1] = LoaderList {
            head: 0x2010,
            ..real[1].clone()
        };
        real[1].nodes[1].previous = 0x5000;
        copy[1].nodes[1].previous = 0x5000;
        assert!(shared_list_repairs(&real, &copy).is_none());
    }

    #[test]
    fn rejects_foreign_sentinels_and_duplicate_nodes() {
        for address in [0x1010, 0x2010, 0x3000] {
            let (mut real, mut copy) = shared_lists(false);
            real[0].nodes[1].address = address;
            copy[0].nodes[1].address = address;
            real[0].nodes[0].next = address;
            copy[0].nodes[0].next = address;
            real[0].last = address;
            copy[0].last = address;
            assert!(shared_list_repairs(&real, &copy).is_none());
        }
    }

    #[test]
    fn accepts_empty_aliased_heads() {
        let real = std::array::from_fn(|i| {
            let head = 0x1000 + i * 0x10;
            LoaderList {
                head,
                first: head,
                last: head,
                nodes: vec![],
                end: head,
            }
        });
        let copy = std::array::from_fn(|i| LoaderList {
            head: 0x2000 + i * 0x10,
            ..real[i].clone()
        });
        assert_eq!(shared_list_repairs(&real, &copy), Some(vec![]));
        let independent = std::array::from_fn(|i| {
            let head = 0x2000 + i * 0x10;
            LoaderList {
                head,
                first: head,
                last: head,
                nodes: vec![],
                end: head,
            }
        });
        assert!(shared_list_repairs(&real, &independent).is_none());
    }

    #[test]
    fn enumerates_more_than_512_heaps_and_accepts_a_shrinking_count() {
        let heaps = snapshot_heaps(|buffer| {
            if buffer.is_empty() {
                return 700;
            }
            assert_eq!(buffer.len(), 700);
            for (index, handle) in buffer.iter_mut().take(600).enumerate() {
                *handle = index + 1;
            }
            600
        })
        .unwrap();
        assert_eq!(heaps.len(), 600);
        assert_eq!(heaps[0], 1);
        assert_eq!(heaps[599], 600);
    }

    #[test]
    fn rejects_incomplete_heap_queries() {
        assert!(snapshot_heaps(|_| 0).is_none());
        assert!(snapshot_heaps(|buffer| if buffer.is_empty() { 2 } else { 3 }).is_none());
        assert!(snapshot_heaps(|buffer| {
            if !buffer.is_empty() {
                buffer[0] = 1;
            }
            2
        })
        .is_none());
    }

    const TABLE: HeapArray = HeapArray {
        pointer: 0x9000,
        count: 4,
        capacity: 512,
    };

    fn published() -> PebView {
        PebView {
            ldr: 0x1000,
            process_heap: 0x5000,
            heaps: TABLE.pointer,
            heap_count: TABLE.count,
            heap_capacity: TABLE.capacity,
        }
    }

    fn owned(pointer: usize) -> bool {
        pointer == TABLE.pointer || pointer == 0x8000
    }

    #[test]
    fn settles_a_published_original_peb() {
        assert!(repair_is_noop(&published(), None, Some(TABLE), owned));
    }

    #[test]
    fn repairs_after_a_heap_change_or_stale_publication() {
        let view = published();
        assert!(!repair_is_noop(&view, None, None, owned));
        for stale in [
            PebView { heaps: 0, ..view },
            PebView {
                heaps: 0x8000,
                ..view
            },
            PebView {
                heap_count: 3,
                ..view
            },
            PebView {
                heap_capacity: 256,
                ..view
            },
        ] {
            assert!(!repair_is_noop(&stale, None, Some(TABLE), owned));
        }
    }

    #[test]
    fn leaves_foreign_heap_arrays_and_early_pebs_alone() {
        let foreign = PebView {
            heaps: 0x7000,
            ..published()
        };
        assert!(repair_is_noop(&foreign, None, None, owned));
        let early = PebView {
            process_heap: 0,
            heaps: 0,
            ..published()
        };
        assert!(repair_is_noop(&early, None, None, owned));
        let unloaded = PebView {
            ldr: 0,
            heaps: 0,
            ..published()
        };
        assert!(repair_is_noop(&unloaded, None, None, owned));
    }

    #[test]
    fn repairs_a_copied_peb_with_its_own_loader_data() {
        let original = published();
        let copy = PebView {
            ldr: 0x2000,
            ..original
        };
        assert!(!repair_is_noop(&copy, Some(&original), Some(TABLE), owned));
        assert!(repair_is_noop(
            &original,
            Some(&original),
            Some(TABLE),
            owned
        ));
        let without_loader = PebView { ldr: 0, ..original };
        assert!(repair_is_noop(
            &copy,
            Some(&without_loader),
            Some(TABLE),
            owned
        ));
    }

    #[test]
    fn repairs_when_either_peb_holds_an_old_array() {
        let original = published();
        let copy = PebView {
            heaps: 0x8000,
            ..original
        };
        assert!(!repair_is_noop(&copy, Some(&original), Some(TABLE), owned));
        assert!(!repair_is_noop(&original, Some(&copy), Some(TABLE), owned));
    }

    #[test]
    fn heap_epoch_requires_guards_and_a_snapshot_after_each_change() {
        let epoch = HeapEpoch::new();
        let early = epoch.begin();
        epoch.synced(early);
        assert!(!epoch.is_current());
        epoch.observe();
        assert!(!epoch.is_current());
        let snapshot = epoch.begin();
        epoch.synced(snapshot);
        assert!(epoch.is_current());
        epoch.changed();
        assert!(!epoch.is_current());
        // A change during the snapshot keeps the table stale.
        let racing = epoch.begin();
        epoch.changed();
        epoch.synced(racing);
        assert!(!epoch.is_current());
        let snapshot = epoch.begin();
        epoch.synced(snapshot);
        assert!(epoch.is_current());
    }

    #[test]
    fn rejects_unaddressable_list_fields() {
        let (mut real, copy) = shared_lists(false);
        real[0].head = usize::MAX - 7;
        assert!(shared_list_repairs(&real, &copy).is_none());
    }
}
