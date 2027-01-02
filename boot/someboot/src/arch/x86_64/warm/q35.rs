//! Restricted single-vCPU Q35 profile. Only the donated bank is free before takeover.

use super::X86WarmHandoff;
use crate::{
    boot_resources::{AllocationSnapshot, PAGE_SIZE, PhysicalRange},
    handoff::{
        HandoffError,
        memory::BootMap,
        protocol::{HandoffRecord, MemoryRegion, memory_kind},
    },
    mem::{MemoryCache, MemoryDescriptor, MemoryMapping, MemoryType},
};

pub(super) const INVALID: HandoffError = HandoffError::InvalidTarget;

pub(super) struct WarmImage<'a> {
    pub(super) bank: PhysicalRange,
    pub(super) image: PhysicalRange,
    pub(super) archive: PhysicalRange,
    pub(super) entry: u64,
    pub(super) cmdline: &'a str,
}

pub(super) struct BootEnvironment<'a> {
    pub(super) caller: PhysicalRange,
    pub(super) rsdp: usize,
    pub(super) cpu_count: usize,
    pub(super) memory: &'a [MemoryDescriptor],
}

impl BootEnvironment<'static> {
    fn current() -> Result<Self, HandoffError> {
        let rsdp = crate::rsdp_addr_phys().ok_or(INVALID)?;
        let caller = crate::mem::kimage_range();
        Ok(Self {
            caller: PhysicalRange::new(caller.start as u64, caller.len() as u64),
            rsdp,
            cpu_count: crate::smp::cpu_count(),
            memory: crate::mem::memory_map(),
        })
    }
}

pub(super) struct Q35Layout {
    pub(super) bank: PhysicalRange,
    pub(super) record: PhysicalRange,
    pub(super) stack: PhysicalRange,
    archive: Option<PhysicalRange>,
}

impl X86WarmHandoff {
    /// Builds a post-EBS Q35 plan with 2 MiB reserved for transition storage.
    ///
    /// Passing an empty `cmdline` explicitly clears the receiver's built-in command
    /// line without falling back to `KERNEL_BUILTIN_CMDLINE`.
    ///
    /// Only unallocated pages inside `bank` are `FREE` before takeover. This
    /// check rejects layouts without one contiguous `FREE` gap for the minimum
    /// single-CPU per-CPU storage, primary stack, and root page-table frame;
    /// callers must size `bank` so one contiguous gap fits the target kernel's
    /// actual per-CPU template, boot stack, and early page-table frames.
    ///
    /// # Safety
    /// Keep firmware tables readable and immutable, and own the mapped bank with
    /// the record at offset 64 KiB and both payloads in their declared ranges.
    /// On error, `record` may contain partial state and must not be consumed.
    pub unsafe fn prepare_q35(
        record: &mut HandoffRecord,
        bank: PhysicalRange,
        image: PhysicalRange,
        archive: PhysicalRange,
        cmdline: &str,
        entry: u64,
    ) -> Result<Self, HandoffError> {
        let image = WarmImage {
            bank,
            image,
            archive,
            entry,
            cmdline,
        };
        let env = BootEnvironment::current()?;
        // SAFETY: immutable firmware tables are checked before each phys_to_virt read.
        unsafe { prepare(record, image, env, crate::mem::phys_to_virt) }
    }
}

/// # Safety
/// `to_virt` must map every retained firmware range accepted by `validate_acpi`
/// to readable, immutable bytes for its full length.
pub(super) unsafe fn prepare(
    record: &mut HandoffRecord,
    image: WarmImage<'_>,
    env: BootEnvironment<'_>,
    to_virt: impl Fn(usize) -> *mut u8,
) -> Result<X86WarmHandoff, HandoffError> {
    validate_environment(&env)?;
    let layout = Q35Layout::new(&image)?;
    build_record(record, &image, &env, &layout)?;
    let (plan, map) = X86WarmHandoff::prepare_with_map(
        record,
        layout.record.start,
        env.rsdp as u64,
        layout.stack,
        image.entry,
    )?;
    check_boot_memory(&map)?;
    // SAFETY: the caller retains readable, immutable firmware mappings.
    unsafe { validate_acpi(&map, &layout, env.rsdp, to_virt)? };
    Ok(plan)
}

pub(super) fn validate_environment(env: &BootEnvironment<'_>) -> Result<(), HandoffError> {
    if env.cpu_count != 1 || env.rsdp == 0 || !env.caller.valid() {
        return Err(INVALID);
    }
    Ok(())
}

impl Q35Layout {
    // Q35 identity-map limit and bank-relative transition offsets, distinct from
    // the absolute physical low-memory reservation (`arch::LOW_RAM`, 0..2 MiB).
    const ADDRESS_LIMIT: u64 = 1 << 31;
    const BANK_ALIGNMENT: u64 = 2 << 20;
    const IMAGE_OFFSET: u64 = 2 << 20;
    const RECORD_OFFSET: u64 = 64 << 10;
    const STACK_OFFSET: u64 = 1 << 20;
    const STACK_SIZE: u64 = 1 << 20;

    pub(super) fn new(image: &WarmImage<'_>) -> Result<Self, HandoffError> {
        let bank_end = image.bank.end().ok_or(INVALID)?;
        if !image.bank.valid()
            || bank_end > Self::ADDRESS_LIMIT
            || !image.bank.start.is_multiple_of(Self::BANK_ALIGNMENT)
        {
            return Err(INVALID);
        }

        let transition = PhysicalRange::new(image.bank.start, Self::IMAGE_OFFSET);
        let record_start = image
            .bank
            .start
            .checked_add(Self::RECORD_OFFSET)
            .ok_or(INVALID)?;
        let record = PhysicalRange::new(record_start, size_of::<HandoffRecord>() as u64);
        let stack_start = image
            .bank
            .start
            .checked_add(Self::STACK_OFFSET)
            .ok_or(INVALID)?;
        let stack = PhysicalRange::new(stack_start, Self::STACK_SIZE);
        if !image.bank.contains(transition)
            || !record.valid()
            || !stack.valid()
            || !transition.contains(record)
            || !transition.contains(stack)
            || record.overlaps(stack)
        {
            return Err(INVALID);
        }

        let image_start = transition.end().ok_or(INVALID)?;
        let image_end = image.image.end().ok_or(INVALID)?;
        if !image.image.valid()
            || !image.bank.contains(image.image)
            || image.image.start != image_start
        {
            return Err(INVALID);
        }

        let archive = if image.archive.len != 0 {
            let aligned_len = image
                .archive
                .len
                .checked_next_multiple_of(PAGE_SIZE)
                .ok_or(INVALID)?;
            let aligned = PhysicalRange::new(image.archive.start, aligned_len);
            if !aligned.valid() || !image.bank.contains(aligned) || image.archive.start < image_end
            {
                return Err(INVALID);
            }
            Some(aligned)
        } else {
            None
        };

        Ok(Self {
            bank: image.bank,
            record,
            stack,
            archive,
        })
    }
}

pub(super) fn build_record(
    record: &mut HandoffRecord,
    image: &WarmImage<'_>,
    env: &BootEnvironment<'_>,
    layout: &Q35Layout,
) -> Result<(), HandoffError> {
    use memory_kind::{BOOT_DATA, FREE, RECLAIMABLE};

    if env.caller.overlaps(layout.bank) {
        return Err(INVALID);
    }

    *record = HandoffRecord::empty();
    record.caller_image = env.caller;
    record.image = image.image;
    record.set_cmdline(image.cmdline)?;

    push_allocation(record, image.image)?;
    push_region(record, layout.bank.start, image.image.start, RECLAIMABLE)?;
    let mut stop = image.image.end().ok_or(INVALID)?;
    push_region(record, image.image.start, stop, BOOT_DATA)?;

    if let Some(aligned) = layout.archive {
        record.archive = image.archive;
        push_allocation(record, aligned)?;
        push_region(record, stop, aligned.start, FREE)?;
        stop = aligned.end().ok_or(INVALID)?;
        push_region(record, aligned.start, stop, BOOT_DATA)?;
    }

    let bank_end = layout.bank.end().ok_or(INVALID)?;
    push_region(record, stop, bank_end, FREE)?;
    append_previous(record, layout.bank, env.memory)
}

fn push_allocation(record: &mut HandoffRecord, range: PhysicalRange) -> Result<(), HandoffError> {
    let index = record.allocation_count as usize;
    let slot = record.allocations.get_mut(index).ok_or(INVALID)?;
    *slot = AllocationSnapshot {
        resource_id: index as u64 + 1,
        range,
    };
    record.allocation_count += 1;
    Ok(())
}

// Single region writer for Q35 record assembly: merges adjacent regions of the
// same kind and checks fixed record capacity without duplicating BootMap logic.
fn push_region(
    record: &mut HandoffRecord,
    start: u64,
    end: u64,
    kind: u32,
) -> Result<(), HandoffError> {
    if start == end {
        return Ok(());
    }
    let len = end.checked_sub(start).ok_or(INVALID)?;
    let index = record.memory_map_len as usize;
    let (used, spare) = record
        .memory_map
        .split_at_mut_checked(index)
        .ok_or(INVALID)?;
    if let Some(last) = used.last_mut()
        && last.kind == kind
        && last.range.end() == Some(start)
    {
        last.range.len += len;
        return Ok(());
    }
    *spare.first_mut().ok_or(INVALID)? = MemoryRegion::new(start, len, kind);
    record.memory_map_len += 1;
    Ok(())
}

// Only the donated bank may be freed before takeover; all previous-stage
// handoff RAM stays RECLAIMABLE and firmware cache attributes are preserved.
pub(super) fn append_previous(
    record: &mut HandoffRecord,
    bank: PhysicalRange,
    descriptors: &[MemoryDescriptor],
) -> Result<(), HandoffError> {
    use MemoryCache::{Device, Normal};
    use MemoryMapping::Mapped;
    use MemoryType::{
        BootData, FirmwareRuntime, Free, KImage, Mmio, PerCpuData, Ram, ReclaimableInitramfs,
        Reserved,
    };
    use memory_kind::{MMIO, RECLAIMABLE, RESERVED};

    let end = bank.end().ok_or(INVALID)?;
    let mut cursor = bank.start;
    for desc in descriptors {
        let start = desc.physical_start as u64;
        let stop = start
            .checked_add(desc.size_in_bytes as u64)
            .ok_or(INVALID)?;
        let kind = match (desc.memory_type, desc.mapping) {
            (Mmio | FirmwareRuntime, Mapped { cache: Device, .. }) => MMIO,
            (FirmwareRuntime, Mapped { cache: Normal, .. }) => RESERVED,
            (Reserved, mapping) if mapping == Reserved.default_mapping() => RESERVED,
            (
                Free | KImage | PerCpuData | BootData | ReclaimableInitramfs,
                Mapped {
                    cache: Normal,
                    writable: true,
                    ..
                },
            ) => RECLAIMABLE,
            (Ram, _) => continue,
            _ => return Err(INVALID),
        };
        if stop <= bank.start || start >= end {
            push_region(record, start, stop, kind)?;
            continue;
        }
        if !matches!(desc.memory_type, Free | ReclaimableInitramfs) {
            return Err(INVALID);
        }
        let lo = start.max(bank.start);
        let hi = stop.min(end);
        // Replacing the bank must not mask a gap or overlap.
        if lo != cursor || hi <= lo {
            return Err(INVALID);
        }
        cursor = hi;
        push_region(record, start, lo, kind)?;
        push_region(record, hi, stop, kind)?;
    }
    if cursor != end {
        return Err(INVALID);
    }
    Ok(())
}

/// Checks that at least one contiguous `FREE` segment can satisfy the minimum
/// single-CPU early boot allocation lower bound. Callers remain responsible
/// for sizing the bank for the target's actual per-CPU template, boot stack,
/// and page-table headroom.
pub(super) fn check_boot_memory(map: &BootMap) -> Result<(), HandoffError> {
    let descriptors = map.regions[..map.len]
        .iter()
        .filter(|region| region.kind == memory_kind::FREE)
        .filter_map(|region| {
            let start = usize::try_from(region.range.start).ok()?;
            let end = usize::try_from(region.range.end()?).ok()?;
            (start < end).then(|| MemoryDescriptor::new_with_range(start..end, MemoryType::Free))
        });
    crate::mem::ram::select_boot_allocations(
        descriptors,
        &crate::mem::NoMapRegions::default(),
        None,
        crate::smp::BootCpuLayout::minimum_single_cpu(),
        Ok,
    )
    .map(|_| ())
    .map_err(|_| INVALID)
}

/// # Safety
/// `to_virt` must map every retained firmware range accepted by `retained`
/// to readable, immutable bytes for its full length.
unsafe fn validate_acpi(
    map: &BootMap,
    layout: &Q35Layout,
    rsdp: usize,
    to_virt: impl Fn(usize) -> *mut u8,
) -> Result<(), HandoffError> {
    let retained = |addr: usize, bytes: usize| {
        let range = PhysicalRange::new(addr as u64, bytes as u64);
        addr != 0
            && range.valid()
            && range
                .end()
                .is_some_and(|limit| limit <= Q35Layout::ADDRESS_LIMIT)
            && !range.overlaps(layout.bank)
            && map.contains_kind(range.start, range.len, memory_kind::RESERVED)
    };
    // SAFETY: caller guarantees `to_virt` maps every retained firmware range.
    unsafe { crate::acpi::validate::validate_tables_with(rsdp, true, retained, to_virt) }
        .ok_or(INVALID)
}
