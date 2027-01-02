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

fn add(record: &mut HandoffRecord, start: u64, end: u64, kind: u32) -> Result<(), HandoffError> {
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

// Only the leased bank may be freed before takeover.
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
            add(record, start, stop, kind)?;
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
        add(record, start, lo, kind)?;
        add(record, hi, stop, kind)?;
    }
    if cursor != end {
        return Err(INVALID);
    }
    Ok(())
}

pub(super) fn has_early_boot_free_space(map: &BootMap) -> bool {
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
    .is_ok()
}

fn q35_retained(map: &BootMap, bank: PhysicalRange, addr: usize, bytes: usize) -> bool {
    let range = PhysicalRange::new(addr as u64, bytes as u64);
    addr != 0
        && range.valid()
        && range.end().is_some_and(|limit| limit <= 1 << 31)
        && !range.overlaps(bank)
        && map.contains_kind(range.start, range.len, memory_kind::RESERVED)
}

impl X86WarmHandoff {
    pub(super) fn prepare_q35_map(
        record: &mut HandoffRecord,
        bank: PhysicalRange,
        image: PhysicalRange,
        archive: PhysicalRange,
        cmdline: &str,
        entry: u64,
        (caller, rsdp, descriptors): (PhysicalRange, u64, &[MemoryDescriptor]),
    ) -> Result<(Self, BootMap), HandoffError> {
        use memory_kind::{BOOT_DATA, FREE, RECLAIMABLE};
        let end = bank.end().ok_or(INVALID)?;
        if end > 1 << 31
            || !bank.contains(image)
            || image.start != bank.start + (2 << 20)
            || !bank.start.is_multiple_of(2 << 20)
        {
            return Err(INVALID);
        }
        *record = HandoffRecord::empty();
        record.caller_image = caller;
        if record.caller_image.overlaps(bank) {
            return Err(INVALID);
        }
        record.image = image;
        record.set_cmdline(cmdline)?;
        let allocate = |record: &mut HandoffRecord, range| {
            let index = record.allocation_count as usize;
            record.allocations[index] = AllocationSnapshot {
                resource_id: index as u64 + 1,
                range,
            };
            record.allocation_count += 1;
        };
        allocate(record, image);
        add(record, bank.start, image.start, RECLAIMABLE)?;
        let mut stop = image.end().ok_or(INVALID)?;
        add(record, image.start, stop, BOOT_DATA)?;
        if archive.len != 0 {
            let len = archive
                .len
                .checked_next_multiple_of(PAGE_SIZE)
                .ok_or(INVALID)?;
            let aligned = PhysicalRange::new(archive.start, len);
            if !bank.contains(aligned) || archive.start < stop {
                return Err(INVALID);
            }
            record.archive = archive;
            allocate(record, aligned);
            add(record, stop, archive.start, FREE)?;
            stop = aligned.end().ok_or(INVALID)?;
            add(record, archive.start, stop, BOOT_DATA)?;
        }
        add(record, stop, end, FREE)?;
        append_previous(record, bank, descriptors)?;
        let (plan, map) = Self::prepare_with_map(
            record,
            bank.start + 65536,
            rsdp,
            PhysicalRange::new(bank.start + (1 << 20), 1 << 20),
            entry,
        )?;
        if !has_early_boot_free_space(&map) {
            return Err(INVALID);
        }
        Ok((plan, map))
    }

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
    pub unsafe fn prepare_q35(
        record: &mut HandoffRecord,
        bank: PhysicalRange,
        image: PhysicalRange,
        archive: PhysicalRange,
        cmdline: &str,
        entry: u64,
    ) -> Result<Self, HandoffError> {
        let rsdp = crate::rsdp_addr_phys().ok_or(INVALID)?;
        let caller = crate::mem::kimage_range();
        let caller = PhysicalRange::new(caller.start as u64, caller.len() as u64);
        // SAFETY: immutable firmware tables are checked before each phys_to_virt read.
        unsafe {
            Self::prepare_q35_with(
                record,
                bank,
                (image, archive),
                cmdline,
                entry,
                (
                    caller,
                    rsdp,
                    crate::smp::cpu_count(),
                    crate::mem::memory_map(),
                ),
                crate::mem::phys_to_virt,
            )
        }
    }

    /// # Safety
    /// `to_virt` must map every retained firmware range accepted by `q35_retained`
    /// to readable, immutable bytes for its full length.
    pub(super) unsafe fn prepare_q35_with(
        record: &mut HandoffRecord,
        bank: PhysicalRange,
        (image, archive): (PhysicalRange, PhysicalRange),
        cmdline: &str,
        entry: u64,
        (caller, rsdp, cpu_count, descriptors): (PhysicalRange, usize, usize, &[MemoryDescriptor]),
        to_virt: impl Fn(usize) -> *mut u8,
    ) -> Result<Self, HandoffError> {
        if cpu_count != 1 {
            return Err(INVALID);
        }
        let (plan, map) = Self::prepare_q35_map(
            record,
            bank,
            image,
            archive,
            cmdline,
            entry,
            (caller, rsdp as u64, descriptors),
        )?;
        let retained = |addr: usize, bytes: usize| q35_retained(&map, bank, addr, bytes);
        // SAFETY: caller guarantees `to_virt` maps every retained firmware range.
        unsafe { crate::acpi::validate_warm_acpi_with(rsdp, retained, to_virt) }.ok_or(INVALID)?;
        Ok(plan)
    }
}
