//! Post-EBS x86_64 handoff under the loader's identity mapping.

use crate::{
    acpi, boot_payload,
    boot_resources::PhysicalRange,
    cmdline, entry,
    handoff::{
        memory::BootMap,
        protocol::{FirmwareDisplay, HandoffRecord, memory_kind},
        received,
    },
};

/// # Safety
/// The boot CPU runs once with the record and firmware tables mapped as
/// required by `x86_64_warm_entry_rust`, before any consumers.
pub(crate) unsafe fn receive(
    pointer: *const HandoffRecord,
    rsdp: usize,
    info: &entry::PrimaryCpuInitInfo,
) -> BootMap {
    let image = info.kernel_start.as_usize()..info.kernel_end.as_usize();
    // SAFETY: the loader keeps the inherited data readable and immutable.
    let validated = unsafe { validate(pointer, rsdp, image) }.unwrap_or_else(|reason| {
        entry::abort_boot(format_args!("rejected x86_64 warm boot: {reason}"))
    });
    // SAFETY: the boot CPU has exclusive access until publication.
    unsafe { publish(&validated) };
    validated.map
}

pub(super) struct Validated<'a> {
    pub(super) record: &'a HandoffRecord,
    pub(super) map: BootMap,
    rsdp: usize,
    pub(super) cmdline: &'a str,
}

/// # Safety
/// A non-null record must satisfy `HandoffRecord::from_ptr` for 'a. Reserved
/// ACPI tables must remain readable through the identity mapping.
pub(super) unsafe fn validate<'a>(
    pointer: *const HandoffRecord,
    rsdp: usize,
    image: core::ops::Range<usize>,
) -> Result<Validated<'a>, &'static str> {
    // SAFETY: the protocol reader rejects null before reading the header.
    let (record, cmdline, map) =
        unsafe { HandoffRecord::from_ptr_with_map(pointer) }.map_err(|_| "invalid record")?;
    if !record.boot_services_exited() {
        return Err("boot services have not exited");
    }
    if record.resource_count != 0 {
        return Err("boot resources are unsupported");
    }
    if record.display != FirmwareDisplay::default() {
        return Err("inherited display is unsupported");
    }
    if record.image.start != image.start as u64 || record.image.end() != Some(image.end as u64) {
        return Err("target image range mismatch");
    }
    let map = map.ok_or("invalid receiver memory map")?;
    let storage = PhysicalRange::new(pointer as u64, size_of::<HandoffRecord>() as u64);
    if !record.transition_storage(&map, storage) {
        return Err("record is not protected through takeover");
    }
    let reserved = |addr: usize, len: usize| {
        let range = PhysicalRange::new(addr as u64, len as u64);
        addr != 0
            && range.valid()
            && map.contains_kind(range.start, range.len, memory_kind::RESERVED)
    };
    // SAFETY: the loader retains the reserved firmware pages.
    unsafe { acpi::validate_warm_acpi(rsdp, reserved) }.ok_or("invalid ACPI 2.0 RSDP or XSDT")?;
    Ok(Validated {
        record,
        map,
        rsdp,
        cmdline,
    })
}

/// # Safety
/// Publish once on the boot CPU before any readers.
unsafe fn publish(validated: &Validated<'_>) {
    let record = validated.record;
    // SAFETY: exclusive early boot access, with no inherited resource pools.
    unsafe {
        received::remember(record.metadata());
        received::register(&[]);
    }
    acpi::set_rsdp(validated.rsdp as *const core::ffi::c_void);
    cmdline::set_cmdline(validated.cmdline);
    if record.archive.len != 0 {
        let end = record.archive.end().expect("validated archive range");
        boot_payload::stage_uefi(record.archive.start as usize, end as usize);
    }
}

pub(crate) fn protect_low_ram(map: &mut crate::mem::MemoryMap) {
    use crate::mem::{MemoryDescriptor, MemoryType};

    let original = map.len();
    crate::mem::clip_memory_type(
        map,
        MemoryType::BootReclaimable,
        MemoryDescriptor::new_with_range(0..crate::arch::LOW_RAM.end, MemoryType::Reserved),
    )
    .expect("no room to split low RAM");
    if map.len() != original {
        map.sort_unstable_by_key(|r| r.physical_start);
    }
}
