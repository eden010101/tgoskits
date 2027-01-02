//! Prepare the last, allocation-free step of a single-CPU x86 handoff.

#[cfg(any(test, target_os = "none"))]
mod q35;
#[cfg(any(efi, test))]
mod receive;
#[cfg(test)]
mod tests;

#[cfg(any(efi, test))]
pub(super) use receive::receive;

use crate::{
    boot_resources::PhysicalRange,
    handoff::{
        HandoffError,
        memory::{BootMap, slice_covers_kind},
        protocol::{FirmwareDisplay, HandoffRecord, memory_kind},
    },
};

/// A checked x86 entry and stack with a post-EBS record and ACPI 2 RSDP.
/// The loader retains ownership of the backing memory until transfer.
#[must_use]
pub struct X86WarmHandoff {
    entry: usize,
    stack_top: usize,
    record: usize,
    rsdp: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum WarmPolicyError {
    BootResourcesUnsupported,
    InheritedDisplayUnsupported,
}

impl WarmPolicyError {
    #[cfg(any(efi, test))]
    pub(super) const fn reason(self) -> &'static str {
        match self {
            Self::BootResourcesUnsupported => "boot resources are unsupported",
            Self::InheritedDisplayUnsupported => "inherited display is unsupported",
        }
    }
}

/// Shared x86 warm-handoff constraints on unsupported optional payloads.
/// The receiver still validates untrusted input independently.
pub(super) fn check_warm_policy(record: &HandoffRecord) -> Result<(), WarmPolicyError> {
    if record.resource_count != 0 {
        return Err(WarmPolicyError::BootResourcesUnsupported);
    }
    if record.display != FirmwareDisplay::default() {
        return Err(WarmPolicyError::InheritedDisplayUnsupported);
    }
    Ok(())
}

/// Checks whether `range` is backed by storage preserved through takeover.
/// Retired images also project to `RECLAIMABLE`, so `RECLAIMABLE` leases must
/// be backed by original `RECLAIMABLE` entries in the source memory map.
pub(super) fn has_transition_storage(
    record: &HandoffRecord,
    map: &BootMap,
    range: PhysicalRange,
) -> bool {
    use memory_kind::{RECLAIMABLE, RESERVED};
    range.valid()
        && !range.overlaps(record.caller_image)
        && (map.contains_kind(range.start, range.len, RESERVED)
            || (map.contains_kind(range.start, range.len, RECLAIMABLE)
                && record
                    .memory_map
                    .get(..record.memory_map_len as usize)
                    .is_some_and(|regions| slice_covers_kind(regions, range, RECLAIMABLE))))
}

impl X86WarmHandoff {
    /// Checks physical entry, stack and record placement for a post-EBS handoff.
    /// Requires reserved ACPI tables and no resource pools or inherited display.
    pub fn prepare(
        record: &HandoffRecord,
        record_address: u64,
        rsdp_address: u64,
        stack: PhysicalRange,
        entry: u64,
    ) -> Result<Self, HandoffError> {
        Self::prepare_with_map(record, record_address, rsdp_address, stack, entry)
            .map(|(plan, _)| plan)
    }

    pub(super) fn prepare_with_map(
        record: &HandoffRecord,
        record_address: u64,
        rsdp_address: u64,
        stack: PhysicalRange,
        entry: u64,
    ) -> Result<(Self, BootMap), HandoffError> {
        let (_, map) = record.validate_with_map()?;
        let map = map.ok_or(HandoffError::InvalidProtocol)?;
        check_warm_policy(record).map_err(|_| HandoffError::InvalidProtocol)?;

        let info = PhysicalRange::new(record_address, size_of::<HandoffRecord>() as u64);
        let rsdp = PhysicalRange::new(rsdp_address, size_of::<acpi::rsdp::Rsdp>() as u64);
        let top = stack.end().ok_or(HandoffError::InvalidTarget)?;
        if !record.image.contains(PhysicalRange::new(entry, 1))
            || !record_address.is_multiple_of(align_of::<HandoffRecord>() as u64)
            || stack.len < size_of::<usize>() as u64
            || !top.is_multiple_of(16)
            || stack.overlaps(info)
            || stack.overlaps(rsdp)
            || info.overlaps(rsdp)
            || !has_transition_storage(record, &map, info)
            || !has_transition_storage(record, &map, stack)
            || rsdp.overlaps(record.caller_image)
            || !rsdp.valid()
            || !map.contains_kind(rsdp.start, rsdp.len, memory_kind::RESERVED)
        {
            return Err(HandoffError::InvalidTarget);
        }
        let plan = Self {
            entry: entry as usize,
            stack_top: top as usize,
            record: record_address as usize,
            rsdp: rsdp_address as usize,
        };
        Ok((plan, map))
    }

    /// Transfers control to the checked, non-returning entry.
    ///
    /// # Safety
    /// Quiesce other CPUs, DMA and producers. Disable interrupts and preemption.
    /// Verify the target image, entry and relocation write targets before entry.
    /// Identity-map the unchanged record, immutable firmware tables, and
    /// executable target through takeover. Keep the target BSS, relocation write
    /// targets, all declared early `FREE` pages, and the ample exclusive
    /// transition stack identity-mapped and writable through takeover. Every
    /// `FREE` page declared in the record must be exclusively owned by the
    /// receiver and contain no live sender stack, page tables or data. Abandon
    /// all dependencies on the previous stack before transfer. The entry must
    /// accept the handoff ABI.
    pub unsafe fn enter(self) -> ! {
        // SAFETY: the caller guarantees the target ABI, mappings and CPU state.
        unsafe {
            ax_cpu::boot::jump_to_with_args(self.entry, self.stack_top, self.record, self.rsdp)
        }
    }
}
