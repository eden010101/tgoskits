//! Prepare the last, allocation-free step of a single-CPU x86 handoff.

#[cfg(any(test, target_os = "none"))]
mod q35;
#[cfg(any(efi, test))]
pub(super) mod receive;
#[cfg(test)]
mod tests;

#[cfg(any(efi, test))]
pub(crate) use receive::protect_low_ram;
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

impl HandoffRecord {
    // Retired images also project to RECLAIMABLE. Check the original grant.
    pub(crate) fn transition_storage(&self, map: &BootMap, range: PhysicalRange) -> bool {
        use memory_kind::{RECLAIMABLE, RESERVED};
        range.valid()
            && !range.overlaps(self.caller_image)
            && (map.contains_kind(range.start, range.len, RESERVED)
                || (map.contains_kind(range.start, range.len, RECLAIMABLE)
                    && self
                        .memory_map
                        .get(..self.memory_map_len as usize)
                        .is_some_and(|regions| slice_covers_kind(regions, range, RECLAIMABLE))))
    }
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
        if record.resource_count != 0 || record.display != FirmwareDisplay::default() {
            return Err(HandoffError::InvalidProtocol);
        }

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
            || !record.transition_storage(&map, info)
            || !record.transition_storage(&map, stack)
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
    /// Identity-map the unchanged record, firmware, executable target and ample
    /// exclusive stack through takeover. The entry must accept the handoff ABI.
    pub unsafe fn enter(self) -> ! {
        // SAFETY: the caller guarantees the target ABI, mappings and CPU state.
        unsafe {
            ax_cpu::boot::jump_to_with_args(self.entry, self.stack_top, self.record, self.rsdp)
        }
    }
}
