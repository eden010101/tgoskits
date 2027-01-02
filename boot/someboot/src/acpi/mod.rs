use core::{ffi::c_void, ops::Range};

use acpi::{AcpiError, AcpiTables};

pub mod cpu;
#[cfg(not(target_arch = "riscv64"))]
pub(crate) mod earlycon;
mod handle;
pub mod power;
pub(crate) mod validate;

pub(crate) use handle::AcpiHandle;
#[cfg(test)]
pub(crate) use validate::{init_test_fadt, init_test_rsdp_xsdt, init_test_tables};

use crate::mem::phys_to_virt;

/// RSDP存储
static mut RSDP: usize = 0;

/// 设置RSDP地址
#[allow(unused)]
pub(crate) fn set_rsdp(addr: *const c_void) {
    unsafe {
        RSDP = addr as usize;
    }
}

/// Returns the physical address of the firmware RSDP, if one was recorded.
pub fn rsdp_addr_phys() -> Option<usize> {
    let rsdp = unsafe { RSDP };
    (rsdp != 0).then_some(rsdp)
}

pub fn tables() -> Result<AcpiTables<AcpiHandle>, AcpiError> {
    let address = rsdp_addr_phys().ok_or(AcpiError::NoValidRsdp)?;
    let allow_all = |_, _| true;
    // SAFETY: the firmware supplies the retained RSDP at this physical address.
    let rsdp = unsafe { validate::read_rsdp(address, &allow_all, &phys_to_virt) }
        .ok_or(AcpiError::NoValidRsdp)?;
    let (root, entry_size) = validate::rsdp_root(&rsdp)?;
    // SAFETY: the firmware retains this root table throughout boot.
    unsafe { validate::read_sdt(root, &allow_all, &phys_to_virt) }.ok_or(AcpiError::NoValidRsdp)?;
    // SAFETY: firmware retains this root table throughout boot.
    unsafe { AcpiTables::from_rsdt(AcpiHandle, root, entry_size) }
}

/// Rejects UART pages that can overlap live ACPI storage.
pub(crate) fn console_shares_table_page(pages: &Range<usize>) -> bool {
    rsdp_addr_phys().is_some_and(|address| {
        let allowed = |addr: usize, len: usize| {
            addr.checked_add(len)
                .is_some_and(|end| !crate::mem::overlaps(pages, &(addr..end)))
        };
        // SAFETY: firmware retains live ACPI tables, and `allowed` rejects any
        // access intersecting candidate UART pages before dereferencing them.
        unsafe { validate::validate_tables_with(address, false, allowed, phys_to_virt) }.is_none()
    })
}

/// Returns enabled CPU identifiers discovered from ACPI MADT entries.
///
/// The parser selects the architecture-appropriate MADT entries:
/// - x86_64: `LocalApic` and `LocalX2Apic` entries.
/// - AArch64: `Gicc` entries.
/// - RISC-V 64: `RINTC` entries.
/// - LoongArch64: `CorePic` entries.
///
/// # Returns
/// - `Some(iterator)`: an iterator over enabled CPU identifiers.
/// - `None`: the MADT is unavailable or contains no enabled CPU.
pub fn cpu_id_list() -> Option<impl Iterator<Item = usize>> {
    cpu::cpu_id_list()
}
