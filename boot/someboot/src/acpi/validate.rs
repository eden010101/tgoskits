//! Shared ACPI table reading, bounds, checksum, and FADT indirect-reference validation.

use core::{mem::offset_of, ptr::NonNull};

use acpi::{
    AcpiError,
    rsdp::Rsdp,
    sdt::{SdtHeader, Signature, facs::Facs, fadt::Fadt},
};

// ACPI 1.0 stops immediately before the extended Length field.
pub(super) const LEGACY_RSDP_LEN: usize = offset_of!(Rsdp, length);

/// Validates an ACPI table tree reachable from `rsdp_addr`, verifying every
/// extent with `allowed` before translating via `to_virt`.
///
/// When `strict_acpi2_xsdt` is `false` (cold-boot console overlap check),
/// legacy ACPI 1.0 RSDT and non-strict checksums remain accepted.
/// When `strict_acpi2_xsdt` is `true` (warm-boot retention check), ACPI 2.0
/// RSDP dual checksums and an XSDT with a valid checksum are required.
///
/// # Safety
/// `to_virt` must map every range accepted by `allowed` to readable,
/// immutable firmware table bytes for its full length.
pub(crate) unsafe fn validate_tables_with(
    rsdp_addr: usize,
    strict_acpi2_xsdt: bool,
    allowed: impl Fn(usize, usize) -> bool,
    to_virt: impl Fn(usize) -> *mut u8,
) -> Option<()> {
    // SAFETY: `read_rsdp` checks `allowed` before translating or reading bytes.
    let rsdp = unsafe { read_rsdp(rsdp_addr, &allowed, &to_virt) }?;
    let (root, entry_size, expected_sig) = if strict_acpi2_xsdt {
        if rsdp.revision() != 2 || rsdp.length() as usize != size_of::<Rsdp>() {
            return None;
        }
        let pointer =
            table_ptr::<[u8; size_of::<Rsdp>()]>(rsdp_addr, size_of::<Rsdp>(), &allowed, &to_virt)?;
        // SAFETY: the full 36-byte descriptor was checked by `allowed`.
        let bytes = unsafe { pointer.as_ref() };
        // `acpi` only sums the 36-byte extended descriptor for revision 2,
        // while ACPI 6.5 Table 5.3 also requires the 20-byte legacy prefix.
        valid_checksum(&bytes[..LEGACY_RSDP_LEN])?;
        match rsdp.validate() {
            Ok(()) => {}
            // The library checks the signature first, then returns on invalid
            // OEM text before checking the full ACPI 2.0 descriptor checksum.
            Err(AcpiError::RsdpInvalidOemId) => valid_checksum(bytes)?,
            Err(_) => return None,
        }
        let xsdt = usize::try_from(rsdp.xsdt_address()).ok()?;
        (xsdt, 8usize, Signature::XSDT)
    } else {
        if rsdp.revision() > 1 {
            let len = rsdp.length() as usize;
            if len < size_of::<Rsdp>() {
                return None;
            }
            table_ptr::<Rsdp>(rsdp_addr, len, &allowed, &to_virt)?;
        }
        let (root, entry_size) = rsdp_root(&rsdp).ok()?;
        let expected = if entry_size == 4 {
            Signature::RSDT
        } else {
            Signature::XSDT
        };
        (root, entry_size, expected)
    };

    // SAFETY: `read_sdt` validates header and declared length via `allowed`.
    let header = unsafe { read_sdt(root, &allowed, &to_virt) }?;
    let len = header.length() as usize;
    let header_len = size_of::<SdtHeader>();
    if header.signature != expected_sig || !(len - header_len).is_multiple_of(entry_size) {
        return None;
    }

    let root_ptr = table_ptr::<u8>(root, len, &allowed, &to_virt)?;
    // SAFETY: `read_sdt` and `table_ptr` checked `[root, root + len)`.
    let bytes = unsafe { core::slice::from_raw_parts(root_ptr.as_ptr().cast_const(), len) };
    if strict_acpi2_xsdt {
        valid_checksum(bytes)?;
    }

    for raw in bytes[header_len..].chunks_exact(entry_size) {
        let entry = if entry_size == 4 {
            u32::from_le_bytes(raw.try_into().ok()?) as usize
        } else {
            usize::try_from(u64::from_le_bytes(raw.try_into().ok()?)).ok()?
        };
        // SAFETY: `read_sdt` checks `allowed` before reading each child table.
        let child = unsafe { read_sdt(entry, &allowed, &to_virt) }?;
        if child.signature == Signature::FADT {
            // SAFETY: `read_sdt` validated `[entry, entry + child.length())`.
            unsafe {
                check_fadt(
                    entry,
                    child.length() as usize,
                    strict_acpi2_xsdt,
                    &allowed,
                    &to_virt,
                )
            }?;
        }
    }
    Some(())
}

/// # Safety
/// `to_virt` must map every range accepted by `allowed` to readable,
/// immutable firmware RSDP bytes for its full extent.
pub(super) unsafe fn read_rsdp(
    address: usize,
    allowed: &impl Fn(usize, usize) -> bool,
    to_virt: &impl Fn(usize) -> *mut u8,
) -> Option<Rsdp> {
    let legacy_ptr =
        table_ptr::<[u8; LEGACY_RSDP_LEN]>(address, LEGACY_RSDP_LEN, allowed, to_virt)?;
    // SAFETY: the 20-byte legacy prefix exists for every RSDP revision and passed `allowed`.
    let legacy = unsafe { legacy_ptr.as_ref() };
    if legacy[offset_of!(Rsdp, revision)] > 1 {
        let full_ptr = table_ptr::<Rsdp>(address, size_of::<Rsdp>(), allowed, to_virt)?;
        // SAFETY: the extended descriptor passed `allowed`.
        return Some(unsafe { full_ptr.as_ptr().read_unaligned() });
    }
    let mut bytes = [0; size_of::<Rsdp>()];
    bytes[..LEGACY_RSDP_LEN].copy_from_slice(legacy);
    // SAFETY: Rsdp is packed and all its fields accept every bit pattern.
    Some(unsafe { bytes.as_ptr().cast::<Rsdp>().read_unaligned() })
}

pub(super) fn rsdp_root(rsdp: &Rsdp) -> Result<(usize, usize), AcpiError> {
    // Match the library's firmware compatibility without invoking its logger
    // before the kernel has installed the runtime logging context.
    match rsdp.validate() {
        Ok(()) | Err(AcpiError::RsdpInvalidChecksum | AcpiError::RsdpInvalidOemId) => {}
        Err(error) => return Err(error),
    }
    if rsdp.revision() > 1 && rsdp.xsdt_address() != 0 {
        let address = usize::try_from(rsdp.xsdt_address()).map_err(|_| AcpiError::NoValidRsdp)?;
        Ok((address, 8))
    } else {
        Ok((rsdp.rsdt_address() as usize, 4))
    }
}

/// # Safety
/// `to_virt` must map every range accepted by `allowed` to readable,
/// immutable firmware SDT bytes for its full length.
pub(super) unsafe fn read_sdt(
    address: usize,
    allowed: &impl Fn(usize, usize) -> bool,
    to_virt: &impl Fn(usize) -> *mut u8,
) -> Option<SdtHeader> {
    let pointer = table_ptr::<SdtHeader>(address, size_of::<SdtHeader>(), allowed, to_virt)?;
    // SAFETY: the header extent passed `allowed`.
    let header = unsafe { pointer.as_ptr().read_unaligned() };
    let len = header.length() as usize;
    if len < size_of::<SdtHeader>() {
        return None;
    }
    table_ptr::<SdtHeader>(address, len, allowed, to_virt)?;
    Some(header)
}

fn table_ptr<T>(
    address: usize,
    len: usize,
    allowed: &impl Fn(usize, usize) -> bool,
    to_virt: &impl Fn(usize) -> *mut u8,
) -> Option<NonNull<T>> {
    if address == 0 || address.checked_add(len).is_none() || !allowed(address, len) {
        return None;
    }
    NonNull::new(to_virt(address).cast())
}

/// # Safety
/// `to_virt` must map `[address, address + len)` and every range accepted by
/// `allowed` to readable, immutable firmware table bytes for its full length.
unsafe fn check_fadt(
    address: usize,
    len: usize,
    strict_acpi2_xsdt: bool,
    allowed: &impl Fn(usize, usize) -> bool,
    to_virt: &impl Fn(usize) -> *mut u8,
) -> Option<()> {
    // SAFETY: the caller validated `[address, address + len)` before reading FADT.
    let bytes = unsafe { core::slice::from_raw_parts(to_virt(address).cast_const(), len) };
    let revision = *bytes.get(offset_of!(SdtHeader, revision))?;
    for (legacy, extended, signature) in [
        (
            offset_of!(Fadt, dsdt_address),
            offset_of!(Fadt, x_dsdt_address),
            Signature::DSDT,
        ),
        (
            offset_of!(Fadt, firmware_ctrl),
            offset_of!(Fadt, x_firmware_ctrl),
            Signature::FACS,
        ),
    ] {
        let legacy = u32::from_le_bytes(bytes.get(legacy..legacy + 4)?.try_into().ok()?) as usize;
        // Match `acpi::sdt::fadt::Fadt::{dsdt_address,facs_address}`: 64-bit
        // extended pointers are defined from FADT revision 2 onward. Warm boot
        // rejects truncated rev >= 2 FADTs; cold console checks keep legacy
        // 32-bit fallback when the declared length stops before the 64-bit fields.
        let extended = if revision >= 2 {
            match bytes.get(extended..extended + 8) {
                Some(raw) => u64::from_le_bytes(raw.try_into().ok()?),
                None if !strict_acpi2_xsdt => 0,
                None => return None,
            }
        } else {
            0
        };
        let target = if extended == 0 {
            legacy
        } else {
            usize::try_from(extended).ok()?
        };
        if signature == Signature::DSDT {
            // SAFETY: `read_sdt` validates header and full extent via `allowed`.
            let header = unsafe { read_sdt(target, allowed, to_virt) }?;
            if header.signature != Signature::DSDT {
                return None;
            }
        } else if target != 0 {
            // FACS has a signature and length but is not an SDT.
            let prefix = table_ptr::<[u8; 8]>(target, 8, allowed, to_virt)?;
            // SAFETY: `table_ptr` checked the 8-byte FACS prefix via `allowed`.
            let bytes = unsafe { prefix.as_ref() };
            let len = u32::from_le_bytes(bytes[4..].try_into().ok()?) as usize;
            if bytes[..4] != *b"FACS" || len < size_of::<Facs>() {
                return None;
            }
            table_ptr::<u8>(target, len, allowed, to_virt)?;
        }
    }
    Some(())
}

fn valid_checksum(bytes: &[u8]) -> Option<()> {
    (bytes.iter().fold(0u8, |sum, &byte| sum.wrapping_add(byte)) == 0).then_some(())
}

#[cfg(test)]
fn checksum(bytes: &[u8]) -> u8 {
    bytes.iter().fold(0u8, |sum, &byte| sum.wrapping_sub(byte))
}

#[cfg(test)]
pub(crate) fn init_test_rsdp_xsdt(
    rsdp: &mut [u8; 36],
    xsdt: &mut [u8; 44],
    xsdt_addr: u64,
    child_addr: u64,
) {
    xsdt.fill(0);
    xsdt[..4].copy_from_slice(b"XSDT");
    xsdt[4..8].copy_from_slice(&44u32.to_le_bytes());
    xsdt[36..].copy_from_slice(&child_addr.to_le_bytes());
    xsdt[9] = checksum(xsdt);

    rsdp.fill(0);
    rsdp[..8].copy_from_slice(b"RSD PTR ");
    rsdp[9..15].copy_from_slice(b"BOCHS ");
    rsdp[15] = 2;
    rsdp[20..24].copy_from_slice(&36u32.to_le_bytes());
    rsdp[24..32].copy_from_slice(&xsdt_addr.to_le_bytes());
    rsdp[8] = checksum(&rsdp[..20]);
    rsdp[32] = checksum(rsdp);
}

#[cfg(test)]
pub(crate) fn init_test_fadt(
    buf: &mut [u8],
    revision: u8,
    legacy_dsdt: u32,
    ext_dsdt: u64,
    legacy_facs: u32,
    ext_facs: u64,
) {
    let len = buf.len() as u32;
    buf.fill(0);
    buf[..4].copy_from_slice(b"FACP");
    buf[4..8].copy_from_slice(&len.to_le_bytes());
    buf[offset_of!(SdtHeader, revision)] = revision;
    let (ld, lf) = (
        offset_of!(Fadt, dsdt_address),
        offset_of!(Fadt, firmware_ctrl),
    );
    buf[ld..ld + 4].copy_from_slice(&legacy_dsdt.to_le_bytes());
    buf[lf..lf + 4].copy_from_slice(&legacy_facs.to_le_bytes());
    let (xd, xf) = (
        offset_of!(Fadt, x_dsdt_address),
        offset_of!(Fadt, x_firmware_ctrl),
    );
    if buf.len() >= xd + 8 {
        buf[xd..xd + 8].copy_from_slice(&ext_dsdt.to_le_bytes());
    }
    if buf.len() >= xf + 8 {
        buf[xf..xf + 8].copy_from_slice(&ext_facs.to_le_bytes());
    }
    buf[9] = checksum(buf);
}

#[cfg(test)]
pub(crate) fn init_test_tables(rsdp: &mut [u8; 36], xsdt: &mut [u8; 44], apic: &mut [u8; 44]) {
    apic[..4].copy_from_slice(b"APIC");
    apic[4..8].copy_from_slice(&44u32.to_le_bytes());
    apic[9] = checksum(apic);
    let xsdt_addr = xsdt.as_ptr() as u64;
    init_test_rsdp_xsdt(rsdp, xsdt, xsdt_addr, apic.as_ptr() as u64);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn legacy_rsdp_at_page_end_does_not_claim_the_next_page() {
        let mut legacy = [0u8; 20];
        legacy[..8].copy_from_slice(b"RSD PTR ");
        legacy[16..20].copy_from_slice(&0x3000u32.to_le_bytes());
        let address = 0xfe0;
        let uart_pages = 0x1000..0x2000;
        let allowed = |addr: usize, len: usize| {
            addr.checked_add(len)
                .is_some_and(|end| !crate::mem::overlaps(&uart_pages, &(addr..end)))
        };
        // SAFETY: the fixture backs exactly an ACPI 1.0 descriptor.
        let rsdp = unsafe { read_rsdp(address, &allowed, &|_| legacy.as_ptr().cast_mut()) }
            .expect("the 20-byte legacy RSDP fits in its own page");
        assert_eq!(rsdp_root(&rsdp).unwrap(), (0x3000, 4));

        let mut extended = [0u8; size_of::<Rsdp>()];
        extended[..legacy.len()].copy_from_slice(&legacy);
        extended[15] = 2;
        // SAFETY: the fixture backs the full ACPI 2.0 descriptor.
        assert!(
            unsafe { read_rsdp(address, &allowed, &|_| extended.as_ptr().cast_mut()) }.is_none()
        );
    }

    #[test]
    fn rsdp_keeps_legacy_firmware_compatibility() {
        let mut bytes = [0u8; core::mem::size_of::<Rsdp>()];
        bytes[..8].copy_from_slice(b"RSD PTR ");
        bytes[16..20].copy_from_slice(&0x1000u32.to_le_bytes());

        for oem_byte in [0, 0xff] {
            bytes[9] = oem_byte;
            // SAFETY: Rsdp is packed and contains only integer fields.
            let rsdp = unsafe { &*bytes.as_ptr().cast::<Rsdp>() };
            assert_eq!(rsdp_root(rsdp).unwrap(), (0x1000, 4));
        }

        bytes[0] = 0;
        // SAFETY: Rsdp is packed and contains only integer fields.
        let rsdp = unsafe { &*bytes.as_ptr().cast::<Rsdp>() };
        assert!(matches!(
            rsdp_root(rsdp),
            Err(AcpiError::RsdpIncorrectSignature)
        ));
    }

    #[test]
    fn cold_console_validation_keeps_legacy_rsdt_without_warm_restrictions() {
        let mut apic = [0u8; 44];
        apic[..4].copy_from_slice(b"APIC");
        apic[4..8].copy_from_slice(&44u32.to_le_bytes());
        let mut rsdt = [0u8; 40];
        rsdt[..4].copy_from_slice(b"RSDT");
        rsdt[4..8].copy_from_slice(&40u32.to_le_bytes());
        const RSDT_PA: usize = 0x2000;
        const APIC_PA: usize = 0x3000;
        const RSDP_PA: usize = 0x1000;
        rsdt[36..40].copy_from_slice(&(APIC_PA as u32).to_le_bytes());

        let mut rsdp = [0u8; 20];
        rsdp[..8].copy_from_slice(b"RSD PTR ");
        rsdp[16..20].copy_from_slice(&(RSDT_PA as u32).to_le_bytes());

        let to_virt = |addr| match addr {
            RSDP_PA => rsdp.as_ptr().cast_mut(),
            RSDT_PA => rsdt.as_ptr().cast_mut(),
            APIC_PA => apic.as_ptr().cast_mut(),
            _ => core::ptr::null_mut(),
        };
        // Cold console check accepts ACPI 1.0 RSDT without checksums, while rejecting UART overlap.
        let uart_clear = 0x5000..0x6000;
        let uart_hit = 0x3000..0x4000;
        // SAFETY: synthetic low addresses map to live stack tables.
        assert!(
            unsafe {
                validate_tables_with(
                    RSDP_PA,
                    false,
                    |addr, len| {
                        addr.checked_add(len)
                            .is_some_and(|end| !crate::mem::overlaps(&uart_clear, &(addr..end)))
                    },
                    to_virt,
                )
            }
            .is_some()
        );
        // SAFETY: synthetic low addresses map to live stack tables.
        assert!(
            unsafe {
                validate_tables_with(
                    RSDP_PA,
                    false,
                    |addr, len| {
                        addr.checked_add(len)
                            .is_some_and(|end| !crate::mem::overlaps(&uart_hit, &(addr..end)))
                    },
                    to_virt,
                )
            }
            .is_none()
        );
        // Warm mode still rejects ACPI 1.0 RSDT.
        // SAFETY: synthetic low addresses map to live stack tables.
        assert!(unsafe { validate_tables_with(RSDP_PA, true, |_, _| true, to_virt) }.is_none());
    }

    #[test]
    fn cold_console_short_rev2_fadt_falls_back_to_legacy_while_warm_rejects() {
        const RSDP_PA: usize = 0x1000;
        const XSDT_PA: usize = 0x2000;
        const FADT_PA: usize = 0x3000;
        const LEGACY_DSDT: u32 = 0x4000;
        const LEGACY_FACS: u32 = 0x5000;

        let mut dsdt = [0u8; 48];
        dsdt[..4].copy_from_slice(b"DSDT");
        dsdt[4..8].copy_from_slice(&48u32.to_le_bytes());
        dsdt[9] = checksum(&dsdt);

        let mut facs = [0u8; 64];
        facs[..4].copy_from_slice(b"FACS");
        facs[4..8].copy_from_slice(&64u32.to_le_bytes());

        // Short revision-2 FADT (116 bytes) ends before 64-bit x_firmware_ctrl / x_dsdt_address.
        let mut short_fadt = [0u8; 116];
        init_test_fadt(&mut short_fadt, 2, LEGACY_DSDT, 0, LEGACY_FACS, 0);
        let (mut rsdp, mut xsdt) = ([0u8; 36], [0u8; 44]);
        init_test_rsdp_xsdt(&mut rsdp, &mut xsdt, XSDT_PA as u64, FADT_PA as u64);

        let to_virt = |addr| match addr {
            RSDP_PA => rsdp.as_ptr().cast_mut(),
            XSDT_PA => xsdt.as_ptr().cast_mut(),
            FADT_PA => short_fadt.as_ptr().cast_mut(),
            a if a == LEGACY_DSDT as usize => dsdt.as_ptr().cast_mut(),
            a if a == LEGACY_FACS as usize => facs.as_ptr().cast_mut(),
            _ => core::ptr::null_mut(),
        };

        let outside = |uart: core::ops::Range<usize>| {
            move |addr: usize, len: usize| {
                addr.checked_add(len)
                    .is_some_and(|end| !crate::mem::overlaps(&uart, &(addr..end)))
            }
        };

        // Cold console validation falls back to legacy 32-bit DSDT/FACS pointers.
        // SAFETY: synthetic low addresses map to live stack fixtures.
        assert!(
            unsafe { validate_tables_with(RSDP_PA, false, outside(0x9000..0xa000), to_virt) }
                .is_some()
        );
        // SAFETY: synthetic low addresses map to live stack fixtures.
        assert!(
            unsafe { validate_tables_with(RSDP_PA, false, outside(0x4000..0x5000), to_virt) }
                .is_none()
        );
        // SAFETY: synthetic low addresses map to live stack fixtures.
        assert!(
            unsafe { validate_tables_with(RSDP_PA, false, outside(0x5000..0x6000), to_virt) }
                .is_none()
        );
        // Warm validation keeps rejecting truncated revision-2 FADTs.
        // SAFETY: synthetic low addresses map to live stack fixtures.
        assert!(unsafe { validate_tables_with(RSDP_PA, true, |_, _| true, to_virt) }.is_none());
    }

    #[test]
    fn warm_acpi_validates_reserved_rsdp_and_xsdt() {
        let mut xsdt = [0u8; 44];
        let mut rsdp = [0u8; 36];
        let mut apic = [0u8; 44];
        init_test_tables(&mut rsdp, &mut xsdt, &mut apic);

        let check_warm_acpi = |rsdp: &[u8], xsdt: &[u8], apic: &[u8]| {
            let reserved = |start: usize, len: usize| {
                [rsdp, xsdt, apic]
                    .iter()
                    .any(|table| start == table.as_ptr() as usize && len <= table.len())
            };
            // SAFETY: the stack fixtures back the complete tables and `reserved`
            // bounds direct reads to their extents on any host architecture.
            unsafe {
                validate_tables_with(rsdp.as_ptr() as usize, true, reserved, |addr| {
                    addr as *mut u8
                })
            }
        };
        assert!(check_warm_acpi(&rsdp, &xsdt, &apic).is_some());
        let mut broken = rsdp;
        broken[8] = broken[8].wrapping_add(1);
        broken[32] = broken[32].wrapping_sub(1);
        assert!(check_warm_acpi(&broken, &xsdt, &apic).is_none());
        let mut bad_ext = rsdp;
        bad_ext[32] ^= 1;
        assert!(check_warm_acpi(&bad_ext, &xsdt, &apic).is_none());
        assert!(check_warm_acpi(&rsdp, &xsdt[..43], &apic).is_none());

        rsdp[9] = 0xff;
        rsdp[8] = 0;
        rsdp[8] = checksum(&rsdp[..LEGACY_RSDP_LEN]);
        assert!(check_warm_acpi(&rsdp, &xsdt, &apic).is_some());
        let mut broken_oem = rsdp;
        broken_oem[8] = broken_oem[8].wrapping_add(1);
        broken_oem[32] = broken_oem[32].wrapping_sub(1);
        assert!(check_warm_acpi(&broken_oem, &xsdt, &apic).is_none());
        rsdp[32] ^= 1;
        assert!(check_warm_acpi(&rsdp, &xsdt, &apic).is_none());
        rsdp[32] ^= 1;

        assert!(check_warm_acpi(&rsdp, &xsdt, &apic[..35]).is_none());
        assert!(check_warm_acpi(&rsdp, &xsdt, &apic[..43]).is_none());
        xsdt[9] ^= 1;
        assert!(check_warm_acpi(&rsdp, &xsdt, &apic).is_none());
        xsdt[36..].fill(0);
        xsdt[9] = 0;
        xsdt[9] = checksum(&xsdt);
        assert!(check_warm_acpi(&rsdp, &xsdt, &apic).is_none());

        let mut second = [0u8; 44];
        second[..4].copy_from_slice(b"MCFG");
        second[4..8].copy_from_slice(&44u32.to_le_bytes());
        second[9] = checksum(&second);
        let mut xsdt2 = [0u8; 52];
        xsdt2[..4].copy_from_slice(b"XSDT");
        xsdt2[4..8].copy_from_slice(&52u32.to_le_bytes());
        xsdt2[36..44].copy_from_slice(&(apic.as_ptr() as u64).to_le_bytes());
        xsdt2[44..52].copy_from_slice(&(second.as_ptr() as u64).to_le_bytes());
        xsdt2[9] = checksum(&xsdt2);
        let mut rsdp2 = rsdp;
        rsdp2[24..32].copy_from_slice(&(xsdt2.as_ptr() as u64).to_le_bytes());
        rsdp2[32] = 0;
        rsdp2[32] = checksum(&rsdp2);
        let check_two = |second_view: &[u8]| {
            let touched = core::cell::Cell::new(false);
            let reserved = |start: usize, len: usize| {
                [&rsdp2[..], &xsdt2[..], &apic[..], second_view]
                    .iter()
                    .any(|table| start == table.as_ptr() as usize && len <= table.len())
            };
            // SAFETY: stack fixtures back all tables; denied headers abort before reading.
            let ok = unsafe {
                validate_tables_with(rsdp2.as_ptr() as usize, true, reserved, |addr| {
                    if addr == second.as_ptr() as usize {
                        touched.set(true);
                    }
                    addr as *mut u8
                })
            };
            (ok.is_some(), touched.get())
        };
        assert_eq!(check_two(&second[..35]), (false, false));
        assert_eq!(check_two(&second[..43]), (false, true));
        assert_eq!(check_two(&second), (true, true));
    }

    #[test]
    fn warm_acpi_validates_fadt_indirect_tables() {
        let mut dsdt = [0u8; 48];
        dsdt[..4].copy_from_slice(b"DSDT");
        dsdt[4..8].copy_from_slice(&48u32.to_le_bytes());
        dsdt[9] = checksum(&dsdt);

        let mut facs = [0u8; 64];
        facs[..4].copy_from_slice(b"FACS");
        facs[4..8].copy_from_slice(&64u32.to_le_bytes());

        let check = |fadt: &[u8], dsdt_view: &[u8], facs_view: &[u8]| {
            let (mut rsdp, mut xsdt) = ([0u8; 36], [0u8; 44]);
            let xsdt_addr = xsdt.as_ptr() as u64;
            init_test_rsdp_xsdt(&mut rsdp, &mut xsdt, xsdt_addr, fadt.as_ptr() as u64);
            let (dsdt_hit, facs_hit) = (core::cell::Cell::new(false), core::cell::Cell::new(false));
            let (dsdt_addr, facs_addr) = (dsdt_view.as_ptr() as usize, facs_view.as_ptr() as usize);
            let reserved = |start: usize, len: usize| {
                [&rsdp[..], &xsdt[..], fadt, dsdt_view, facs_view]
                    .iter()
                    .any(|t| !t.is_empty() && start == t.as_ptr() as usize && len <= t.len())
            };
            // SAFETY: stack fixtures back all permitted slices; denied headers are never read.
            let ok = unsafe {
                validate_tables_with(rsdp.as_ptr() as usize, true, reserved, |addr| {
                    if addr == dsdt_addr {
                        dsdt_hit.set(true);
                    }
                    if addr == facs_addr {
                        facs_hit.set(true);
                    }
                    addr as *mut u8
                })
            };
            (ok.is_some(), dsdt_hit.get(), facs_hit.get())
        };

        let (dsdt_u64, facs_u64) = (dsdt.as_ptr() as u64, facs.as_ptr() as u64);
        let mut fadt = [0u8; size_of::<Fadt>()];

        init_test_fadt(&mut fadt, 2, 0xdead_beef, dsdt_u64, 0xbadc_afe0, facs_u64);
        assert_eq!(check(&fadt, &dsdt, &facs), (true, true, true));
        assert_eq!(check(&fadt, &dsdt[..35], &facs), (false, false, false));
        assert_eq!(check(&fadt, &dsdt[..47], &facs), (false, true, false));
        assert_eq!(check(&fadt, &dsdt, &facs[..7]), (false, true, false));
        assert_eq!(check(&fadt, &dsdt, &facs[..63]), (false, true, true));

        let mut bad_dsdt = dsdt;
        bad_dsdt[..4].copy_from_slice(b"XXXX");
        init_test_fadt(&mut fadt, 2, 0, bad_dsdt.as_ptr() as u64, 0, facs_u64);
        assert_eq!(check(&fadt, &bad_dsdt, &facs), (false, true, false));
        bad_dsdt = dsdt;
        bad_dsdt[4..8].copy_from_slice(&35u32.to_le_bytes());
        init_test_fadt(&mut fadt, 2, 0, bad_dsdt.as_ptr() as u64, 0, facs_u64);
        assert_eq!(check(&fadt, &bad_dsdt, &facs), (false, true, false));

        let mut bad_facs = facs;
        bad_facs[..4].copy_from_slice(b"XXXX");
        init_test_fadt(&mut fadt, 2, 0, dsdt_u64, 0, bad_facs.as_ptr() as u64);
        assert_eq!(check(&fadt, &dsdt, &bad_facs), (false, true, true));
        bad_facs = facs;
        bad_facs[4..8].copy_from_slice(&63u32.to_le_bytes());
        init_test_fadt(&mut fadt, 2, 0, dsdt_u64, 0, bad_facs.as_ptr() as u64);
        assert_eq!(check(&fadt, &dsdt, &bad_facs), (false, true, true));

        init_test_fadt(&mut fadt, 1, 0xdead_beef, dsdt_u64, 0xbadc_afe0, facs_u64);
        assert_eq!(check(&fadt, &dsdt, &facs), (false, false, false));

        init_test_fadt(&mut fadt, 2, 0, dsdt_u64, 0, 0);
        assert_eq!(check(&fadt, &dsdt, &[]), (true, true, false));
        init_test_fadt(&mut fadt, 2, 0, 0, 0, facs_u64);
        assert_eq!(check(&fadt, &dsdt, &facs), (false, false, false));

        let mut short_fadt = [0u8; 116];
        init_test_fadt(&mut short_fadt, 2, 0x1000_0000, 0, 0x2000_0000, 0);
        assert_eq!(check(&short_fadt, &dsdt, &facs), (false, false, false));

        const LEGACY_DSDT: u32 = 0x1000_0000;
        const LEGACY_FACS: u32 = 0x2000_0000;
        for (is_short, rev, ext_d, ext_f) in [
            (false, 2, 0, 0),
            (false, 1, 0xdead_beef_u64, 0xbadc_afe0_u64),
            (true, 1, 0, 0),
        ] {
            let buf = if is_short {
                &mut short_fadt[..]
            } else {
                &mut fadt[..]
            };
            init_test_fadt(buf, rev, LEGACY_DSDT, ext_d, LEGACY_FACS, ext_f);
            let (mut rsdp, mut xsdt) = ([0u8; 36], [0u8; 44]);
            let xsdt_addr = xsdt.as_ptr() as u64;
            init_test_rsdp_xsdt(&mut rsdp, &mut xsdt, xsdt_addr, buf.as_ptr() as u64);
            for (facs_len, expected) in [(facs.len(), true), (facs.len() - 1, false)] {
                let facs_hit = core::cell::Cell::new(false);
                let reserved = |start: usize, len: usize| {
                    (start == rsdp.as_ptr() as usize && len <= rsdp.len())
                        || (start == xsdt.as_ptr() as usize && len <= xsdt.len())
                        || (start == buf.as_ptr() as usize && len <= buf.len())
                        || (start == LEGACY_DSDT as usize && len <= dsdt.len())
                        || (start == LEGACY_FACS as usize && len <= facs_len)
                };
                // SAFETY: synthetic 32-bit addresses resolve to live stack fixtures.
                let ok =
                    unsafe {
                        validate_tables_with(rsdp.as_ptr() as usize, true, reserved, |addr| {
                            match addr {
                                a if a == LEGACY_DSDT as usize => dsdt.as_ptr().cast_mut(),
                                a if a == LEGACY_FACS as usize => {
                                    facs_hit.set(true);
                                    facs.as_ptr().cast_mut()
                                }
                                _ => addr as *mut u8,
                            }
                        })
                    };
                assert_eq!((ok.is_some(), facs_hit.get()), (expected, true));
            }
        }
    }
}
