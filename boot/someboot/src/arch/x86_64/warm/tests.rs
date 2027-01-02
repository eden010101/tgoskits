use super::{
    X86WarmHandoff,
    q35::{
        BootEnvironment, INVALID, Q35Layout, WarmImage, append_previous, build_record,
        check_boot_memory, prepare as prepare_q35, validate_environment,
    },
    receive::{self, validate},
};
use crate::{
    acpi,
    boot_resources::{AllocationSnapshot, PhysicalRange, ResourceSnapshot},
    cmdline,
    handoff::{
        ApplicationMetadata, HandoffError, HandoffSpec,
        memory::BootMap,
        protocol::{FirmwareDisplay, HandoffRecord, MemoryRegion, memory_kind},
        received,
    },
    mem::{MemoryCache, MemoryDescriptor, MemoryMapping, MemoryType},
};

#[test]
fn warm_transfer_checks_all_live_ranges_before_commit() {
    let mut record = HandoffRecord::empty();
    record.caller_image = PhysicalRange::new(0x80000, 0x1000);
    record.image = PhysicalRange::new(0x40000, 0x3000);
    record.allocation_count = 1;
    record.allocations[0] = AllocationSnapshot {
        resource_id: 1,
        range: record.image,
    };
    let region = MemoryRegion::new;
    record.memory_map_len = 4;
    record.memory_map[..4].copy_from_slice(&[
        region(0x2000, 0x1e000, memory_kind::RESERVED),
        region(0, 0x2000, memory_kind::RESERVED),
        region(0x20000, 0x20000, memory_kind::FREE),
        region(0x40000, 0x3000, memory_kind::BOOT_DATA),
    ]);
    let check = |record: &HandoffRecord, info, rsdp, top: u64, entry| {
        let stack = PhysicalRange::new(top - 0x10000, 0x10000);
        X86WarmHandoff::prepare(record, info, rsdp, stack, entry)
    };
    for (info, rsdp, top, entry) in [
        (0x1001, 0x9000, 0x20000, 0x40150),
        (0x1000, 0x1000, 0x20000, 0x40150),
        (0x1000, 0x1fff0, 0x20000, 0x40150),
        (0x1000, 0x9000, 0x20010, 0x40150),
        (0x1000, 0x9000, 0x1fff8, 0x40150),
        (0x1000, 0x9000, 0x20000, 0x43000),
        (0x1000, u64::MAX, 0x20000, 0x40150),
    ] {
        let result = check(&record, info, rsdp, top, entry);
        assert_eq!(result.err(), Some(HandoffError::InvalidTarget));
    }
    let plan = check(&record, 0x1000, 0x9000, 0x20000, 0x40150).unwrap();
    assert_eq!((plan.entry, plan.stack_top), (0x40150, 0x20000));
    assert_eq!((plan.record, plan.rsdp), (0x1000, 0x9000));

    // The stack spans two out-of-order temporary regions.
    record.memory_map[0] = region(0x18000, 0x8000, memory_kind::RECLAIMABLE);
    record.memory_map[4] = region(0x10000, 0x8000, memory_kind::RECLAIMABLE);
    record.memory_map_len = 5;
    record.memory_map[1] = region(0x1000, 0x7000, memory_kind::RECLAIMABLE);
    record.memory_map[2] = region(0x8000, 0x8000, memory_kind::RESERVED);
    assert!(check(&record, 0x1000, 0x9000, 0x20000, 0x40150).is_ok());
    assert!(check(&record, 0x1000, 0x7000, 0x20000, 0x40150).is_err());
    record.display = FirmwareDisplay {
        base: 0xa000,
        length: 4096,
        width: 32,
        height: 32,
        stride: 128,
        fourcc: rdif_image_core::FourCc::XRGB8888.0,
    };
    record.validate().unwrap();
    let result = check(&record, 0x1000, 0x9000, 0x20000, 0x40150);
    assert_eq!(result.err(), Some(HandoffError::InvalidProtocol));
    record.display = FirmwareDisplay::default();
    // KIMAGE also projects to RECLAIMABLE but is not a transition lease.
    record.memory_map[1].kind = memory_kind::KIMAGE;
    assert!(check(&record, 0x1000, 0x9000, 0x20000, 0x40150).is_err());
}

#[test]
fn q35_layout_rejects_out_of_bounds_misaligned_and_overlapping_ranges() {
    let valid = WarmImage {
        bank: PhysicalRange::new(0x80_0000, 0x21_0000),
        image: PhysicalRange::new(0xa0_0000, 0x4000),
        archive: PhysicalRange::new(0xa0_4000, 0x1001),
        entry: 0xa0_0100,
        cmdline: "",
    };
    let layout = Q35Layout::new(&valid).unwrap();
    assert_eq!(layout.record.start, 0x81_0000);
    assert_eq!(layout.stack, PhysicalRange::new(0x90_0000, 0x10_0000));

    for bad in [
        // Bank crosses 2 GiB limit or overflows.
        WarmImage {
            bank: PhysicalRange::new(0x7fe0_0000, 0x21_0000),
            image: PhysicalRange::new(0x8000_0000, 0x4000),
            archive: PhysicalRange::default(),
            entry: 0x8000_0100,
            cmdline: "",
        },
        // Bank start is not 2 MiB aligned.
        WarmImage {
            bank: PhysicalRange::new(0x80_1000, 0x21_0000),
            image: PhysicalRange::new(0xa0_1000, 0x4000),
            archive: PhysicalRange::default(),
            entry: 0xa0_1100,
            cmdline: "",
        },
        // Bank is too small for the 2 MiB transition prefix.
        WarmImage {
            bank: PhysicalRange::new(0x80_0000, 0x1f_0000),
            image: PhysicalRange::new(0xa0_0000, 0x4000),
            archive: PhysicalRange::default(),
            entry: 0xa0_0100,
            cmdline: "",
        },
        // Image does not start at bank + 2 MiB.
        WarmImage {
            image: PhysicalRange::new(0xa0_1000, 0x4000),
            archive: PhysicalRange::default(),
            ..valid
        },
        // Archive overlaps image.
        WarmImage {
            archive: PhysicalRange::new(0xa0_3000, 0x1000),
            ..valid
        },
        // Page-aligned archive overflows the bank end.
        WarmImage {
            archive: PhysicalRange::new(0xa0_f000, 0x1001),
            ..valid
        },
        // Archive length overflows page rounding.
        WarmImage {
            archive: PhysicalRange::new(0xa0_4000, u64::MAX),
            ..valid
        },
    ] {
        assert_eq!(Q35Layout::new(&bad).err(), Some(INVALID));
    }
}

#[test]
fn bank_removes_only_owned_pages_and_defers_both_sides() {
    use memory_kind::{MMIO, RECLAIMABLE, RESERVED};

    let bank = PhysicalRange::new(0x4000, 0x4000);
    let region = MemoryDescriptor::new_with_range;
    let mut entries = [
        region(0x1000..0x2000, MemoryType::Reserved),
        region(0x2000..0x3000, MemoryType::BootData),
        region(0x3000..0x6000, MemoryType::Free),
        region(0x6000..0xa000, MemoryType::Free),
        region(0xa000..0xb000, MemoryType::Mmio),
    ];
    let mut record = HandoffRecord::empty();
    append_previous(&mut record, bank, &entries).unwrap();
    assert_eq!(record.memory_map_len, 4);
    for (r, (start, len, kind)) in record.memory_map[..4].iter().zip([
        (0x1000, 0x1000, RESERVED),
        (0x2000, 0x2000, RECLAIMABLE),
        (0x8000, 0x2000, RECLAIMABLE),
        (0xa000, 0x1000, MMIO),
    ]) {
        assert_eq!((r.range.start, r.range.len, r.kind), (start, len, kind));
    }
    for (start, kind) in [
        (0x7000, MemoryType::Free),
        (0x5000, MemoryType::Free),
        (0x6000, MemoryType::Reserved),
        (0x6000, MemoryType::BootData),
    ] {
        entries[3] = region(start..0xa000, kind);
        assert!(append_previous(&mut HandoffRecord::empty(), bank, &entries).is_err());
    }

    entries[3] = region(0x6000..0xa000, MemoryType::Free);
    entries[4] = region(0xa000..0xb000, MemoryType::Reserved);
    entries[4].mapping = MemoryMapping::NoMap;
    assert!(append_previous(&mut HandoffRecord::empty(), bank, &entries).is_err());

    entries[4] = region(0xa000..0xb000, MemoryType::FirmwareRuntime);
    for (cache, expected) in [
        (MemoryCache::Device, Ok(MMIO)),
        (MemoryCache::Normal, Ok(RESERVED)),
        (MemoryCache::Uncached, Err(INVALID)),
    ] {
        entries[4].mapping = MemoryMapping::Mapped {
            cache,
            writable: false,
            executable: false,
        };
        let mut record = HandoffRecord::empty();
        let result = append_previous(&mut record, bank, &entries);
        assert_eq!(result.map(|_| record.memory_map[3].kind), expected);
    }
}

#[test]
fn q35_empty_cmdline_clears_builtin_fallback() {
    extern crate std;

    use page_table_generic::{PhysAddr, VirtAddr};

    const CHILD: &str = "SOMEBOOT_TEST_Q35_EMPTY_CMDLINE";
    let Some(expected) = std::env::var_os(CHILD) else {
        assert!(!cmdline::has_handoff_cmdline());
        assert_eq!(cmdline::cmdline(), option_env!("KERNEL_BUILTIN_CMDLINE"));
        for expected in ["", "console=ttyS0"] {
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .env(CHILD, expected)
                .args([
                    "--exact",
                    "arch::warm::tests::q35_empty_cmdline_clears_builtin_fallback",
                    "--nocapture",
                ])
                .output()
                .unwrap();
            assert!(output.status.success(), "{output:?}");
            let stdout = std::string::String::from_utf8_lossy(&output.stdout);
            assert!(stdout.contains("1 passed"), "{output:?}");
        }
        return;
    };
    let expected = expected.to_str().unwrap();

    #[repr(C, align(4096))]
    struct Tables([u8; 36], [u8; 44], [u8; 44]);
    let mut tables = Tables([0; 36], [0; 44], [0; 44]);
    acpi::init_test_tables(&mut tables.0, &mut tables.1, &mut tables.2);
    let rsdp = tables.0.as_ptr() as usize;
    let mut record = HandoffRecord::empty();
    let start = core::ptr::from_ref(&record) as usize;
    let end = (start + size_of::<HandoffRecord>()).next_multiple_of(4096);
    let region = MemoryDescriptor::new_with_range;
    let mut descriptors = [
        region(0x10_0000..0x40_0000, MemoryType::KImage),
        region(0x40_0000..0x200_0000, MemoryType::Free),
        region((start & !4095)..end, MemoryType::Reserved),
        region(rsdp..rsdp + size_of::<Tables>(), MemoryType::Reserved),
    ];
    descriptors.sort_unstable_by_key(|desc| desc.physical_start);

    let image = WarmImage {
        bank: PhysicalRange::new(0x80_0000, 0x21_0000),
        image: PhysicalRange::new(0xa0_0000, 0xb000),
        archive: PhysicalRange::default(),
        entry: 0xa0_0100,
        cmdline: expected,
    };
    let env = BootEnvironment {
        caller: PhysicalRange::new(0x20_0000, 0x10_0000),
        rsdp,
        cpu_count: 1,
        memory: &descriptors,
    };
    record.set_cmdline("stale=1").unwrap();
    validate_environment(&env).unwrap();
    let layout = Q35Layout::new(&image).unwrap();
    build_record(&mut record, &image, &env, &layout).unwrap();
    let (_plan, map) = X86WarmHandoff::prepare_with_map(
        &record,
        layout.record.start,
        env.rsdp as u64,
        layout.stack,
        image.entry,
    )
    .unwrap();
    check_boot_memory(&map).unwrap();
    assert_eq!(record.cmdline(), Ok(expected));
    assert!(!cmdline::has_handoff_cmdline());
    assert!(!received::has_pending_takeover());

    let info = crate::entry::PrimaryCpuInitInfo {
        kernel_start: PhysAddr::from_usize(image.image.start as usize),
        kernel_end: PhysAddr::from_usize(image.image.end().unwrap() as usize),
        kernel_start_link: VirtAddr::from_usize(image.image.start as usize),
    };
    // SAFETY: The isolated child publishes once while the initialized record
    // and ACPI tables remain readable and immutable at their reserved addresses.
    let map = unsafe { receive::receive(&record, rsdp, &info) };
    check_boot_memory(&map).unwrap();
    assert!(cmdline::has_handoff_cmdline());
    assert_eq!(cmdline::cmdline(), Some(expected));
    assert!(received::has_pending_takeover());
}

#[test]
fn q35_requires_one_contiguous_early_free_gap_inside_bank() {
    use memory_kind::{FREE, RECLAIMABLE};

    const RSDP_PA: usize = 0x1000;
    const XSDT_PA: usize = 0x2000;
    const APIC_PA: usize = 0x3000;

    let mut apic = [0u8; 44];
    apic[..4].copy_from_slice(b"APIC");
    apic[4..8].copy_from_slice(&44u32.to_le_bytes());
    let (mut rsdp, mut xsdt) = ([0u8; 36], [0u8; 44]);
    acpi::init_test_rsdp_xsdt(&mut rsdp, &mut xsdt, XSDT_PA as u64, APIC_PA as u64);

    let bank = PhysicalRange::new(0x80_0000, 0x21_0000);
    let caller = PhysicalRange::new(0x20_0000, 0x10_0000);
    let entries = [
        MemoryDescriptor::new_with_range(0..0x10_0000, MemoryType::Reserved),
        MemoryDescriptor::new_with_range(0x10_0000..0x40_0000, MemoryType::KImage),
        MemoryDescriptor::new_with_range(0x40_0000..0x200_0000, MemoryType::Free),
        MemoryDescriptor::new_with_range(0xfec0_0000..0xfec0_1000, MemoryType::Mmio),
    ];
    let plan = |image_len, archive| {
        let mut record = HandoffRecord::empty();
        let image = WarmImage {
            bank,
            image: PhysicalRange::new(0xa0_0000, image_len),
            archive,
            entry: 0xa0_0100,
            cmdline: "console=ttyS0",
        };
        let env = BootEnvironment {
            caller,
            rsdp: RSDP_PA,
            cpu_count: 1,
            memory: &entries,
        };
        // SAFETY: synthetic low addresses map to live stack tables for validation.
        let handoff = unsafe {
            prepare_q35(&mut record, image, env, |addr| match addr {
                RSDP_PA => rsdp.as_ptr().cast_mut(),
                XSDT_PA => xsdt.as_ptr().cast_mut(),
                APIC_PA => apic.as_ptr().cast_mut(),
                _ => core::ptr::null_mut(),
            })
        }?;
        let (_, map) = record.validate_with_map()?;
        Ok::<_, HandoffError>((handoff, map.unwrap()))
    };
    for (image_len, archive) in [
        (0x1_0000, PhysicalRange::default()),
        (0xe000, PhysicalRange::new(0xa0_e000, 0x1001)),
        (0xa000, PhysicalRange::new(0xa0_c000, 0x1001)),
    ] {
        assert_eq!(plan(image_len, archive).err(), Some(INVALID));
    }

    let split = BootMap::from_regions(&[
        MemoryRegion::new(0x40_0000, 0x2000, FREE),
        MemoryRegion::new(0x40_3000, 0x2000, FREE),
    ])
    .unwrap();
    assert_eq!(check_boot_memory(&split), Err(INVALID));

    let (_, map) = plan(0xb000, PhysicalRange::new(0xa0_e000, 0x1001)).unwrap();
    assert!(check_boot_memory(&map).is_ok());
    let mut free = map.regions[..map.len]
        .iter()
        .filter(|r| r.kind == FREE)
        .map(|r| r.range);
    assert_eq!(free.next(), Some(PhysicalRange::new(0xa0_b000, 0x3000)));
    assert_eq!(free.next(), None);
    assert!(map.contains_kind(0x40_0000, 0x40_0000, RECLAIMABLE));
    assert!(map.contains_kind(0x80_0000, 0x20_0000, RECLAIMABLE));
    assert!(map.contains_kind(0xa1_0000, 0x15f_0000, RECLAIMABLE));

    // Tail free space works with no archive or after an undersized gap.
    for (image_len, archive, expected) in [
        (
            0xd000,
            PhysicalRange::default(),
            &[PhysicalRange::new(0xa0_d000, 0x3000)][..],
        ),
        (
            0xa000,
            PhysicalRange::new(0xa0_c000, 0x1000),
            &[
                PhysicalRange::new(0xa0_a000, 0x2000),
                PhysicalRange::new(0xa0_d000, 0x3000),
            ][..],
        ),
    ] {
        let (_, map) = plan(image_len, archive).unwrap();
        let mut free = map.regions[..map.len]
            .iter()
            .filter(|r| r.kind == FREE)
            .map(|r| r.range);
        for want in expected {
            assert_eq!(free.next(), Some(*want));
        }
        assert_eq!(free.next(), None);
        assert!(map.contains_kind(0x40_0000, 0x40_0000, RECLAIMABLE));
        assert!(map.contains_kind(0x80_0000, 0x20_0000, RECLAIMABLE));
        assert!(map.contains_kind(0xa1_0000, 0x15f_0000, RECLAIMABLE));
    }
}

#[test]
fn q35_retained_rejects_fadt_indirect_tables_in_bank_or_reclaimable() {
    let mut dsdt = [0u8; 64];
    dsdt[..4].copy_from_slice(b"DSDT");
    dsdt[4..8].copy_from_slice(&64u32.to_le_bytes());
    let mut facs = [0u8; 64];
    facs[..4].copy_from_slice(b"FACS");
    facs[4..8].copy_from_slice(&64u32.to_le_bytes());

    const RSDP_PA: usize = 0x10_0000;
    const XSDT_PA: usize = 0x10_1000;
    const FADT_PA: usize = 0x10_2000;
    const DSDT_OK: usize = 0x10_3000;
    const DSDT_SPILL: usize = 0x10_3fd0;
    const DSDT_HIGH: usize = 0x8000_0000;
    const BANK_START: u64 = 0x80_0000;
    const DSDT_BANK: usize = BANK_START as usize + 0x20_0000;
    const FACS_OK: usize = 0x10_3100;
    const FACS_BANK: usize = BANK_START as usize + 0x20_1000;

    let region = MemoryDescriptor::new_with_range;
    let descriptors = [
        region(0x10_0000..0x10_4000, MemoryType::Reserved),
        region(0x10_4000..0x20_0000, MemoryType::Free),
        region(0x40_0000..0x200_0000, MemoryType::Free),
        region(DSDT_HIGH..DSDT_HIGH + 0x1000, MemoryType::Reserved),
    ];
    let bank = PhysicalRange::new(BANK_START, 0x20_8000);
    let image_range = PhysicalRange::new(BANK_START + 0x20_0000, 0x1000);
    let caller = PhysicalRange::new(0x40_0000, 0x40_0000);

    let check_with_cpus = |cpu_count: usize, dsdt_pa: usize, facs_pa: usize| {
        let mut fadt = [0u8; core::mem::size_of::<::acpi::sdt::fadt::Fadt>()];
        acpi::init_test_fadt(&mut fadt, 2, 0, dsdt_pa as u64, 0, facs_pa as u64);
        let (mut rsdp, mut xsdt) = ([0u8; 36], [0u8; 44]);
        acpi::init_test_rsdp_xsdt(&mut rsdp, &mut xsdt, XSDT_PA as u64, FADT_PA as u64);
        let touched_denied = core::cell::Cell::new(false);
        let mut record = HandoffRecord::empty();
        let image = WarmImage {
            bank,
            image: image_range,
            archive: PhysicalRange::default(),
            entry: image_range.start + 0x100,
            cmdline: "kexec",
        };
        let env = BootEnvironment {
            caller,
            rsdp: RSDP_PA,
            cpu_count,
            memory: &descriptors,
        };
        // SAFETY: synthetic physical addresses resolve to live stack fixtures;
        // bank and >= 2 GiB addresses are rejected before `to_virt` is called.
        let ok = unsafe {
            prepare_q35(&mut record, image, env, |addr| match addr {
                RSDP_PA => rsdp.as_ptr().cast_mut(),
                XSDT_PA => xsdt.as_ptr().cast_mut(),
                FADT_PA => fadt.as_ptr().cast_mut(),
                a if a == dsdt_pa => {
                    if matches!(a, DSDT_BANK | DSDT_HIGH) {
                        touched_denied.set(true);
                    }
                    dsdt.as_ptr().cast_mut()
                }
                a if a == facs_pa => {
                    if a == FACS_BANK {
                        touched_denied.set(true);
                    }
                    facs.as_ptr().cast_mut()
                }
                _ => core::ptr::null_mut(),
            })
        };
        (ok.is_ok(), touched_denied.get())
    };

    let check = |dsdt_pa: usize, facs_pa: usize| check_with_cpus(1, dsdt_pa, facs_pa);
    assert_eq!(check(DSDT_OK, FACS_OK), (true, false));
    assert_eq!(check(DSDT_OK, 0), (true, false));
    assert_eq!(check_with_cpus(0, DSDT_OK, FACS_OK), (false, false));
    assert_eq!(check_with_cpus(2, DSDT_OK, FACS_OK), (false, false));
    assert_eq!(check(DSDT_SPILL, FACS_OK), (false, false));
    assert_eq!(check(DSDT_BANK, FACS_OK), (false, false));
    assert_eq!(check(DSDT_HIGH, FACS_OK), (false, false));
    assert_eq!(check(DSDT_OK, FACS_BANK), (false, false));
}

#[test]
fn validates_before_publishing() {
    use memory_kind::{BOOT_DATA, MMIO, RESERVED};

    const IMAGE: core::ops::Range<usize> = 0x200000..0x201000;

    fn assert_unpublished() {
        assert!(received::metadata().is_none());
        assert!(!received::has_pending_takeover());
        assert!(acpi::rsdp_addr_phys().is_none());
        assert!(!cmdline::has_handoff_cmdline());
    }

    #[repr(C, align(4096))]
    struct Tables([u8; 36], [u8; 44], [u8; 44]);
    let mut tables = Tables([0; 36], [0; 44], [0; 44]);
    acpi::init_test_tables(&mut tables.0, &mut tables.1, &mut tables.2);
    let reject = |tables: &Tables, pointer: *const HandoffRecord, image, reason| {
        // SAFETY: each case supplies null or a live record and retained stack tables.
        assert_eq!(
            unsafe { validate(pointer, tables.0.as_ptr() as usize, image) }.err(),
            Some(reason)
        );
        assert_unpublished();
    };
    reject(&tables, core::ptr::null(), IMAGE, "invalid record");
    let mut record = HandoffRecord::empty();
    reject(&tables, &record, IMAGE, "invalid record");
    let image = PhysicalRange::new(IMAGE.start as u64, IMAGE.len() as u64);
    let spec = HandoffSpec {
        image,
        cmdline: None,
        initramfs: None,
        metadata: None,
        preserve: &[],
    };
    let firmware = HandoffRecord::for_firmware(spec).unwrap();
    reject(&tables, &firmware, IMAGE, "boot services have not exited");

    let region = MemoryRegion::new;
    record.image = image;
    record.caller_image = PhysicalRange::new(0x300000, 4096);
    record.set_cmdline("console=ttyS0").unwrap();
    record
        .set_metadata(ApplicationMetadata {
            id: [1; 16],
            version: 1,
            bytes: b"test",
        })
        .unwrap();
    record.allocations[0] = AllocationSnapshot {
        resource_id: 1,
        range: image,
    };
    record.allocation_count = 1;
    record.memory_map[0] = region(image.start, image.len, BOOT_DATA);
    record.memory_map_len = 1;
    record.resources[0] = ResourceSnapshot {
        id: 1,
        range: image,
        initialized: 0,
    };
    record.resource_count = 1;
    reject(&tables, &record, IMAGE, "boot resources are unsupported");
    record.resource_count = 0;
    let wrong_image = IMAGE.start..IMAGE.end + 4096;
    reject(&tables, &record, wrong_image, "target image range mismatch");
    let unprotected = "record is not protected through takeover";
    reject(&tables, &record, IMAGE, unprotected);

    let archive = PhysicalRange::new(0x400000, 4096);
    record.archive = archive;
    record.allocations[1] = AllocationSnapshot {
        resource_id: 1,
        range: archive,
    };
    record.allocation_count = 2;
    record.memory_map[1] = region(archive.start, archive.len, BOOT_DATA);

    let start = core::ptr::from_ref(&record) as usize;
    let base = start & !4095;
    let end = (start + size_of::<HandoffRecord>()).next_multiple_of(4096);
    record.memory_map[2] = region(base as u64, (end - base) as u64, RESERVED);
    record.memory_map_len = 3;
    reject(&tables, &record, IMAGE, "invalid ACPI 2.0 RSDP or XSDT");
    record.memory_map[3] = region(tables.0.as_ptr() as u64, 4096, RESERVED);
    record.memory_map[4] = region(0x500000, 4096, MMIO);
    record.memory_map_len = 5;
    record.display = FirmwareDisplay {
        base: 0x500000,
        length: 4096,
        width: 32,
        height: 32,
        stride: 128,
        fourcc: rdif_image_core::FourCc::XRGB8888.0,
    };
    reject(&tables, &record, IMAGE, "inherited display is unsupported");
    record.display = FirmwareDisplay::default();
    // SAFETY: both fixtures remain in place until validation finishes.
    let valid = unsafe { validate(&record, tables.0.as_ptr() as usize, IMAGE) }.unwrap();
    assert!(core::ptr::eq(valid.record, &record));
    assert_eq!(valid.record.archive, archive);
    assert_eq!(valid.cmdline, "console=ttyS0");
    assert!(valid.map.contains_kind(image.start, image.len, BOOT_DATA));
    assert_unpublished();

    record.memory_map[2].kind = memory_kind::RECLAIMABLE;
    // SAFETY: only the ownership classification changed.
    assert!(unsafe { validate(&record, tables.0.as_ptr() as usize, IMAGE) }.is_ok());
    assert_unpublished();
    for kind in [memory_kind::FREE, memory_kind::KIMAGE] {
        record.memory_map[2].kind = kind;
        reject(&tables, &record, IMAGE, unprotected);
    }

    record.memory_map[2].kind = memory_kind::RECLAIMABLE;
    tables.2[4..8].copy_from_slice(&4096u32.to_le_bytes());
    reject(&tables, &record, IMAGE, "invalid ACPI 2.0 RSDP or XSDT");

    // FADT in RESERVED pointing to a DSDT whose tail spills into RECLAIMABLE must fail
    // before publishing any global boot state.
    #[repr(C, align(4096))]
    struct Indirect {
        rsdp: [u8; 36],
        xsdt: [u8; 44],
        fadt: [u8; core::mem::size_of::<::acpi::sdt::fadt::Fadt>()],
        _pad: [u8; 4096 - 36 - 44 - core::mem::size_of::<::acpi::sdt::fadt::Fadt>() - 40],
        dsdt: [u8; 64],
    }
    let mut t = Indirect {
        rsdp: [0; 36],
        xsdt: [0; 44],
        fadt: [0; core::mem::size_of::<::acpi::sdt::fadt::Fadt>()],
        _pad: [0; 4096 - 36 - 44 - core::mem::size_of::<::acpi::sdt::fadt::Fadt>() - 40],
        dsdt: [0; 64],
    };
    t.dsdt[..4].copy_from_slice(b"DSDT");
    t.dsdt[4..8].copy_from_slice(&64u32.to_le_bytes());
    let (dsdt_addr, fadt_addr, xsdt_addr) = (
        t.dsdt.as_ptr() as u64,
        t.fadt.as_ptr() as u64,
        t.xsdt.as_ptr() as u64,
    );
    acpi::init_test_fadt(&mut t.fadt, 2, 0, dsdt_addr, 0, 0);
    acpi::init_test_rsdp_xsdt(&mut t.rsdp, &mut t.xsdt, xsdt_addr, fadt_addr);
    let page0 = t.rsdp.as_ptr() as u64;
    record.memory_map[3] = region(page0, 4096, RESERVED);
    record.memory_map[4] = region(page0 + 4096, 4096, memory_kind::RECLAIMABLE);
    record.memory_map_len = 5;
    // SAFETY: both pages back `t`, while only page0 is RESERVED.
    assert_eq!(
        unsafe { validate(&record, t.rsdp.as_ptr() as usize, IMAGE) }.err(),
        Some("invalid ACPI 2.0 RSDP or XSDT")
    );
    assert_unpublished();
    record.memory_map[4].kind = RESERVED;
    // SAFETY: both pages are now RESERVED and back `t`.
    assert!(unsafe { validate(&record, t.rsdp.as_ptr() as usize, IMAGE) }.is_ok());
    assert_unpublished();
}
