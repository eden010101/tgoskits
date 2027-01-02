#![cfg(target_arch = "x86_64")]

use std::{fs, path::Path, process::Command};

#[path = "support/efi_archive.rs"]
mod efi_archive;
#[path = "support/elf_image.rs"]
pub mod elf_image;
#[path = "../build_support/linker.rs"]
mod linker;

use efi_archive::EfiArchive;
use elf_image::{ElfImage, MappingPermissions};
use linker::{LinkerArch, LinkerConfig, render_linker_script};

const FIXTURE_LINK_BASE: u64 = 0xffff_ffff_8000_0000;

#[test]
fn x86_boot_entries_preserve_relocation_and_stack_alignment() {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let head = fs::read_to_string(manifest_dir.join("src/arch/x86_64/head.rs"))
        .expect("x86 head source must be readable");
    let entry = fs::read_to_string(manifest_dir.join("src/arch/x86_64/entry.rs"))
        .expect("x86 entry source must be readable");
    let linker = fs::read_to_string(manifest_dir.join("src/arch/x86_64/link.ld"))
        .expect("x86 linker template must be readable");

    let raw_entry = function_body(&head, "pub unsafe extern \"C\" fn x86_64_raw_entry(");
    assert!(
        head.contains(
            "#[unsafe(naked)]\n#[unsafe(no_mangle)]\n#[unsafe(link_section = \
             \".head.text.100.raw_entry\")]\npub unsafe extern \"C\" fn x86_64_raw_entry("
        ),
        "the raw image must enter a naked function before any Rust prologue"
    );
    for required in [
        "lea r8, [rip + {head}]",
        "__rela_dyn_begin",
        "__rela_dyn_end",
        "relative_relocation = const 8_u32",
        "jmp {rust_entry}",
    ] {
        assert!(
            raw_entry.contains(required),
            "raw x86 relocation entry is missing {required:?}"
        );
    }
    assert!(
        !raw_entry.contains("call "),
        "raw relocation must not call Rust or use a return stack"
    );
    assert!(
        !function_body(&entry, "pub extern \"C\" fn kernel_entry(").contains("relocate::relocate"),
        "ordinary Rust entry is already too late to apply its own relocations"
    );
    assert!(
        linker.contains("ENTRY(x86_64_raw_entry)"),
        "ELF loaders must enter the relocation trampoline rather than the image header"
    );
    assert!(
        linker.contains(
            "_kernel_entry = ABSOLUTE(KERNEL_LOAD_ADDRESS + (x86_64_raw_entry - _head));"
        ),
        "the raw loader entry must be a physical load-base-relative trampoline"
    );

    let archive = EfiArchive::build("x86_64-unknown-none", "boot-resources");
    let path = archive.path("someboot");
    let output = Command::new("objdump")
        .args(["-dr", "--disassemble=x86_64_raw_entry"])
        .arg(&path)
        .output()
        .unwrap_or_else(|error| panic!("failed to disassemble {}: {error}", path.display()));
    assert!(
        output.status.success(),
        "objdump failed for {}: {}",
        path.display(),
        String::from_utf8_lossy(&output.stderr)
    );
    let disassembly = String::from_utf8(output.stdout).expect("objdump output must be UTF-8");
    assert!(
        disassembly.contains("<x86_64_raw_entry>:")
            && disassembly.contains("R_X86_64_PC32")
            && disassembly.contains("__rela_dyn_begin")
            && disassembly.contains("__rela_dyn_end")
            && disassembly.contains("kernel_entry"),
        "compiled trampoline must retain only PC-relative symbol transfers:\n{disassembly}"
    );
    assert!(
        !disassembly.lines().any(|line| line.contains("\tcall")),
        "compiled raw trampoline must not contain a call instruction:\n{disassembly}"
    );

    verify_secondary_entry_stack(&path);
    verify_three_runtime_load_biases(&path);
}

fn verify_secondary_entry_stack(archive: &Path) {
    let disassembly = run_output(
        Command::new("objdump")
            .args([
                "-d",
                "--no-show-raw-insn",
                "--disassemble=__x86_ap_long_mode",
            ])
            .arg(archive),
        "disassemble the x86 secondary trampoline",
    );
    let (_, body) = disassembly
        .split_once("<__x86_ap_long_mode>:\n")
        .expect("the compiled archive must contain the secondary trampoline");
    let body = body.split_once("\n\n").map_or(body, |(body, _)| body);
    let mut instructions = body.lines().map_while(|line| {
        let (_, instruction) = line.split_once(':')?;
        Some(instruction.split_whitespace().collect::<Vec<_>>())
    });
    assert!(
        instructions.any(|instruction| {
            matches!(instruction.as_slice(), ["mov", operands, ..] if operands.ends_with(",%rsp"))
        }),
        "the secondary trampoline must install its boot stack:\n{body}"
    );
    // A tail jump does not push the return slot that a SysV C entry expects.
    let mut previous = Vec::new();
    for instruction in instructions {
        if instruction == ["jmp", "*%rax"] {
            assert_eq!(
                previous,
                ["push", "$0x0"],
                "the C entry must receive an 8-byte return slot below the aligned stack \
                 top:\n{body}"
            );
            return;
        }
        previous = instruction;
    }
    panic!("the secondary trampoline must jump to the C entry:\n{body}");
}

fn verify_three_runtime_load_biases(archive: &Path) {
    let temp = std::env::temp_dir().join(format!(
        "someboot-x86-relocation-{}-{}",
        std::process::id(),
        std::thread::current().name().unwrap_or("test")
    ));
    let _ = fs::remove_dir_all(&temp);
    fs::create_dir_all(&temp).expect("temporary relocation fixture directory must be created");

    let full_object = temp.join("someboot-head.o");
    extract_archive_member_with_symbol(archive, "x86_64_raw_entry", &full_object);
    let fixture_object = temp.join("someboot-head-fixture.o");
    run_checked(
        Command::new("objcopy")
            .arg("--remove-relocations=.head.text.000.header")
            // The raw entry and Rust entry may share a codegen unit. Keep
            // the trampoline's relocation but let it resolve to the test stub.
            .arg("--weaken-symbol=kernel_entry")
            .arg("--weaken-symbol=x86_64_warm_entry_rust")
            .arg(&full_object)
            .arg(&fixture_object),
        "prepare the loader fixture object for the test entry stub",
    );

    let stub_source = temp.join("fixture.S");
    fs::write(
        &stub_source,
        r#"
        .section .text.fixture,"ax",@progbits
        .globl fixture_enter
        .type fixture_enter,@function
fixture_enter:
        std
        jmp *%rdx

        .globl kernel_entry
        .type kernel_entry,@function
kernel_entry:
        test %rdi, %rdi
        jnz fixture_bad
        test %rsi, %rsi
        jnz fixture_bad
        jmp fixture_relocated

        .globl x86_64_warm_entry_rust
        .type x86_64_warm_entry_rust,@function
x86_64_warm_entry_rust:
        mov $0x11223344, %rax
        cmp %rax, %rdi
        jne fixture_bad
        mov $0x55667788, %rax
        cmp %rax, %rsi
        jne fixture_bad
fixture_relocated:
        pushfq
        pop %rax
        test $0x400, %rax
        jnz fixture_bad
        lea marker(%rip), %rax
        mov target_ptr(%rip), %rcx
        cmp %rcx, %rax
        sete %al
        movzbq %al, %rax
        ret
fixture_bad:
        cld
        xor %eax, %eax
        ret

        .section .data.fixture,"aw",@progbits
        .p2align 3
target_ptr:
        .quad marker
        .hidden marker
marker:
        .quad 0x5a5aa5a5
"#,
    )
    .expect("fixture assembly must be written");
    let stub_object = temp.join("fixture.o");
    run_checked(
        Command::new("cc")
            .args(["-c", "-fPIC"])
            .arg(&stub_source)
            .arg("-o")
            .arg(&stub_object),
        "assemble relocation fixture",
    );

    let linker_script = temp.join("fixture.ld");
    fs::write(
        &linker_script,
        format!(
            r#"
OUTPUT_FORMAT(elf64-x86-64)
ENTRY(x86_64_raw_entry)
PHDRS {{
    image PT_LOAD FLAGS(7);
    dynamic PT_DYNAMIC FLAGS(6);
}}
SECTIONS {{
    . = {FIXTURE_LINK_BASE:#x};
    .head.text : {{
        *(.head.text.000.header)
        *(.head.text.100.raw_entry)
    }} :image
    .text : {{ *(.text.fixture) }} :image
    .rodata : {{ *(.rodata*) }} :image
    .data : {{ *(.data.fixture) *(.got .got.*) }} :image
    .dynamic : {{ *(.dynamic) }} :image :dynamic
    .rela.dyn : {{
        __rela_dyn_begin = .;
        *(.rela.dyn)
    }} :image
    __rela_dyn_end = ADDR(.rela.dyn) + SIZEOF(.rela.dyn);
    _end = .;

    PAGE_SIZE = 0x1000;
    PECOFF_FILE_ALIGN = 0x200;
    _kernel_entry = x86_64_raw_entry;
    _kernel_asize = _end - _head;
    _kernel_code_size = SIZEOF(.text);
    _kernel_rsize = SIZEOF(.data);
    _kernel_bss_size = 0;
    _kernel_text_offset = ADDR(.text) - _head;
    _kernel_image_size = _end - _head;
    _etext = ADDR(.data);
}}
"#
        ),
    )
    .expect("fixture linker script must be written");
    let fixture = temp.join("raw-entry-fixture.elf");
    run_checked(
        Command::new("ld")
            .args([
                "-pie",
                "--no-dynamic-linker",
                "--gc-sections",
                "-z",
                "norelro",
            ])
            .arg("-T")
            .arg(&linker_script)
            .arg(&fixture_object)
            .arg(&stub_object)
            .arg("-o")
            .arg(&fixture),
        "link the executable relocation fixture",
    );

    let relocations = run_output(
        Command::new("readelf").args(["-rW"]).arg(&fixture),
        "read fixture relocations",
    );
    assert!(
        relocations.contains("R_X86_64_RELATIVE"),
        "fixture must exercise a real ELF relative relocation:\n{relocations}"
    );

    verify_production_linker_warm_note(&temp, &fixture_object, &stub_object);

    let image = fs::read(&fixture).expect("linked relocation fixture must be readable");
    let elf = ElfImage::parse(&image);
    let warm_vaddr = symbol_address(&fixture, "x86_64_warm_entry");
    let mut mappings = Vec::new();
    for _ in 0..6 {
        mappings.push(elf.load(&image, MappingPermissions::ReadWriteExecute));
    }
    for group in [&mappings[..3], &mappings[3..]] {
        let biases = group
            .iter()
            .map(|mapping| mapping.base_address().wrapping_sub(elf.link_base()))
            .collect::<std::collections::BTreeSet<_>>();
        assert_eq!(
            biases.len(),
            3,
            "the loader fixture must exercise three distinct runtime slides"
        );
    }
    let fixture_vaddr = symbol_address(&fixture, "fixture_enter");
    for (index, mapping) in mappings.iter().enumerate() {
        // Each entry runs in a fresh image. Seed both arguments even on cold boot.
        let entry = if index < 3 {
            elf.entry_address(mapping)
        } else {
            elf.runtime_address(mapping, warm_vaddr)
        };
        let trampoline = elf.runtime_address(mapping, fixture_vaddr);
        // SAFETY: the mapped assembly sets DF and jumps through the third SysV
        // argument. Both terminal paths return with DF clear.
        let enter: unsafe extern "C" fn(usize, usize, *mut u8) -> usize =
            unsafe { core::mem::transmute(trampoline) };
        assert_eq!(
            unsafe { enter(0x1122_3344, 0x5566_7788, entry) },
            1,
            "relocation, arguments or DF failed for mapping {index}"
        );
    }

    drop(mappings);
    fs::remove_dir_all(&temp).expect("temporary relocation fixture must be removable");
}

fn symbol_address(elf: &Path, symbol: &str) -> usize {
    let symbols = run_output(
        Command::new("nm").arg("--defined-only").arg(elf),
        "inspect linked fixture symbol",
    );
    symbols
        .lines()
        .find_map(|line| {
            let mut fields = line.split_whitespace();
            let address = fields.next()?;
            fields.next()?;
            (fields.next()? == symbol).then(|| usize::from_str_radix(address, 16).ok())?
        })
        .unwrap_or_else(|| panic!("linked fixture must define {symbol}:\n{symbols}"))
}

fn extract_archive_member_with_symbol(archive: &Path, symbol: &str, output: &Path) {
    let members = run_output(
        Command::new("ar").arg("t").arg(archive),
        "list someboot archive members",
    );
    for member in members.lines().filter(|member| !member.is_empty()) {
        let extracted = Command::new("ar")
            .arg("p")
            .arg(archive)
            .arg(member)
            .output()
            .expect("archive member extraction must start");
        assert!(extracted.status.success(), "failed to extract {member}");
        fs::write(output, extracted.stdout).expect("archive member must be written");
        let symbols = run_output(
            Command::new("nm").arg("--defined-only").arg(output),
            "inspect someboot archive member",
        );
        if symbols
            .lines()
            .any(|line| line.split_whitespace().last() == Some(symbol))
        {
            return;
        }
    }
    panic!(
        "no archive member in {} defines {symbol}",
        archive.display()
    );
}

fn run_checked(command: &mut Command, operation: &str) {
    let output = command
        .output()
        .unwrap_or_else(|error| panic!("failed to {operation}: {error}"));
    assert!(
        output.status.success(),
        "failed to {operation}:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

fn run_output(command: &mut Command, operation: &str) -> String {
    let output = command
        .output()
        .unwrap_or_else(|error| panic!("failed to {operation}: {error}"));
    assert!(
        output.status.success(),
        "failed to {operation}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).expect("tool output must be UTF-8")
}

fn function_body<'source>(source: &'source str, signature: &str) -> &'source str {
    let function_start = source
        .find(signature)
        .unwrap_or_else(|| panic!("missing function signature {signature:?}"));
    let body_start = source[function_start..]
        .find('{')
        .map(|offset| function_start + offset)
        .expect("function must have a body");
    let mut depth = 0usize;
    for (offset, byte) in source[body_start..].bytes().enumerate() {
        match byte {
            b'{' => depth += 1,
            b'}' => {
                depth -= 1;
                if depth == 0 {
                    return &source[body_start..=body_start + offset];
                }
            }
            _ => {}
        }
    }
    panic!("unterminated function body for {signature:?}")
}

fn verify_production_linker_warm_note(temp: &Path, fixture_object: &Path, stub_object: &Path) {
    let prod_script = temp.join("someboot.x");
    fs::write(
        &prod_script,
        render_linker_script(
            LinkerArch::X86_64,
            LinkerConfig {
                kernel_load_vaddr: FIXTURE_LINK_BASE,
                kernel_load_paddr: 0x20_0000,
                kernel_tls: false,
            },
        ),
    )
    .expect("production x86_64 linker script must be written");

    let percpu_source = temp.join("percpu_anchors.S");
    fs::write(
        &percpu_source,
        r#"
        .section .percpu.template.header,"aw",@progbits
        .globl __CPU_LOCAL_AREA_PREFIX
__CPU_LOCAL_AREA_PREFIX:
        .byte 0

        .section .percpu.template.storage,"aw",@progbits
        .globl __PERCPU_TSS
__PERCPU_TSS:
        .byte 0

        .section .percpu.template.end,"aw",@progbits
        .globl __CPU_LOCAL_TEMPLATE_END
__CPU_LOCAL_TEMPLATE_END:
        .byte 0
"#,
    )
    .expect("percpu anchor assembly must be written");
    let percpu_object = temp.join("percpu_anchors.o");
    run_checked(
        Command::new("cc")
            .args(["-c", "-fPIC"])
            .arg(&percpu_source)
            .arg("-o")
            .arg(&percpu_object),
        "assemble percpu template anchor fixture",
    );

    let version_script = temp.join("local.ver");
    fs::write(&version_script, "{ local: *; };\n").expect("version script must be written");

    let prod_elf = temp.join("warm-probe-production.elf");
    run_checked(
        Command::new("ld")
            .args([
                "-shared",
                "-Bsymbolic",
                "--no-dynamic-linker",
                "--gc-sections",
                "-z",
                "norelro",
            ])
            .arg("--version-script")
            .arg(&version_script)
            .arg("-T")
            .arg(&prod_script)
            .arg(fixture_object)
            .arg(stub_object)
            .arg(&percpu_object)
            .arg("-o")
            .arg(&prod_elf),
        "link ET_DYN warm fixture with rendered production x86_64 link.ld",
    );

    let notes = run_output(
        Command::new("readelf").args(["-nW"]).arg(&prod_elf),
        "read production-linked ELF notes",
    );
    assert!(
        notes.contains("Someboot") && notes.contains("0x53544b58"),
        "production-linked ELF must emit the Someboot warm-entry note:\n{notes}"
    );

    let prod_image = fs::read(&prod_elf).expect("production-linked ELF must be readable");
    let warm_vaddr = symbol_address(&prod_elf, "x86_64_warm_entry") as u64;
    let rela_begin = symbol_address(&prod_elf, "__rela_dyn_begin") as u64;
    let rela_end = symbol_address(&prod_elf, "__rela_dyn_end") as u64;
    verify_linked_warm_note_probe(&prod_image, warm_vaddr, rela_begin, rela_end);
}

fn verify_linked_warm_note_probe(image: &[u8], warm_vaddr: u64, rela_begin: u64, rela_end: u64) {
    use someboot::kernel_image::{Architecture, ImageError, InvalidImage, LINK_BASE, probe_layout};

    let expected_offset = warm_vaddr
        .checked_sub(LINK_BASE)
        .expect("warm entry must lie at or above LINK_BASE");
    let expected_rela_offset = rela_begin
        .checked_sub(LINK_BASE)
        .expect("__rela_dyn_begin must lie at or above LINK_BASE");
    let expected_rela_len = rela_end
        .checked_sub(rela_begin)
        .expect("__rela_dyn_end must not precede __rela_dyn_begin");

    #[cfg(feature = "x86_64-elf")]
    {
        const PHYS: u64 = 0x00a0_0000;
        let generic = probe_layout(&image, Architecture::X86_64).err();
        assert!(
            matches!(generic, Some(ImageError::Invalid(InvalidImage::Note))),
            "expected InvalidImage::Note, got {generic:?}"
        );
        let (_, placement) = someboot::kernel_image::probe_x86_acpi(&image)
            .expect("probe_x86_acpi must accept the production link.ld Someboot note")
            .prepare(|span, _| Ok((PHYS, vec![0; span as usize])))
            .expect("production-linked x86_64 ELF must validate for warm placement");
        assert_eq!(placement.entry, PHYS + expected_offset);
        assert_eq!(placement.rela_start, PHYS + expected_rela_offset);
        assert_eq!(placement.rela_len, expected_rela_len);
    }
    #[cfg(not(feature = "x86_64-elf"))]
    {
        let _ = (expected_offset, expected_rela_offset, expected_rela_len);
        assert!(matches!(
            probe_layout(&image, Architecture::X86_64),
            Err(ImageError::Invalid(InvalidImage::UnsupportedArchitecture))
        ));
    }
}
