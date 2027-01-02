//! Experimental x86_64 warm-boot ELF probe for post-EBS HandoffRecord v5 + ACPI 2.0 RSDP.

use super::{
    Architecture, ImageError, ImageReader,
    probe::{Probe, probe_layout_for},
};

const WARM_ACPI_ABI: u32 = 0x8000_0005;

/// Experimental local receiver contract. Not an upstream ABI assignment.
/// Requires x86_64 post-EBS HandoffRecord v5 and a separate ACPI 2 RSDP.
pub fn probe_x86_acpi<R: ImageReader>(reader: &R) -> Result<Probe<'_, R>, ImageError<R::Error>> {
    probe_layout_for(reader, Architecture::X86_64, WARM_ACPI_ABI)
}
