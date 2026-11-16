# ADR-0004: 8259 PIC and PIT for Milestone 1; APIC later

**Status:** partly superseded by ADR-0011 (tickless Local APIC timer; PIT stopped). The 8259 PIC still routes device interrupts.

Milestone 1 uses the legacy 8259 PIC (remapped to vectors 32–47) and the PIT at 1 kHz. Both are trivial to drive and available on every PC and on QEMU. The TSC, calibrated against PIT channel 2, provides microsecond timestamps.

**Superseded by** the Local APIC, I/O APIC (via ACPI MADT) and TSC-deadline or APIC timers when SMP arrives (Milestone 3). The interrupt entry path (`interrupts.rs`) is vector-agnostic, so only the controller code changes.
