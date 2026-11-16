/* NOVA kernel layout: higher-half, loaded by Limine at -2 GiB.
   Every section is page-aligned so NOVA can map each one with exactly the
   permissions it needs (W^X): text R+X, rodata R, data/bss R+W+NX. */
OUTPUT_FORMAT(elf64-x86-64)
ENTRY(kmain)

PHDRS
{
    limine_requests PT_LOAD FLAGS(4);   /* R   */
    text            PT_LOAD FLAGS(5);   /* R X */
    rodata          PT_LOAD FLAGS(4);   /* R   */
    data            PT_LOAD FLAGS(6);   /* R W */
}

SECTIONS
{
    . = 0xffffffff80000000;
    __kernel_start = .;

    __requests_start = .;
    .limine_requests : {
        KEEP(*(.limine_requests_start))
        KEEP(*(.limine_requests))
        KEEP(*(.limine_requests_end))
    } :limine_requests
    . = ALIGN(4096);
    __requests_end = .;

    __text_start = .;
    .text : { *(.text .text.*) } :text
    . = ALIGN(4096);
    __text_end = .;

    __rodata_start = .;
    .rodata : { *(.rodata .rodata.*) } :rodata
    . = ALIGN(4096);
    __rodata_end = .;

    __data_start = .;
    .data : { *(.data .data.*) } :data
    .bss : { *(.bss .bss.*) *(COMMON) } :data
    . = ALIGN(4096);
    __data_end = .;

    __kernel_end = .;

    /DISCARD/ : { *(.eh_frame*) *(.note .note.*) }
}
