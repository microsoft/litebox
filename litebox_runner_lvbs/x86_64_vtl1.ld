OUTPUT_FORMAT("elf64-x86-64")
OUTPUT_ARCH(i386:x86-64)
ENTRY(_start)

/* A single LOAD segment: the VTL0 loader requires each LOAD segment's p_align
   to be a multiple of 2 MiB, which .text's alignment provides without padding.
   Page permissions are set by the platform, not by segment flags. */
PHDRS
{
    image PT_LOAD FLAGS(7);
}

SECTIONS
{
    . = 0x0;
    _memory_base = .;

    /*  CONFIG_PHYSICAL_START=0x200000 */
    . = 0x200000;

    /* CONFIG_PHYSICAL_ALIGN=0x200000 */

    .text : ALIGN(0x200000) {
        _text_start = .;
        KEEP(*(.text._start))
        *(.text .text.*)
        . = ALIGN(0x1000);
        _text_end = .;
    } :image

    /* Writable only during self-relocation; mapped R/NX by the platform afterward. */
    .rodata : ALIGN(0x1000) {
        _rodata_start = .;
        *(.rodata .rodata.*)
        *(.data.rel.ro .data.rel.ro.*)
        *(.got .got.*)

        /* Exception table for fallible memory operations (memcpy_fallible, etc.) */
        . = ALIGN(4);
        __start_ex_table = .;
        KEEP(*(ex_table))
        __stop_ex_table = .;

        . = ALIGN(0x1000);
        _rodata_end = .;
    }

    .data : ALIGN(0x1000) {
        _data_start = .;
        *(.data .data.*)
        _data_end = .;

        . = ALIGN(0x1000);
        _bss_start = .;
        *(.bss .bss.*)
        _bss_end = .;
    }

    /* Hyper-V hypercall code page: Hyper-V sets up executable code here at runtime
       via wrmsr to HV_X64_MSR_HYPERCALL. Call to this page results in a hypercall.
       Placed in its own page-aligned section so it can be marked executable in
       the page tables (DEP). */
    .hvcall_page : ALIGN(0x1000) {
        _hvcall_page_start = .;
        KEEP(*(.hvcall_page))
        . = _hvcall_page_start + 0x1000;
    }

    /* Relocation section for position-independent execution */
    .rela.dyn : ALIGN(0x1000) {
        _rela_start = .;
        *(.rela.text .rela.text*)
        *(.rela.data .rela.data*)
        *(.rela.rodata .rela.rodata*)
        *(.rela.got .rela.got*)
        *(.rela.bss .rela.bss*)
        *(.rela.dyn)
        _rela_end = .;
    }

    . = ALIGN(0x1000);
    _heap_start = .;
    
    /DISCARD/ :
    {
        *(.rela.debug .rela.debug*)
        *(.dynamic) *(.dynsym) *(.dynstr) *(.dynbss)
        *(.eh_frame .eh_frame*)
        *(.comment*)
        *(.gnu.hash*)
        *(.hash)
        *(.note.*)
        /* Nothing runs constructors; SymCrypt's are stripped when it is
           packaged and invoked explicitly (`litebox_crypto::init`). */
        *(.init_array .init_array.* .fini_array .fini_array.*)
        *(.ctors .ctors.* .dtors .dtors.*)
    }
    .debug :
    {
        *(.debug .debug* )
    }
}
