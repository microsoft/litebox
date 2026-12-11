/* Linked at 0 as PIE. VTL0 loads the image so that address 0 is VTL1's first
 * physical page (see src/boot.rs), and the boot code relocates it twice: to
 * VTL0's identity mapping, then to its kernel addresses. */
OUTPUT_FORMAT("elf64-x86-64")
OUTPUT_ARCH(i386:x86-64)
ENTRY(_start)

/* A single LOAD segment: the VTL0 loader requires each LOAD segment's p_align
   to be a multiple of 2 MiB, which .text's alignment provides without padding.
   Page permissions are set by the platform, not by segment flags. .bss lies in
   it before .rela.dyn, so that the file holds its zeros, as the loader may not
   zero memory. */
PHDRS
{
    image PT_LOAD FLAGS(7);
}

SECTIONS
{
    . = 0x0;
    _memory_base = .;

    /* VTL0's boot pages, then free memory, up to CONFIG_PHYSICAL_START. */
    . = 0x200000;

    .text : ALIGN(0x200000) {
        _text_start = .;
        KEEP(*(.text._start))
        *(.text .text.*)

        /* Hyper-V's hypercall code page: the hypervisor overlays it with code
           once enabled (HV_X64_MSR_HYPERCALL); executable, as text. */
        . = ALIGN(0x1000);
        _hvcall_page_start = .;
        KEEP(*(.hvcall_page))
        . = _hvcall_page_start + 0x1000;

        . = ALIGN(0x1000);
        _text_end = .;
    } :image

    /* Writable only during self-relocation; mapped R/NX by the platform afterward. */
    .rodata : ALIGN(0x1000) {
        _rodata_start = .;
        *(.rodata .rodata.*)
        *(.data.rel.ro .data.rel.ro.*)
        *(.got .got.*)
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
        *(COMMON)
        _bss_end = .;
    }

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
    _image_end = .;

    ASSERT(_start == 0x200000, "_start is not at CONFIG_PHYSICAL_START (0x200000)")
    /* VTL0 maps only VTL1's first 16 MiB for the boot code. */
    ASSERT(_image_end <= 0x1000000, "the image extends past VTL1's first 16 MiB")

    /DISCARD/ :
    {
        *(.rela.debug .rela.debug*)
        *(.dynamic) *(.dynsym) *(.dynstr) *(.dynbss)
        *(.eh_frame .eh_frame*)
        *(.comment*)
        *(.gnu.hash*)
        *(.hash)
        *(.note.*)
    }
    .debug :
    {
        *(.debug .debug* )
    }
}
