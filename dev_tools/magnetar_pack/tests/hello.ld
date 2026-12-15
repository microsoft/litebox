/* Links a program for litebox_runner_magnetar: data in the platform's task
   RAM, with the ELF and program headers, which the program may read through
   AT_PHDR; code in the guest code window, which Magnetar cannot read as data.
   The code comes last, so that litebox_syscall_rewriter places its trampoline
   right after it, in the window. The loader compares whole pages of the
   window with the file, so the code is padded to a page boundary with
   `jal x0, 0` (the fill expression is big-endian). */
OUTPUT_ARCH(riscv)
ENTRY(_start)

PHDRS
{
  ro PT_LOAD FILEHDR PHDRS FLAGS(4);
  rw PT_LOAD FLAGS(6);
  text PT_LOAD FLAGS(5);
}

SECTIONS
{
  . = 0x02000000 + SIZEOF_HEADERS;
  .rodata : { *(.rodata .rodata.* .srodata .srodata.*) } :ro
  . = ALIGN(0x1000);
  .data : { *(.data .data.* .sdata .sdata.*) } :rw
  .bss : { *(.bss .bss.* .sbss .sbss.* COMMON) } :rw
  . = 0x42000000;
  .text : { *(.text .text.*) . = ALIGN(0x1000); } :text =0x6f000000
  /DISCARD/ : { *(.eh_frame*) *(.note.gnu.build-id) *(.comment) *(.riscv.attributes) }
}
