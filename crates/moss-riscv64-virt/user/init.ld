/* PID 1 image: one PT_LOAD per permission class, each on its own pages, all
 * inside the kernel's user window (0x10000 up to the user stack). */
OUTPUT_ARCH(riscv)
ENTRY(_start)

PHDRS
{
    text   PT_LOAD FLAGS(5); /* R X */
    rodata PT_LOAD FLAGS(4); /* R   */
    data   PT_LOAD FLAGS(6); /* R W */
}

SECTIONS
{
    . = 0x10000;
    .text : ALIGN(4K) { *(.text .text.*) } :text
    . = ALIGN(4K);
    .rodata : ALIGN(4K) { *(.rodata .rodata.*) *(.srodata .srodata.*) } :rodata
    . = ALIGN(4K);
    .data : ALIGN(4K) { *(.data .data.*) *(.sdata .sdata.*) } :data
    .bss : { *(.sbss .sbss.*) *(.bss .bss.*) } :data

    /DISCARD/ : { *(.comment) *(.note .note.*) *(.eh_frame*) *(.riscv.attributes) }
}
