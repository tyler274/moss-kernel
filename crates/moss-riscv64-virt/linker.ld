/* OpenSBI fw_dynamic on QEMU virt jumps to the kernel at 0x80200000 in
 * S-mode. The whole image must fit in the 2 MiB megapage that starts there,
 * because the boot code maps it with 4 KiB pages to enforce W^X. */
OUTPUT_ARCH(riscv)
ENTRY(_start)

KERNEL_BASE = 0x80200000;

SECTIONS
{
    . = KERNEL_BASE;

    .text : ALIGN(4K) {
        __text_start = .;
        KEEP(*(.text.entry))
        *(.text .text.*)
    }
    . = ALIGN(4K);
    __text_end = .;

    .rodata : ALIGN(4K) {
        *(.rodata .rodata.*)
        *(.srodata .srodata.*)
    }
    .eh_frame : { *(.eh_frame) }
    . = ALIGN(4K);
    __rodata_end = .;

    .data : ALIGN(4K) {
        *(.data .data.*)
        *(.sdata .sdata.*)
    }

    /* Before .bss so that .bss.stack is not swallowed by its .bss.* glob. */
    .stack (NOLOAD) : ALIGN(4K) {
        __stack_base = .;
        *(.bss.stack)
    }

    .bss (NOLOAD) : ALIGN(4K) {
        __bss_start = .;
        *(.sbss .sbss.*)
        *(.bss .bss.*)
        . = ALIGN(8);
        __bss_end = .;
    }
    . = ALIGN(4K);
    __kernel_end = .;

    /DISCARD/ : { *(.comment) *(.note .note.*) }
}

ASSERT(__kernel_end <= KERNEL_BASE + 0x200000, "kernel image exceeds its 2 MiB megapage")
