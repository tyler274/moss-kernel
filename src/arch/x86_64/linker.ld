OUTPUT_FORMAT(elf64-x86-64)
OUTPUT_ARCH(i386:x86-64)
ENTRY(_start32)

PAGE_SIZE = 4K;
PAGE_MASK = PAGE_SIZE - 1;

/*
 * Physical load address (LMA) and higher-half virtual offset (VMA).
 *
 * Firecracker's PVH loader places PT_LOAD segments at their physical p_paddr
 * (starting at 1 MiB, HIMEM_START) and enters the 32-bit physical address
 * advertised in XEN_ELFNOTE_PHYS32_ENTRY (.note.Xen).
 *
 * The kernel itself is compiled with `-C code-model=kernel`, placing all
 * higher-half symbols in the top 2 GiB [-2 GiB, 0):
 *   VMA = PA + 0xffffffff80000000
 */
KERNEL_LMA = 0x00100000;
KERNEL_VMA_OFFSET = 0xffffffff80000000;

PHDRS
{
    boot     PT_LOAD FLAGS(5); /* R + X : 32-bit PVH entry & boot rodata */
    note     PT_NOTE FLAGS(4); /* R     : Xen/Firecracker PVH ELF notes */
    boot_bss PT_LOAD FLAGS(6); /* R + W : 32-bit bootstrap page tables (NOLOAD) */
    text     PT_LOAD FLAGS(5); /* R + X : higher-half kernel code */
    rodata   PT_LOAD FLAGS(4); /* R     : higher-half read-only data & tables */
    data     PT_LOAD FLAGS(6); /* R + W : higher-half writable data, percpu, bss */
}

SECTIONS
{
    /DISCARD/ : {
        *(.interp .dynamic)
        *(.dynsym .dynstr .hash .gnu.hash)
        *(.eh_frame* .eh_frame_hdr)
        *(.comment*)
    }

    __kernel_vma_offset = KERNEL_VMA_OFFSET;

    /* ------------------------------------------------------------------
     * Low physical bootstrap region (VMA == LMA == 1 MiB)
     * ------------------------------------------------------------------ */
    . = KERNEL_LMA;
    ASSERT((. & PAGE_MASK) == 0, "Kernel LMA not page aligned")

    __boot_start = .;

    .text.boot : ALIGN(4K) {
        KEEP(*(.text.boot._start32))
        *(.text.boot*)
    } :boot

    .note.Xen : ALIGN(4) {
        KEEP(*(.note.Xen))
    } :boot :note

    .rodata.boot : ALIGN(16) {
        *(.rodata.boot*)
    } :boot

    . = ALIGN(4K);
    .bss.boot (NOLOAD) : ALIGN(4K) {
        __boot_pgtables_start = .;
        KEEP(*(.bss.boot.pgtables))
        *(.bss.boot*)
        . = ALIGN(4K);
        __boot_pgtables_end = .;
    } :boot_bss

    . = ALIGN(4K);
    __boot_end = .;

    /* ------------------------------------------------------------------
     * Higher-half kernel image (VMA = LMA + KERNEL_VMA_OFFSET)
     * ------------------------------------------------------------------ */
    . += KERNEL_VMA_OFFSET;
    ASSERT((. & PAGE_MASK) == 0, "Kernel higher-half VMA not page aligned")

    __image_start = .;

    .text : AT(ADDR(.text) - KERNEL_VMA_OFFSET) ALIGN(4K) {
        __text_start = .;
        *(.text .text.*)
        . = ALIGN(4K);
        __text_end = .;
    } :text

    .rodata : AT(ADDR(.rodata) - KERNEL_VMA_OFFSET) ALIGN(4K) {
        __rodata_start = .;
        *(.rodata .rodata.*)
        *(.got .got.*)
        . = ALIGN(8);
        __driver_inits_start = .;
        KEEP(*(.driver_inits*))
        __driver_inits_end = .;
        . = ALIGN(8);
        __fixups_start = .;
        KEEP(*(.exception_fixups*))
        __fixups_end = .;
        . = ALIGN(4K);
        __rodata_end = .;
    } :rodata

    .data : AT(ADDR(.data) - KERNEL_VMA_OFFSET) ALIGN(4K) {
        __data_start = .;
        *(.data .data.*)
        . = ALIGN(8);
        __percpu_start = .;
        KEEP(*(.percpu))
        __percpu_end = .;
        . = ALIGN(4K);
        __data_end = .;
    } :data

    .bss (NOLOAD) : AT(ADDR(.bss) - KERNEL_VMA_OFFSET) ALIGN(4K) {
        __bss_start = .;
        *(.bss .bss.*)
        *(COMMON)
        . = ALIGN(16);
        __bss_end = .;

        . = ALIGN(4K);
        __init_pages_start = .;
        . += PAGE_SIZE * 64;
        __init_pages_end = .;

        . = ALIGN(16);
        __boot_stack_bottom = .;
        . += PAGE_SIZE * 4;
        __boot_stack = .;
    } :data

    . = ALIGN(4K);
    __image_end = .;
}
