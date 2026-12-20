PAGE_SIZE = 4K;
PAGE_MASK = PAGE_SIZE - 1;

ENTRY(_start)
SECTIONS
{
    /DISCARD/ : {
        *(.interp .dynamic)
        *(.dynsym .dynstr .hash .gnu.hash)
   }

   . = 0xffff800000000000;

    ASSERT((. & PAGE_MASK) == 0, "Kernel VA not page aligned")

    __image_start = .;

    /* Read + Execute: boot entry, kernel code, and exception vectors. */
    __text_start = .;
    .text.boot : {
       KEEP(*(.text.boot._start))
       *(.text.boot)
    }
    .text : { *(.text*) }

    /*
     * Vectors are here in the binary, but they might be remapped virtually
     * later. `.vectors` and `.vectors.impl` must remain contiguous.
     */
    . = ALIGN(PAGE_SIZE);
    .vectors : {
        __vectors_start = .;
        KEEP(*(.vectors))
        *(.vectors.impl)
        __vectors_end = .;
    }
    . = ALIGN(PAGE_SIZE);
    __text_end = .;

    /* Read-Only: constants, initcall/fixup tables, and kernel copy of vDSO. */
    __rodata_start = .;
    .rodata : {
        *(.rodata*)
        . = ALIGN(8);
        __driver_inits_start = .;
        *(.driver_inits*)
        __driver_inits_end = .;
        __fixups_start = .;
        *(.exception_fixups*)
        __fixups_end = .;
    }

    .exception_fixups : ALIGN(8) {
    }

    . = ALIGN(PAGE_SIZE);
    .vdso : {
        __vdso_start = .;
        KEEP(*(.vdso))
        __vdso_end = .;
    }
    . = ALIGN(PAGE_SIZE);
    __rodata_end = .;

    /* Read + Write: mutable data, GOT, per-CPU template, BSS, init pages, boot stack. */
    __data_start = .;
    .data : { *(.data*) }
    .got : { *(.got .got.*) }
    .got.plt : { *(.got.plt) }

    .percpu : ALIGN(8) {
        __percpu_start = .;
        KEEP(*(.percpu))
        __percpu_end = .;
    }

    .bss :
    {
        . = ALIGN(16);
        __bss_start = .;
        *(.bss*)
        *(COMMON)
        . = ALIGN(16);
        __bss_end = .;
    }

    . = ALIGN(PAGE_SIZE);
    __init_pages_start = .;
    . += PAGE_SIZE * 64;
    __init_pages_end = .;

    . += 4K;
    __boot_stack = .;
    . = ALIGN(PAGE_SIZE);
    __image_end = .;

    ASSERT((__text_start & PAGE_MASK) == 0, "__text_start not page aligned")
    ASSERT((__text_end & PAGE_MASK) == 0, "__text_end not page aligned")
    ASSERT((__rodata_start & PAGE_MASK) == 0, "__rodata_start not page aligned")
    ASSERT((__rodata_end & PAGE_MASK) == 0, "__rodata_end not page aligned")
    ASSERT((__data_start & PAGE_MASK) == 0, "__data_start not page aligned")
    ASSERT((__image_end & PAGE_MASK) == 0, "__image_end not page aligned")

    /DISCARD/ : { *(.comment*) }
}
