/*
 * Firecracker / Xen PVH 32-bit -> 64-bit higher-half entry trampoline.
 *
 * Entered in 32-bit protected mode with paging disabled and EBX pointing to
 * the physical `hvm_start_info` struct (as advertised by XEN_ELFNOTE_PHYS32_ENTRY).
 */

/* XEN_ELFNOTE_PHYS32_ENTRY = 18 */
.section .note.Xen, "a", @note
    .p2align 2
    .long 4                 /* n_namesz = sizeof("Xen\0") */
    .long 4                 /* n_descsz = sizeof(u32) */
    .long 18                /* n_type   = XEN_ELFNOTE_PHYS32_ENTRY */
    .asciz "Xen"
    .p2align 2
    .long _start32

.section .bss.boot.pgtables, "aw", @nobits
    .p2align 12
__boot_pml4:
    .skip 4096
__boot_pdpt_low:
    .skip 4096
__boot_pdpt_high:
    .skip 4096
__boot_pd:
    .skip 4096

.section .rodata.boot, "a", @progbits
    .p2align 4
__boot_gdt:
    .quad 0x0000000000000000    /* 0x00: null descriptor */
    .quad 0x00af9a000000ffff    /* 0x08: 64-bit kernel code (L=1, P=1, DPL=0, RX) */
    .quad 0x00cf92000000ffff    /* 0x10: 64-bit kernel data (P=1, DPL=0, RW) */
__boot_gdt_end:

__boot_gdt_desc:
    .word __boot_gdt_end - __boot_gdt - 1
    .long __boot_gdt

.section .text.boot._start32, "ax", @progbits
.code32
.global _start32
_start32:
    cli
    cld

    /* Preserve PVH hvm_start_info physical pointer in ESI across setup. */
    movl %ebx, %esi

    /* Zero the 4 bootstrap page-table pages (4 * 4096 = 16384 bytes = 4096 dwords). */
    movl $__boot_pml4, %edi
    xorl %eax, %eax
    movl $(4096), %ecx
    rep stosl

    /* PML4[0]   -> __boot_pdpt_low  (identity map 0..1 GiB) */
    movl $__boot_pdpt_low, %eax
    orl  $0x03, %eax
    movl %eax, __boot_pml4

    /* PML4[511] -> __boot_pdpt_high (higher-half -2 GiB..0) */
    movl $__boot_pdpt_high, %eax
    orl  $0x03, %eax
    movl %eax, __boot_pml4 + (511 * 8)

    /* PDPT_LOW[0]    -> __boot_pd (0x0000_0000_0000_0000..+1 GiB) */
    movl $__boot_pd, %eax
    orl  $0x03, %eax
    movl %eax, __boot_pdpt_low

    /* PDPT_HIGH[510] -> __boot_pd (0xffff_ffff_8000_0000..+1 GiB) */
    movl %eax, __boot_pdpt_high + (510 * 8)

    /* Populate __boot_pd with 512 x 2 MiB hugepages covering 0..1 GiB (P|RW|PS = 0x83). */
    movl $__boot_pd, %edi
    movl $0x00000083, %eax
    movl $512, %ecx
1:
    movl %eax, (%edi)
    movl $0, 4(%edi)
    addl $0x00200000, %eax
    addl $8, %edi
    decl %ecx
    jnz 1b

    /* Load PML4 physical address into CR3. */
    movl $__boot_pml4, %eax
    movl %eax, %cr3

    /* Enable PAE (CR4.PAE = bit 5). */
    movl %cr4, %eax
    orl  $(1 << 5), %eax
    movl %eax, %cr4

    /* Enable Long Mode (IA32_EFER.LME = bit 8) and NXE (bit 11). */
    movl $0xc0000080, %ecx
    rdmsr
    orl  $((1 << 8) | (1 << 11)), %eax
    wrmsr

    /* Enable Paging (CR0.PG = bit 31) and Write Protect (CR0.WP = bit 16). */
    movl %cr0, %eax
    orl  $((1 << 31) | (1 << 16)), %eax
    movl %eax, %cr0

    /* Load 64-bit GDT and far-jump into 64-bit long mode. */
    lgdt __boot_gdt_desc
    ljmp $0x08, $_start64_low

.code64
_start64_low:
    movw $0x10, %ax
    movw %ax, %ds
    movw %ax, %es
    movw %ax, %ss
    xorw %ax, %ax
    movw %ax, %fs
    movw %ax, %gs

    /* Pass preserved PVH start_info PA in RDI and jump to higher-half _start64. */
    movl %esi, %edi
    movabsq $_start64, %rax
    jmp *%rax

.section .text, "ax", @progbits
.code64
.global _start64
_start64:
    /* Set up the higher-half bootstrap stack (16-byte aligned). */
    leaq __boot_stack(%rip), %rsp
    xorq %rbp, %rbp

    /* Save PVH start_info PA across BSS zeroing. */
    movq %rdi, %r12

    /* Zero .bss [__bss_start, __bss_end). */
    leaq __bss_start(%rip), %rdi
    leaq __bss_end(%rip), %rcx
    subq %rdi, %rcx
    xorl %eax, %eax
    rep stosb

    /* Enter Rust early boot entry point with PVH start_info PA in RDI. */
    movq %r12, %rdi
    call x86_64_boot_main

2:
    cli
    hlt
    jmp 2b
