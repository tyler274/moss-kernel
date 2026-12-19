/*
 * x86_64 CPU exception, hardware IRQ, fast SYSCALL/SYSRET, and Ring-3 entry stubs.
 *
 * Exception/IRQ frame (`X86_64ExceptionFrame`, 22 * 8 = 176 bytes):
 *   [rsp + 0x00] r15 .. [rsp + 0x70] rdi  (15 GPRs, 120 bytes)
 *   [rsp + 0x78] vector                   (u64)
 *   [rsp + 0x80] error_code               (u64, 0 if CPU does not push one)
 *   [rsp + 0x88] rip                      (CPU-pushed iretq frame)
 *   [rsp + 0x90] cs
 *   [rsp + 0x98] rflags
 *   [rsp + 0xa0] rsp
 *   [rsp + 0xa8] ss
 *
 * Syscall / UserContext frame (`X86_64ExceptionState`, 22 * 8 = 176 bytes):
 *   [rsp + 0x00] r15 .. [rsp + 0x70] rdi  (15 GPRs, 120 bytes)
 *   [rsp + 0x78] orig_rax                 (u64)
 *   [rsp + 0x80] rip
 *   [rsp + 0x88] cs
 *   [rsp + 0x90] rflags
 *   [rsp + 0x98] rsp
 *   [rsp + 0xa0] ss
 *   [rsp + 0xa8] fs_base
 */

.set USER_DS_SEL, 0x1b
.set USER_CS_SEL, 0x23
.set CPU_LOCAL_KERNEL_RSP_OFF, 40
.set CPU_LOCAL_USER_RSP_SCRATCH_OFF, 48

.section .text, "ax", @progbits
.code64

.macro EXC_NO_ERR vec
.p2align 4
__exc_stub_\vec:
    pushq $0
    pushq $\vec
    jmp __x86_64_exception_common
.endm

.macro EXC_WITH_ERR vec
.p2align 4
__exc_stub_\vec:
    pushq $\vec
    jmp __x86_64_exception_common
.endm

EXC_NO_ERR   0   /* #DE Divide Error */
EXC_NO_ERR   1   /* #DB Debug */
EXC_NO_ERR   2   /* NMI */
EXC_NO_ERR   3   /* #BP Breakpoint */
EXC_NO_ERR   4   /* #OF Overflow */
EXC_NO_ERR   5   /* #BR Bound Range Exceeded */
EXC_NO_ERR   6   /* #UD Invalid Opcode */
EXC_NO_ERR   7   /* #NM Device Not Available */
EXC_WITH_ERR 8   /* #DF Double Fault (IST1) */
EXC_NO_ERR   9   /* Coprocessor Segment Overrun */
EXC_WITH_ERR 10  /* #TS Invalid TSS */
EXC_WITH_ERR 11  /* #NP Segment Not Present */
EXC_WITH_ERR 12  /* #SS Stack-Segment Fault */
EXC_WITH_ERR 13  /* #GP General Protection Fault */
EXC_WITH_ERR 14  /* #PF Page Fault */
EXC_NO_ERR   15  /* Reserved */
EXC_NO_ERR   16  /* #MF x87 FPU Error */
EXC_WITH_ERR 17  /* #AC Alignment Check */
EXC_NO_ERR   18  /* #MC Machine Check */
EXC_NO_ERR   19  /* #XM SIMD Floating-Point */
EXC_NO_ERR   20  /* #VE Virtualization */
EXC_WITH_ERR 21  /* #CP Control Protection */
EXC_NO_ERR   22
EXC_NO_ERR   23
EXC_NO_ERR   24
EXC_NO_ERR   25
EXC_NO_ERR   26
EXC_NO_ERR   27
EXC_NO_ERR   28  /* #HV Hypervisor Injection */
EXC_WITH_ERR 29  /* #VC VMM Communication */
EXC_WITH_ERR 30  /* #SX Security Exception */
EXC_NO_ERR   31

/* Hardware IRQ stubs: IOAPIC external IRQs (32..55), APIC timer (236), IPI (240), spurious (255). */
EXC_NO_ERR   32
EXC_NO_ERR   33
EXC_NO_ERR   34
EXC_NO_ERR   35
EXC_NO_ERR   36
EXC_NO_ERR   37
EXC_NO_ERR   38
EXC_NO_ERR   39
EXC_NO_ERR   40
EXC_NO_ERR   41
EXC_NO_ERR   42
EXC_NO_ERR   43
EXC_NO_ERR   44
EXC_NO_ERR   45
EXC_NO_ERR   46
EXC_NO_ERR   47
EXC_NO_ERR   48
EXC_NO_ERR   49
EXC_NO_ERR   50
EXC_NO_ERR   51
EXC_NO_ERR   52
EXC_NO_ERR   53
EXC_NO_ERR   54
EXC_NO_ERR   55
/* PCIe MSI / MSI-X dynamically allocated vectors (64..=95). */
EXC_NO_ERR   64
EXC_NO_ERR   65
EXC_NO_ERR   66
EXC_NO_ERR   67
EXC_NO_ERR   68
EXC_NO_ERR   69
EXC_NO_ERR   70
EXC_NO_ERR   71
EXC_NO_ERR   72
EXC_NO_ERR   73
EXC_NO_ERR   74
EXC_NO_ERR   75
EXC_NO_ERR   76
EXC_NO_ERR   77
EXC_NO_ERR   78
EXC_NO_ERR   79
EXC_NO_ERR   80
EXC_NO_ERR   81
EXC_NO_ERR   82
EXC_NO_ERR   83
EXC_NO_ERR   84
EXC_NO_ERR   85
EXC_NO_ERR   86
EXC_NO_ERR   87
EXC_NO_ERR   88
EXC_NO_ERR   89
EXC_NO_ERR   90
EXC_NO_ERR   91
EXC_NO_ERR   92
EXC_NO_ERR   93
EXC_NO_ERR   94
EXC_NO_ERR   95
EXC_NO_ERR   236 /* APIC Timer (0xEC) */
EXC_NO_ERR   238 /* APIC PerfMon / PMU PMI (0xEE) */
EXC_NO_ERR   240 /* Kernel IPI (0xF0) */
EXC_NO_ERR   241 /* TLB Shootdown IPI (0xF1) */
EXC_NO_ERR   255 /* APIC Spurious (0xFF) */

.p2align 4
__x86_64_exception_common:
    /* If interrupted from Ring 3 (CS & 3 != 0), swap to kernel GSBASE.
       At this point stack has: [rsp+0]=vector, [rsp+8]=err, [rsp+16]=rip, [rsp+24]=cs. */
    testq $3, 24(%rsp)
    jz   1f
    swapgs
1:
    pushq %rdi
    pushq %rsi
    pushq %rdx
    pushq %rcx
    pushq %rax
    pushq %r8
    pushq %r9
    pushq %r10
    pushq %r11
    pushq %rbx
    pushq %rbp
    pushq %r12
    pushq %r13
    pushq %r14
    pushq %r15

    /* Pass pointer to X86_64ExceptionFrame as first SysV ABI argument (RDI). */
    movq %rsp, %rdi
    /* Ensure 16-byte stack alignment prior to call (save original RSP in RBX). */
    movq %rsp, %rbx
    andq $-16, %rsp
    cld
    /* Hardware keeps RFLAGS.AC on exception entry; drop any uaccess SMAP
       override for the handler. `iretq` restores the interrupted AC. */
    cmpb $0, __x86_64_uaccess_smap(%rip)
    je   3f
    clac
3:
    call x86_64_exception_handler
    movq %rbx, %rsp

    /* Ensure interrupts remain masked before checking CS & conditional swapgs. */
    cli

    popq %r15
    popq %r14
    popq %r13
    popq %r12
    popq %rbp
    popq %rbx
    popq %r11
    popq %r10
    popq %r9
    popq %r8
    popq %rax
    popq %rcx
    popq %rdx
    popq %rsi
    popq %rdi

    /* Drop vector and error_code; stack now has [rsp+0]=rip, [rsp+8]=cs. */
    addq $16, %rsp
    testq $3, 8(%rsp)
    jz   2f
    swapgs
2:
    iretq

/* -------------------------------------------------------------------------
 * Fast x86_64 SYSCALL / SYSRET entry (`IA32_LSTAR` target).
 *
 * Entered from Ring 3 with:
 *   RCX = user RIP, R11 = user RFLAGS, RSP = user RSP (not switched by CPU!),
 *   RAX = syscall number, RDI/RSI/RDX/R10/R8/R9 = args 1..6, IF=0 (IA32_FMASK).
 * ------------------------------------------------------------------------- */
.p2align 4
.global __x86_64_syscall_entry
__x86_64_syscall_entry:
    swapgs
    movq %rsp, %gs:CPU_LOCAL_USER_RSP_SCRATCH_OFF
    movq %gs:CPU_LOCAL_KERNEL_RSP_OFF, %rsp

    /* Build `X86_64ExceptionState` on the per-CPU kernel stack (176 + 16 pad + 3072 XSaveArea = 3264 bytes).
       Align %rsp to 64 bytes before subtracting 3088 so that after pushing 22 qwords (176 bytes),
       `%rsp` and `%rsp + 192` (`&frame.fpu`) are both strictly 64-byte aligned for XSAVES/XRSTORS. */
    andq $-64, %rsp
    subq $3088, %rsp
    pushq $0                                    /* +0xa8: fs_base (populated in Rust) */
    pushq $USER_DS_SEL                          /* +0xa0: ss */
    pushq %gs:CPU_LOCAL_USER_RSP_SCRATCH_OFF    /* +0x98: rsp */
    pushq %r11                                  /* +0x90: rflags */
    pushq $USER_CS_SEL                          /* +0x88: cs */
    pushq %rcx                                  /* +0x80: rip */
    pushq %rax                                  /* +0x78: orig_rax */
    pushq %rdi                                  /* +0x70: rdi */
    pushq %rsi                                  /* +0x68: rsi */
    pushq %rdx                                  /* +0x60: rdx */
    pushq %rcx                                  /* +0x58: rcx */
    pushq %rax                                  /* +0x50: rax */
    pushq %r8                                   /* +0x48: r8 */
    pushq %r9                                   /* +0x40: r9 */
    pushq %r10                                  /* +0x38: r10 */
    pushq %r11                                  /* +0x30: r11 */
    pushq %rbx                                  /* +0x28: rbx */
    pushq %rbp                                  /* +0x20: rbp */
    pushq %r12                                  /* +0x18: r12 */
    pushq %r13                                  /* +0x10: r13 */
    pushq %r14                                  /* +0x08: r14 */
    pushq %r15                                  /* +0x00: r15 */

    movq %rsp, %rdi
    movq %rsp, %rbx
    andq $-16, %rsp
    cld
    call x86_64_syscall_handler
    movq %rbx, %rsp

    cli
    /* x86_64_syscall_handler returns 1 in %rax if fast `sysretq` is safe, else 0 (`iretq`). */
    testq %rax, %rax
    jz   __x86_64_return_user_iretq

    popq %r15
    popq %r14
    popq %r13
    popq %r12
    popq %rbp
    popq %rbx
    popq %r11
    popq %r10
    popq %r9
    popq %r8
    popq %rax
    popq %rcx
    popq %rdx
    popq %rsi
    popq %rdi
    /* Stack now points to +0x78 (`orig_rax`); user RSP is at +0x98 (`32(%rsp)`). */
    movq 32(%rsp), %rsp
    swapgs
    sysretq

.p2align 4
.global __x86_64_enter_userspace
__x86_64_enter_userspace:
    cli
    movq %rdi, %rsp

.p2align 4
__x86_64_return_user_iretq:
    popq %r15
    popq %r14
    popq %r13
    popq %r12
    popq %rbp
    popq %rbx
    popq %r11
    popq %r10
    popq %r9
    popq %r8
    popq %rax
    popq %rcx
    popq %rdx
    popq %rsi
    popq %rdi
    /* Skip `orig_rax` so `[rsp]` is `[rip, cs, rflags, rsp, ss]`. */
    addq $8, %rsp
    swapgs
    iretq

.section .rodata, "a", @progbits
.p2align 3
.global __x86_64_exception_stub_table
__x86_64_exception_stub_table:
    .quad __exc_stub_0
    .quad __exc_stub_1
    .quad __exc_stub_2
    .quad __exc_stub_3
    .quad __exc_stub_4
    .quad __exc_stub_5
    .quad __exc_stub_6
    .quad __exc_stub_7
    .quad __exc_stub_8
    .quad __exc_stub_9
    .quad __exc_stub_10
    .quad __exc_stub_11
    .quad __exc_stub_12
    .quad __exc_stub_13
    .quad __exc_stub_14
    .quad __exc_stub_15
    .quad __exc_stub_16
    .quad __exc_stub_17
    .quad __exc_stub_18
    .quad __exc_stub_19
    .quad __exc_stub_20
    .quad __exc_stub_21
    .quad __exc_stub_22
    .quad __exc_stub_23
    .quad __exc_stub_24
    .quad __exc_stub_25
    .quad __exc_stub_26
    .quad __exc_stub_27
    .quad __exc_stub_28
    .quad __exc_stub_29
    .quad __exc_stub_30
    .quad __exc_stub_31

.p2align 3
.global __x86_64_irq_stub_table
__x86_64_irq_stub_table:
    .quad __exc_stub_32
    .quad __exc_stub_33
    .quad __exc_stub_34
    .quad __exc_stub_35
    .quad __exc_stub_36
    .quad __exc_stub_37
    .quad __exc_stub_38
    .quad __exc_stub_39
    .quad __exc_stub_40
    .quad __exc_stub_41
    .quad __exc_stub_42
    .quad __exc_stub_43
    .quad __exc_stub_44
    .quad __exc_stub_45
    .quad __exc_stub_46
    .quad __exc_stub_47
    .quad __exc_stub_48
    .quad __exc_stub_49
    .quad __exc_stub_50
    .quad __exc_stub_51
    .quad __exc_stub_52
    .quad __exc_stub_53
    .quad __exc_stub_54
    .quad __exc_stub_55

.p2align 3
.global __x86_64_msi_stub_table
__x86_64_msi_stub_table:
    .quad __exc_stub_64
    .quad __exc_stub_65
    .quad __exc_stub_66
    .quad __exc_stub_67
    .quad __exc_stub_68
    .quad __exc_stub_69
    .quad __exc_stub_70
    .quad __exc_stub_71
    .quad __exc_stub_72
    .quad __exc_stub_73
    .quad __exc_stub_74
    .quad __exc_stub_75
    .quad __exc_stub_76
    .quad __exc_stub_77
    .quad __exc_stub_78
    .quad __exc_stub_79
    .quad __exc_stub_80
    .quad __exc_stub_81
    .quad __exc_stub_82
    .quad __exc_stub_83
    .quad __exc_stub_84
    .quad __exc_stub_85
    .quad __exc_stub_86
    .quad __exc_stub_87
    .quad __exc_stub_88
    .quad __exc_stub_89
    .quad __exc_stub_90
    .quad __exc_stub_91
    .quad __exc_stub_92
    .quad __exc_stub_93
    .quad __exc_stub_94
    .quad __exc_stub_95

.p2align 3
.global __x86_64_apic_stub_table
__x86_64_apic_stub_table:
    .quad __exc_stub_236
    .quad __exc_stub_238
    .quad __exc_stub_240
    .quad __exc_stub_241
    .quad __exc_stub_255
