/*
 * x86_64 fault-catching user memory copy routines with `.exception_fixups`.
 *
 * Calling convention (matched by `src/arch/x86_64/memory/uaccess.rs`):
 *   Inputs:
 *     %rdi = src pointer
 *     %rsi = dst pointer
 *     %rdx = current bytes_copied offset
 *     %rcx = total length / max buffer size
 *   Outputs:
 *     %rax = status (0 = Ok, 1 = AbortDenied / EFAULT, 2 = AbortDeferred)
 *     %rdi = deferred future data pointer (when %rax == 2)
 *     %rsi = deferred future vtable pointer (when %rax == 2)
 *     %rdx = updated bytes_copied offset
 *   Clobbers: %rcx, %r8, %r9, %r10, RFLAGS
 *
 * With `CR4.SMAP` set, user accesses are bracketed by `STAC`/`CLAC`. A fault
 * inside the bracket resumes at the faulting instruction (AC restored by
 * `iretq`) or at `__x86_64_uaccess_fixup`, which always executes `CLAC`.
 *
 * `__x86_64_copy_from_user` and `__x86_64_copy_to_user` use `REP MOVSB` when
 * the remaining length is at least `__x86_64_uaccess_rep_movsb_min` (0 with
 * FSRM, 64 with ERMS only, `u64::MAX` otherwise). `%r10` is 1 while that path
 * is live and `%r9` holds the total length, so the epilogue recomputes
 * bytes_copied as `%r9 - %rcx` whether the copy finished or faulted part way.
 */

.macro UACCESS_STAC
    cmpb $0, __x86_64_uaccess_smap(%rip)
    je   9f
    stac
9:
.endm

.section .text, "ax", @progbits
.code64

.p2align 4
.global __x86_64_copy_from_user
.type __x86_64_copy_from_user, @function
__x86_64_copy_from_user:
.global __x86_64_copy_to_user
.type __x86_64_copy_to_user, @function
__x86_64_copy_to_user:
    xorl %r10d, %r10d
    UACCESS_STAC
    movq %rcx, %r8
    subq %rdx, %r8
    jbe  __x86_64_uaccess_done
    cmpq __x86_64_uaccess_rep_movsb_min(%rip), %r8
    jb   __x86_64_uaccess_begin
    movq %rcx, %r9
    movl $1, %r10d
    addq %rdx, %rdi
    addq %rdx, %rsi
    xchgq %rdi, %rsi
    movq %r8, %rcx
    jmp  __x86_64_uaccess_rep

.p2align 4
.global __x86_64_copy_from_user_halt_nul
.type __x86_64_copy_from_user_halt_nul, @function
__x86_64_copy_from_user_halt_nul:
    xorl %r10d, %r10d
    UACCESS_STAC
    jmp  __x86_64_uaccess_nul_loop

/* Every instruction that touches user memory lies in [begin, end). */
__x86_64_uaccess_begin:
    movb (%rdi, %rdx, 1), %r8b
    movb %r8b, (%rsi, %rdx, 1)
    incq %rdx
    cmpq %rcx, %rdx
    jne  __x86_64_uaccess_begin
    jmp  __x86_64_uaccess_done

__x86_64_uaccess_rep:
    rep movsb
    jmp  __x86_64_uaccess_done

__x86_64_uaccess_nul_loop:
    cmpq %rcx, %rdx
    je   __x86_64_uaccess_done
    movb (%rdi, %rdx, 1), %r8b
    movb %r8b, (%rsi, %rdx, 1)
    testb %r8b, %r8b
    je   __x86_64_uaccess_done
    incq %rdx
    jmp  __x86_64_uaccess_nul_loop

__x86_64_uaccess_done:
    xorl %eax, %eax
__x86_64_uaccess_end:
__x86_64_uaccess_fixup:
    testl %r10d, %r10d
    jz   1f
    movq %r9, %rdx
    subq %rcx, %rdx
1:
    cmpb $0, __x86_64_uaccess_smap(%rip)
    je   2f
    clac
2:
    ret

.section .exception_fixups, "a", @progbits
.p2align 3
.global __X86_64_UACCESS_FIXUP
__X86_64_UACCESS_FIXUP:
    .quad __x86_64_uaccess_begin
    .quad __x86_64_uaccess_end
    .quad __x86_64_uaccess_fixup
