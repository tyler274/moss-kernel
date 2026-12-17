# Static Linux x86_64 guest init. Do not close, exit, or read ZFS after writing:
# even a lookup can implicitly commit the mounted TXG.
.global _start
.text
_start:
    mov $165, %eax                 # mount
    lea device(%rip), %rdi
    lea mountpoint(%rip), %rsi
    lea filesystem(%rip), %rdx
    xor %r10d, %r10d
    xor %r8d, %r8d
    syscall
    test %rax, %rax
    jne fail
    mov 16(%rsp), %rbx             # argv[1]: fsync, data, none, verify, error
    mov $257, %eax                 # openat
    mov $-100, %rdi
    lea path(%rip), %rsi
    mov $1, %edx                   # O_WRONLY
    cmpb $'v', (%rbx)
    jne 1f
    xor %edx, %edx
1:  mov $0600, %r10d
    syscall
    test %rax, %rax
    js fail
    mov %rax, %rdi
    cmpb $'v', (%rbx)
    je verify
    mov $1, %eax                   # write
    lea payload(%rip), %rsi
    mov $8, %edx
    syscall
    cmp $8, %rax
    jne fail
    cmpb $'n', (%rbx)
    je pass
    mov $74, %eax                  # fsync
    cmpb $'d', (%rbx)
    jne 2f
    mov $75, %eax                  # fdatasync
2:  syscall
    cmpb $'e', (%rbx)              # read-only backing: both syncs must fail
    jne 4f
    test %rax, %rax
    jns fail
    mov $75, %eax
    syscall
    test %rax, %rax
    jns fail
    jmp pass
4:  test %rax, %rax
    jne fail
    jmp pass
verify:
    xor %eax, %eax                 # read, including room for an unexpected suffix
    sub $16, %rsp
    mov %rsp, %rsi
    mov $9, %edx
    syscall
    cmp $8, %rax
    jne fail
    mov payload(%rip), %rax
    cmp %rax, (%rsp)
    jne fail
pass:
    lea ok(%rip), %rsi
    jmp report
fail:
    lea bad(%rip), %rsi
report:
    mov $1, %eax
    mov $1, %edi
    mov $12, %edx
    syscall
3:  pause
    jmp 3b
.section .rodata
device: .asciz "/dev/vdb"
mountpoint: .asciz "/pool"
filesystem: .asciz "zfs"
path: .asciz "/pool/sentinel"
payload: .ascii "sync-ZFS"
ok: .ascii "ZFS_SYNC_OK\n"
bad: .ascii "ZFS_SYNC_NO\n"
