/*
 * Moss-RT RT-M6 SEGV Recovery SDK C ABI Header (<moss/recover.h>).
 *
 * Mirrors crates/moss-recover/src/abi.rs byte-for-byte.
 * SPDX-License-Identifier: MIT OR Apache-2.0
 */
#ifndef MOSS_RECOVER_H
#define MOSS_RECOVER_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Moss prctl(2) fault-recovery operations (matches libkernel-prctl). */
#define PR_MOSS_SET_FAULT_POLICY 0x4D4F5353UL
#define PR_MOSS_GET_FAULT_POLICY 0x4D4F5354UL
#define PR_MOSS_SET_CHECKPOINT   0x4D4F5355UL
/* Next free slot after PR_MOSS_SET_MEMGUARD (0x4D4F5365UL). */
#define PR_MOSS_CHECKPOINT_COW   0x4D4F5366UL

/* Opt-in fault recovery policies (default is strictly FAIL_CLOSED). */
#define MOSS_FAULT_POLICY_FAIL_CLOSED             0U
#define MOSS_FAULT_POLICY_POSIX_SIGSEGV           1U
#define MOSS_FAULT_POLICY_USERFAULTFD             2U
#define MOSS_FAULT_POLICY_SAFE_RESUME_CHECKPOINT  3U
#define MOSS_FAULT_POLICY_RESTART_PARTITION       4U

/* Return codes observed at the PR_MOSS_SET_FAULT_POLICY resume boundary. */
#define MOSS_RECOVER_ARMED         0
#define MOSS_RECOVER_CHECKPOINT    1
#define MOSS_RECOVER_RESTART_WARM  2
#define MOSS_RECOVER_RESTART_COLD  3

/* VMA_CHECKPOINT_COW scoped dirty-page tracking flags. */
#define VMA_CHECKPOINT_COW       (1UL << 20)
#define VMA_CHECKPOINT_ACTIVE    (1UL << 21)
#define VMA_CHECKPOINT_COMMITTED (1UL << 22)

/* Pinned struct moss_fault_info schema version and exact size (bytes). */
#define MOSS_FAULT_INFO_VERSION 1U
#define MOSS_FAULT_INFO_SIZE    64U

/* Fault classification discriminants. */
#define MOSS_FAULT_KIND_UNKNOWN        0U
#define MOSS_FAULT_KIND_SEGV_MAPERR    1U
#define MOSS_FAULT_KIND_SEGV_ACCERR    2U
#define MOSS_FAULT_KIND_GUARD_PAGE     3U
#define MOSS_FAULT_KIND_NULL_DEREF     4U
#define MOSS_FAULT_KIND_STACK_OVERFLOW 5U
#define MOSS_FAULT_KIND_ILLEGAL_INSN   6U
#define MOSS_FAULT_KIND_DIV_ZERO       7U
#define MOSS_FAULT_KIND_BUS_ERROR      8U

/* Access flag bitmask. */
#define MOSS_FAULT_ACCESS_READ  (1U << 0)
#define MOSS_FAULT_ACCESS_WRITE (1U << 1)
#define MOSS_FAULT_ACCESS_EXEC  (1U << 2)
#define MOSS_FAULT_ACCESS_USER  (1U << 3)
#define MOSS_FAULT_ACCESS_MASK  0x0FU

/*
 * Pinned 64-byte ABI matching Rust #[repr(C)] FaultReport in
 * crates/moss-recover/src/abi.rs. All reserved fields must be zero.
 */
struct moss_fault_info {
    uint32_t version;
    uint32_t struct_size;
    uint32_t fault_kind;
    uint32_t policy;
    uint64_t fault_addr;
    uint64_t fault_ip;
    uint64_t fault_sp;
    uint32_t access_flags;
    uint32_t attempt;
    uint64_t timestamp_ns;
    uint64_t reserved;
};

#if defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
_Static_assert(sizeof(struct moss_fault_info) == 64U,
               "struct moss_fault_info must be exactly 64 bytes");
_Static_assert(offsetof(struct moss_fault_info, version) == 0x00U, "version offset");
_Static_assert(offsetof(struct moss_fault_info, struct_size) == 0x04U, "struct_size offset");
_Static_assert(offsetof(struct moss_fault_info, fault_kind) == 0x08U, "fault_kind offset");
_Static_assert(offsetof(struct moss_fault_info, policy) == 0x0CU, "policy offset");
_Static_assert(offsetof(struct moss_fault_info, fault_addr) == 0x10U, "fault_addr offset");
_Static_assert(offsetof(struct moss_fault_info, fault_ip) == 0x18U, "fault_ip offset");
_Static_assert(offsetof(struct moss_fault_info, fault_sp) == 0x20U, "fault_sp offset");
_Static_assert(offsetof(struct moss_fault_info, access_flags) == 0x28U, "access_flags offset");
_Static_assert(offsetof(struct moss_fault_info, attempt) == 0x2CU, "attempt offset");
_Static_assert(offsetof(struct moss_fault_info, timestamp_ns) == 0x30U, "timestamp_ns offset");
_Static_assert(offsetof(struct moss_fault_info, reserved) == 0x38U, "reserved offset");
#elif defined(__cplusplus) && __cplusplus >= 201103L
static_assert(sizeof(struct moss_fault_info) == 64U,
              "struct moss_fault_info must be exactly 64 bytes");
static_assert(offsetof(struct moss_fault_info, version) == 0x00U, "version offset");
static_assert(offsetof(struct moss_fault_info, struct_size) == 0x04U, "struct_size offset");
static_assert(offsetof(struct moss_fault_info, fault_kind) == 0x08U, "fault_kind offset");
static_assert(offsetof(struct moss_fault_info, policy) == 0x0CU, "policy offset");
static_assert(offsetof(struct moss_fault_info, fault_addr) == 0x10U, "fault_addr offset");
static_assert(offsetof(struct moss_fault_info, fault_ip) == 0x18U, "fault_ip offset");
static_assert(offsetof(struct moss_fault_info, fault_sp) == 0x20U, "fault_sp offset");
static_assert(offsetof(struct moss_fault_info, access_flags) == 0x28U, "access_flags offset");
static_assert(offsetof(struct moss_fault_info, attempt) == 0x2CU, "attempt offset");
static_assert(offsetof(struct moss_fault_info, timestamp_ns) == 0x30U, "timestamp_ns offset");
static_assert(offsetof(struct moss_fault_info, reserved) == 0x38U, "reserved offset");
#endif

/*
 * Callback invoked by a recovery supervisor upon capturing a fault report.
 * Returns 0 to resume at the armed checkpoint, or non-zero to escalate
 * fail-closed.
 */
typedef int (*moss_recover_handler_t)(const struct moss_fault_info *info,
                                      void *user_ctx);

#ifdef __cplusplus
}
#endif

#endif /* MOSS_RECOVER_H */
