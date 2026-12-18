// Static freestanding x86_64 guest init for the encrypted-dataset restart test.
// argv[1] = "<phase>:<dataset>:<raw|pass>". The key is read from /key on the
// test-built rootfs, sent through ZFS_IOC_LOAD_KEY and zeroized. Do not close,
// exit, or read ZFS after writing: even a lookup can implicitly commit the TXG.

typedef unsigned long u64;
typedef unsigned int u32;
typedef unsigned short u16;
typedef unsigned char u8;

static long sys(long n, long a, long b, long c, long d, long e) {
    long ret;
    register long r10 __asm__("r10") = d;
    register long r8 __asm__("r8") = e;
    __asm__ volatile("syscall"
                     : "=a"(ret)
                     : "a"(n), "D"(a), "S"(b), "d"(c), "r"(r10), "r"(r8)
                     : "rcx", "r11", "memory");
    return ret;
}

enum { SYS_READ = 0, SYS_WRITE = 1, SYS_OPEN = 2, SYS_IOCTL = 16, SYS_FSYNC = 74, SYS_MOUNT = 165 };
enum { ZFS_IOC_LOAD_KEY = 0x5A49 };

static const char payload[] = "moss-encrypted-zfs-restart";
#define PAYLOAD_LEN (sizeof(payload) - 1)

static u64 len(const char *s) {
    u64 n = 0;
    while (s[n])
        n++;
    return n;
}

static void zero(volatile u8 *p, u64 n) {
    while (n--)
        *p++ = 0;
}

static __attribute__((noreturn)) void report(int ok) {
    const char *msg = ok ? "ZFS_SYNC_OK\n" : "ZFS_SYNC_NO\n";
    sys(SYS_WRITE, 1, (long)msg, 12, 0, 0);
    for (;;)
        __asm__ volatile("pause");
}

static void put32(u8 *p, u32 v) {
    for (int i = 0; i < 4; i++)
        p[i] = (u8)(v >> (8 * i));
}

static long load_key(const char *dataset, int passphrase) {
    static u8 key[512];
    static u8 frame[24 + 2 + 256 + 1 + 2 + 512];
    long fd = sys(SYS_OPEN, (long)"/key", 0, 0, 0, 0);
    if (fd < 0)
        return fd;
    long klen = sys(SYS_READ, fd, (long)key, sizeof(key), 0, 0);
    if (klen <= 0)
        return -1;
    // Passphrase files written by the host end in a newline, as for `zfs load-key`.
    if (passphrase && key[klen - 1] == '\n')
        klen--;
    u64 dlen = len(dataset);
    u8 *p = frame + 24;
    p[0] = (u8)dlen;
    p[1] = (u8)(dlen >> 8);
    p += 2;
    for (u64 i = 0; i < dlen; i++)
        *p++ = (u8)dataset[i];
    *p++ = passphrase ? 2 : 1;
    *p++ = (u8)klen;
    *p++ = (u8)(klen >> 8);
    for (long i = 0; i < klen; i++)
        *p++ = key[i];
    u32 payload_len = (u32)(p - frame - 24);
    put32(frame, 0x4D5A4653);
    put32(frame + 4, 1);
    put32(frame + 8, ZFS_IOC_LOAD_KEY);
    put32(frame + 12, 0);
    put32(frame + 16, payload_len);
    put32(frame + 20, 1);
    long zfd = sys(SYS_OPEN, (long)"/dev/zfs", 2, 0, 0, 0);
    long ret = zfd < 0 ? zfd : sys(SYS_IOCTL, zfd, ZFS_IOC_LOAD_KEY, (long)frame, 0, 0);
    zero(key, sizeof(key));
    zero(frame, sizeof(frame));
    return ret;
}

static int starts(const char *s, const char *prefix) {
    while (*prefix)
        if (*s++ != *prefix++)
            return 0;
    return 1;
}

__attribute__((noreturn)) void cstart(long *sp) {
    char *arg = (char *)sp[2];
    char *dataset = arg;
    while (*dataset && *dataset != ':')
        dataset++;
    *dataset++ = 0;
    char *format = dataset;
    while (*format && *format != ':')
        format++;
    *format++ = 0;
    static char opts[300] = "dataset=";
    for (u64 i = 0; i <= len(dataset); i++)
        opts[8 + i] = dataset[i];

    // `nokey`: an encrypted dataset must not mount without a loaded key.
    // `wrongkey`: /key holds a wrong key; the load is unauthenticated until
    // the mount, which must fail the AES-GCM unwrap.
    int nokey = starts(arg, "nokey");
    if (!nokey && load_key(dataset, starts(format, "pass")) != 0)
        report(0);
    long mounted = sys(SYS_MOUNT, (long)"/dev/vdb", (long)"/pool", (long)"zfs", 0, (long)opts);
    if (nokey || starts(arg, "wrongkey"))
        report(mounted < 0);
    if (mounted != 0)
        report(0);

    if (starts(arg, "verify")) {
        static char buf[64];
        long fd = sys(SYS_OPEN, (long)"/pool/moss-sentinel", 0, 0, 0, 0);
        if (fd < 0)
            report(0);
        long n = sys(SYS_READ, fd, (long)buf, sizeof(buf), 0, 0);
        if (n != (long)PAYLOAD_LEN)
            report(0);
        for (u64 i = 0; i < PAYLOAD_LEN; i++)
            if (buf[i] != payload[i])
                report(0);
        report(1);
    }

    // O_WRONLY | O_CREAT
    long fd = sys(SYS_OPEN, (long)"/pool/moss-sentinel", 1 | 0100, 0600, 0, 0);
    if (fd < 0)
        report(0);
    if (sys(SYS_WRITE, fd, (long)payload, PAYLOAD_LEN, 0, 0) != (long)PAYLOAD_LEN)
        report(0);
    report(sys(SYS_FSYNC, fd, 0, 0, 0, 0) == 0);
}

__asm__(".global _start\n_start:\n    mov %rsp, %rdi\n    and $-16, %rsp\n    call cstart\n");
