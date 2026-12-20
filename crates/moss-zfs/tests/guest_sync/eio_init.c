// Static freestanding x86_64 guest init verifying /dev/zfs errno semantics.
// argv[1] = "healthy" | "corrupt" | "corrupt-mount"

typedef unsigned long u64;
typedef unsigned int u32;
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

enum {
    SYS_READ = 0,
    SYS_WRITE = 1,
    SYS_OPEN = 2,
    SYS_CLOSE = 3,
    SYS_IOCTL = 16,
    SYS_MOUNT = 165,
};

enum {
    ZFS_IOCTL_MAGIC = 0x4D5A4653,
    ZFS_IOC_POOL_STATS = 0x5A05,
    ZFS_IOC_POOL_SCAN = 0x5A07,
    ZFS_IOC_LOAD_KEY = 0x5A49,
    SCAN_SCRUB_VERIFY = 1,
    REPLY_OK = 0,
    REPLY_INVALID_ARG = 22,
    REPLY_IO_CHECKSUM = 5,
    MS_RDONLY = 1,
    EIO = 5,
    EINVAL = 22,
};

static u64 slen(const char *s) {
    u64 n = 0;
    while (s[n])
        n++;
    return n;
}

static int streq(const char *a, const char *b) {
    while (*a && *a == *b)
        a++, b++;
    return *a == *b;
}

static void puts1(const char *s) {
    sys(SYS_WRITE, 1, (long)s, (long)slen(s), 0, 0);
}

static void put_i64(long v) {
    char buf[24];
    int i = 0;
    u64 n;
    if (v < 0) {
        puts1("-");
        n = (u64)(-(v + 1)) + 1;
    } else {
        n = (u64)v;
    }
    if (n == 0) {
        puts1("0");
        return;
    }
    while (n > 0) {
        buf[i++] = (char)('0' + (n % 10));
        n /= 10;
    }
    while (i > 0) {
        char c = buf[--i];
        sys(SYS_WRITE, 1, (long)&c, 1, 0, 0);
    }
}

static void put32(u8 *p, u32 v) {
    for (int i = 0; i < 4; i++)
        p[i] = (u8)(v >> (8 * i));
}

static u32 get32(const u8 *p) {
    return (u32)p[0] | ((u32)p[1] << 8) | ((u32)p[2] << 16) | ((u32)p[3] << 24);
}

static u64 get64(const u8 *p) {
    return (u64)get32(p) | ((u64)get32(p + 4) << 32);
}

static __attribute__((noreturn)) void done(int ok, const char *msg) {
    puts1(msg);
    puts1(ok ? "\nZFS_EIO_OK\n" : "\nZFS_EIO_FAIL\n");
    for (;;)
        __asm__ volatile("pause");
}

static void write_hdr(u8 *frame, u32 cmd, u32 payload_len, u32 seq) {
    put32(frame, ZFS_IOCTL_MAGIC);
    put32(frame + 4, 1);
    put32(frame + 8, cmd);
    put32(frame + 12, 0);
    put32(frame + 16, payload_len);
    put32(frame + 20, seq);
}

static u32 push_str(u8 *p, const char *s) {
    u64 n = slen(s);
    p[0] = (u8)n;
    p[1] = (u8)(n >> 8);
    for (u64 i = 0; i < n; i++)
        p[2 + i] = (u8)s[i];
    return (u32)(2 + n);
}

static long do_pool_stats(long zfd, const char *pool, u32 *status_out) {
    static u8 frame[64];
    u32 plen = push_str(frame + 24, pool);
    write_hdr(frame, ZFS_IOC_POOL_STATS, plen, 1);
    long ret = sys(SYS_IOCTL, zfd, ZFS_IOC_POOL_STATS, (long)frame, 0, 0);
    *status_out = get32(frame + 24);
    return ret;
}

static long do_pool_scan(long zfd, const char *pool, u32 mode, u32 *status_out, u64 *errs_out) {
    static u8 frame[64];
    u32 plen = push_str(frame + 24, pool);
    put32(frame + 24 + plen, mode);
    plen += 4;
    write_hdr(frame, ZFS_IOC_POOL_SCAN, plen, 2);
    long ret = sys(SYS_IOCTL, zfd, ZFS_IOC_POOL_SCAN, (long)frame, 0, 0);
    *status_out = get32(frame + 24);
    *errs_out = get64(frame + 36);
    return ret;
}

static long do_load_key(long zfd, const char *dataset, u32 *status_out) {
    static u8 frame[128];
    u32 plen = push_str(frame + 24, dataset);
    frame[24 + plen++] = 1; // raw key format
    frame[24 + plen++] = 32;
    frame[24 + plen++] = 0;
    for (int i = 0; i < 32; i++)
        frame[24 + plen++] = (u8)(0xA5 ^ i);
    write_hdr(frame, ZFS_IOC_LOAD_KEY, plen, 3);
    long ret = sys(SYS_IOCTL, zfd, ZFS_IOC_LOAD_KEY, (long)frame, 0, 0);
    *status_out = get32(frame + 24);
    return ret;
}

__attribute__((noreturn)) void cstart(long *sp) {
    const char *phase = (const char *)sp[2];
    const char *pool = "m5b_raidz1";

    long mounted = sys(SYS_MOUNT, (long)"raidz:vdb:vdc:vdd", (long)"/pool", (long)"zfs",
                       MS_RDONLY, 0);
    if (streq(phase, "corrupt-mount")) {
        puts1("ZFS_EIO_MOUNT=");
        put_i64(mounted);
        puts1("\n");
        if (mounted == -EIO)
            done(1, "ZFS_EIO_MOUNT_VERIFIED");
        done(0, "ZFS_EIO_MOUNT_UNEXPECTED");
    }
    if (mounted != 0) {
        puts1("ZFS_EIO_MOUNT_RC=");
        put_i64(mounted);
        puts1("\n");
        done(0, "ZFS_EIO_MOUNT_FAILED");
    }

    long zfd = sys(SYS_OPEN, (long)"/dev/zfs", 2, 0, 0, 0);
    if (zfd < 0)
        done(0, "ZFS_EIO_OPEN_DEV_ZFS_FAILED");

    u32 status = 0;
    if (do_pool_stats(zfd, pool, &status) != 0 || status != REPLY_OK)
        done(0, "ZFS_EIO_POOL_STATS_FAILED");
    puts1("ZFS_EIO_POOL_STATS=0\n");

    u64 errs = 0;
    long scan_rc = do_pool_scan(zfd, pool, SCAN_SCRUB_VERIFY, &status, &errs);

    if (streq(phase, "healthy")) {
        if (scan_rc != 0 || status != REPLY_OK || errs != 0)
            done(0, "ZFS_EIO_HEALTHY_SCAN_FAILED");
        puts1("ZFS_EIO_HEALTHY_SCAN=0\n");

        // Wrong/unencrypted ZFS_IOC_LOAD_KEY must return -EINVAL (ReplyStatus::InvalidArg).
        u32 lk_status = 0;
        long lk_rc = do_load_key(zfd, pool, &lk_status);
        if (lk_rc != -EINVAL || lk_status != REPLY_INVALID_ARG)
            done(0, "ZFS_EIO_LOAD_KEY_UNEXPECTED");
        sys(SYS_CLOSE, zfd, 0, 0, 0, 0);
        done(1, "ZFS_EIO_LOAD_KEY=-22");
    }

    if (streq(phase, "corrupt")) {
        puts1("ZFS_EIO_CORRUPT_SCAN_RC=");
        put_i64(scan_rc);
        puts1(" STATUS=");
        put_i64((long)status);
        puts1(" ERRS=");
        put_i64((long)errs);
        puts1("\n");
        if (scan_rc != -EIO || status != REPLY_IO_CHECKSUM || errs == 0)
            done(0, "ZFS_EIO_CORRUPT_SCAN_UNEXPECTED");
        puts1("ZFS_EIO_CORRUPT_SCAN=-5\n");

        // Verify write/read transport framing also carries ReplyStatus::IoChecksum (5).
        static u8 frame[64];
        u32 plen = push_str(frame + 24, pool);
        put32(frame + 24 + plen, SCAN_SCRUB_VERIFY);
        plen += 4;
        write_hdr(frame, ZFS_IOC_POOL_SCAN, plen, 4);
        long wlen = (long)(24 + plen);
        if (sys(SYS_WRITE, zfd, (long)frame, wlen, 0, 0) != wlen)
            done(0, "ZFS_EIO_TRANSPORT_WRITE_FAILED");
        static u8 reply[52];
        if (sys(SYS_READ, zfd, (long)reply, sizeof(reply), 0, 0) != 52)
            done(0, "ZFS_EIO_TRANSPORT_READ_FAILED");
        if (get32(reply + 24) != REPLY_IO_CHECKSUM)
            done(0, "ZFS_EIO_TRANSPORT_STATUS_UNEXPECTED");
        sys(SYS_CLOSE, zfd, 0, 0, 0, 0);
        done(1, "ZFS_EIO_TRANSPORT_STATUS=5");
    }

    done(0, "ZFS_EIO_UNKNOWN_PHASE");
}

__asm__(".global _start\n_start:\n    mov %rsp, %rdi\n    and $-16, %rsp\n    call cstart\n");
