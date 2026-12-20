// Static freestanding x86_64 guest init for the encrypted-dataset tests.
// argv[1] = "[ro-]<phase>:<dataset>:<raw|pass>". The key is read from /key on the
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

enum {
    SYS_READ = 0,
    SYS_WRITE = 1,
    SYS_OPEN = 2,
    SYS_IOCTL = 16,
    SYS_FSYNC = 74,
    SYS_TRUNCATE = 76,
    SYS_RENAME = 82,
    SYS_MKDIR = 83,
    SYS_UNLINK = 87,
    SYS_STATFS = 137,
    SYS_SYNC = 162,
    SYS_MOUNT = 165,
    SYS_GETDENTS64 = 217,
};
enum { ZFS_IOC_LOAD_KEY = 0x5A49, MS_RDONLY = 1, ST_RDONLY = 1 };
enum { EACCES = -13, EROFS = -30 };
enum { EXT4_MAGIC = 0xEF53, ZFS_MAGIC = 0x2FC12FC1 };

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

static void puts1(const char *s) {
    sys(SYS_WRITE, 1, (long)s, (long)len(s), 0, 0);
}

static u32 ror(u32 x, int n) {
    return (x >> n) | (x << (32 - n));
}

static const u32 sha_k[64] = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
    0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
    0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
    0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
    0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
    0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
    0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
    0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
    0xc67178f2,
};

static void sha_block(u32 h[8], const u8 *p) {
    u32 w[64];
    for (int i = 0; i < 16; i++)
        w[i] = (u32)p[4 * i] << 24 | (u32)p[4 * i + 1] << 16 | (u32)p[4 * i + 2] << 8 | p[4 * i + 3];
    for (int i = 16; i < 64; i++) {
        u32 s0 = ror(w[i - 15], 7) ^ ror(w[i - 15], 18) ^ (w[i - 15] >> 3);
        u32 s1 = ror(w[i - 2], 17) ^ ror(w[i - 2], 19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    u32 a = h[0], b = h[1], c = h[2], d = h[3], e = h[4], f = h[5], g = h[6], k = h[7];
    for (int i = 0; i < 64; i++) {
        u32 t1 = k + (ror(e, 6) ^ ror(e, 11) ^ ror(e, 25)) + ((e & f) ^ (~e & g)) + sha_k[i] + w[i];
        u32 t2 = (ror(a, 2) ^ ror(a, 13) ^ ror(a, 22)) + ((a & b) ^ (a & c) ^ (b & c));
        k = g;
        g = f;
        f = e;
        e = d + t1;
        d = c;
        c = b;
        b = a;
        a = t1 + t2;
    }
    h[0] += a, h[1] += b, h[2] += c, h[3] += d, h[4] += e, h[5] += f, h[6] += g, h[7] += k;
}

// Writes the lowercase hex SHA-256 of `data[..n]` to `hex` (65 bytes).
static void sha256_hex(const u8 *data, u64 n, char *hex) {
    u32 h[8] = {0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
                0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19};
    u64 i = 0;
    for (; i + 64 <= n; i += 64)
        sha_block(h, data + i);
    u8 tail[128] = {0};
    u64 rest = n - i;
    for (u64 j = 0; j < rest; j++)
        tail[j] = data[i + j];
    tail[rest] = 0x80;
    u64 tlen = rest < 56 ? 64 : 128;
    for (int j = 0; j < 8; j++)
        tail[tlen - 1 - j] = (u8)((n * 8) >> (8 * j));
    for (u64 j = 0; j < tlen; j += 64)
        sha_block(h, tail + j);
    static const char digits[] = "0123456789abcdef";
    for (int j = 0; j < 32; j++) {
        u8 byte = (u8)(h[j / 4] >> (24 - 8 * (j % 4)));
        hex[2 * j] = digits[byte >> 4];
        hex[2 * j + 1] = digits[byte & 15];
    }
    hex[64] = 0;
}

// x86_64 `struct statfs`: f_type at 0, f_flags at 80.
static long statfs_of(const char *path, long *type, long *flags) {
    static long buf[15];
    long ret = sys(SYS_STATFS, (long)path, (long)buf, 0, 0, 0);
    *type = buf[0];
    *flags = buf[10];
    return ret;
}

// Prints each entry of `dir` as `ZFS_RO_DIRENT=<name>` and returns how many
// entries other than `.` and `..` it has, or -1 on error.
static long list_dir(const char *dir) {
    static u8 buf[4096];
    long fd = sys(SYS_OPEN, (long)dir, 0200000 /* O_DIRECTORY */, 0, 0, 0);
    if (fd < 0)
        return -1;
    long count = 0;
    for (;;) {
        long n = sys(SYS_GETDENTS64, fd, (long)buf, sizeof(buf), 0, 0);
        if (n < 0)
            return -1;
        if (n == 0)
            return count;
        for (long off = 0; off < n;) {
            u16 reclen = (u16)(buf[off + 16] | buf[off + 17] << 8);
            const char *name = (const char *)buf + off + 19;
            if (!(name[0] == '.' && (name[1] == 0 || (name[1] == '.' && name[2] == 0)))) {
                puts1("ZFS_RO_DIRENT=");
                puts1(name);
                puts1("\n");
                count++;
            }
            off += reclen;
        }
    }
}

// Reads `path` whole and prints `ZFS_RO_SHA256=<hex>`; returns the length or -1.
static long hash_file(const char *path, char *hex) {
    static u8 data[1 << 17];
    long fd = sys(SYS_OPEN, (long)path, 0, 0, 0, 0);
    if (fd < 0)
        return -1;
    u64 total = 0;
    for (;;) {
        long n = sys(SYS_READ, fd, (long)(data + total), (long)(sizeof(data) - total), 0, 0);
        if (n < 0)
            return -1;
        if (n == 0)
            break;
        total += (u64)n;
        if (total == sizeof(data))
            return -1;
    }
    sha256_hex(data, total, hex);
    puts1("ZFS_RO_SHA256=");
    puts1(hex);
    puts1("\n");
    return (long)total;
}

static int same(const char *a, const char *b) {
    while (*a && *a == *b)
        a++, b++;
    return *a == *b;
}

// After a failed mount, `/pool` must still be the empty ext4 directory: no ZFS
// mount was published and nothing fell back to the pool root.
static int nothing_published(void) {
    long type, flags;
    if (statfs_of("/pool", &type, &flags) != 0 || type != EXT4_MAGIC)
        return 0;
    if (sys(SYS_OPEN, (long)"/pool/secret.txt", 0, 0, 0, 0) >= 0)
        return 0;
    if (sys(SYS_OPEN, (long)"/pool/child_secret.bin", 0, 0, 0, 0) >= 0)
        return 0;
    return list_dir("/pool") == 0;
}

// Read-only child mount: the child's own file is readable, the pool root's
// files are not visible, and every write path fails without changing content.
static int read_only_child(void) {
    long type, flags;
    if (statfs_of("/pool", &type, &flags) != 0 || type != ZFS_MAGIC || !(flags & ST_RDONLY))
        return 0;
    static char before[65], after[65];
    if (hash_file("/pool/child_secret.bin", before) <= 0)
        return 0;
    if (list_dir("/pool") != 1)
        return 0;
    // The pool-root decoy and the child's mountpoint entry live in the parent.
    if (sys(SYS_OPEN, (long)"/pool/secret.txt", 0, 0, 0, 0) >= 0)
        return 0;
    if (sys(SYS_OPEN, (long)"/pool/child", 0, 0, 0, 0) >= 0)
        return 0;
    // O_WRONLY | O_CREAT
    if (sys(SYS_OPEN, (long)"/pool/new", 1 | 0100, 0600, 0, 0) != EROFS)
        return 0;
    long fd = sys(SYS_OPEN, (long)"/pool/child_secret.bin", 2 /* O_RDWR */, 0, 0, 0);
    if (fd < 0) {
        if (fd != EROFS)
            return 0;
    } else if (sys(SYS_WRITE, fd, (long)"x", 1, 0, 0) != EROFS) {
        return 0;
    }
    if (sys(SYS_MKDIR, (long)"/pool/dir", 0700, 0, 0, 0) != EROFS)
        return 0;
    if (sys(SYS_TRUNCATE, (long)"/pool/child_secret.bin", 0, 0, 0, 0) != EROFS)
        return 0;
    if (sys(SYS_RENAME, (long)"/pool/child_secret.bin", (long)"/pool/moved", 0, 0, 0) != EROFS)
        return 0;
    if (sys(SYS_UNLINK, (long)"/pool/child_secret.bin", 0, 0, 0, 0) != EROFS)
        return 0;
    puts1("ZFS_RO_WRITES_EROFS\n");
    sys(SYS_SYNC, 0, 0, 0, 0, 0);
    if (hash_file("/pool/child_secret.bin", after) <= 0 || !same(before, after))
        return 0;
    return list_dir("/pool") == 1;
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

    // An `ro-` prefix mounts with MS_RDONLY.
    int ro = starts(arg, "ro-");
    char *phase = ro ? arg + 3 : arg;
    // `nokey`: an encrypted dataset must not mount without a loaded key.
    // `wrongkey`: /key holds a wrong key; the load is unauthenticated until
    // the mount, which must fail the AES-GCM unwrap.
    // Either way nothing may be published at /pool.
    int nokey = starts(phase, "nokey");
    if (!nokey && load_key(dataset, starts(format, "pass")) != 0)
        report(0);
    long mounted = sys(SYS_MOUNT, (long)"/dev/vdb", (long)"/pool", (long)"zfs",
                       ro ? MS_RDONLY : 0, (long)opts);
    if (nokey || starts(phase, "wrongkey"))
        report(mounted == EACCES && nothing_published());
    if (mounted != 0)
        report(0);

    if (starts(phase, "read"))
        report(read_only_child());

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
