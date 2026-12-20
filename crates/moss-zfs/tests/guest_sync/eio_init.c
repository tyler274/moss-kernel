// Static freestanding x86_64 guest init verifying /dev/zfs errno semantics.
// argv[1] = "healthy" | "corrupt" | "corrupt-mount" | "p0-ro" | "p0-rw:<pool>"
//         | "enc-wrongkey-raw:<pool>:<child>"
//         | "enc-wrongkey-pass:<pool>:<child>"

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
    SYS_CLOSE = 3,
    SYS_IOCTL = 16,
    SYS_MOUNT = 165,
};

enum {
    ZFS_IOCTL_MAGIC = 0x4D5A4653,
    ZFS_IOC_POOL_DESTROY = 0x5A01,
    ZFS_IOC_POOL_CONFIGS = 0x5A04,
    ZFS_IOC_POOL_STATS = 0x5A05,
    ZFS_IOC_POOL_TRYIMPORT = 0x5A06,
    ZFS_IOC_POOL_SCAN = 0x5A07,
    ZFS_IOC_SET_PROP = 0x5A16,
    ZFS_IOC_POOL_SET_PROPS = 0x5A26,
    ZFS_IOC_POOL_GET_PROPS = 0x5A27,
    ZFS_IOC_INHERIT_PROP = 0x5A2B,
    ZFS_IOC_LOAD_KEY = 0x5A49,
    SCAN_SCRUB_VERIFY = 1,
    REPLY_OK = 0,
    REPLY_NOT_FOUND = 2,
    REPLY_IO_CHECKSUM = 5,
    REPLY_BUSY = 16,
    REPLY_INVALID_ARG = 22,
    REPLY_READ_ONLY = 30,
    REPLY_NOT_SUPPORTED = 95,
    MS_RDONLY = 1,
    ENOENT = 2,
    EIO = 5,
    EBUSY = 16,
    EINVAL = 22,
    EROFS = 30,
    EOPNOTSUPP = 95,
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

static void put64(u8 *p, u64 v) {
    put32(p, (u32)v);
    put32(p + 4, (u32)(v >> 32));
}

static long do_pool_configs(long zfd, u64 gen, u32 seq, u32 *status_out, u64 *bytes_out) {
    static u8 frame[64];
    put64(frame + 24, gen);
    write_hdr(frame, ZFS_IOC_POOL_CONFIGS, 8, seq);
    long ret = sys(SYS_IOCTL, zfd, ZFS_IOC_POOL_CONFIGS, (long)frame, 0, 0);
    *status_out = get32(frame + 24);
    *bytes_out = get64(frame + 44);
    return ret;
}

static long do_pool_tryimport(long zfd, const char *pool, u64 guid, u32 seq,
                              u32 *status_out, u64 *bytes_out) {
    static u8 frame[256];
    u32 plen = push_str(frame + 24, pool);
    put64(frame + 24 + plen, guid);
    plen += 8;
    write_hdr(frame, ZFS_IOC_POOL_TRYIMPORT, plen, seq);
    long ret = sys(SYS_IOCTL, zfd, ZFS_IOC_POOL_TRYIMPORT, (long)frame, 0, 0);
    *status_out = get32(frame + 24);
    *bytes_out = get64(frame + 44);
    return ret;
}

static long do_pool_get_props(long zfd, const char *pool, const char *prop, u32 seq,
                              u32 *status_out, u64 *bytes_out) {
    static u8 frame[256];
    u32 plen = push_str(frame + 24, pool);
    plen += push_str(frame + 24 + plen, prop);
    write_hdr(frame, ZFS_IOC_POOL_GET_PROPS, plen, seq);
    long ret = sys(SYS_IOCTL, zfd, ZFS_IOC_POOL_GET_PROPS, (long)frame, 0, 0);
    *status_out = get32(frame + 24);
    *bytes_out = get64(frame + 44);
    return ret;
}

static long do_pool_set_props(long zfd, const char *pool, const char *prop, const char *val,
                              u32 seq, u32 *status_out) {
    static u8 frame[384];
    u32 plen = push_str(frame + 24, pool);
    plen += push_str(frame + 24 + plen, prop);
    plen += push_str(frame + 24 + plen, val);
    write_hdr(frame, ZFS_IOC_POOL_SET_PROPS, plen, seq);
    long ret = sys(SYS_IOCTL, zfd, ZFS_IOC_POOL_SET_PROPS, (long)frame, 0, 0);
    *status_out = get32(frame + 24);
    return ret;
}

static long do_set_prop(long zfd, const char *dataset, const char *prop, const char *val,
                        u32 seq, u32 *status_out) {
    static u8 frame[384];
    u32 plen = push_str(frame + 24, dataset);
    plen += push_str(frame + 24 + plen, prop);
    plen += push_str(frame + 24 + plen, val);
    write_hdr(frame, ZFS_IOC_SET_PROP, plen, seq);
    long ret = sys(SYS_IOCTL, zfd, ZFS_IOC_SET_PROP, (long)frame, 0, 0);
    *status_out = get32(frame + 24);
    return ret;
}

static long do_inherit_prop(long zfd, const char *dataset, const char *prop, u8 received,
                            u32 seq, u32 *status_out) {
    static u8 frame[256];
    u32 plen = push_str(frame + 24, dataset);
    plen += push_str(frame + 24 + plen, prop);
    frame[24 + plen++] = received;
    write_hdr(frame, ZFS_IOC_INHERIT_PROP, plen, seq);
    long ret = sys(SYS_IOCTL, zfd, ZFS_IOC_INHERIT_PROP, (long)frame, 0, 0);
    *status_out = get32(frame + 24);
    return ret;
}

static long do_pool_destroy(long zfd, const char *pool, u8 force, u32 seq, u32 *status_out) {
    static u8 frame[256];
    u32 plen = push_str(frame + 24, pool);
    frame[24 + plen++] = force;
    write_hdr(frame, ZFS_IOC_POOL_DESTROY, plen, seq);
    long ret = sys(SYS_IOCTL, zfd, ZFS_IOC_POOL_DESTROY, (long)frame, 0, 0);
    *status_out = get32(frame + 24);
    return ret;
}

static void check_rc(const char *label, long rc, u32 status, long exp_rc, u32 exp_status) {
    if (rc != exp_rc || status != exp_status) {
        puts1(label);
        puts1(" GOT_RC=");
        put_i64(rc);
        puts1(" STATUS=");
        put_i64((long)status);
        puts1(" EXP_RC=");
        put_i64(exp_rc);
        puts1(" EXP_STATUS=");
        put_i64((long)exp_status);
        puts1("\n");
        done(0, "ZFS_P0_CHECK_FAILED");
    }
}

static __attribute__((noreturn)) void run_p0_ioctls(int rw, const char *dev, const char *pool) {
    static char pool_ds[128];
    u64 plen_s = slen(pool);
    if (plen_s + 5 > sizeof(pool_ds))
        done(0, "ZFS_P0_POOL_NAME_TOO_LONG");
    for (u64 i = 0; i < plen_s; i++)
        pool_ds[i] = pool[i];
    pool_ds[plen_s] = '/';
    pool_ds[plen_s + 1] = 'f';
    pool_ds[plen_s + 2] = 'o';
    pool_ds[plen_s + 3] = 'o';
    pool_ds[plen_s + 4] = 0;
    long flags = rw ? 0 : MS_RDONLY;
    long mounted = sys(SYS_MOUNT, (long)dev, (long)"/pool", (long)"zfs", flags, 0);
    if (mounted != 0) {
        puts1("ZFS_P0_MOUNT_RC=");
        put_i64(mounted);
        puts1("\n");
        done(0, "ZFS_P0_MOUNT_FAILED");
    }

    long zfd = sys(SYS_OPEN, (long)"/dev/zfs", 2, 0, 0, 0);
    if (zfd < 0)
        done(0, "ZFS_EIO_OPEN_DEV_ZFS_FAILED");

    u32 st = 0;
    u64 bytes = 0;
    long rc;

    rc = do_pool_configs(zfd, 1, 1, &st, &bytes);
    check_rc("POOL_CONFIGS", rc, st, 0, REPLY_OK);
    if (bytes != 1)
        done(0, "ZFS_P0_CONFIGS_COUNT_UNEXPECTED");
    puts1("ZFS_P0_CONFIGS=1\n");

    rc = do_pool_tryimport(zfd, "", 0, 2, &st, &bytes);
    check_rc("TRYIMPORT_EMPTY", rc, st, 0, REPLY_OK);
    if (bytes != 1)
        done(0, "ZFS_P0_TRYIMPORT_EMPTY_COUNT_UNEXPECTED");

    rc = do_pool_get_props(zfd, pool, "guid", 3, &st, &bytes);
    check_rc("GET_PROPS_GUID", rc, st, 0, REPLY_OK);
    if (bytes == 0)
        done(0, "ZFS_P0_GUID_ZERO");
    u64 guid = bytes;

    rc = do_pool_tryimport(zfd, pool, guid, 4, &st, &bytes);
    check_rc("TRYIMPORT_GUID_MATCH", rc, st, 0, REPLY_OK);
    if (bytes == 0)
        done(0, "ZFS_P0_TRYIMPORT_SIZE_ZERO");

    rc = do_pool_tryimport(zfd, pool, guid ^ 1ULL, 5, &st, &bytes);
    check_rc("TRYIMPORT_GUID_MISMATCH", rc, st, -ENOENT, REPLY_NOT_FOUND);

    // Exact pool-name matching: dataset paths must not match pool-level ioctls.
    rc = do_pool_tryimport(zfd, pool_ds, 0, 6, &st, &bytes);
    check_rc("TRYIMPORT_DS_REJECT", rc, st, -ENOENT, REPLY_NOT_FOUND);
    rc = do_pool_get_props(zfd, pool_ds, "guid", 7, &st, &bytes);
    check_rc("GET_PROPS_DS_REJECT", rc, st, -ENOENT, REPLY_NOT_FOUND);
    rc = do_pool_set_props(zfd, pool_ds, "comment", "x", 8, &st);
    check_rc("SET_PROPS_DS_REJECT", rc, st, -ENOENT, REPLY_NOT_FOUND);
    rc = do_pool_destroy(zfd, pool_ds, 0, 9, &st);
    check_rc("DESTROY_DS_REJECT", rc, st, -ENOENT, REPLY_NOT_FOUND);
    puts1("ZFS_P0_EXACT_POOL_MATCH=OK\n");

    rc = do_pool_get_props(zfd, pool, "readonly", 10, &st, &bytes);
    check_rc("GET_PROPS_RO", rc, st, 0, REPLY_OK);
    if (bytes != (u64)(rw ? 0 : 1))
        done(0, "ZFS_P0_READONLY_PROP_MISMATCH");

    if (!rw) {
        rc = do_pool_set_props(zfd, pool, "comment", "x", 11, &st);
        check_rc("RO_POOL_SET_PROPS", rc, st, -EROFS, REPLY_READ_ONLY);
        rc = do_set_prop(zfd, pool, "compression", "lz4", 12, &st);
        check_rc("RO_SET_PROP", rc, st, -EROFS, REPLY_READ_ONLY);
        rc = do_inherit_prop(zfd, pool, "compression", 0, 13, &st);
        check_rc("RO_INHERIT_PROP", rc, st, -EROFS, REPLY_READ_ONLY);
        rc = do_pool_destroy(zfd, pool, 0, 14, &st);
        check_rc("RO_POOL_DESTROY", rc, st, -EROFS, REPLY_READ_ONLY);
        sys(SYS_CLOSE, zfd, 0, 0, 0, 0);
        puts1("ZFS_P0_RO_EROFS=-30\n");
        done(1, "ZFS_P0_RO_OK");
    }

    rc = do_set_prop(zfd, pool, "used", "1", 11, &st);
    check_rc("RW_SET_PROP_READONLY", rc, st, -EINVAL, REPLY_INVALID_ARG);
    rc = do_pool_set_props(zfd, pool, "available", "1", 12, &st);
    check_rc("RW_POOL_SET_PROPS_READONLY", rc, st, -EINVAL, REPLY_INVALID_ARG);
    puts1("ZFS_P0_RW_EINVAL=-22\n");

    rc = do_pool_destroy(zfd, pool, 0, 13, &st);
    check_rc("RW_POOL_DESTROY_LIVE", rc, st, -EBUSY, REPLY_BUSY);
    puts1("ZFS_P0_RW_EBUSY=-16\n");

    rc = do_set_prop(zfd, pool, "compression", "lz4", 14, &st);
    check_rc("RW_SET_PROP_PERSIST_MICRO", rc, st, 0, REPLY_OK);
    rc = do_inherit_prop(zfd, pool, "compression", 0, 15, &st);
    check_rc("RW_INHERIT_PROP_PERSIST_MICRO", rc, st, 0, REPLY_OK);
    rc = do_set_prop(zfd, pool, "mountpoint", "/mnt/p", 16, &st);
    check_rc("RW_SET_PROP_PERSIST_FAT_MP", rc, st, 0, REPLY_OK);
    rc = do_set_prop(zfd, pool, "org.curie:role", "primary", 17, &st);
    check_rc("RW_SET_PROP_PERSIST_FAT_USER", rc, st, 0, REPLY_OK);
    puts1("ZFS_P0_RW_PROP_PERSIST=OK\n");

    rc = do_set_prop(zfd, pool, "quota", "1G", 18, &st);
    check_rc("RW_SET_PROP_UNIMPL", rc, st, -EOPNOTSUPP, REPLY_NOT_SUPPORTED);

    rc = do_pool_set_props(zfd, pool, "autoreplace", "on", 19, &st);
    check_rc("RW_POOL_SET_AUTOREPLACE", rc, st, 0, REPLY_OK);
    rc = do_pool_get_props(zfd, pool, "autoreplace", 20, &st, &bytes);
    check_rc("RW_POOL_GET_AUTOREPLACE", rc, st, 0, REPLY_OK);
    if (bytes != 1)
        done(0, "ZFS_P0_RW_AUTOREPLACE_MISMATCH");

    rc = do_pool_set_props(zfd, pool, "failmode", "continue", 21, &st);
    check_rc("RW_POOL_SET_FAILMODE", rc, st, 0, REPLY_OK);
    rc = do_pool_get_props(zfd, pool, "failmode", 22, &st, &bytes);
    check_rc("RW_POOL_GET_FAILMODE", rc, st, 0, REPLY_OK);
    if (bytes != 1)
        done(0, "ZFS_P0_RW_FAILMODE_MISMATCH");

    rc = do_pool_set_props(zfd, pool, "comment", "cyrene-pool", 23, &st);
    check_rc("RW_POOL_SET_COMMENT", rc, st, 0, REPLY_OK);
    rc = do_pool_get_props(zfd, pool, "comment", 24, &st, &bytes);
    check_rc("RW_POOL_GET_COMMENT", rc, st, 0, REPLY_OK);
    if (bytes != 11)
        done(0, "ZFS_P0_RW_COMMENT_MISMATCH");

    rc = do_pool_set_props(zfd, pool, "failmode", "bogus", 25, &st);
    check_rc("RW_POOL_SET_FAILMODE_BAD", rc, st, -EINVAL, REPLY_INVALID_ARG);
    puts1("ZFS_P0_RW_POOL_PROP_PERSIST=OK\n");

    rc = do_pool_set_props(zfd, pool, "bootfs", "plain", 26, &st);
    check_rc("RW_POOL_SET_PROPS_UNIMPL", rc, st, -EOPNOTSUPP, REPLY_NOT_SUPPORTED);
    rc = do_pool_destroy(zfd, pool, 1, 27, &st);
    check_rc("RW_POOL_DESTROY_FORCE_UNIMPL", rc, st, -EOPNOTSUPP, REPLY_NOT_SUPPORTED);
    rc = do_set_prop(zfd, pool_ds, "compression", "lz4", 28, &st);
    check_rc("RW_SET_PROP_MISSING_DS", rc, st, -ENOENT, REPLY_NOT_FOUND);
    sys(SYS_CLOSE, zfd, 0, 0, 0, 0);
    puts1("ZFS_P0_RW_EOPNOTSUPP=-95\n");
    done(1, "ZFS_P0_RW_OK");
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

static int starts(const char *s, const char *prefix) {
    while (*prefix)
        if (*s++ != *prefix++)
            return 0;
    return 1;
}

static void zero(volatile u8 *p, u64 n) {
    while (n--)
        *p++ = 0;
}

static long do_load_key_bytes(long zfd, const char *dataset, u8 fmt, const u8 *key, u16 klen,
                              u32 seq, u32 *status_out) {
    static u8 frame[24 + 2 + 256 + 1 + 2 + 512];
    u32 plen = push_str(frame + 24, dataset);
    frame[24 + plen++] = fmt;
    frame[24 + plen++] = (u8)klen;
    frame[24 + plen++] = (u8)(klen >> 8);
    for (u16 i = 0; i < klen; i++)
        frame[24 + plen++] = key[i];
    write_hdr(frame, ZFS_IOC_LOAD_KEY, plen, seq);
    long ret = sys(SYS_IOCTL, zfd, ZFS_IOC_LOAD_KEY, (long)frame, 0, 0);
    *status_out = get32(frame + 24);
    zero(frame, sizeof(frame));
    return ret;
}

static long load_key_from_file(long zfd, const char *dataset, int passphrase) {
    static u8 key[512];
    long fd = sys(SYS_OPEN, (long)"/key", 0, 0, 0, 0);
    if (fd < 0)
        return fd;
    long klen = sys(SYS_READ, fd, (long)key, sizeof(key), 0, 0);
    sys(SYS_CLOSE, fd, 0, 0, 0, 0);
    if (klen <= 0) {
        zero(key, sizeof(key));
        return -1;
    }
    if (passphrase) {
        while (klen > 0 && (key[klen - 1] == '\n' || key[klen - 1] == '\r'))
            klen--;
    }
    u32 status = 0;
    long ret = do_load_key_bytes(zfd, dataset, passphrase ? 2 : 1, key, (u16)klen, 1, &status);
    zero(key, sizeof(key));
    return (ret == 0 && status == REPLY_OK) ? 0 : -1;
}

static long do_load_key(long zfd, const char *dataset, u32 *status_out) {
    u8 wrong[32];
    for (int i = 0; i < 32; i++)
        wrong[i] = (u8)(0xA5 ^ i);
    return do_load_key_bytes(zfd, dataset, 1, wrong, 32, 3, status_out);
}

static __attribute__((noreturn)) void run_enc_wrongkey(char *spec, int passphrase) {
    // spec = "<pool>:<child_dataset>"
    char *child = spec;
    while (*child && *child != ':')
        child++;
    if (*child != ':')
        done(0, "ZFS_EIO_BAD_ENC_SPEC");
    *child++ = 0;
    const char *pool = spec;

    long zfd = sys(SYS_OPEN, (long)"/dev/zfs", 2, 0, 0, 0);
    if (zfd < 0)
        done(0, "ZFS_EIO_OPEN_DEV_ZFS_FAILED");

    // Load the valid key ONLY for the child dataset so `pool` itself is NOT in
    // LOADED_KEYS, forcing the subsequent ZFS_IOC_LOAD_KEY(pool, wrong_key)
    // call to unwrap `pool`'s on-disk DSL crypto key via AES-256-GCM and hit
    // ZfsError::MacVerificationFailed.
    if (load_key_from_file(zfd, child, passphrase) != 0)
        done(0, "ZFS_EIO_ENC_CHILD_LOAD_KEY_FAILED");

    static char opts[300] = "dataset=";
    u64 clen = slen(child);
    if (clen + 9 > sizeof(opts))
        done(0, "ZFS_EIO_ENC_DATASET_TOO_LONG");
    for (u64 i = 0; i <= clen; i++)
        opts[8 + i] = child[i];
    long mounted = sys(SYS_MOUNT, (long)"/dev/vdb", (long)"/pool", (long)"zfs",
                       MS_RDONLY, (long)opts);
    if (mounted != 0) {
        puts1("ZFS_EIO_ENC_MOUNT_RC=");
        put_i64(mounted);
        puts1("\n");
        done(0, "ZFS_EIO_ENC_MOUNT_FAILED");
    }
    puts1("ZFS_EIO_ENC_MOUNT=0\n");

    u32 lk_status = 0;
    long lk_rc;
    if (passphrase) {
        static const u8 wrong_pass[] = "wrong-passphrase-for-eio-test";
        lk_rc = do_load_key_bytes(zfd, pool, 2, wrong_pass, sizeof(wrong_pass) - 1, 2, &lk_status);
    } else {
        lk_rc = do_load_key(zfd, pool, &lk_status);
    }
    puts1("ZFS_EIO_WRONGKEY_RC=");
    put_i64(lk_rc);
    puts1(" STATUS=");
    put_i64((long)lk_status);
    puts1("\n");
    if (lk_rc != -EINVAL || lk_status != REPLY_INVALID_ARG)
        done(0, "ZFS_EIO_WRONGKEY_UNEXPECTED");

    // Verify write/read transport framing also carries ReplyStatus::InvalidArg (22).
    static u8 frame[128];
    u32 plen = push_str(frame + 24, pool);
    if (passphrase) {
        static const u8 wrong_pass[] = "wrong-passphrase-for-eio-test";
        u16 wlen_k = (u16)(sizeof(wrong_pass) - 1);
        frame[24 + plen++] = 2;
        frame[24 + plen++] = (u8)wlen_k;
        frame[24 + plen++] = (u8)(wlen_k >> 8);
        for (u16 i = 0; i < wlen_k; i++)
            frame[24 + plen++] = wrong_pass[i];
    } else {
        frame[24 + plen++] = 1;
        frame[24 + plen++] = 32;
        frame[24 + plen++] = 0;
        for (int i = 0; i < 32; i++)
            frame[24 + plen++] = (u8)(0x5A ^ i);
    }
    write_hdr(frame, ZFS_IOC_LOAD_KEY, plen, 3);
    long wlen = (long)(24 + plen);
    if (sys(SYS_WRITE, zfd, (long)frame, wlen, 0, 0) != wlen)
        done(0, "ZFS_EIO_WRONGKEY_WRITE_FAILED");
    static u8 reply[52];
    if (sys(SYS_READ, zfd, (long)reply, sizeof(reply), 0, 0) != 52)
        done(0, "ZFS_EIO_WRONGKEY_READ_FAILED");
    if (get32(reply + 24) != REPLY_INVALID_ARG)
        done(0, "ZFS_EIO_WRONGKEY_TRANSPORT_UNEXPECTED");
    sys(SYS_CLOSE, zfd, 0, 0, 0, 0);
    puts1("ZFS_EIO_WRONGKEY_TRANSPORT_STATUS=22\n");
    done(1, "ZFS_EIO_WRONGKEY=-22");
}

__attribute__((noreturn)) void cstart(long *sp) {
    char *phase = (char *)sp[2];
    if (starts(phase, "enc-wrongkey-raw:"))
        run_enc_wrongkey(phase + slen("enc-wrongkey-raw:"), 0);
    if (starts(phase, "enc-wrongkey-pass:"))
        run_enc_wrongkey(phase + slen("enc-wrongkey-pass:"), 1);
    if (streq(phase, "p0-ro"))
        run_p0_ioctls(0, "raidz:vdb:vdc:vdd", "m5b_raidz1");
    if (starts(phase, "p0-rw:"))
        run_p0_ioctls(1, "/dev/vdb", phase + slen("p0-rw:"));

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
