//! Pure-safe `#![no_std]` bounded Lua-subset evaluator for OpenZFS Channel Programs
//! (`zfs program` / `ZFS_IOC_CHANNEL_PROGRAM`).
//!
//! Features:
//! - Strict instruction, tracked memory, parser nesting, and call-depth limits
//! - Checked integer arithmetic (zero panics on divide-by-zero or `i64::MIN / -1`)
//! - Read-only (`-n`) dry-run mode rejecting `zfs.sync.*` with [`ZcpError::ReadOnlyViolation`]
//! - Atomic transactional rollback on any error or dry-run execution
//! - Zero `unsafe`, zero external crate dependencies, zero `kani::assume` proofs

#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

extern crate alloc;

pub mod ast;
pub mod eval;
pub mod host;
pub mod lexer;
pub mod limits;
pub mod parser;
pub mod value;

#[cfg(kani)]
mod kani_proofs;

pub use eval::{ZcpOutcome, eval_program, eval_program_dry_run};
pub use host::{MemoryZcpHost, ZCP_MAX_DATASET_LEN, ZcpDataset, ZcpDatasetKind, ZcpSyncHost};
pub use limits::{
    ZCP_DEFAULT_CALL_DEPTH, ZCP_DEFAULT_INSTRLIMIT, ZCP_DEFAULT_MEMLIMIT, ZCP_MAX_CALL_DEPTH,
    ZCP_MAX_ERROR_BYTES, ZCP_MAX_INSTRLIMIT, ZCP_MAX_LOG_LINES, ZCP_MAX_MEMLIMIT,
    ZCP_MAX_PARSE_DEPTH, ZCP_MAX_PROGRAM_BYTES, ZCP_MAX_TOKENS, ZcpError, ZcpLimits,
    ZcpTxDisposition, ZcpUsage, decide_tx_disposition,
};
pub use parser::parse_program;
pub use value::{ZCP_TABLE_ENTRY_OVERHEAD, ZCP_VALUE_BASE_BYTES, ZcpKey, ZcpValue};

#[cfg(test)]
mod tests {
    use alloc::collections::BTreeMap;
    use alloc::string::String;
    use alloc::vec;

    use super::*;

    fn seeded_host() -> MemoryZcpHost {
        let mut h = MemoryZcpHost::new();
        h.insert_dataset("tank", ZcpDatasetKind::Filesystem)
            .unwrap();
        h.insert_dataset("tank/a", ZcpDatasetKind::Filesystem)
            .unwrap();
        h.insert_dataset("tank/b", ZcpDatasetKind::Filesystem)
            .unwrap();
        h.insert_dataset("tank/a@s1", ZcpDatasetKind::Snapshot)
            .unwrap();
        h
    }

    #[test]
    fn arithmetic_strings_tables_and_control_flow() {
        let mut host = seeded_host();
        let prog = r#"
            -- Compute sum 1..5 and concatenate with table count
            local sum = 0
            for i = 1, 5 do
                sum = sum + i
            end
            local t = { "x", "y", ["k"] = sum }
            local msg = "sum=" .. t.k .. ",n=" .. #t
            return { sum = sum, msg = msg, len = string.len(msg), sub = string.sub(msg, 1, 5) }
        "#;
        let out = eval_program(prog, ZcpValue::Nil, ZcpLimits::default_sync(), &mut host).unwrap();
        assert!(out.committed);
        assert!(!out.rolled_back);
        let ZcpValue::Table(map) = out.value else {
            panic!("expected table");
        };
        assert_eq!(
            map.get(&ZcpKey::Str(String::from("sum"))),
            Some(&ZcpValue::Int(15))
        );
        assert_eq!(
            map.get(&ZcpKey::Str(String::from("msg"))),
            Some(&ZcpValue::Str(String::from("sum=15,n=2")))
        );
        assert_eq!(
            map.get(&ZcpKey::Str(String::from("len"))),
            Some(&ZcpValue::Int(10))
        );
        assert_eq!(
            map.get(&ZcpKey::Str(String::from("sub"))),
            Some(&ZcpValue::Str(String::from("sum=1")))
        );
    }

    #[test]
    fn zfs_sync_snapshot_prop_hold_bookmark_and_list() {
        let mut host = seeded_host();
        let prog = r#"
            local rc = zfs.sync.snapshot("tank/b@snap1")
            assert(rc == 0, "snapshot failed")
            assert(zfs.exists("tank/b@snap1"))
            assert(zfs.sync.set_prop("tank/b", "custom:tag", "wave18") == 0)
            assert(zfs.sync.hold("tank/b@snap1", "keep") == 0)
            -- Held snapshot cannot be destroyed without defer
            assert(zfs.check.destroy("tank/b@snap1") == 16)
            assert(zfs.sync.bookmark("tank/b@snap1", "tank/b#bm1") == 0)
            local snaps = {}
            for s in zfs.list.snapshots("tank/b") do
                snaps[#snaps + 1] = s
            end
            zfs.debug("created " .. #snaps .. " snapshot(s)")
            return { prop = zfs.get_prop("tank/b", "custom:tag"), count = #snaps }
        "#;
        let out = eval_program(prog, ZcpValue::Nil, ZcpLimits::default_sync(), &mut host).unwrap();
        assert!(out.committed);
        assert_eq!(host.committed_txs, 1);
        assert_eq!(host.rolled_back_txs, 0);
        assert!(host.exists("tank/b@snap1"));
        assert!(host.exists("tank/b#bm1"));
        assert_eq!(
            host.get_prop("tank/b", "custom:tag").unwrap(),
            Some(String::from("wave18"))
        );
        assert_eq!(out.logs, vec![String::from("created 1 snapshot(s)")]);
    }

    #[test]
    fn dry_run_blocks_sync_and_rolls_back() {
        let mut host = seeded_host();
        // check.* succeeds in read-only dry-run mode and rolls back cleanly.
        let check_prog = r#"
            local rc = zfs.check.snapshot("tank/a@dry")
            assert(rc == 0)
            return zfs.exists("tank/a@dry")
        "#;
        let out = eval_program_dry_run(check_prog, ZcpValue::Nil, ZcpLimits::default(), &mut host)
            .unwrap();
        assert!(!out.committed);
        assert!(out.rolled_back);
        assert_eq!(out.value, ZcpValue::Bool(false));
        assert_eq!(host.committed_txs, 0);
        assert_eq!(host.rolled_back_txs, 1);

        // sync.* fails closed with ReadOnlyViolation in dry-run mode.
        let sync_prog = r#"return zfs.sync.snapshot("tank/a@nope")"#;
        let err = eval_program_dry_run(sync_prog, ZcpValue::Nil, ZcpLimits::default(), &mut host)
            .unwrap_err();
        assert_eq!(err, ZcpError::ReadOnlyViolation);
        assert!(!host.exists("tank/a@nope"));
        assert_eq!(host.committed_txs, 0);
        assert_eq!(host.rolled_back_txs, 2);
    }

    #[test]
    fn abort_rolls_back_partial_mutations() {
        let mut host = seeded_host();
        let prog = r#"
            assert(zfs.sync.snapshot("tank/a@partial") == 0)
            assert(zfs.sync.set_prop("tank/a", "foo", "bar") == 0)
            error("simulated failure")
        "#;
        let err =
            eval_program(prog, ZcpValue::Nil, ZcpLimits::default_sync(), &mut host).unwrap_err();
        assert!(matches!(err, ZcpError::RuntimeError { .. }));
        assert!(!host.exists("tank/a@partial"));
        assert_eq!(host.get_prop("tank/a", "foo").unwrap(), None);
        assert_eq!(host.committed_txs, 0);
        assert_eq!(host.rolled_back_txs, 1);
    }

    #[test]
    fn enforces_instr_mem_depth_and_arith_safety() {
        let mut host = seeded_host();

        // Infinite loop hits instr_limit and rolls back partial snapshot.
        let loop_prog = r#"
            zfs.sync.snapshot("tank/a@before_loop")
            while true do
            end
        "#;
        let limits = ZcpLimits {
            instr_limit: 200,
            ..ZcpLimits::default_sync()
        };
        assert_eq!(
            eval_program(loop_prog, ZcpValue::Nil, limits, &mut host).unwrap_err(),
            ZcpError::InstrLimitExceeded
        );
        assert!(!host.exists("tank/a@before_loop"));

        // String doubling exhausts mem_limit cleanly.
        let mem_prog = r#"
            local s = "aaaaaaaa"
            for i = 1, 20 do
                s = s .. s
            end
            return #s
        "#;
        let mem_limits = ZcpLimits {
            mem_limit: 4096,
            ..ZcpLimits::default_sync()
        };
        assert_eq!(
            eval_program(mem_prog, ZcpValue::Nil, mem_limits, &mut host).unwrap_err(),
            ZcpError::MemLimitExceeded
        );

        // Unbounded recursion hits max_call_depth cleanly.
        let rec_prog = r#"
            function f(n)
                return f(n + 1)
            end
            return f(0)
        "#;
        let rec_limits = ZcpLimits {
            max_call_depth: 8,
            ..ZcpLimits::default_sync()
        };
        assert_eq!(
            eval_program(rec_prog, ZcpValue::Nil, rec_limits, &mut host).unwrap_err(),
            ZcpError::CallDepthExceeded
        );

        // Deeply nested parentheses rejected by parser depth guard.
        let deep = alloc::format!("return {}1{}", "(".repeat(80), ")".repeat(80));
        assert!(matches!(
            eval_program(&deep, ZcpValue::Nil, ZcpLimits::default_sync(), &mut host),
            Err(ZcpError::ParseError { .. })
        ));

        // Divide by zero fails cleanly without panic.
        assert_eq!(
            eval_program(
                "return 10 / 0",
                ZcpValue::Nil,
                ZcpLimits::default_sync(),
                &mut host
            )
            .unwrap_err(),
            ZcpError::DivByZero
        );

        // Args table roundtrip.
        let mut args_map = BTreeMap::new();
        args_map.insert(
            ZcpKey::Str(String::from("target")),
            ZcpValue::Str(String::from("tank/a")),
        );
        let out = eval_program(
            "return zfs.exists(args.target)",
            ZcpValue::Table(args_map),
            ZcpLimits::default_sync(),
            &mut host,
        )
        .unwrap();
        assert_eq!(out.value, ZcpValue::Bool(true));
    }
}
