//! Exhaustive Loom DPOR concurrency tests for [`HfiDoubleBuffer`].

use loom::sync::Arc;
use loom::thread;

use crate::hfi::HfiCpuData;
use crate::snapshot::{HfiDoubleBuffer, SnapshotError};

#[test]
fn loom_hfi_double_buffer_never_observes_torn_snapshot() {
    loom::model(|| {
        let buf = Arc::new(HfiDoubleBuffer::<2>::new());
        // Pre-populate slot 1 so the reader may observe either gen 1 or gen 2.
        buf.publish(
            1,
            &[
                HfiCpuData {
                    perf_cap: 100,
                    ee_cap: 155,
                },
                HfiCpuData {
                    perf_cap: 80,
                    ee_cap: 175,
                },
            ],
        );

        let writer_buf = Arc::clone(&buf);
        let writer = thread::spawn(move || {
            writer_buf.publish(
                2,
                &[
                    HfiCpuData {
                        perf_cap: 200,
                        ee_cap: 55,
                    },
                    HfiCpuData {
                        perf_cap: 160,
                        ee_cap: 95,
                    },
                ],
            );
        });

        match buf.read_cpu(0) {
            Ok(entry) => match entry.timestamp {
                1 => assert_eq!(
                    entry.data,
                    HfiCpuData {
                        perf_cap: 100,
                        ee_cap: 155,
                    }
                ),
                2 => assert_eq!(
                    entry.data,
                    HfiCpuData {
                        perf_cap: 200,
                        ee_cap: 55,
                    }
                ),
                other => panic!("unexpected timestamp {other}"),
            },
            Err(SnapshotError::Contended) => {}
            Err(other) => panic!("unexpected error {other:?}"),
        }

        writer.join().unwrap();

        let latest = buf.read_cpu(1).unwrap();
        assert_eq!(latest.timestamp, 2);
        assert_eq!(
            latest.data,
            HfiCpuData {
                perf_cap: 160,
                ee_cap: 95,
            }
        );
    });
}

#[test]
fn loom_hfi_double_buffer_overwrite_same_slot_never_tears() {
    loom::model(|| {
        let buf = Arc::new(HfiDoubleBuffer::<1>::new());
        // Seed slot 1 with generation 10 before spawning writer.
        buf.write_slot(
            1,
            10,
            &[HfiCpuData {
                perf_cap: 10,
                ee_cap: 245,
            }],
        );
        let writer_buf = Arc::clone(&buf);

        // Writer directly overwrites slot 1 while a lagging reader still inspects slot 1.
        let writer = thread::spawn(move || {
            writer_buf.write_slot(
                1,
                20,
                &[HfiCpuData {
                    perf_cap: 20,
                    ee_cap: 235,
                }],
            );
        });

        match buf.try_read_slot(1, 0) {
            Ok(Some(entry)) => {
                assert!(matches!(entry.timestamp, 10 | 20));
                assert_eq!(entry.data.perf_cap as u64, entry.timestamp);
                assert_eq!(entry.data.ee_cap as u64, 255 - entry.timestamp);
            }
            Ok(None) => {}
            Err(other) => panic!("unexpected error {other:?}"),
        }

        writer.join().unwrap();
        let final_entry = buf.try_read_slot(1, 0).unwrap().unwrap();
        assert_eq!(final_entry.timestamp, 20);
        assert_eq!(final_entry.data.perf_cap, 20);
        assert_eq!(final_entry.data.ee_cap, 235);
    });
}
