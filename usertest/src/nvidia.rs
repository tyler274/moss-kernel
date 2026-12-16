use crate::register_test;
use std::io::ErrorKind;

fn test_nvidia_chardev_telemetry() {
    let ctl = std::fs::read_to_string("/dev/nvidiactl")
        .expect("/dev/nvidiactl should be readable on Moss");
    let modeset = std::fs::read_to_string("/dev/nvidia-modeset")
        .expect("/dev/nvidia-modeset should be readable on Moss");

    if ctl.contains("nvidia: dormant (gpus=0)") {
        assert!(
            modeset.contains("nvidia-modeset: gpus=0"),
            "unexpected /dev/nvidia-modeset output: {modeset}"
        );
        match std::fs::read_to_string("/dev/nvidia0") {
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            other => panic!("expected /dev/nvidia0 ENOENT when dormant, got {other:?}"),
        }
    } else {
        assert!(
            ctl.contains("nvidia: active (gpus="),
            "unexpected /dev/nvidiactl output: {ctl}"
        );
        let gpu0 = std::fs::read_to_string("/dev/nvidia0")
            .expect("/dev/nvidia0 should be readable when GPU attached");
        assert!(gpu0.starts_with("nvidia0: "));
        assert!(ctl.contains("gsp_queue=checked gsp_boot=not_started"));
    }
}

register_test!(test_nvidia_chardev_telemetry);
