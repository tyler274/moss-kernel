#![forbid(unsafe_code)]

#[allow(dead_code)]
#[path = "../src/zinject.rs"]
mod zinject;

use std::process::ExitCode;
use zinject::inject::{FaultEngine, FaultErrno, InjectDecision, InjectRequest, ZioType};
use zinject::run_with_engine;

fn call(engine: &mut FaultEngine, args: &[&str]) -> (ExitCode, String, String) {
    let owned: Vec<String> = args.iter().map(|s| (*s).to_owned()).collect();
    let mut out = Vec::new();
    let mut err = Vec::new();
    let code = run_with_engine(&owned, engine, &mut out, &mut err);
    (
        code,
        String::from_utf8(out).unwrap(),
        String::from_utf8(err).unwrap(),
    )
}

#[test]
fn zinject_cli_add_list_evaluate_cancel_and_errors() {
    let mut eng = FaultEngine::new();

    // Empty list via bare `zinject` and `-l` shorthand.
    let (code, out, err) = call(&mut eng, &[]);
    assert_eq!(code, ExitCode::SUCCESS);
    assert!(out.contains("No handlers registered."), "{out}");
    assert!(err.is_empty());

    let (code, out, _) = call(&mut eng, &["-l"]);
    assert_eq!(code, ExitCode::SUCCESS);
    assert!(out.contains("No handlers registered."));

    // Device error injection with `-q` quiet mode.
    let (code, out, err) = call(
        &mut eng,
        &[
            "-q", "-d", "vdev0", "-e", "io", "-T", "write", "-f", "100", "tank",
        ],
    );
    assert_eq!(code, ExitCode::SUCCESS, "{err}");
    assert_eq!(out.trim(), "1");

    // Evaluate against engine.
    let dec = eng.evaluate(&InjectRequest::device(
        "tank",
        "vdev0",
        0,
        8 * 1024 * 1024,
        0,
        ZioType::Write,
        0,
    ));
    assert_eq!(
        dec,
        InjectDecision::Error {
            rule_id: 1,
            errno: FaultErrno::Io,
            failfast: false,
        }
    );

    // Delay, bookmark, data, mos, panic, pool delay, ignore writes.
    let (code, _, err) = call(&mut eng, &["-d", "vdev1", "-D", "15:2", "tank"]);
    assert_eq!(code, ExitCode::SUCCESS, "{err}");
    let (code, _, err) = call(&mut eng, &["-b", "1:2:0:3", "-e", "checksum", "tank"]);
    assert_eq!(code, ExitCode::SUCCESS, "{err}");
    let (code, _, err) = call(
        &mut eng,
        &[
            "-t",
            "data",
            "-e",
            "decompress",
            "-C",
            "0,2",
            "-l",
            "0",
            "-r",
            "0,4",
            "/tank/file",
        ],
    );
    assert_eq!(code, ExitCode::SUCCESS, "{err}");
    let (code, _, err) = call(&mut eng, &["-t", "spacemap", "tank"]);
    assert_eq!(code, ExitCode::SUCCESS, "{err}");
    let (code, _, err) = call(&mut eng, &["-p", "spa_vdev_exit", "tank"]);
    assert_eq!(code, ExitCode::SUCCESS, "{err}");
    let (code, _, err) = call(&mut eng, &["-P", "import", "-s", "2", "tank"]);
    assert_eq!(code, ExitCode::SUCCESS, "{err}");
    let (code, _, err) = call(&mut eng, &["-I", "-g", "3", "tank"]);
    assert_eq!(code, ExitCode::SUCCESS, "{err}");

    // Incompatible `-r` with `-t dnode` rejected.
    let (code, _, err) = call(&mut eng, &["-t", "dnode", "-r", "0,1", "/tank/file"]);
    assert_ne!(code, ExitCode::SUCCESS);
    assert!(err.contains("incompatible"), "{err}");

    // Mutually exclusive `-s` and `-g` with `-I` rejected.
    let (code, _, err) = call(&mut eng, &["-I", "-s", "5", "-g", "2", "tank"]);
    assert_ne!(code, ExitCode::SUCCESS);
    assert!(err.contains("mutually exclusive"), "{err}");

    // List shows registered rules and hits.
    let (code, out, _) = call(&mut eng, &["--list"]);
    assert_eq!(code, ExitCode::SUCCESS);
    assert!(out.contains("device") && out.contains("delay") && out.contains("bookmark"));
    assert!(out.contains("spacemap") && out.contains("panic") && out.contains("ignore-writes"));

    // Cancel single ID, missing ID, and `all`.
    let (code, out, _) = call(&mut eng, &["-c", "1"]);
    assert_eq!(code, ExitCode::SUCCESS);
    assert!(out.contains("removed handler 1"));
    let (code, _, err) = call(&mut eng, &["-c", "1"]);
    assert_ne!(code, ExitCode::SUCCESS);
    assert!(err.contains("no such handler 1"), "{err}");
    let (code, out, _) = call(&mut eng, &["-c", "all"]);
    assert_eq!(code, ExitCode::SUCCESS);
    assert!(out.contains("removed all 7 registered handlers"), "{out}");
    assert!(eng.is_empty());
}
