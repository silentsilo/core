//! Every dated decision reads `silentsilo_core::clock`, so the soak's
//! simulated clock ages all of them. A new direct call to the system clock
//! fails here until it is either moved onto `clock` or, for transport,
//! listed below with its reason.

use std::path::{Path, PathBuf};

/// Files that may read the real clock, and why.
const ALLOWED: &[(&str, &str)] = &[
    ("silentsilo-core/src/clock.rs", "the clock itself"),
    (
        "silentsilo-store/src/s3.rs",
        "multipart uploads are dated by the server",
    ),
    (
        "silentsilo-fixture/src/lib.rs",
        "writes fixtures, never a live silo",
    ),
    (
        "silentsilo-soak/src/main.rs",
        "the supervisor's own real time",
    ),
    (
        "silentsilo-soak/src/faults.rs",
        "seeds the fault proxy's randomness",
    ),
];

fn sources(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).unwrap().flatten() {
        let path = entry.path();
        if path.is_dir() {
            sources(&path, out);
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push(path);
        }
    }
}

#[test]
fn dated_decisions_read_the_core_clock() {
    let crates = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
    let mut offenders = Vec::new();
    for krate in std::fs::read_dir(crates).unwrap().flatten() {
        let src = krate.path().join("src");
        if !src.is_dir() {
            continue;
        }
        let mut files = Vec::new();
        sources(&src, &mut files);
        for file in files {
            let text = std::fs::read_to_string(&file).unwrap();
            if !(text.contains("SystemTime::now()") || text.contains("Utc::now()")) {
                continue;
            }
            let name = file
                .strip_prefix(crates)
                .unwrap()
                .to_string_lossy()
                .replace('\\', "/");
            if !ALLOWED.iter().any(|(allowed, _)| *allowed == name) {
                offenders.push(name);
            }
        }
    }
    assert!(
        offenders.is_empty(),
        "these read the system clock instead of silentsilo_core::clock: {offenders:?}"
    );
}
