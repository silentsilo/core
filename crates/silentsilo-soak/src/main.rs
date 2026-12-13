//! Several devices on one silo for days, each its own process, killed at
//! random mid-import and mid-upload and started again. Every so often all of
//! them stop, sync until nothing moves, and are checked: every device shows
//! the same tree, every file decrypts, and nothing a device confirmed adding
//! is gone unless a device said it was about to purge or replace it.
//!
//! ```text
//! silentsilo-soak run --work D:\soak [--storage storage.json] [--devices 3]
//!                     [--hours 48] [--kill-every 300] [--check-every 3600]
//!                     [--min-free-gb 20] [--sim-days 90] [--day-every 600]
//!                     [--copies 1] [--rotate-every K] [--faults]
//!                     [--skew-hours H] [--old N=<exe>] [--small-disk <dir>]
//! ```
//!
//! With `--sim-days`, every device runs on a simulated clock that moves a day
//! ahead every `--day-every` seconds, so the 30-day graces, the daily sweeps
//! and the earlier versions they keep run their course in hours. The run is
//! one of several segments: stopped at any moment (`--hours`, Ctrl+C, the
//! machine off), the same command resumes it from `progress.json`, after a
//! full check of what the stop left. It ends once the clock reaches
//! `--sim-days` and the final check passes, with `COMPLETE` in `report.log`.
//!
//! With `--copies N` the silo has N folder copies. Copy 0 is on every
//! device's list for good; each device adds and removes the others on its
//! own and marks them never-delete or ordinary for every device. Checks add:
//! no islands while copy 0 is common, nothing deleted from a copy that
//! stayed never-delete, and the sweep's grace per ordinary copy.
//!
//! With `--rotate-every K` (one copy only), device 0 replaces the silo's
//! key after every K-th check that left nobody out, the way the desktop
//! does, and the others rejoin in place with the key when their pass says
//! so, keeping the changes they made before noticing. Every file must still
//! open on every device after, and nothing they added may be lost.
//!
//! Besides what survives, every check asks each file's newest earlier
//! versions, as many as the smallest count the silo was ever set to keep, to
//! open: an earlier version the sweep let go before its time is a failure.
//!
//! Without `--storage` the silo backs up to a folder under `--work`. With it,
//! to the targets in that file, a JSON list of storage settings as the app
//! saves them, which is how it runs against a real bucket. That file holds
//! credentials: keep it outside any repository.
//!
//! With `--faults` (and `--storage`), each server is reached through a proxy
//! that drops connections, answers 503, cuts transfers part way, stalls,
//! and goes down for a while now and then; calm during checks and key
//! replacements. Devices retry as the app does.
//!
//! With `--skew-hours H`, each working device's clock is off by up to H
//! hours either way, drawn again at every start.
//!
//! With `--small-disk <dir>` (a small volume of its own), each device's
//! silo and cache live there, and the disk is filled to the last bytes now
//! and then for a minute or two; emptied for checks.
//!
//! With `--old N=<exe>`, device N runs a released build of this tool, from
//! the core tag it was built at, beside the current ones: a fleet where
//! one device has not updated. On the real clock, one copy, no key
//! replacement; device 0 stays current.
//!
//! Every third check leaves the last device out while the first compacts, so
//! it comes back behind the horizon and rebuilds with its offline work.
//! A failed check writes `FAILED` in `report.log` and stops, leaving the work
//! folder as it was for a look.
//!
//! Storage keeps everything uploaded (the sweep's grace is 30 days), so the
//! work disk fills at roughly 1.5 GB an hour. Below `--min-free-gb` the run
//! stops early, says so, and still runs the final check.
//!
//! The device key is a fixed wrap key, the way the tests open a silo, so no
//! security key or Windows Hello is needed.

mod faults;

use std::collections::{BTreeSet, HashSet};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Child, Command};
use std::time::{Duration, Instant};

use silentsilo_app::files::{decrypt_to_file, import_file};
use silentsilo_app::flows::{self, DeviceKey};
use silentsilo_app::{AppEvent, AppState, Host, run_sync_pass};
use silentsilo_store::StoreConfig;
use silentsilo_vault::{BackupTarget, SiloEntry, TargetRole, VaultSession};
use silentsilo_vfs::Vfs;
use uuid::Uuid;

const KEY_ID: &str = "50a4";
/// The simulated clock's offset in seconds, read by every device.
const CLOCK_FILE: &str = "clock.txt";
/// Where a run stands, so a later segment resumes it.
const PROGRESS_FILE: &str = "progress.json";
const DAY: u64 = 86_400;
/// When each blob in storage was first seen unreferenced, in simulated
/// seconds: the sweep has to delete it once the grace is over.
const UNREFERENCED_FILE: &str = "unreferenced.json";
/// The sweep's grace, and the slack given past it: a day until a device's
/// sweep first sees the blob, two for the sweep clock's own limit.
const GRACE_DAYS: i64 = 30;
/// What each never-delete copy held at the last check.
const NEVER_DELETE_FILE: &str = "never-delete.json";
const SLACK_DAYS: i64 = 3;
const WRAP: [u8; 32] = [0x5a; 32];

// ── Arguments ───────────────────────────────────────────────────────

struct Args {
    command: String,
    work: PathBuf,
    storage: Option<PathBuf>,
    devices: usize,
    hours: f64,
    kill_every: u64,
    check_every: u64,
    min_free_gb: u64,
    n: usize,
    out: bool,
    name: String,
    sim_days: u64,
    day_every: u64,
    keep: usize,
    copies: usize,
    /// For a settle: the password every device must hold now ("" for none).
    password: Option<String>,
    rotate_every: u64,
    faults: bool,
    skew_hours: u64,
    old: std::collections::BTreeMap<usize, PathBuf>,
    small_disk: Option<PathBuf>,
}

fn args() -> Args {
    let mut raw = std::env::args().skip(1);
    let mut args = Args {
        command: raw.next().unwrap_or_default(),
        work: PathBuf::new(),
        storage: None,
        devices: 3,
        hours: 48.0,
        kill_every: 300,
        check_every: 3600,
        min_free_gb: 20,
        n: 0,
        out: false,
        name: String::new(),
        sim_days: 0,
        day_every: 600,
        keep: silentsilo_vfs::versions::VERSIONS_KEPT,
        copies: 1,
        password: None,
        rotate_every: 0,
        faults: false,
        skew_hours: 0,
        old: Default::default(),
        small_disk: None,
    };
    while let Some(flag) = raw.next() {
        let mut value = || raw.next().unwrap_or_else(|| panic!("{flag} needs a value"));
        match flag.as_str() {
            "--work" => args.work = PathBuf::from(value()),
            "--storage" => args.storage = Some(PathBuf::from(value())),
            "--devices" => args.devices = value().parse().expect("a number"),
            "--hours" => args.hours = value().parse().expect("a number"),
            "--kill-every" => args.kill_every = value().parse().expect("seconds"),
            "--check-every" => args.check_every = value().parse().expect("seconds"),
            "--min-free-gb" => args.min_free_gb = value().parse().expect("a number"),
            "--n" => args.n = value().parse().expect("a number"),
            "--compact" => args.out = true,
            "--faults" => args.faults = true,
            "--skew-hours" => args.skew_hours = value().parse().expect("a number of hours"),
            "--small-disk" => args.small_disk = Some(PathBuf::from(value())),
            "--old" => {
                let raw = value();
                let (n, exe) = raw
                    .split_once('=')
                    .expect("--old N=<path to a released build>");
                args.old
                    .insert(n.parse().expect("a device number"), PathBuf::from(exe));
            }
            "--name" => args.name = value(),
            "--sim-days" => args.sim_days = value().parse().expect("a number of days"),
            "--day-every" => args.day_every = value().parse().expect("seconds"),
            "--keep" => args.keep = value().parse().expect("a number"),
            "--copies" => args.copies = value().parse().expect("a number of copies"),
            "--password" => args.password = Some(value()),
            "--rotate-every" => args.rotate_every = value().parse().expect("a number of checks"),
            other => panic!("unknown argument {other}"),
        }
    }
    assert!(!args.work.as_os_str().is_empty(), "--work is required");
    // One spelling of the path whatever was typed: the core keys a silo's
    // cache by its path, so "D:/x" and "D:\x" were two caches, and a segment
    // started the other way forgot what the last one had not sent yet.
    #[cfg(windows)]
    {
        args.work = PathBuf::from(args.work.to_string_lossy().replace('/', "\\"));
    }
    args
}

fn main() {
    let args = args();
    match args.command.as_str() {
        "run" => supervise(&args),
        "device" => device(&args, Mode::Work),
        "settle" => device(&args, Mode::Settle { compact: args.out }),
        "inspect" => device(&args, Mode::Inspect),
        "rederive" => device(&args, Mode::Rederive),
        "rotate" => device(&args, Mode::Rotate),
        _ => {
            eprintln!("usage: silentsilo-soak run --work <dir> [--storage <file>] [--devices 3]");
            std::process::exit(2);
        }
    }
}

// ── The silo every device shares ────────────────────────────────────

#[derive(serde::Serialize, serde::Deserialize)]
struct Silo {
    vault_id: Uuid,
    targets: Vec<StoreConfig>,
    /// With `--faults`, the proxies the targets go through.
    #[serde(default)]
    proxies: Vec<faults::Proxy>,
    /// With `--skew-hours`, how far each working device's clock may be off,
    /// drawn again every time it starts.
    #[serde(default)]
    skew_hours: u64,
    /// With `--old`, the devices that run a released build of this tool,
    /// and where it is.
    #[serde(default)]
    old: std::collections::BTreeMap<usize, PathBuf>,
    /// With `--small-disk`, the small volume the devices' silos and caches
    /// are on, filled now and then.
    #[serde(default)]
    small_disk: Option<PathBuf>,
}

fn silo_file(work: &Path) -> PathBuf {
    work.join("silo.json")
}

fn load_silo(work: &Path) -> Silo {
    serde_json::from_slice(&std::fs::read(silo_file(work)).expect("silo.json")).expect("silo.json")
}

/// One copy on a device's own list, as `targets.json` in its folder keeps
/// it: devices with different lists are what destinations are about.
#[derive(Clone, serde::Serialize, serde::Deserialize)]
struct Chosen {
    /// Which of the silo's copies (`silo.json`).
    index: usize,
    /// When this device took it on, by the simulated clock.
    added_at: i64,
}

struct SoakHost {
    /// Every copy the silo has; copy 0 is on every device's list for good.
    all: Vec<StoreConfig>,
    dir: PathBuf,
}

impl SoakHost {
    fn chosen(&self) -> Vec<Chosen> {
        std::fs::read(self.dir.join("targets.json"))
            .ok()
            .and_then(|raw| serde_json::from_slice(&raw).ok())
            .unwrap_or_else(|| {
                vec![Chosen {
                    index: 0,
                    added_at: 0,
                }]
            })
    }

    fn choose(&self, chosen: &[Chosen]) {
        save_atomically(
            &self.dir.join("targets.json"),
            &serde_json::to_vec(chosen).unwrap(),
        );
    }

    /// The copies this device writes to now.
    fn configs(&self) -> Vec<StoreConfig> {
        self.chosen()
            .iter()
            .map(|c| self.all[c.index].clone())
            .collect()
    }
}

impl Host for SoakHost {
    fn emit(&self, _event: AppEvent) {}
    fn warn(&self, area: &str, detail: &str) {
        eprintln!("warning [{area}] {detail}");
    }
    fn targets(&self, _silo_id: Uuid) -> Vec<BackupTarget> {
        self.chosen()
            .iter()
            .map(|c| BackupTarget {
                config: self.all[c.index].clone(),
                label: format!("copy {}", c.index),
                role: TargetRole::Working,
            })
            .collect()
    }
}

fn key() -> DeviceKey {
    DeviceKey {
        kind: silentsilo_vault::KIND_FIDO2.into(),
        derivation: silentsilo_vault::DERIVATION_HMAC_V1.into(),
        credential_id: KEY_ID.into(),
        public_key: String::new(),
        wrap_key: WRAP,
        label: "Soak".into(),
    }
}

// ── The supervisor ──────────────────────────────────────────────────

/// What earlier segments of this run did.
#[derive(Default, serde::Serialize, serde::Deserialize)]
struct Progress {
    /// The simulated clock's offset, in seconds.
    sim_secs: u64,
    /// Real time spent running, all segments together.
    real_secs: f64,
    checks: u64,
    kills: u64,
    segments: u64,
    complete: bool,
}

/// Where the run stands; a fresh run without the file. A file that will not
/// read stops the run: taken for a fresh one, it set the clock back to day
/// 0 under a silo months older (a power cut once left it zeros).
fn load_progress(work: &Path) -> Progress {
    let path = work.join(PROGRESS_FILE);
    let Ok(raw) = std::fs::read(&path) else {
        return Progress::default();
    };
    serde_json::from_slice(&raw).unwrap_or_else(|e| {
        eprintln!(
            "{} does not read ({e}); put it right by hand: sim_secs is in {}",
            path.display(),
            CLOCK_FILE
        );
        std::process::exit(3);
    })
}

/// Written whole and renamed into place, so a stop mid-write loses nothing.
fn save_atomically(path: &Path, bytes: &[u8]) {
    let part = path.with_extension("part");
    {
        let mut file = std::fs::File::create(&part).unwrap();
        file.write_all(bytes).unwrap();
        // On disk before the rename: without it a power cut kept the new
        // name over bytes never written.
        file.sync_all().unwrap();
    }
    std::fs::rename(&part, path).unwrap();
}

fn save_progress(work: &Path, progress: &Progress) {
    save_atomically(
        &work.join(PROGRESS_FILE),
        &serde_json::to_vec_pretty(progress).unwrap(),
    );
}

fn set_clock(work: &Path, sim_secs: u64) {
    save_atomically(&work.join(CLOCK_FILE), sim_secs.to_string().as_bytes());
}

fn real_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// The simulated time now, in Unix seconds, as the devices see it.
fn sim_now(work: &Path) -> i64 {
    let offset: i64 = std::fs::read_to_string(work.join(CLOCK_FILE))
        .ok()
        .and_then(|s| s.trim().parse().ok())
        .unwrap_or(0);
    let real = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    real + offset
}

fn report(work: &Path, line: &str) {
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let line = format!("{stamp} {line}");
    println!("{line}");
    let mut file = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(work.join("report.log"))
        .unwrap();
    writeln!(file, "{line}").unwrap();
}

/// Puts each device's silo and machine cache on `small` through junctions,
/// keeping its ledger, picture and log on the work disk: what the check
/// reads is not what fills up.
fn on_small_disk(work: &Path, small: &Path, devices: usize) {
    for n in 0..devices {
        let dev = work.join(format!("dev-{n}"));
        std::fs::create_dir_all(&dev).unwrap();
        for part in ["silo", "local"] {
            let link = dev.join(part);
            if link.exists() {
                continue;
            }
            let target = small.join(format!("dev-{n}")).join(part);
            std::fs::create_dir_all(&target).unwrap();
            // mklink takes backslashes only.
            let windows = |p: &Path| p.to_string_lossy().replace('/', "\\");
            let made = Command::new("cmd")
                .args(["/C", "mklink", "/J"])
                .arg(windows(&link))
                .arg(windows(&target))
                .output()
                .expect("mklink runs");
            assert!(
                made.status.success(),
                "a junction for {link:?}: {}",
                String::from_utf8_lossy(&made.stdout)
            );
        }
    }
}

fn spawn(work: &Path, command: &str, n: usize, extra: &[&str]) -> Child {
    let log = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(work.join(format!("dev-{n}.log")))
        .unwrap();
    // A working device's clock off by up to the run's skew, either way,
    // and differently each start, as a clock someone corrected.
    let span = load_silo(work).skew_hours * 3600;
    let skew = match (command, span) {
        ("device", 1..) => (Rng::seeded().below(2 * span + 1) as i64) - span as i64,
        _ => 0,
    };
    if skew != 0 {
        let mut log = &log;
        let _ = writeln!(log, "clock off by {skew}s this start");
    }
    // A released build knows only the flags it was born with.
    let (exe, extra): (PathBuf, Vec<&str>) = match load_silo(work).old.get(&n) {
        Some(exe) => (
            exe.clone(),
            extra
                .iter()
                .copied()
                .filter(|a| *a == "--compact")
                .collect(),
        ),
        None => (std::env::current_exe().unwrap(), extra.to_vec()),
    };
    Command::new(exe)
        .args([command, "--work"])
        .arg(work)
        .args(["--n", &n.to_string()])
        .args(extra)
        .env("SILENTSILO_SIM_CLOCK", work.join(CLOCK_FILE))
        .env("SILENTSILO_SIM_SKEW", skew.to_string())
        .stdout(log.try_clone().unwrap())
        .stderr(log)
        .spawn()
        .unwrap()
}

fn supervise(args: &Args) {
    let work = &args.work;
    std::fs::create_dir_all(work).unwrap();
    if !silo_file(work).exists() {
        let targets: Vec<StoreConfig> = match &args.storage {
            Some(path) => serde_json::from_slice(&std::fs::read(path).unwrap())
                .expect("a JSON list of storage settings"),
            None => (0..args.copies.max(1))
                .map(|i| {
                    let folder = match i {
                        0 => work.join("storage"),
                        i => work.join(format!("storage-{i}")),
                    };
                    std::fs::create_dir_all(&folder).unwrap();
                    StoreConfig::Folder { path: folder }
                })
                .collect(),
        };
        let (targets, proxies) = if args.faults {
            assert!(
                args.storage.is_some(),
                "--faults needs --storage: a folder has no network"
            );
            let routed: Vec<_> = targets.into_iter().map(faults::route).collect();
            let proxies = routed.iter().filter_map(|(_, p)| p.clone()).collect();
            (routed.into_iter().map(|(c, _)| c).collect(), proxies)
        } else {
            (targets, Vec::new())
        };
        let silo = Silo {
            vault_id: Uuid::new_v4(),
            targets,
            proxies,
            skew_hours: args.skew_hours,
            old: args.old.clone(),
            small_disk: args.small_disk.clone(),
        };
        std::fs::write(silo_file(work), serde_json::to_vec_pretty(&silo).unwrap()).unwrap();
        report(work, &format!("new silo {}", silo.vault_id));
    }

    faults::start(&load_silo(work).proxies);
    if let Some(small) = load_silo(work).small_disk {
        assert!(
            args.rotate_every == 0,
            "--small-disk: a rejoin renames the silo beside itself, which a junction to \
             another volume does not survive"
        );
        on_small_disk(work, &small, args.devices);
        faults::fill(small);
    }
    let old = load_silo(work).old;
    assert!(
        old.is_empty()
            || (!old.contains_key(&0)
                && args.sim_days == 0
                && args.rotate_every == 0
                && args.copies == 1),
        "--old: device 0 stays current, and a released build has no simulated clock, \
         key replacement or several copies to take part in"
    );
    assert!(
        args.rotate_every == 0 || load_silo(work).targets.len() == 1,
        "--rotate-every needs a silo with one copy: a copy the rotating device does not reach \
         misses the rotation, and how that is put right is not modelled here"
    );
    let mut progress = load_progress(work);
    if progress.complete {
        report(
            work,
            "this run is COMPLETE; start a new one in another --work folder",
        );
        return;
    }
    progress.segments += 1;
    set_clock(work, progress.sim_secs);
    let mut checks = progress.checks;
    let mut kills = progress.kills;
    let target = args.sim_days * DAY;
    if progress.segments > 1 {
        // Whatever stopped the last segment (a kill, the machine off) left
        // the devices mid-step: everything must still add up before more.
        report(
            work,
            &format!(
                "segment {} resumes on day {}",
                progress.segments,
                progress.sim_secs / DAY
            ),
        );
        checks += 1;
        match check(work, args.devices, None) {
            Ok(summary) => report(work, &format!("check {checks} (resume) passed: {summary}")),
            Err(why) => {
                report(work, &format!("check {checks} (resume) FAILED: {why}"));
                std::process::exit(1);
            }
        }
    } else {
        report(
            work,
            &format!(
                "segment 1, {} devices{}",
                args.devices,
                if target > 0 {
                    format!(
                        ", to day {} at a day every {}s",
                        args.sim_days, args.day_every
                    )
                } else {
                    String::new()
                }
            ),
        );
    }

    let mut rng = Rng::seeded();
    let started = Instant::now();
    let real_before = progress.real_secs;
    let end = Duration::from_secs_f64(args.hours * 3600.0);
    let mut children: Vec<Option<Child>> = (0..args.devices).map(|_| None).collect();
    let mut asleep_until: Vec<Instant> = vec![Instant::now(); args.devices];
    // The first device makes the silo; the others join once it is there.
    children[0] = Some(spawn(work, "device", 0, &[]));
    while !work.join("dev-0").join("ready").exists() {
        if let Some(Ok(Some(status))) = children[0].as_mut().map(|c| c.try_wait()) {
            report(
                work,
                &format!("device 0 FAILED setting the silo up ({status}), see dev-0.log"),
            );
            std::process::exit(1);
        }
        std::thread::sleep(Duration::from_millis(500));
    }
    let mut next_kill = Instant::now() + Duration::from_secs(rng.below(args.kill_every) + 1);
    let mut next_check = Instant::now() + Duration::from_secs(args.check_every);
    let mut next_day = Instant::now() + Duration::from_secs(args.day_every);
    let mut next_space = Instant::now();
    let mut reached = target > 0 && progress.sim_secs >= target;

    while !reached && started.elapsed() < end {
        if Instant::now() >= next_space {
            if let Some(free) = free_bytes(work)
                && free < args.min_free_gb * 1_000_000_000
            {
                report(
                    work,
                    &format!(
                        "stopped early: {:.1} GB free on the work disk, under {} GB",
                        free as f64 / 1e9,
                        args.min_free_gb
                    ),
                );
                break;
            }
            progress.real_secs = real_before + started.elapsed().as_secs_f64();
            progress.checks = checks;
            progress.kills = kills;
            save_progress(work, &progress);
            next_space = Instant::now() + Duration::from_secs(60);
        }
        if target > 0 && Instant::now() >= next_day {
            progress.sim_secs += DAY;
            set_clock(work, progress.sim_secs);
            save_progress(work, &progress);
            report(work, &format!("day {}", progress.sim_secs / DAY));
            reached = progress.sim_secs >= target;
            next_day = Instant::now() + Duration::from_secs(args.day_every);
        }
        // A device runs until it is killed, so one that stopped on its own
        // failed, and would sit out the rest unnoticed.
        let stopped = children.iter_mut().enumerate().find_map(|(n, child)| {
            let status = child.as_mut()?.try_wait().ok()??;
            Some((n, status))
        });
        if let Some((n, status)) = stopped {
            for child in children.iter_mut() {
                if let Some(mut c) = child.take() {
                    let _ = c.kill();
                    let _ = c.wait();
                }
            }
            report(
                work,
                &format!("device {n} FAILED: stopped on its own ({status}), see dev-{n}.log"),
            );
            std::process::exit(1);
        }
        for (n, child) in children.iter_mut().enumerate() {
            if child.is_none() && Instant::now() >= asleep_until[n] {
                *child = Some(spawn(work, "device", n, &[]));
            }
        }
        if Instant::now() >= next_kill {
            let n = rng.below(args.devices as u64) as usize;
            if let Some(mut child) = children[n].take() {
                let _ = child.kill();
                let _ = child.wait();
                kills += 1;
                // Mostly back at once; now and then away for up to an hour.
                let away = if rng.below(10) == 0 {
                    rng.below(3600)
                } else {
                    rng.below(20)
                };
                asleep_until[n] = Instant::now() + Duration::from_secs(away);
                report(
                    work,
                    &format!("killed device {n}, back in {away}s ({kills} kills)"),
                );
            }
            next_kill = Instant::now() + Duration::from_secs(rng.below(args.kill_every) + 1);
        }
        if Instant::now() >= next_check {
            for child in children.iter_mut() {
                if let Some(mut c) = child.take() {
                    let _ = c.kill();
                    let _ = c.wait();
                }
            }
            checks += 1;
            let left_out =
                (checks.is_multiple_of(3) && args.devices > 1).then_some(args.devices - 1);
            match check(work, args.devices, left_out) {
                Ok(summary) => report(work, &format!("check {checks} passed: {summary}")),
                Err(why) => {
                    report(work, &format!("check {checks} FAILED: {why}"));
                    std::process::exit(1);
                }
            }
            if args.rotate_every > 0
                && left_out.is_none()
                && checks.is_multiple_of(args.rotate_every)
            {
                let ok = {
                    let _calm = faults::calm();
                    spawn(work, "rotate", 0, &[])
                        .wait()
                        .is_ok_and(|s| s.success())
                };
                if !ok {
                    report(
                        work,
                        &format!("key replacement after check {checks} FAILED, see dev-0.log"),
                    );
                    std::process::exit(1);
                }
                report(work, &format!("key replaced after check {checks}"));
            }
            asleep_until = vec![Instant::now(); args.devices];
            next_check = Instant::now() + Duration::from_secs(args.check_every);
        }
        std::thread::sleep(Duration::from_millis(250));
    }
    for child in children.iter_mut().flatten() {
        let _ = child.kill();
        let _ = child.wait();
    }
    checks += 1;
    match check(work, args.devices, None) {
        Ok(summary) => report(
            work,
            &format!("check {checks} (end of segment) passed: {summary}"),
        ),
        Err(why) => {
            report(
                work,
                &format!("check {checks} (end of segment) FAILED: {why}"),
            );
            std::process::exit(1);
        }
    }
    progress.real_secs = real_before + started.elapsed().as_secs_f64();
    progress.checks = checks;
    progress.kills = kills;
    progress.complete = reached;
    save_progress(work, &progress);
    let total = format!(
        "day {}, {:.1} h over {} segments, {kills} kills, {checks} checks",
        progress.sim_secs / DAY,
        progress.real_secs / 3600.0,
        progress.segments
    );
    if reached {
        report(work, &format!("COMPLETE: {total}"));
    } else {
        report(
            work,
            &format!(
                "segment {} ended at {total}; the same command resumes it",
                progress.segments
            ),
        );
    }
}

/// Bytes free to this user on the disk holding `path`. `None` when it cannot
/// be read, which never stops a run.
#[cfg(windows)]
fn free_bytes(path: &Path) -> Option<u64> {
    use std::os::windows::ffi::OsStrExt;
    let wide: Vec<u16> = path.as_os_str().encode_wide().chain([0]).collect();
    let mut free = 0u64;
    // SAFETY: `wide` is NUL-terminated and outlives the call; the out
    // pointer is a live u64, and the two totals are optional.
    let ok = unsafe {
        windows_sys::Win32::Storage::FileSystem::GetDiskFreeSpaceExW(
            wide.as_ptr(),
            &mut free,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        )
    };
    (ok != 0).then_some(free)
}

#[cfg(unix)]
// The field types differ between Linux and macOS.
#[allow(clippy::unnecessary_cast)]
fn free_bytes(path: &Path) -> Option<u64> {
    use std::os::unix::ffi::OsStrExt;
    let c = std::ffi::CString::new(path.as_os_str().as_bytes()).ok()?;
    let mut stat: libc::statvfs = unsafe { std::mem::zeroed() };
    // SAFETY: `c` is a valid C string and `stat` a live, writable struct.
    if unsafe { libc::statvfs(c.as_ptr(), &mut stat) } != 0 {
        return None;
    }
    Some(stat.f_bavail as u64 * stat.f_frsize as u64)
}

/// Content the left-out device added and holds, which the others may not
/// open yet: a pass sends records before content, and the check can stop
/// it between the two. Asked again once that device is back.
fn content_on_left_out(work: &Path, left_out: Option<usize>, seen: &Picture) -> HashSet<String> {
    let Some(n) = left_out else {
        return HashSet::new();
    };
    let dir = work.join(format!("dev-{n}"));
    let added: HashSet<String> = std::fs::read_to_string(dir.join("ledger.jsonl"))
        .unwrap_or_default()
        .lines()
        .filter_map(|l| match serde_json::from_str::<Ledger>(l) {
            Ok(Ledger::Added { hash }) => Some(hash),
            _ => None,
        })
        .collect();
    // "path blob hash trashed=n", and the path may hold spaces.
    seen.files
        .iter()
        .filter_map(|line| {
            let mut parts = line.rsplitn(4, ' ');
            let (_, hash, blob) = (parts.next()?, parts.next()?, parts.next()?);
            let held = dir.join("silo").join("blobs").join(format!("{blob}.sslo"));
            (added.contains(hash) && held.is_file()).then(|| hash.to_string())
        })
        .collect()
}

/// Whether earlier version `blob` may still be only on the device left out:
/// it added that content and holds it. Its record can go out before the
/// content does, as a kill or a fault between the two leaves it.
fn version_on_left_out(work: &Path, left_out: Option<usize>, seen: &Picture, blob: &str) -> bool {
    let Some(n) = left_out else {
        return false;
    };
    let dir = work.join(format!("dev-{n}"));
    let Some(hash) = seen
        .versions
        .iter()
        .find(|v| v.blob.to_string() == blob)
        .map(|v| v.hash.clone())
    else {
        return false;
    };
    let added = std::fs::read_to_string(dir.join("ledger.jsonl"))
        .unwrap_or_default()
        .lines()
        .any(|l| matches!(serde_json::from_str::<Ledger>(l), Ok(Ledger::Added { hash: h }) if h == hash));
    added
        && dir
            .join("silo")
            .join("blobs")
            .join(format!("{blob}.sslo"))
            .is_file()
}

/// Syncs every device until a round moves nothing, compacting first when
/// one is left out, then compares what each shows and what the ledgers say.
fn check(work: &Path, devices: usize, left_out: Option<usize>) -> Result<String, String> {
    let _calm = faults::calm();
    // The fewest earlier versions the silo was ever set to keep: the ones
    // past it may have gone after a lower count, and rightly.
    let keep = (0..devices)
        .filter_map(|n| {
            std::fs::read_to_string(work.join(format!("dev-{n}")).join("ledger.jsonl")).ok()
        })
        .flat_map(|raw| {
            raw.lines()
                .filter_map(|l| match serde_json::from_str::<Ledger>(l) {
                    Ok(Ledger::Keep { n }) => Some(n),
                    _ => None,
                })
                .collect::<Vec<_>>()
        })
        .chain([silentsilo_vfs::versions::VERSIONS_KEPT])
        .min()
        .unwrap_or(silentsilo_vfs::versions::VERSIONS_KEPT)
        .to_string();
    // The password every device must hold: the last change that is known
    // to have happened. Not asked with a device left out (its change may not
    // have left it), nor when the last change may not have happened.
    let password = if left_out.is_some() {
        None
    } else {
        expected_password(work, devices)
    };
    let settle = |n: usize, compact: bool| -> Result<Picture, String> {
        let mut extra = vec!["--keep", keep.as_str()];
        if let Some(p) = &password {
            extra.push("--password");
            extra.push(p.as_str());
        }
        if compact {
            extra.push("--compact");
        }
        let status = spawn(work, "settle", n, &extra)
            .wait()
            .map_err(|e| e.to_string())?;
        if !status.success() {
            return Err(format!("device {n} failed to settle, see dev-{n}.log"));
        }
        let raw = std::fs::read(work.join(format!("dev-{n}")).join("picture.json"))
            .map_err(|e| e.to_string())?;
        serde_json::from_slice(&raw).map_err(|e| e.to_string())
    };
    let everyone: Vec<usize> = (0..devices).filter(|n| Some(*n) != left_out).collect();
    let mut pictures = Vec::new();
    for round in 0..12 {
        pictures = everyone
            .iter()
            .map(|n| settle(*n, round == 0 && left_out.is_some() && *n == 0))
            .collect::<Result<Vec<_>, _>>()?;
        if pictures.iter().all(|p| p.moved == 0) {
            break;
        }
        if round == 11 {
            return Err("the devices never stopped exchanging changes".into());
        }
    }
    let first = &pictures[0];
    let waiting = content_on_left_out(work, left_out, first);
    for (p, n) in pictures.iter().zip(&everyone) {
        if p.folders != first.folders || p.files != first.files || p.passwords != first.passwords {
            return Err(format!("device {n} shows something else than device 0"));
        }
        let unopened: Vec<&String> = p
            .unopened
            .iter()
            .filter(|u| {
                let hash = u.split([' ', ':']).nth(1).unwrap_or_default();
                !waiting.contains(hash)
            })
            .collect();
        if !unopened.is_empty() {
            return Err(format!("device {n} cannot open {unopened:?}"));
        }
    }

    // Nothing confirmed as added is gone unless someone was about to purge
    // or replace it. The device left out keeps what it had not sent yet;
    // its adds are checked once it is back.
    let mut added = HashSet::new();
    let mut may_go = HashSet::new();
    for n in 0..devices {
        let left = Some(n) == left_out;
        let Ok(raw) = std::fs::read_to_string(work.join(format!("dev-{n}")).join("ledger.jsonl"))
        else {
            continue;
        };
        for line in raw.lines() {
            let Ok(entry) = serde_json::from_str::<Ledger>(line) else {
                continue;
            };
            match entry {
                Ledger::Added { hash } if !left => {
                    added.insert(hash);
                }
                Ledger::Added { .. }
                | Ledger::Keep { .. }
                | Ledger::Password { .. }
                | Ledger::Ordinary { .. } => {}
                Ledger::MayRemove { hashes } => may_go.extend(hashes),
            }
        }
    }
    let present: HashSet<&String> = first.hashes.iter().collect();
    let lost: Vec<&String> = added
        .iter()
        .filter(|h| !present.contains(h) && !may_go.contains(*h))
        .collect();
    if !lost.is_empty() {
        let kept: HashSet<&String> = first.versions.iter().map(|v| &v.hash).collect();
        let as_versions = lost.iter().filter(|h| kept.contains(**h)).count();
        return Err(format!(
            "content lost: {lost:?} ({as_versions} of them are among the earlier versions)"
        ));
    }

    // Earlier versions: on every copy two days after they were replaced,
    // unless the device that replaced them was left out of this check (it
    // alone may hold them). The newest of each file has to open.
    let settled: HashSet<Uuid> = pictures.iter().filter_map(|p| p.me).collect();
    let now = sim_now(work);
    let mut versions = 0;
    for v in &first.versions {
        versions += 1;
        if !settled.contains(&v.replaced_by) {
            continue;
        }
        if now - v.replaced_at > 2 * DAY as i64 && !v.on_every_copy {
            return Err(format!(
                "earlier version {} of file {} is not on every copy {} days after it was replaced",
                v.blob,
                v.file,
                (now - v.replaced_at) / DAY as i64
            ));
        }
    }
    let leaked = sweep_check(work, &pictures, now)?;
    for (p, n) in pictures.iter().zip(&everyone) {
        if let Some(why) = &p.password_wrong {
            return Err(format!("device {n}: {why}"));
        }
    }
    for (p, n) in pictures.iter().zip(&everyone) {
        // "file blob: why"
        let unopened: Vec<&String> = p
            .unopened_versions
            .iter()
            .filter(|u| {
                let blob = u.split([' ', ':']).nth(1).unwrap_or_default();
                !version_on_left_out(work, left_out, first, blob)
            })
            .collect();
        if !unopened.is_empty() {
            return Err(format!(
                "device {n} cannot open earlier versions {unopened:?}"
            ));
        }
    }
    Ok(format!(
        "{} devices agree on {} files, {} added in all, {versions} earlier versions kept (keep {keep}), {leaked} unreferenced blobs in their grace, {} left out, day {}",
        everyone.len(),
        first.files.len(),
        added.len(),
        left_out.map_or("none".to_string(), |n| format!("device {n}")),
        (now as u64).saturating_sub(real_secs()) / DAY,
    ) + &faults::summary())
}

/// A finished password change: when it started, the password, and what
/// orders it (see [`Ledger::Password`]).
type Change = (i64, Option<String>, Option<(i64, String)>);

/// The password the unlock-password changes left ("" for none). `None`
/// before any change, or when one started near the end was not seen to
/// finish.
///
/// The winner is the change the devices settle on: the envelope dated last,
/// and a removal covers every envelope dated up to its marker. When a change
/// started does not order it: a password typed later can finish sealing
/// first.
fn expected_password(work: &Path, devices: usize) -> Option<String> {
    let mut started: Vec<(i64, Option<String>)> = Vec::new();
    let mut finished: Vec<Change> = Vec::new();
    for n in 0..devices {
        let Ok(raw) = std::fs::read_to_string(work.join(format!("dev-{n}")).join("ledger.jsonl"))
        else {
            continue;
        };
        for line in raw.lines() {
            if let Ok(Ledger::Password {
                at,
                password,
                done,
                dated,
            }) = serde_json::from_str(line)
            {
                if done {
                    finished.push((at, password, dated));
                } else {
                    started.push((at, password));
                }
            }
        }
    }
    // A ledger from before `dated` orders by the start.
    let order = |(at, password, dated): &Change| {
        let (date, id) = dated.clone().unwrap_or((*at, String::new()));
        (date, password.is_none(), id)
    };
    let winner = finished.iter().max_by_key(|c| order(c))?;
    let date = order(winner).0;
    // One not seen to finish may have left an envelope or a marker dated
    // after the winner.
    let open = started.iter().any(|(at, password)| {
        !finished.iter().any(|(a, p, _)| a == at && p == password) && *at + DAY as i64 > date
    });
    (!open).then(|| winner.1.clone().unwrap_or_default())
}

/// The newest removal marker any copy shows, as the ledger orders it.
async fn marker_date(
    stores: &[Box<dyn silentsilo_store::ObjectStore>],
    kek: &silentsilo_crypto::ContentKek,
) -> Option<(i64, String)> {
    let mut newest = None;
    for store in stores {
        if let Ok(Some(at)) =
            silentsilo_sync::unlock_password::password_removed_at(&**store, kek).await
        {
            newest = newest.max(Some(at));
        }
    }
    newest.map(|at| (at, String::new()))
}

/// The last time any device set `target` back to ordinary, by the ledgers.
fn ordinary_since(work: &Path, target: Uuid) -> i64 {
    let mut latest = 0;
    for entry in std::fs::read_dir(work).into_iter().flatten().flatten() {
        let Ok(raw) = std::fs::read_to_string(entry.path().join("ledger.jsonl")) else {
            continue;
        };
        for line in raw.lines() {
            if let Ok(Ledger::Ordinary { target: t, at }) = serde_json::from_str(line)
                && t == target
            {
                latest = latest.max(at);
            }
        }
    }
    latest
}

/// Objects under `prefix` in a folder copy, by name.
/// The objects under `prefix` on a copy, by name: listed from disk for a
/// folder, asked of the server for the others.
fn copy_objects(config: &StoreConfig, prefix: &str) -> Result<BTreeSet<String>, String> {
    if let StoreConfig::Folder { path } = config {
        return Ok(folder_objects(path, prefix));
    }
    let store = config.open().map_err(|e| e.to_string())?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let listed = runtime
        .block_on(store.list(&format!("{prefix}/")))
        .map_err(|e| format!("listing {prefix} on a copy: {e}"))?;
    Ok(listed
        .into_iter()
        .filter_map(|o| Some(o.key.rsplit('/').next()?.to_string()))
        .filter(|name| name.ends_with(".sslo"))
        .collect())
}

fn folder_objects(path: &Path, prefix: &str) -> BTreeSet<String> {
    std::fs::read_dir(path.join(prefix))
        .map(|entries| {
            entries
                .flatten()
                .map(|e| e.file_name().to_string_lossy().to_string())
                .filter(|name| name.ends_with(".sslo"))
                .collect()
        })
        .unwrap_or_default()
}

/// The copies, one by one, as the settled devices see them. A copy that
/// stayed never-delete since the last check lost nothing in between; on an
/// ordinary copy someone uses, a blob no settled device references is gone
/// once the grace is over, counted from when it was first seen unreferenced
/// there while the copy was ordinary. Answers how many unreferenced blobs
/// are still within their grace.
fn sweep_check(work: &Path, pictures: &[Picture], now: i64) -> Result<usize, String> {
    if let Some(p) = pictures.iter().find(|p| p.islands) {
        return Err(format!(
            "device {:?} sees islands although copy 0 is on every list",
            p.me
        ));
    }
    let referenced: HashSet<Uuid> = pictures
        .iter()
        .flat_map(|p| p.referenced.iter().copied())
        .collect();
    let read = |file: &str| -> std::collections::BTreeMap<String, serde_json::Value> {
        std::fs::read(work.join(file))
            .ok()
            .and_then(|raw| serde_json::from_slice(&raw).ok())
            .unwrap_or_default()
    };
    // "copy/blob" -> when first seen unreferenced there.
    let mut first_seen: std::collections::BTreeMap<String, i64> = read(UNREFERENCED_FILE)
        .into_iter()
        .filter_map(|(k, v)| Some((k, v.as_i64()?)))
        .collect();
    // copy -> what a never-delete copy held at the last check.
    let mut kept: std::collections::BTreeMap<String, BTreeSet<String>> = read(NEVER_DELETE_FILE)
        .into_iter()
        .filter_map(|(k, v)| Some((k, serde_json::from_value(v).ok()?)))
        .collect();

    let mut in_grace = 0;
    let limit = (GRACE_DAYS + SLACK_DAYS) * DAY as i64;
    for config in load_silo(work).targets {
        let target = config.target_id();
        let name = target.to_string();
        let seen: Vec<(bool, i64)> = pictures
            .iter()
            .filter_map(|p| {
                p.copies
                    .iter()
                    .find(|(t, ..)| *t == target)
                    .map(|(_, nd, since)| (*nd, *since))
            })
            .collect();
        let never_delete = seen.iter().any(|(nd, _)| *nd);
        let used = !seen.is_empty();
        // Each device counts the grace from its own first sweep of the copy,
        // so it runs from when the longest-standing device took the copy on,
        // if that is later than the blob was first seen.
        let users_since = seen
            .iter()
            .map(|(_, since)| *since)
            .min()
            .unwrap_or(0)
            .max(ordinary_since(work, target));
        let mut held = copy_objects(&config, "blobs")?;
        held.extend(
            copy_objects(&config, "versions")?
                .into_iter()
                .map(|v| format!("versions/{v}")),
        );
        let path = config.target_id();

        if never_delete {
            if let Some(before) = kept.get(&name)
                && let Some(gone) = before.iter().find(|o| !held.contains(*o))
            {
                return Err(format!(
                    "{gone} was deleted from never-delete copy {path:?}"
                ));
            }
            kept.insert(name.clone(), held);
            // No grace counts on a never-delete copy: set back to ordinary,
            // what it kept waits the whole grace from then.
            first_seen.retain(|k, _| !k.starts_with(&format!("{name}/")));
            continue;
        }
        kept.remove(&name);
        if !used {
            first_seen.retain(|k, _| !k.starts_with(&format!("{name}/")));
            continue;
        }
        let unreferenced: BTreeSet<String> = held
            .iter()
            .filter(|o| !o.starts_with("versions/"))
            .filter_map(|o| Uuid::parse_str(o.strip_suffix(".sslo")?).ok())
            .filter(|id| !referenced.contains(id))
            .map(|id| format!("{name}/{id}"))
            .collect();
        first_seen.retain(|k, _| !k.starts_with(&format!("{name}/")) || unreferenced.contains(k));
        for key in &unreferenced {
            first_seen.entry(key.clone()).or_insert(now);
        }
        for key in &unreferenced {
            let since = first_seen[key].max(users_since);
            if now - since > limit {
                return Err(format!(
                    "blob {key} is still in copy {path:?} {} days after it was first seen unreferenced",
                    (now - since) / DAY as i64
                ));
            }
            in_grace += 1;
        }
    }
    save_atomically(
        &work.join(UNREFERENCED_FILE),
        &serde_json::to_vec(&first_seen).unwrap(),
    );
    save_atomically(
        &work.join(NEVER_DELETE_FILE),
        &serde_json::to_vec(&kept).unwrap(),
    );
    Ok(in_grace)
}

// ── A device ────────────────────────────────────────────────────────

enum Mode {
    Work,
    Settle {
        compact: bool,
    },
    /// Prints the rows and records behind files named `--name`.
    Inspect,
    /// Replaces the silo's key, keeping the soak's key, as the desktop does.
    Rotate,
    /// Derives the state again from the base and the log, and writes the
    /// picture that gives to `rederived.json`: a picture that differs from
    /// the settled one is state the log does not explain.
    Rederive,
}

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
enum Ledger {
    /// An add that returned: it has to survive.
    Added { hash: String },
    /// Written before a purge or an add over a name: what it may take.
    MayRemove { hashes: Vec<String> },
    /// The silo was set to keep this many earlier versions.
    Keep { n: usize },
    /// The unlock password set (`Some`) or removed (`None`) at `at`, by
    /// the simulated clock. Written before (`done: false`) and after: a
    /// change with no second line may or may not have happened. The second
    /// line carries what orders it against the others (`dated`): the new
    /// envelope's date and id, or the removal marker's date.
    Password {
        at: i64,
        password: Option<String>,
        done: bool,
        #[serde(default)]
        dated: Option<(i64, String)>,
    },
    /// A copy about to be set back to ordinary at `at`: what it kept waits
    /// the whole grace from then. Written before, so a kill can only make
    /// the check wait longer.
    Ordinary { target: Uuid, at: i64 },
}

#[derive(Default, serde::Serialize, serde::Deserialize)]
struct Picture {
    moved: usize,
    folders: BTreeSet<String>,
    files: BTreeSet<String>,
    passwords: BTreeSet<String>,
    /// Every content hash held, trash included.
    hashes: BTreeSet<String>,
    unopened: Vec<String>,
    /// This device's id.
    #[serde(default)]
    me: Option<Uuid>,
    /// Each live file's newest earlier versions, as many as kept.
    #[serde(default)]
    versions: Vec<VersionSeen>,
    /// The newest earlier version of a file that would not decrypt.
    #[serde(default)]
    unopened_versions: Vec<String>,
    /// Every blob this device still needs: content, trash, attachments.
    #[serde(default)]
    referenced: BTreeSet<Uuid>,
    /// The copies on this device's list, whether it treats each as
    /// never-delete, and since when it has it, by the simulated clock.
    #[serde(default)]
    copies: Vec<(Uuid, bool, i64)>,
    /// Whether this device sees devices with no copy in common.
    #[serde(default)]
    islands: bool,
    /// When the check named a password: whether this device's state agrees
    /// with it, and why not.
    #[serde(default)]
    password_wrong: Option<String>,
}

#[derive(serde::Serialize, serde::Deserialize)]
struct VersionSeen {
    file: Uuid,
    blob: Uuid,
    #[serde(default)]
    hash: String,
    /// When the content after it was written, by its writer's clock.
    replaced_at: i64,
    /// The device that wrote the content after it.
    replaced_by: Uuid,
    on_every_copy: bool,
}

struct Dev {
    state: AppState,
    silo: SiloEntry,
    host: SoakHost,
    dir: PathBuf,
}

fn device(args: &Args, mode: Mode) {
    let dir = args.work.join(format!("dev-{}", args.n));
    std::fs::create_dir_all(&dir).unwrap();
    // Working copies and blob bookkeeping of this device alone.
    // SAFETY: set before anything else runs, on the only thread there is.
    unsafe {
        std::env::set_var("LOCALAPPDATA", dir.join("local"));
        std::env::set_var("XDG_CACHE_HOME", dir.join("local"));
        std::env::set_var("SILENTSILO_TEST_WORK_BASE", dir.join("local").join("work"));
    }
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        let silo = load_silo(&args.work);
        let dev = Dev::open(args.n, dir, silo).await;
        match mode {
            Mode::Work => dev.work(args.n).await,
            Mode::Settle { compact } => {
                dev.settle(compact, args.keep, args.password.as_deref())
                    .await
            }
            Mode::Inspect => dev.inspect(&args.name),
            Mode::Rotate => dev.rotate().await,
            Mode::Rederive => {
                // The path a schema change takes: marked stale, the derived
                // tables are dropped and replayed from the base and the log.
                let vault_id = dev.silo.id;
                dev.conn(|_, conn| {
                    conn.execute(
                        "UPDATE vault_meta SET value = '0' WHERE key = 'schema_version'",
                        [],
                    )
                    .unwrap();
                    silentsilo_vfs::init_schema(conn, vault_id).unwrap();
                });
                std::fs::write(
                    dev.dir.join("rederived.json"),
                    serde_json::to_vec(&dev.picture()).unwrap(),
                )
                .unwrap();
            }
        }
    });
}

/// Sets this device up from copy 0 with the soak's key, as "Set up from
/// backup storage" does.
async fn join_with_key(host: &SoakHost, root: &Path) -> VaultSession {
    let mut tries = 0;
    loop {
        match try_join_with_key(host, root).await {
            Ok(session) => return session,
            Err(e) => {
                tries += 1;
                assert!(tries < 60, "the join kept failing: {e}");
                eprintln!("join waits: {e}");
                // What a failed join left, as the app clears it.
                let _ = std::fs::remove_dir_all(root);
                silentsilo_vault::wipe_machine_state(root);
                tokio::time::sleep(Duration::from_secs(5)).await;
            }
        }
    }
}

async fn try_join_with_key(host: &SoakHost, root: &Path) -> Result<VaultSession, String> {
    let store = host.all[0].open().map_err(|e| e.to_string())?;
    let offer = flows::key_join_begin(&*store).await?;
    let join = flows::key_join_open(&*store, &offer, KEY_ID, &WRAP).await?;
    let session =
        flows::recovery_join_provision(&*store, &join, root.to_path_buf(), "secret").await?;
    let plan = silentsilo_sync::fetch_join_plan_reporting(&*store, join.dek(), &mut |_, _| {})
        .await
        .map_err(|e| e.to_string())?;
    Ok(flows::join_finish(session, plan)?.0)
}

impl Dev {
    async fn open(n: usize, dir: PathBuf, silo: Silo) -> Self {
        let root = dir.join("silo");
        let host = SoakHost {
            all: silo.targets,
            dir: dir.clone(),
        };
        let session = if root.join("vault.db.enc").exists() {
            let (session, _) =
                flows::open_with_device_key(root.clone(), KEY_ID, &WRAP, silo.vault_id)
                    .expect("the key opens the silo");
            session
        } else if n == 0 && !dir.join("ready").exists() {
            // As when the place is added in the app: the check creates a
            // folder that is not there yet, which a pass never does.
            for config in &host.all {
                let store = config.open().expect("the storage opens");
                let mut tries = 0;
                while let Err(e) = store.check().await {
                    tries += 1;
                    assert!(tries < 60, "the storage does not check: {e}");
                    tokio::time::sleep(Duration::from_secs(5)).await;
                }
            }
            let session = VaultSession::provision(root.clone(), silo.vault_id, "secret").unwrap();
            Vfs::new(&session).ensure_initialized().unwrap();
            let (_code, envelope) =
                silentsilo_vault::create_recovery_envelope(&session.dek, &session.kek).unwrap();
            silentsilo_vault::save_recovery_envelope(&root, &envelope).unwrap();
            flows::enrol_device_key(&session, &key()).unwrap();
            session
        } else {
            join_with_key(&host, &root).await
        };
        let state = AppState::default();
        state.open_session(&host, silo.vault_id, session).unwrap();
        Self {
            state,
            silo: SiloEntry {
                id: silo.vault_id,
                name: "Soak".into(),
                path: root,
                last_opened: 0,
                auto_lock_minutes: None,
            },
            host,
            dir,
        }
    }

    fn conn<T>(&self, f: impl FnOnce(&Vfs<'_>, &rusqlite::Connection) -> T) -> T {
        let sessions = self.state.sessions.lock().unwrap();
        let session = &sessions[&self.silo.id];
        f(&Vfs::new(session), &session.conn)
    }

    fn ledger(&self, entry: &Ledger) {
        let mut file = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(self.dir.join("ledger.jsonl"))
            .unwrap();
        writeln!(file, "{}", serde_json::to_string(entry).unwrap()).unwrap();
        file.sync_all().unwrap();
    }

    /// One pass, and the rebuild the app would ask for when it is behind.
    async fn pass(&self) -> usize {
        self.pass_failing().await.0
    }

    /// A pass, and the copies it could not reach, each with why. Those are
    /// written to the log too: a copy that fails every pass is a run that
    /// tests nothing.
    async fn pass_failing(&self) -> (usize, Vec<String>) {
        let report = match run_sync_pass(&self.state, &self.host, &self.silo).await {
            Ok(report) => report,
            Err(e) => {
                eprintln!("pass failed: {e}");
                return (0, vec![e.to_string()]);
            }
        };
        let failed: Vec<String> = report
            .targets
            .iter()
            .filter_map(|t| Some(format!("{}: {}", t.label, t.failed.as_ref()?)))
            .collect();
        for why in &failed {
            eprintln!("copy failed: {why}");
        }
        if report.needs_rebuild {
            let kept = self.rebuild().await;
            println!("rebuilt behind a compaction, {kept} offline changes kept");
            return (1, failed);
        }
        if report.needs_rejoin {
            if let Some(kept) = self.rejoin().await {
                println!("rejoined after a key change elsewhere, {kept} offline changes kept");
            }
            return (1, failed);
        }
        assert!(report.unreadable.is_empty(), "unreadable: {report:?}");
        (
            report.ops_pushed + report.ops_applied + report.blobs_uploaded,
            failed,
        )
    }

    async fn rebuild(&self) -> usize {
        let dek = self.state.sessions.lock().unwrap()[&self.silo.id]
            .dek
            .clone();
        let mut best: Option<(silentsilo_vfs::Snapshot, Vec<silentsilo_vfs::OpRecord>)> = None;
        for target in &self.host.configs() {
            let store = target.open().unwrap();
            if let Ok(Some(found)) = silentsilo_sync::fetch_rebuild(&*store, &dek).await
                && best.as_ref().is_none_or(|(b, ops)| {
                    (found.0.horizon, found.1.len()) > (b.horizon, ops.len())
                })
            {
                best = Some(found);
            }
        }
        let Some((snapshot, incoming)) = best else {
            eprintln!("rebuild waits: no copy's snapshot could be read");
            return 0;
        };
        let mut sessions = self.state.sessions.lock().unwrap();
        let session = sessions.get_mut(&self.silo.id).unwrap();
        silentsilo_sync::apply_rebuild(&mut session.conn, &snapshot, incoming)
            .unwrap()
            .kept_local
    }

    async fn work(&self, n: usize) {
        let mut rng = Rng::seeded();
        if n == 0 && !self.dir.join("ready").exists() {
            // The others join from storage, so the silo has to be there
            // first, on every copy.
            let mut tries = 0;
            loop {
                let (_, failed) = self.pass_failing().await;
                if failed.is_empty() {
                    break;
                }
                tries += 1;
                assert!(tries < 60, "the new silo reached no copy: {failed:?}");
                tokio::time::sleep(Duration::from_secs(5)).await;
            }
            std::fs::write(self.dir.join("ready"), b"").unwrap();
        }
        // No pass before the first change: after a key replacement elsewhere
        // the changes made until a pass notices it are what the rejoin has
        // to keep.
        let mut last_pass = Instant::now();
        let mut done = 0u64;
        loop {
            self.act(&mut rng).await;
            done += 1;
            if rng.below(8) == 0 || last_pass.elapsed() > Duration::from_secs(30) {
                self.pass().await;
                last_pass = Instant::now();
            }
            if done.is_multiple_of(60) {
                // Locked and unlocked, the way an idle timer does it.
                self.state.close_session(&self.host, self.silo.id).unwrap();
                let (session, _) = flows::open_with_device_key(
                    self.silo.path.clone(),
                    KEY_ID,
                    &WRAP,
                    self.silo.id,
                )
                .expect("the key opens the silo");
                self.state
                    .open_session(&self.host, self.silo.id, session)
                    .unwrap();
            }
            tokio::time::sleep(Duration::from_millis(100 + rng.below(1400))).await;
        }
    }

    fn folders(&self) -> Vec<Uuid> {
        self.conn(|vfs, _| {
            vfs.list_all_folders()
                .unwrap()
                .into_iter()
                .filter(|f| f.path != "/Inbox")
                .map(|f| f.id)
                .collect()
        })
    }

    fn files(&self, trashed: bool) -> Vec<(Uuid, String)> {
        self.conn(|_, conn| {
            conn.prepare(&format!(
                "SELECT id, content_hash FROM files WHERE deleted_at IS {} NULL",
                if trashed { "NOT" } else { "" }
            ))
            .unwrap()
            .query_map([], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, Option<String>>(1)?))
            })
            .unwrap()
            .filter_map(|row| {
                let (id, hash) = row.ok()?;
                Some((Uuid::parse_str(&id).ok()?, hash?))
            })
            .collect()
        })
    }

    async fn act(&self, rng: &mut Rng) {
        const NAMES: &[&str] = &["a.txt", "A.txt", "report.pdf", "notă.md", "big.bin"];
        const FOLDERS: &[&str] = &["Docs", "docs", "Photos", "Școală"];
        match rng.below(24) {
            0..=7 => {
                let Some(folder) = rng.pick(&self.folders()) else {
                    return;
                };
                let name = rng.pick(NAMES).unwrap();
                let replaced: Vec<String> = self.conn(|_, conn| {
                    conn.prepare(
                        "SELECT content_hash FROM files WHERE folder_id = ?1
                          AND lower(name) = lower(?2) AND content_hash IS NOT NULL",
                    )
                    .unwrap()
                    .query_map([folder.to_string(), name.to_string()], |r| r.get(0))
                    .unwrap()
                    .filter_map(Result::ok)
                    .collect()
                });
                if !replaced.is_empty() {
                    self.ledger(&Ledger::MayRemove { hashes: replaced });
                }
                // Mostly small, now and then tens of megabytes, so a kill
                // lands in the middle of an import or an upload.
                let size = match rng.below(20) {
                    0 => 4_000_000 + rng.below(60_000_000),
                    1..=5 => 64_000 + rng.below(4_000_000),
                    _ => 1 + rng.below(64_000),
                } as usize;
                let mut source = Bytes::new(rng.next(), size);
                if let Ok(file) =
                    import_file(&self.state, &self.silo, folder, &mut source, name, None)
                    && let Some(hash) = file.content_hash
                {
                    self.ledger(&Ledger::Added { hash });
                }
            }
            8..=9 => {
                if let Some(parent) = rng.pick(&self.folders()) {
                    let name = rng.pick(FOLDERS).unwrap();
                    let _ = self.conn(|vfs, _| vfs.create_folder(parent, name));
                }
            }
            10 => {
                if let Some((id, _)) = rng.pick(&self.files(false)) {
                    let name = rng.pick(NAMES).unwrap();
                    let _ = self.conn(|vfs, _| vfs.rename_file(id, name));
                }
            }
            11 => {
                if let (Some((id, _)), Some(to)) =
                    (rng.pick(&self.files(false)), rng.pick(&self.folders()))
                {
                    let _ = self.conn(|vfs, _| vfs.move_file(id, to));
                }
            }
            12..=13 => {
                if let Some((id, _)) = rng.pick(&self.files(false)) {
                    let _ = self.conn(|vfs, _| vfs.trash_file(id));
                }
            }
            14 => {
                if let Some(id) = rng.pick(&self.folders()) {
                    let _ = self.conn(|vfs, _| vfs.trash_folder(id));
                }
            }
            15 => {
                if let Some((id, _)) = rng.pick(&self.files(true)) {
                    let _ = self.conn(|vfs, _| vfs.restore_file(id));
                }
            }
            16 => {
                if rng.below(4) == 0 {
                    let in_trash: Vec<String> = self.conn(|_, conn| {
                        // What is in the trash, and the conflict copies of
                        // it, which a purge takes along.
                        conn.prepare(
                            "WITH RECURSIVE gone(id) AS (
                                 SELECT f.id FROM files f JOIN folders d ON d.id = f.folder_id
                                  WHERE f.deleted_at IS NOT NULL OR d.deleted_at IS NOT NULL
                                 UNION
                                 SELECT c.copy_id FROM conflict_copies c JOIN gone g ON c.file_id = g.id
                             )
                             SELECT content_hash FROM files
                              WHERE id IN (SELECT id FROM gone) AND content_hash IS NOT NULL",
                        )
                        .unwrap()
                        .query_map([], |r| r.get(0))
                        .unwrap()
                        .filter_map(Result::ok)
                        .collect()
                    });
                    self.ledger(&Ledger::MayRemove { hashes: in_trash });
                    // A purged file's conflict copies go with it, trashed
                    // or not, so what went is also noted after: what this
                    // device held before less what it holds now.
                    let held = |dev: &Self| -> HashSet<String> {
                        dev.files(false)
                            .into_iter()
                            .chain(dev.files(true))
                            .map(|(_, h)| h)
                            .collect()
                    };
                    let before = held(self);
                    if let Ok((_, blobs)) = self.conn(|vfs, _| vfs.empty_trash()) {
                        silentsilo_app::files::release_purged_blobs(
                            &self.host,
                            self.silo.id,
                            &self.silo.path,
                            &blobs,
                        );
                    }
                    let gone = before.difference(&held(self)).cloned().collect();
                    self.ledger(&Ledger::MayRemove { hashes: gone });
                }
            }
            20 => {
                // An earlier version made current again: the restored bytes
                // have to survive like any add.
                let Some((id, _)) = rng.pick(&self.files(false)) else {
                    return;
                };
                let Ok(list) = silentsilo_app::versions::list_versions(&self.state, &self.silo, id)
                else {
                    return;
                };
                let earlier: Vec<Uuid> = list
                    .iter()
                    .filter(|v| !v.current)
                    .map(|v| v.blob_id)
                    .collect();
                let Some(blob) = rng.pick(&earlier) else {
                    return;
                };
                // A restore replaces the current content, as an add over a
                // name does: it becomes an earlier version.
                let current: Vec<String> = list
                    .iter()
                    .filter(|v| v.current)
                    .map(|v| v.content_hash.clone())
                    .collect();
                self.ledger(&Ledger::MayRemove { hashes: current });
                if let Ok(file) = silentsilo_app::versions::restore_version(
                    &self.state,
                    &self.host,
                    &self.silo,
                    id,
                    blob,
                )
                .await
                    && let Some(hash) = file.content_hash
                {
                    self.ledger(&Ledger::Added { hash });
                }
            }
            23 => {
                if rng.below(8) == 0 {
                    self.change_password(rng).await;
                }
            }
            22 => {
                if self.host.all.len() > 1 && rng.below(3) == 0 {
                    self.change_copies(rng).await;
                }
            }
            21 => {
                // Now and then the silo keeps a different number of versions.
                if rng.below(10) == 0 {
                    let n = rng
                        .pick(&silentsilo_vfs::versions::VERSIONS_KEPT_CHOICES)
                        .unwrap();
                    // Noted first: a kill after the change must not hide it.
                    self.ledger(&Ledger::Keep { n });
                    let _ = silentsilo_app::versions::set_policy_keep(&self.state, &self.silo, n);
                }
            }
            _ => {
                let id = Uuid::from_u128(1 + rng.below(6) as u128);
                if rng.below(4) == 0 {
                    let _ = self.conn(|vfs, _| vfs.delete_password(id));
                } else {
                    let entry = serde_json::json!({
                        "id": id.to_string(), "service": "site", "username": "soak",
                        "password": format!("pw-{}", rng.next()), "url": "", "notes": "",
                        "category": "General", "created_at": 0, "updated_at": 0, "type": "login",
                    });
                    let _ = self.conn(|vfs, _| vfs.upsert_password(id, &entry.to_string()));
                }
            }
        }
    }

    /// Syncs until a pass moves nothing, compacts first when asked, then
    /// writes what this device shows and opens every file it holds.
    async fn settle(&self, compact: bool, keep: usize, password: Option<&str>) {
        // Every backoff over, as it would be by the time anyone looked.
        self.conn(|_, conn| {
            for target in &self.host.configs() {
                silentsilo_vfs::reset_target_backoff(conn, target.target_id()).unwrap();
            }
        });
        let mut moved = 0;
        for _ in 0..6 {
            let now = self.pass().await;
            moved += now;
            if now == 0 {
                break;
            }
        }
        if compact {
            let horizon = self.compact().await;
            println!("compacted at {horizon:?}");
        }
        let mut picture = self.picture();
        picture.moved = moved;
        let scratch = self.dir.join("check");
        std::fs::create_dir_all(&scratch).unwrap();
        for (id, hash) in self.files(false) {
            let dest = scratch.join(id.to_string());
            if let Err(e) = decrypt_to_file(&self.state, &self.host, &self.silo, id, &dest).await {
                picture.unopened.push(format!("{id} {hash}: {e}"));
            }
            let _ = std::fs::remove_file(&dest);
        }
        self.versions(keep, &scratch, &mut picture).await;
        if let Some(expected) = password {
            picture.password_wrong = self.password_wrong(expected);
        }
        std::fs::write(
            self.dir.join("picture.json"),
            serde_json::to_vec(&picture).unwrap(),
        )
        .unwrap();
        self.state.close_session(&self.host, self.silo.id).unwrap();
    }

    /// Each live file's newest `keep` earlier versions: where they are,
    /// and whether the newest of them opens.
    async fn versions(&self, keep: usize, scratch: &Path, picture: &mut Picture) {
        picture.me = Some(self.conn(|_, conn| silentsilo_vfs::device_id(conn).unwrap()));
        let since: std::collections::HashMap<Uuid, i64> = self
            .host
            .chosen()
            .iter()
            .map(|c| (self.host.all[c.index].target_id(), c.added_at))
            .collect();
        picture.copies =
            silentsilo_app::destination::targets_with_roles(&self.state, &self.host, self.silo.id)
                .iter()
                .map(|t| {
                    let id = t.config.target_id();
                    (
                        id,
                        !t.role.allows_delete(),
                        since.get(&id).copied().unwrap_or(0),
                    )
                })
                .collect();
        picture.islands =
            silentsilo_app::destination::islands(&self.state, &self.host, self.silo.id, None)
                .is_some();
        picture.referenced = self.conn(|vfs, _| {
            vfs.referenced_blobs_with_attachments()
                .unwrap()
                .into_iter()
                .collect()
        });
        for (id, _) in self.files(false) {
            let Ok(list) = silentsilo_app::versions::list_versions(&self.state, &self.silo, id)
            else {
                continue;
            };
            // Newest first: each one was replaced by the one before it.
            for (i, (newer, version)) in list.iter().zip(list.iter().skip(1)).take(keep).enumerate()
            {
                if version.current {
                    continue;
                }
                let on_every_copy = self.on_every_copy(version.blob_id).await;
                if i == 0 {
                    let dest = scratch.join(format!("v-{}", version.blob_id));
                    if let Err(e) = silentsilo_app::versions::save_version_to(
                        &self.state,
                        &self.host,
                        &self.silo,
                        id,
                        version.blob_id,
                        &dest,
                    )
                    .await
                    {
                        picture
                            .unopened_versions
                            .push(format!("{id} {}: {e}", version.blob_id));
                    }
                    let _ = std::fs::remove_file(&dest);
                }
                picture.versions.push(VersionSeen {
                    file: id,
                    blob: version.blob_id,
                    hash: version.content_hash.clone(),
                    replaced_at: newer.at,
                    replaced_by: newer.device_id,
                    on_every_copy,
                });
            }
        }
    }

    /// Replaces the silo's key the way the desktop's `vault_rotate_key` does,
    /// keeping the soak's key: staged beside the old one, every copy
    /// re-sealed, the key file and a new recovery code committed and
    /// published, then locked. The password goes first: the soak cannot
    /// type it again.
    async fn rotate(&self) {
        let root = self.silo.path.clone();
        if flows::has_password(&root) {
            let at = silentsilo_core::clock::unix_secs();
            let note = |done, dated| Ledger::Password {
                at,
                password: None,
                done,
                dated,
            };
            self.ledger(&note(false, None));
            let (dek, kek) = {
                let sessions = self.state.sessions.lock().unwrap();
                let s = &sessions[&self.silo.id];
                (s.dek.clone(), s.kek.clone())
            };
            let stores: Vec<Box<dyn silentsilo_store::ObjectStore>> = self
                .host
                .configs()
                .iter()
                .map(|c| c.open().unwrap())
                .collect();
            let targets: Vec<(&dyn silentsilo_store::ObjectStore, bool)> =
                stores.iter().map(|s| (&**s, true)).collect();
            flows::remove_unlock_password_by(&root, &kek, &dek, &targets, true)
                .await
                .expect("the password is removed");
            self.ledger(&note(true, marker_date(&stores, &kek).await));
            // Sent before the key moves on.
            self.pass().await;
        }
        let (old, kek) = {
            let sessions = self.state.sessions.lock().unwrap();
            let s = &sessions[&self.silo.id];
            (s.dek.clone(), s.kek.clone())
        };
        let new = silentsilo_crypto::generate_dek();
        silentsilo_vault::rotation::stage_rotation(&root, &new, &kek, &old).unwrap();
        for config in self.host.configs() {
            let store = config.open().unwrap();
            let outcome =
                silentsilo_sync::reseal_under_new_key(&*store, &old, &new, &mut |_, _| {})
                    .await
                    .unwrap();
            assert!(outcome.failed.is_empty(), "{:?}", outcome.failed);
        }
        let mut keys = silentsilo_vault::load_fido_keys(&root).unwrap();
        for credential in keys.keys.iter_mut() {
            if credential.credential_id == KEY_ID {
                credential.wrapped_dek =
                    hex::encode(silentsilo_vault::wrap_dek_bytes(&new, &WRAP).unwrap());
            } else {
                credential.revoked = true;
            }
        }
        let (_code, recovery) = silentsilo_vault::create_recovery_envelope(&new, &kek).unwrap();
        let paths = silentsilo_vault::VaultPaths::new(root.clone());
        {
            let sessions = self.state.sessions.lock().unwrap();
            sessions[&self.silo.id]
                .stage_local_backup(&new, &paths.db_enc_staged_path())
                .unwrap();
        }
        silentsilo_vault::rotation::commit_rotation_with(
            &root,
            &keys,
            silentsilo_vault::Authority::Machine,
            Some(&recovery),
        )
        .unwrap();
        self.state.close_session(&self.host, self.silo.id).unwrap();
        silentsilo_core::rename_with_retry(&paths.db_enc_staged_path(), &paths.db_enc_path())
            .unwrap();
        std::fs::copy(paths.db_enc_path(), paths.db_enc_backup_path()).unwrap();
        // The kept key's envelope goes up with the recovery envelope, as
        // the desktop does: the others rejoin with it before this device
        // passes again.
        let keys = silentsilo_vault::load_fido_keys(&root).unwrap();
        for config in self.host.configs() {
            let store = config.open().unwrap();
            silentsilo_sync::push_recovery_envelope(&*store, &recovery)
                .await
                .unwrap();
            silentsilo_sync::publish_key_envelopes(&*store, &keys, true)
                .await
                .unwrap();
        }
        println!("replaced the silo's key");
    }

    /// Sets the silo up again in place, as the app's rejoin does, keeping
    /// what this device had not sent. `None` when storage did not answer:
    /// the old silo is open again and the next pass asks once more, as a
    /// person tries again.
    async fn rejoin(&self) -> Option<usize> {
        let store = self.host.all[0].open().expect("the storage opens");
        let joined = async {
            let offer = flows::key_join_begin(&*store).await?;
            flows::key_join_open(&*store, &offer, KEY_ID, &WRAP).await
        }
        .await;
        let join = match joined {
            Ok(join) => join,
            Err(e) => {
                eprintln!("rejoin waits: {e}");
                return None;
            }
        };
        let unsent = {
            let sessions = self.state.sessions.lock().unwrap();
            flows::unsent_before_rejoin(&sessions[&self.silo.id]).unwrap()
        };
        self.state.close_session(&self.host, self.silo.id).unwrap();
        match flows::rejoin_in_place(unsent, &*store, &join, self.silo.path.clone(), "secret").await
        {
            Ok((session, kept)) => {
                self.state
                    .open_session(&self.host, self.silo.id, session)
                    .unwrap();
                Some(kept)
            }
            Err(e) => {
                // A rejoin that stops leaves the old silo as it was.
                eprintln!("rejoin failed, the old silo opens again: {e}");
                let (session, _) = flows::open_with_device_key(
                    self.silo.path.clone(),
                    KEY_ID,
                    &WRAP,
                    self.silo.id,
                )
                .expect("the old silo opens after a failed rejoin");
                self.state
                    .open_session(&self.host, self.silo.id, session)
                    .unwrap();
                None
            }
        }
    }

    /// Sets a new unlock password, or removes it, as a person does from
    /// Settings.
    async fn change_password(&self, rng: &mut Rng) {
        let (root, vault_id, dek, kek) = {
            let sessions = self.state.sessions.lock().unwrap();
            let s = &sessions[&self.silo.id];
            (
                s.paths.root.clone(),
                s.vault_id,
                s.dek.clone(),
                s.kek.clone(),
            )
        };
        let stores: Vec<Box<dyn silentsilo_store::ObjectStore>> = self
            .host
            .configs()
            .iter()
            .filter_map(|c| c.open().ok())
            .collect();
        let at = silentsilo_core::clock::unix_secs();
        let remove = flows::has_password(&root) && rng.below(3) == 0;
        let password = (!remove).then(|| format!("soak-{:016x}{:016x}", rng.next(), rng.next()));
        let note = |done, dated| Ledger::Password {
            at,
            password: password.clone(),
            done,
            dated,
        };
        self.ledger(&note(false, None));
        let outcome = match &password {
            Some(password) => {
                let refs: Vec<&dyn silentsilo_store::ObjectStore> =
                    stores.iter().map(|s| &**s).collect();
                flows::set_unlock_password(
                    flows::OpenSilo {
                        root: &root,
                        vault_id,
                        dek: &dek,
                        kek: &kek,
                    },
                    &refs,
                    password,
                    &[],
                    true,
                    silentsilo_vault::Authority::Machine,
                )
                .await
                .map(|envelope| Some((envelope.created_at, envelope.id)))
            }
            None => {
                let roles: Vec<bool> = silentsilo_app::destination::targets_with_roles(
                    &self.state,
                    &self.host,
                    self.silo.id,
                )
                .iter()
                .map(|t| t.role.allows_delete())
                .collect();
                let targets: Vec<(&dyn silentsilo_store::ObjectStore, bool)> = stores
                    .iter()
                    .zip(roles.iter().copied().chain(std::iter::repeat(false)))
                    .map(|(s, deletes)| (&**s, deletes))
                    .collect();
                match flows::remove_unlock_password_by(&root, &kek, &dek, &targets, true).await {
                    Ok(()) => Ok(marker_date(&stores, &kek).await),
                    Err(e) => Err(e),
                }
            }
        };
        match outcome {
            Ok(dated) => {
                self.ledger(&note(true, dated));
                println!("password {}", if remove { "removed" } else { "set" });
            }
            Err(e) => println!("password not changed: {e}"),
        }
    }

    /// Whether this device holds the password the check expects: the one
    /// that opens this silo, or none at all.
    fn password_wrong(&self, expected: &str) -> Option<String> {
        let sessions = self.state.sessions.lock().unwrap();
        let s = &sessions[&self.silo.id];
        let root = &s.paths.root;
        if expected.is_empty() {
            return flows::has_password(root)
                .then(|| "still holds a password removed elsewhere".to_string());
        }
        flows::check_password(root, expected, &s.kek, &s.dek)
            .err()
            .map(|e| format!("the current password does not open it here: {e}"))
    }

    /// Adds a copy, removes one, or turns never-delete on or off on one, as
    /// a person does from Settings. Copy 0 stays on every list and ordinary.
    async fn change_copies(&self, rng: &mut Rng) {
        let mut chosen = self.host.chosen();
        match rng.below(3) {
            0 => {
                let missing: Vec<usize> = (1..self.host.all.len())
                    .filter(|i| !chosen.iter().any(|c| c.index == *i))
                    .collect();
                if let Some(index) = rng.pick(&missing) {
                    chosen.push(Chosen {
                        index,
                        added_at: silentsilo_core::clock::unix_secs(),
                    });
                    self.host.choose(&chosen);
                    println!("added copy {index}");
                }
            }
            1 => {
                let mine: Vec<usize> = chosen.iter().map(|c| c.index).filter(|i| *i != 0).collect();
                if let Some(index) = rng.pick(&mine) {
                    chosen.retain(|c| c.index != index);
                    self.host.choose(&chosen);
                    println!("removed copy {index}");
                }
            }
            _ => {
                let mine: Vec<usize> = chosen.iter().map(|c| c.index).filter(|i| *i != 0).collect();
                if let Some(index) = rng.pick(&mine) {
                    let never_delete = rng.below(2) == 0;
                    let target = self.host.all[index].target_id();
                    if !never_delete {
                        self.ledger(&Ledger::Ordinary {
                            target,
                            at: silentsilo_core::clock::unix_secs(),
                        });
                    }
                    match silentsilo_app::destination::set_role(
                        &self.state,
                        &self.host,
                        &self.silo,
                        target,
                        never_delete,
                    )
                    .await
                    {
                        Ok(()) => println!("copy {index} never-delete: {never_delete}"),
                        Err(e) => println!("copy {index} role not set: {e}"),
                    }
                }
            }
        }
    }

    /// Whether every copy holds this content, as a kept version or still as
    /// content.
    async fn on_every_copy(&self, blob_id: Uuid) -> bool {
        // A copy added lately gets the earlier versions from its first
        // sweeps; until then it is not counted.
        let now = silentsilo_core::clock::unix_secs();
        let settled: Vec<StoreConfig> = self
            .host
            .chosen()
            .iter()
            .filter(|c| c.index == 0 || now - c.added_at > 2 * DAY as i64)
            .map(|c| self.host.all[c.index].clone())
            .collect();
        for target in &settled {
            let Ok(store) = target.open() else {
                return false;
            };
            let mut found = false;
            for key in [
                silentsilo_sync::versions::version_key(blob_id),
                format!("blobs/{blob_id}.sslo"),
            ] {
                if matches!(store.head(&key).await, Ok(Some(_))) {
                    found = true;
                    break;
                }
            }
            if !found {
                return false;
            }
        }
        true
    }

    /// What the pass would do after a month, now.
    async fn compact(&self) -> Option<u64> {
        let policy = silentsilo_vfs::CompactionPolicy {
            retain_seconds: 0,
            keep_recent: 50,
            min_records: 0,
        };
        let (vault_id, dek) = {
            let sessions = self.state.sessions.lock().unwrap();
            let s = &sessions[&self.silo.id];
            (s.vault_id, s.dek.clone())
        };
        let now = silentsilo_core::clock::unix_secs();
        let snapshot = {
            let sessions = self.state.sessions.lock().unwrap();
            silentsilo_sync::plan_compaction(&sessions[&self.silo.id].conn, vault_id, &policy, now)
                .ok()
                .flatten()?
        };
        for target in &self.host.configs() {
            let store = target.open().ok()?;
            silentsilo_sync::publish_compaction(&*store, &dek, &snapshot, true)
                .await
                .ok()?;
        }
        let mut sessions = self.state.sessions.lock().unwrap();
        let session = sessions.get_mut(&self.silo.id)?;
        silentsilo_sync::finish_compaction(&mut session.conn, &snapshot).ok()?;
        Some(snapshot.horizon)
    }

    fn inspect(&self, name: &str) {
        for line in self.picture().files.iter().filter(|l| l.contains(name)) {
            println!("picture: {line}");
        }
        self.conn(|_, conn| {
            let ids: Vec<(String, String, String, Option<i64>)> = conn
                .prepare(
                    "SELECT id, folder_id, blob_id, deleted_at FROM files WHERE name = ?1 OR blob_id LIKE ?1 || '%' OR id LIKE ?1 || '%'",
                )
                .unwrap()
                .query_map([name], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))
                .unwrap()
                .filter_map(Result::ok)
                .collect();
            println!("rows: {ids:#?}");
            let folders: Vec<String> = conn
                .prepare("SELECT id || ' ' || path || ' ' || IFNULL(deleted_at, '-') FROM folders")
                .unwrap()
                .query_map([], |r| r.get(0))
                .unwrap()
                .filter_map(Result::ok)
                .filter(|l: &String| l.contains(name))
                .collect();
            println!("folders: {folders:#?}");
            let all: Vec<String> = conn
                .prepare("SELECT id || ' ' || name || ' ' || blob_id || ' ' || IFNULL(deleted_at, '-') FROM files")
                .unwrap()
                .query_map([], |r| r.get(0))
                .unwrap()
                .filter_map(Result::ok)
                .filter(|l: &String| l.contains(name))
                .collect();
            println!("raw: {all:#?}");
            let base = silentsilo_vfs::snapshot::read_base(conn).unwrap();
            println!("base horizon: {:?}", base.as_ref().map(|b| b.horizon));
            if let Some(base) = base {
                for f in base.files.iter().filter(|f| f.name == name) {
                    println!("in base: {f:?}");
                }
                for (id, ..) in &ids {
                    for row in base.own_trash.iter().flatten() {
                        if row.id.to_string() == *id {
                            println!("base own_trash: {row:?}");
                        }
                    }
                }
            }
            for (id, ..) in &ids {
                let events: Vec<String> = conn
                    .prepare(
                        "SELECT op_id || ' trash=' || trash || ' L' || lamport || ' ' || device_id || ' at ' || IFNULL(at, '-') FROM trash_events WHERE target = ?1",
                    )
                    .unwrap()
                    .query_map([id], |r| r.get(0))
                    .unwrap()
                    .filter_map(Result::ok)
                    .collect();
                println!("trash_events {id}: {events:#?}");
            }
            // The folders above each file, with their own trash records.
            for (_, folder, ..) in &ids {
                let mut at = Some(folder.clone());
                while let Some(f) = at {
                    let (path, deleted, parent): (String, Option<i64>, Option<String>) = conn
                        .query_row(
                            "SELECT path, deleted_at, parent_id FROM folders WHERE id = ?1",
                            [&f],
                            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                        )
                        .unwrap();
                    let events: Vec<String> = conn
                        .prepare(
                            "SELECT op_id || ' trash=' || trash || ' L' || lamport || ' ' || device_id || ' at ' || IFNULL(at, '-') FROM trash_events WHERE target = ?1",
                        )
                        .unwrap()
                        .query_map([&f], |r| r.get(0))
                        .unwrap()
                        .filter_map(Result::ok)
                        .collect();
                    let own = read_base_own(conn, &f);
                    println!("folder {f} {path} deleted={deleted:?} own_trash={own:?} events={events:#?}");
                    at = parent;
                }
            }
            let me = silentsilo_vfs::device_id(conn).unwrap();
            println!("this device: {me}");
            for record in silentsilo_vfs::all_ops(conn).unwrap() {
                let text = String::from_utf8(record.to_bytes().unwrap()).unwrap();
                if ids.iter().any(|(id, ..)| text.contains(id.as_str())) || text.contains(name) {
                    println!("L{} {}: {text}", record.lamport, record.device_id);
                }
            }
        });
    }

    fn picture(&self) -> Picture {
        self.conn(|vfs, conn| {
            let strings = |sql: &str| -> BTreeSet<String> {
                conn.prepare(sql)
                    .unwrap()
                    .query_map([], |r| r.get::<_, String>(0))
                    .unwrap()
                    .filter_map(Result::ok)
                    .collect()
            };
            Picture {
                folders: strings(
                    "SELECT path || ' trashed=' || (deleted_at IS NOT NULL) FROM folders",
                ),
                files: strings(
                    "SELECT d.path || '/' || f.name || ' ' || f.blob_id || ' '
                            || IFNULL(f.content_hash, '') || ' trashed=' || (f.deleted_at IS NOT NULL)
                       FROM files f JOIN folders d ON d.id = f.folder_id",
                ),
                passwords: vfs.list_passwords().unwrap().into_iter().collect(),
                hashes: strings("SELECT content_hash FROM files WHERE content_hash IS NOT NULL"),
                ..Picture::default()
            }
        })
    }
}

// ── Randomness and content ──────────────────────────────────────────

struct Rng(u64);

impl Rng {
    fn seeded() -> Self {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(1);
        Self((nanos ^ u64::from(std::process::id())).wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1)
    }

    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    fn below(&mut self, n: u64) -> u64 {
        self.next() % n.max(1)
    }

    fn pick<T: Clone>(&mut self, items: &[T]) -> Option<T> {
        (!items.is_empty()).then(|| items[self.below(items.len() as u64) as usize].clone())
    }
}

/// `len` bytes from a seed, read in chunks, so a large file is never held.
struct Bytes {
    rng: Rng,
    left: usize,
}

impl Bytes {
    fn new(seed: u64, len: usize) -> Self {
        Self {
            rng: Rng(seed | 1),
            left: len,
        }
    }
}

impl std::io::Read for Bytes {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = buf.len().min(self.left);
        for chunk in buf[..n].chunks_mut(8) {
            let word = self.rng.next().to_le_bytes();
            chunk.copy_from_slice(&word[..chunk.len()]);
        }
        self.left -= n;
        Ok(n)
    }
}

/// The base's `own_trash` entry for `id`, for `inspect`.
fn read_base_own(conn: &rusqlite::Connection, id: &str) -> Option<i64> {
    silentsilo_vfs::snapshot::read_base(conn)
        .ok()
        .flatten()?
        .own_trash?
        .into_iter()
        .find(|r| r.id.to_string() == id)
        .map(|r| r.at)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ledgers(name: &str, ledgers: &[&[&str]]) -> PathBuf {
        let work = std::env::temp_dir().join(format!("soak-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&work);
        for (n, lines) in ledgers.iter().enumerate() {
            let dir = work.join(format!("dev-{n}"));
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(dir.join("ledger.jsonl"), lines.join("\n")).unwrap();
        }
        work
    }

    #[test]
    fn the_password_sealed_last_wins_whatever_started_last() {
        // faults-sftp, 13 Dec 2026: device 2 started later and sealed first.
        let work = ledgers(
            "sealed-last",
            &[
                &[
                    r#"{"kind":"password","at":7448,"password":"a","done":false}"#,
                    r#"{"kind":"password","at":7448,"password":"a","done":true,"dated":[7475,"x"]}"#,
                ],
                &[],
                &[
                    r#"{"kind":"password","at":7456,"password":"b","done":false}"#,
                    r#"{"kind":"password","at":7456,"password":"b","done":true,"dated":[7471,"y"]}"#,
                ],
            ],
        );
        assert_eq!(expected_password(&work, 3).as_deref(), Some("a"));
        std::fs::remove_dir_all(work).unwrap();
    }

    #[test]
    fn a_removal_covers_an_envelope_of_its_own_date() {
        let work = ledgers(
            "removal",
            &[
                &[r#"{"kind":"password","at":1,"password":"a","done":true,"dated":[100,"x"]}"#],
                &[r#"{"kind":"password","at":2,"password":null,"done":true,"dated":[100,""]}"#],
            ],
        );
        assert_eq!(expected_password(&work, 2).as_deref(), Some(""));
        std::fs::remove_dir_all(work).unwrap();
    }

    #[test]
    fn a_change_not_seen_to_finish_near_the_winner_leaves_it_unknown() {
        let lines: &[&str] = &[
            r#"{"kind":"password","at":100,"password":"a","done":true,"dated":[120,"x"]}"#,
            r#"{"kind":"password","at":110,"password":"b","done":false}"#,
        ];
        let work = ledgers("unfinished", &[lines]);
        assert_eq!(expected_password(&work, 1), None);
        std::fs::remove_dir_all(work).unwrap();
        // Days before it, it can no longer win.
        let lines: &[&str] = &[
            r#"{"kind":"password","at":10,"password":"b","done":false}"#,
            r#"{"kind":"password","at":200000,"password":"a","done":true,"dated":[200020,"x"]}"#,
        ];
        let work = ledgers("unfinished-old", &[lines]);
        assert_eq!(expected_password(&work, 1).as_deref(), Some("a"));
        std::fs::remove_dir_all(work).unwrap();
    }

    #[test]
    fn a_version_only_the_device_left_out_holds_is_not_missing() {
        // faults-sftp2, 13 Dec 2026: device 2 sent the record of a replace,
        // not yet the earlier content, and was left out of the check.
        let blob = Uuid::new_v4();
        let work = ledgers("left-out", &[&[], &[], &[r#"{"kind":"added","hash":"h"}"#]]);
        let seen = Picture {
            versions: vec![VersionSeen {
                file: Uuid::new_v4(),
                blob,
                hash: "h".into(),
                replaced_at: 0,
                replaced_by: Uuid::new_v4(),
                on_every_copy: false,
            }],
            ..Picture::default()
        };
        let blob = blob.to_string();
        assert!(!version_on_left_out(&work, Some(2), &seen, &blob));
        let blobs = work.join("dev-2").join("silo").join("blobs");
        std::fs::create_dir_all(&blobs).unwrap();
        std::fs::write(blobs.join(format!("{blob}.sslo")), b"x").unwrap();
        assert!(version_on_left_out(&work, Some(2), &seen, &blob));
        assert!(!version_on_left_out(&work, None, &seen, &blob));
        assert!(!version_on_left_out(&work, Some(1), &seen, &blob));
        std::fs::remove_dir_all(work).unwrap();
    }

    #[test]
    fn a_ledger_from_before_dated_orders_by_the_start() {
        let work = ledgers(
            "undated",
            &[&[
                r#"{"kind":"password","at":1,"password":"a","done":true}"#,
                r#"{"kind":"password","at":2,"password":"b","done":true}"#,
            ]],
        );
        assert_eq!(expected_password(&work, 1).as_deref(), Some("b"));
        std::fs::remove_dir_all(work).unwrap();
    }
}
