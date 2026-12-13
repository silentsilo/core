//! A bad network between the devices and a real backend, for `--faults`.
//!
//! Each backend gets a TCP proxy on loopback, and the silo is set up
//! against the proxy. Between checks it drops connections, answers HTTP
//! requests with 503, cuts a transfer part way in either direction, stalls
//! replies, and now and then goes down altogether for a while, cutting
//! every open connection. During a check, and while device 0 replaces the
//! key, it is calm: the check compares what the devices settle on, and a
//! settle that could not reach storage would compare nothing.

use std::io::{Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

/// One proxy: where it listens, where it forwards, and whether the traffic
/// is HTTP (S3, WebDAV), which is what makes a 503 a fault and not noise.
#[derive(Clone, serde::Serialize, serde::Deserialize)]
pub struct Proxy {
    pub listen: String,
    pub upstream: String,
    pub http: bool,
}

#[derive(Default)]
struct Faults {
    calm: AtomicBool,
    down_until: Mutex<Option<Instant>>,
    /// Every connection under way, both ends, so an outage can cut them.
    open: Mutex<std::collections::HashMap<u64, [TcpStream; 2]>>,
    connections: AtomicU64,
    drops: AtomicU64,
    errors: AtomicU64,
    cuts: AtomicU64,
    stalls: AtomicU64,
    outages: AtomicU64,
    /// With `--small-disk`, the file that fills it, while it is there.
    filler: Mutex<Option<std::path::PathBuf>>,
    full_spells: AtomicU64,
}

static FAULTS: OnceLock<Arc<Faults>> = OnceLock::new();

/// Starts every proxy and the outage timer. Once per supervisor.
pub fn start(proxies: &[Proxy]) {
    if proxies.is_empty() {
        return;
    }
    let faults = FAULTS.get_or_init(|| Arc::new(Faults::default())).clone();
    for proxy in proxies {
        let listener = TcpListener::bind(&proxy.listen)
            .unwrap_or_else(|e| panic!("the proxy cannot listen on {}: {e}", proxy.listen));
        let proxy = proxy.clone();
        let faults = faults.clone();
        std::thread::spawn(move || {
            for client in listener.incoming().flatten() {
                let proxy = proxy.clone();
                let faults = faults.clone();
                std::thread::spawn(move || serve(client, &proxy, &faults));
            }
        });
    }
    std::thread::spawn(move || {
        let mut rng = seed();
        loop {
            std::thread::sleep(Duration::from_secs(180 + next(&mut rng) % 420));
            if faults.calm.load(Ordering::SeqCst) {
                continue;
            }
            let length = Duration::from_secs(10 + next(&mut rng) % 80);
            *faults.down_until.lock().unwrap() = Some(Instant::now() + length);
            faults.outages.fetch_add(1, Ordering::SeqCst);
            for pair in faults.open.lock().unwrap().values() {
                for stream in pair {
                    let _ = stream.shutdown(Shutdown::Both);
                }
            }
        }
    });
}

/// Fills the disk holding `dir` now and then, to the last few bytes or to
/// none, for a minute or two: the devices' silos and caches are on it.
pub fn fill(dir: std::path::PathBuf) {
    let faults = FAULTS.get_or_init(|| Arc::new(Faults::default())).clone();
    std::thread::spawn(move || {
        let mut rng = seed();
        let filler = dir.join("filler.bin");
        loop {
            std::thread::sleep(Duration::from_secs(60 + next(&mut rng) % 240));
            if faults.calm.load(Ordering::SeqCst) {
                continue;
            }
            let Some(free) = crate::free_bytes(&dir) else {
                continue;
            };
            let leave = match next(&mut rng) % 3 {
                0 => 0,
                _ => next(&mut rng) % 8_000_000,
            };
            let made = std::fs::File::create(&filler)
                .and_then(|f| f.set_len(free.saturating_sub(leave)).map(|_| f))
                .and_then(|f| f.sync_all());
            if made.is_err() {
                let _ = std::fs::remove_file(&filler);
                continue;
            }
            *faults.filler.lock().unwrap() = Some(filler.clone());
            faults.full_spells.fetch_add(1, Ordering::SeqCst);
            let until = Instant::now() + Duration::from_secs(20 + next(&mut rng) % 100);
            while Instant::now() < until && !faults.calm.load(Ordering::SeqCst) {
                std::thread::sleep(Duration::from_millis(250));
            }
            empty(&faults);
        }
    });
}

fn empty(faults: &Faults) {
    if let Some(filler) = faults.filler.lock().unwrap().take() {
        let _ = std::fs::remove_file(filler);
    }
}

/// Calm until dropped: no new faults, an outage under way ends, and a full
/// disk is emptied.
pub struct Calm(());

pub fn calm() -> Calm {
    if let Some(faults) = FAULTS.get() {
        faults.calm.store(true, Ordering::SeqCst);
        *faults.down_until.lock().unwrap() = None;
        empty(faults);
    }
    Calm(())
}

impl Drop for Calm {
    fn drop(&mut self) {
        if let Some(faults) = FAULTS.get() {
            faults.calm.store(false, Ordering::SeqCst);
        }
    }
}

/// What was done so far, for the report. Empty without `--faults`.
pub fn summary() -> String {
    let Some(f) = FAULTS.get() else {
        return String::new();
    };
    let n = |c: &AtomicU64| c.load(Ordering::SeqCst);
    format!(
        "; faults so far: {} dropped, {} answered 503, {} cut part way, {} stalled, {} outages, {} full disks",
        n(&f.drops),
        n(&f.errors),
        n(&f.cuts),
        n(&f.stalls),
        n(&f.outages),
        n(&f.full_spells)
    )
}

enum Fault {
    None,
    Drop,
    Error,
    /// Stops after this many bytes towards the client.
    CutDown(u64),
    /// Stops after this many bytes towards the server.
    CutUp(u64),
    Stall(Duration),
}

fn serve(client: TcpStream, proxy: &Proxy, faults: &Faults) {
    let mut rng = seed();
    let down = faults
        .down_until
        .lock()
        .unwrap()
        .is_some_and(|until| Instant::now() < until);
    if down {
        let _ = client.shutdown(Shutdown::Both);
        return;
    }
    let fault = if faults.calm.load(Ordering::SeqCst) {
        Fault::None
    } else {
        match next(&mut rng) % 100 {
            0..=3 => Fault::Drop,
            4..=7 if proxy.http => Fault::Error,
            8..=12 => Fault::CutDown(next(&mut rng) % 65_536),
            13..=15 => Fault::CutUp(next(&mut rng) % 65_536),
            16..=18 => Fault::Stall(Duration::from_secs(5 + next(&mut rng) % 25)),
            _ => Fault::None,
        }
    };
    match fault {
        Fault::Drop => {
            faults.drops.fetch_add(1, Ordering::SeqCst);
            let _ = client.shutdown(Shutdown::Both);
            return;
        }
        Fault::Error => {
            faults.errors.fetch_add(1, Ordering::SeqCst);
            let mut client = client;
            // Read the request first, or the client may still be sending
            // and see a reset instead of the answer.
            let _ = client.set_read_timeout(Some(Duration::from_millis(500)));
            let _ = client.read(&mut [0u8; 16_384]);
            let _ = client.write_all(
                b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            );
            let _ = client.shutdown(Shutdown::Both);
            return;
        }
        Fault::CutDown(_) | Fault::CutUp(_) => {
            faults.cuts.fetch_add(1, Ordering::SeqCst);
        }
        Fault::Stall(_) => {
            faults.stalls.fetch_add(1, Ordering::SeqCst);
        }
        Fault::None => {}
    }
    let Ok(server) = TcpStream::connect(&proxy.upstream) else {
        let _ = client.shutdown(Shutdown::Both);
        return;
    };
    let id = faults.connections.fetch_add(1, Ordering::SeqCst);
    if let (Ok(c), Ok(s)) = (client.try_clone(), server.try_clone()) {
        faults.open.lock().unwrap().insert(id, [c, s]);
    }
    let (up_limit, down_limit, stall) = match fault {
        Fault::CutUp(n) => (Some(n), None, None),
        Fault::CutDown(n) => (None, Some(n), None),
        Fault::Stall(d) => (None, None, Some(d)),
        _ => (None, None, None),
    };
    let (c2, s2) = match (client.try_clone(), server.try_clone()) {
        (Ok(c), Ok(s)) => (c, s),
        _ => return,
    };
    let up = std::thread::spawn(move || pipe(c2, s2, up_limit, None));
    pipe(server, client, down_limit, stall);
    let _ = up.join();
    faults.open.lock().unwrap().remove(&id);
}

/// Copies `from` to `to` until either side closes, or `limit` bytes have
/// passed, then closes both.
fn pipe(mut from: TcpStream, mut to: TcpStream, limit: Option<u64>, stall: Option<Duration>) {
    let mut buf = [0u8; 16_384];
    let mut passed = 0u64;
    let mut stalled = false;
    loop {
        let n = match from.read(&mut buf) {
            Ok(0) | Err(_) => break,
            Ok(n) => n,
        };
        if let Some(d) = stall
            && !stalled
        {
            std::thread::sleep(d);
            stalled = true;
        }
        let n = match limit {
            Some(limit) if passed + n as u64 >= limit => {
                let _ = to.write_all(&buf[..(limit - passed) as usize]);
                break;
            }
            _ => n,
        };
        if to.write_all(&buf[..n]).is_err() {
            break;
        }
        passed += n as u64;
    }
    let _ = from.shutdown(Shutdown::Both);
    let _ = to.shutdown(Shutdown::Both);
}

fn seed() -> u64 {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos() as u64;
    (nanos ^ COUNTER.fetch_add(0x9e37_79b9_7f4a_7c15, Ordering::SeqCst)) | 1
}

fn next(state: &mut u64) -> u64 {
    *state ^= *state << 13;
    *state ^= *state >> 7;
    *state ^= *state << 17;
    *state
}

/// Puts a proxy in front of `config`'s server, returning the config that
/// goes through it. Folder copies have no network to break.
pub fn route(
    config: silentsilo_store::StoreConfig,
) -> (silentsilo_store::StoreConfig, Option<Proxy>) {
    use silentsilo_store::StoreConfig;
    let listen = || {
        let port = TcpListener::bind("127.0.0.1:0")
            .and_then(|l| l.local_addr())
            .expect("a free port")
            .port();
        format!("127.0.0.1:{port}")
    };
    // "http://host:port/rest" -> ("host:port", "/rest")
    let split = |url: &str| -> (String, String) {
        let rest = url
            .strip_prefix("http://")
            .expect("a plain http endpoint, on loopback");
        match rest.find('/') {
            Some(i) => (rest[..i].to_string(), rest[i..].to_string()),
            None => (rest.to_string(), String::new()),
        }
    };
    match config {
        StoreConfig::S3(mut c) => {
            let (upstream, path) = split(&c.endpoint);
            let listen = listen();
            c.endpoint = format!("http://{listen}{path}");
            let proxy = Proxy {
                listen,
                upstream,
                http: true,
            };
            (StoreConfig::S3(c), Some(proxy))
        }
        StoreConfig::WebDav(mut c) => {
            let (upstream, path) = split(&c.url);
            let listen = listen();
            c.url = format!("http://{listen}{path}");
            let proxy = Proxy {
                listen,
                upstream,
                http: true,
            };
            (StoreConfig::WebDav(c), Some(proxy))
        }
        StoreConfig::Sftp(mut c) => {
            let upstream = format!("{}:{}", c.host, c.port);
            let listen = listen();
            let port = listen.rsplit(':').next().unwrap().parse().unwrap();
            c.host = "127.0.0.1".into();
            c.port = port;
            let proxy = Proxy {
                listen,
                upstream,
                http: false,
            };
            (StoreConfig::Sftp(c), Some(proxy))
        }
        other => (other, None),
    }
}
