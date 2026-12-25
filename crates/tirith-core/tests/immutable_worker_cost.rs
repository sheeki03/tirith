//! PERF-08: one diagnostic sample per synthetic case, not shell latency.
//! `cargo test -p tirith-core --release --test immutable_worker_cost -- --ignored --exact immutable_worker_cost --nocapture`
//! Compare a round trip with BOTH compile + check and an ordinary warm check.
//! Even a win over compilation alone cannot justify a service: this experiment
//! saves no shell launches, policy resolution, interactions or durable work.

#![cfg(any(target_os = "macos", target_os = "linux"))]

use serde::{de::DeserializeOwned, Deserialize, Serialize};
use std::env;
use std::io::{self, ErrorKind};
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::{fs::MetadataExt, net::UnixDatagram};
use std::process::{self, Child, Command, Stdio};
use std::time::{Duration, Instant};
use tirith_core::extract::ScanContext;
use tirith_core::policy::CustomRule;
use tirith_core::rules::custom::{self, CompiledCustomRule};
use tirith_core::verdict::Action::{self, Allow, Block};

const CHILD: &str = "TIRITH_IMMUTABLE_PROBE_PARENT";
const BUILD: &str = concat!(env!("CARGO_PKG_VERSION"), "/", env!("TIRITH_BUILD_TARGET"));
const TOOLCHAIN: Option<&str> = option_env!("RUSTUP_TOOLCHAIN");
const LIMIT: Duration = Duration::from_secs(3);
const FRAME: usize = 512;

// The sole capability is one inherited, unnamed socketpair endpoint. Bind it
// to the spawned PID and parent. The exact executable pins the compiler build
// and immutable fixture table even for a floating or absent rustup channel.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
struct Peer {
    protocol: u8,
    image: (u64, u64),
    parent: u32,
    child: u32,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
enum Color {
    Blue,
    Green,
}
use Color::{Blue, Green};

// These keys are exhaustive, not mutable repository names. Context, ID and
// metadata are fixed; changing the predicate changes the key, not the ID.
fn compile(policy: Color) -> Vec<CompiledCustomRule> {
    let rule: CustomRule = serde_yaml::from_str(match policy {
        Blue => "id: exact\ntitle: Exact\ncontext: [exec]\npattern: '^printf blue$'",
        Green => "id: exact\ntitle: Exact\ncontext: [exec]\npattern: '^printf green$'",
    })
    .unwrap();
    let rules = custom::compile_rules(&[rule]);
    assert_eq!(rules.len(), 1);
    rules
}

fn check(rules: &[CompiledCustomRule], input: Color) -> bool {
    let text = match input {
        Blue => "printf blue",
        Green => "printf green",
    };
    match custom::check(text, ScanContext::Exec, rules).as_slice() {
        [] => false,
        [finding] if finding.custom_rule_id.as_deref() == Some("exact") => true,
        _ => panic!("unexpected custom finding"),
    }
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
enum Fault {
    Normal,
    WrongChild,
    WrongVersion,
    StalePolicy,
    StaleInput,
    Silence,
}

type Query = (u64, Color, Color); // sequence, selected predicate, input

fn send(socket: &UnixDatagram, value: impl Serialize) -> io::Result<()> {
    let mut frame = io::Cursor::new([0; FRAME]);
    serde_json::to_writer(&mut frame, &value)?;
    let len = frame.position() as usize;
    if socket.send(&frame.get_ref()[..len])? != len {
        return Err(ErrorKind::WriteZero.into());
    }
    Ok(())
}

fn receive<T: DeserializeOwned>(socket: &UnixDatagram) -> io::Result<T> {
    let mut frame = [0; FRAME + 1];
    let len = socket.recv(&mut frame)?;
    if len > FRAME {
        return Err(ErrorKind::InvalidData.into());
    }
    Ok(serde_json::from_slice(&frame[..len])?)
}

fn serve(peer: Peer) -> io::Result<()> {
    let socket = UnixDatagram::from(io::stdin().as_fd().try_clone_to_owned()?);
    socket.set_read_timeout(Some(LIMIT))?; // also bounds orphan lifetime
    socket.set_write_timeout(Some(LIMIT))?;
    send(&socket, (peer, BUILD, TOOLCHAIN))?;
    let mut slot = None;
    loop {
        let ((seq, mut policy, mut input), fault): (Query, Fault) = receive(&socket)?;
        let mut claimed = peer;
        match fault {
            Fault::Normal => (),
            Fault::WrongChild => claimed.child = peer.parent,
            Fault::WrongVersion => claimed.protocol += 1,
            Fault::StalePolicy => policy = Green,
            Fault::StaleInput => input = Green,
            Fault::Silence => continue,
        }
        let reused = matches!(&slot, Some((key, _)) if *key == policy);
        if !reused {
            slot = Some((policy, compile(policy)));
        }
        let (key, rules) = slot.as_ref().unwrap();
        let matched = check(rules, input);
        send(&socket, (claimed, (seq, key, input), reused, matched))?;
    }
}

struct Worker {
    child: Child,
    socket: UnixDatagram,
    peer: Peer,
    seq: u64,
}

impl Drop for Worker {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[derive(Debug, PartialEq)]
enum Source {
    Compiled,
    Reused,
    Fallback(ErrorKind),
}
use Source::{Compiled, Fallback, Reused};

impl Worker {
    fn start(exe: &std::path::Path, mut peer: Peer) -> io::Result<Self> {
        let (socket, private) = UnixDatagram::pair()?;
        socket.set_read_timeout(Some(LIMIT))?;
        socket.set_write_timeout(Some(LIMIT))?;
        let child = Command::new(exe)
            .args([
                "--ignored",
                "--exact",
                "immutable_worker_cost",
                "--nocapture",
            ])
            .env_clear()
            .env(CHILD, peer.parent.to_string())
            .stdin(Stdio::from(OwnedFd::from(private)))
            .stdout(Stdio::null())
            .spawn()?;
        peer.child = child.id();
        let worker = Self {
            child,
            socket,
            peer,
            seq: 0,
        };
        let (actual, build, toolchain): (Peer, String, Option<String>) = receive(&worker.socket)?;
        if actual != peer || build != BUILD || toolchain.as_deref() != TOOLCHAIN {
            return Err(ErrorKind::InvalidData.into());
        }
        Ok(worker)
    }

    fn request(&mut self, query: Query, fault: Fault) -> io::Result<(bool, Source)> {
        if self.child.try_wait()?.is_some() {
            return Err(ErrorKind::BrokenPipe.into());
        }
        send(&self.socket, (query, fault))?;
        let (peer, key, reused, matched): (Peer, Query, bool, bool) = receive(&self.socket)?;
        if peer != self.peer || key != query {
            return Err(ErrorKind::InvalidData.into());
        }
        Ok((matched, if reused { Reused } else { Compiled }))
    }

    fn predicate(&mut self, policy: Color, input: Color, fault: Fault) -> (bool, Source) {
        self.seq += 1;
        self.request((self.seq, policy, input), fault)
            .unwrap_or_else(|e| {
                let kind = match e.kind() {
                    ErrorKind::WouldBlock => ErrorKind::TimedOut,
                    kind => kind,
                };
                (check(&compile(policy), input), Fallback(kind))
            })
    }
}

// Caller-only synthetic gate. Neither interactive evidence nor an action is
// part of the protocol; even an identical predicate miss can still refuse.
fn decide(matched: bool, confirmed: bool) -> Action {
    if matched || !confirmed {
        Block
    } else {
        Allow
    }
}

#[test]
#[ignore = "opt-in private child diagnostic; run as an unprivileged user"]
fn immutable_worker_cost() -> io::Result<()> {
    // SAFETY: these credential and parent-ID queries take no pointers.
    unsafe {
        assert_ne!(libc::geteuid(), 0);
        assert_eq!(libc::getuid(), libc::geteuid());
        assert_eq!(libc::getgid(), libc::getegid());
    }
    let exe = env::current_exe()?;
    let file = exe.metadata()?;
    let mut peer = Peer {
        protocol: 1,
        image: (file.dev(), file.ino()),
        parent: process::id(),
        child: 0,
    };
    if let Some(parent) = env::var_os(CHILD) {
        peer.child = process::id();
        // SAFETY: getppid takes no arguments and has no preconditions.
        peer.parent = unsafe { libc::getppid() } as u32;
        assert_eq!(parent, std::ffi::OsString::from(peer.parent.to_string()));
        return serve(peer);
    }

    let start = Instant::now();
    let mut worker = Worker::start(&exe, peer)?;
    println!("worker spawn_and_auth_ns={}", start.elapsed().as_nanos());
    for (case, policy, input, confirmed, source, action) in [
        ("first_hit", Blue, Blue, true, Compiled, Block),
        ("warm_miss", Blue, Green, true, Reused, Allow),
        ("pending", Blue, Green, false, Reused, Block),
        ("changed_hit", Green, Green, true, Compiled, Block),
        ("evicted_hit", Blue, Blue, true, Compiled, Block),
        ("warm_hit", Blue, Blue, true, Reused, Block),
    ] {
        let start = Instant::now();
        let rules = compile(policy);
        let cold = check(&rules, input);
        let cold_ns = start.elapsed().as_nanos();
        let start = Instant::now();
        let warm = check(&rules, input);
        let warm_ns = start.elapsed().as_nanos();
        let start = Instant::now();
        let (matched, via) = worker.predicate(policy, input, Fault::Normal);
        let request_ns = start.elapsed().as_nanos();
        assert_eq!(cold, policy == input, "{case}");
        assert_eq!(warm, cold, "{case}");
        assert_eq!((matched, via), (cold, source), "{case}");
        assert_eq!(decide(matched, confirmed), action, "{case}");
        println!(
            "worker/{case} policy={policy:?} input={input:?} action={action:?} \
             direct_parse_compile_check_ns={cold_ns} direct_warm_check_ns={warm_ns} \
             request_ns={request_ns}"
        );
    }

    worker
        .socket
        .set_read_timeout(Some(Duration::from_millis(100)))?;
    for fault in [
        Fault::WrongChild,
        Fault::WrongVersion,
        Fault::StalePolicy,
        Fault::StaleInput,
        Fault::Silence,
    ] {
        let expected = match fault {
            Fault::Silence => ErrorKind::TimedOut,
            _ => ErrorKind::InvalidData,
        };
        let (matched, via) = worker.predicate(Blue, Blue, fault);
        assert_eq!((matched, via), (true, Fallback(expected)), "{fault:?}");
        assert_eq!(decide(matched, true), Block);
        println!("worker/{fault:?} fallback={expected:?} action=Block");
    }
    worker.child.kill()?;
    worker.child.wait()?;
    for (input, action) in [(Blue, Block), (Green, Allow)] {
        let (matched, via) = worker.predicate(Blue, input, Fault::Normal);
        assert_eq!(via, Fallback(ErrorKind::BrokenPipe));
        assert_eq!(decide(matched, true), action);
        println!("worker/exit input={input:?} fallback=BrokenPipe action={action:?}");
    }
    Ok(())
}
