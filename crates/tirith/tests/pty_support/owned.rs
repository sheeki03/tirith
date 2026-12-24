//! Test-only native PTY owner. Never signal a PID learned from enumeration.
use std::io;
#[cfg(target_os = "linux")]
use std::io::Read;
use std::time::{Duration, Instant};

// The teardown control can arrange a real fork between native enumeration and
// status lookup. No hook or extra descriptor is installed at launch.
pub(super) type SnapshotHook<'a> = &'a mut dyn FnMut(&[i32]) -> io::Result<()>;

#[derive(Default, serde::Serialize)]
pub(super) struct Cleanup {
    pub leader_reaped: bool,
    pub leader_exit_success: bool,
    pub original_group_exited: bool,
    pub original_session_exited: bool,
    pub reaped_after_native_observation: bool,
    pub observation: Option<Observation>,
    pub original_group_stop_requested: bool,
    pub group_signal_permission_denied: bool,
    pub errors: Vec<String>,
}

#[derive(serde::Serialize)]
pub(super) struct Member {
    pid: i32,
    process_group: i32,
    session: i32,
    exited: bool,
}
#[derive(serde::Serialize)]
pub(super) struct Observation {
    method: &'static str,
    original_group_exited: bool,
    original_session_exited: bool,
    members: Vec<Member>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) incomplete_reason: Option<&'static str>,
}

impl Observation {
    pub(super) fn complete(&self) -> bool {
        self.original_group_exited && self.original_session_exited
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    fn incomplete(mut self, reason: &'static str) -> Self {
        self.original_group_exited = false;
        self.original_session_exited = false;
        self.incomplete_reason = Some(reason);
        self
    }
}

pub(super) struct Leader {
    child: Box<dyn portable_pty::Child + Send + Sync>,
    pub pid: i32,
    reaped: bool,
    lost: bool,
    group: bool,
    observation: Option<Observation>,
}

pub(super) fn require_reaper() -> io::Result<()> {
    let mut action = unsafe { std::mem::zeroed::<libc::sigaction>() };
    if unsafe { libc::sigaction(libc::SIGCHLD, std::ptr::null(), &mut action) } != 0 {
        return Err(io::Error::last_os_error());
    }
    if action.sa_sigaction != libc::SIG_DFL || action.sa_flags & libc::SA_NOCLDWAIT != 0 {
        return Err(io::Error::other(
            "PTY ownership requires default waitable SIGCHLD",
        ));
    }
    Ok(())
}

impl Leader {
    pub fn new(child: Box<dyn portable_pty::Child + Send + Sync>) -> Self {
        // Unix portable-pty returns std::process::Child, whose process_id is Some.
        let pid = child.process_id().unwrap_or(0) as i32;
        let group =
            pid > 0 && unsafe { libc::getsid(pid) } == pid && unsafe { libc::getpgid(pid) } == pid;
        Self {
            child,
            pid,
            group,
            reaped: false,
            lost: false,
            observation: None,
        }
    }

    /// For a child that called `setsid` before its program started, where a
    /// failure would have failed the spawn. Asking later is a race: macOS does
    /// not answer for a child that has already ended.
    pub fn of_own_session(child: Box<dyn portable_pty::Child + Send + Sync>) -> Self {
        let mut leader = Self::new(child);
        leader.group = leader.pid > 0;
        leader
    }

    pub fn valid_group(&self) -> bool {
        self.group
    }

    pub fn exited(&mut self) -> io::Result<bool> {
        if self.reaped || self.lost || self.pid <= 0 {
            return Err(io::Error::other("PTY leader ownership is unavailable"));
        }
        require_reaper()?;
        loop {
            let mut info = unsafe { std::mem::zeroed::<libc::siginfo_t>() };
            let result = unsafe {
                libc::waitid(
                    libc::P_PID,
                    self.pid as libc::id_t,
                    &mut info,
                    libc::WEXITED | libc::WNOHANG | libc::WNOWAIT,
                )
            };
            if result == 0 {
                return Ok(unsafe { info.si_pid() } == self.pid);
            }
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            if error.raw_os_error() == Some(libc::ECHILD) {
                self.lost = true;
            }
            return Err(error);
        }
    }

    /// Keep the waitable leader pinned on both sides of the native scan.
    /// Once the whole session has exited, no member can spawn or join it.
    pub fn observe_exit(
        &mut self,
        after_snapshot: &mut Option<SnapshotHook<'_>>,
    ) -> io::Result<bool> {
        // A failed or partial attempt must never leave an older proof usable.
        self.observation = None;
        if !self.exited()? {
            return Ok(false);
        }
        let observed = members_exited(self.pid, after_snapshot.take())?;
        if !self.exited()? {
            return Err(io::Error::other("PTY leader changed during observation"));
        }
        let complete = observed.complete();
        self.observation = Some(observed);
        Ok(complete)
    }

    fn signal(&mut self, group: bool) -> io::Result<()> {
        let exited = self.exited()?; // Retains the real child, even if already a zombie.
        if !group && exited {
            return Ok(());
        }
        if group && !self.group {
            return Err(io::Error::other("original PTY group not established"));
        }
        let target = if group { -self.pid } else { self.pid };
        if unsafe { libc::kill(target, libc::SIGKILL) } != 0 {
            let error = io::Error::last_os_error();
            if error.raw_os_error() != Some(libc::ESRCH) {
                return Err(error);
            }
        }
        Ok(())
    }

    /// Request termination while the real leader remains unreaped. The PTY
    /// reader must remain alive until it observes EOF or its bounded deadline.
    pub fn stop_original_group(&mut self) -> io::Result<()> {
        self.signal(true)
    }

    pub fn cleanup(&mut self) -> Cleanup {
        let mut result = Cleanup::default();
        if self.reaped {
            result.errors.push("cleanup called after reap".into());
            return result;
        }
        let until = Instant::now() + Duration::from_secs(4);
        let observation = (|| -> io::Result<()> {
            // A complete pre-signal observation needs only the final reap.
            if self.observation.as_ref().is_some_and(Observation::complete) {
                return Ok(());
            }
            while Instant::now() < until {
                result.original_group_stop_requested = true;
                match self.stop_original_group() {
                    Ok(()) => {}
                    Err(error) if error.kind() == io::ErrorKind::PermissionDenied => {
                        result.group_signal_permission_denied = true;
                    }
                    Err(error) => return Err(error),
                }
                if self.observe_exit(&mut None)? {
                    return Ok(());
                }
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(io::Error::other(
                "original PTY group/session cleanup deadline",
            ))
        })();
        if let Err(error) = observation {
            result.errors.push(error.to_string());
        }
        if let Some(observed) = self.observation.take() {
            result.original_group_exited = observed.original_group_exited;
            result.original_session_exited = observed.original_session_exited;
            result.observation = Some(observed);
        }
        // Reap last, even on a failed native observation. No subsequent signal
        // is permitted, and that failure remains explicit in the result.
        let reaping = (|| -> io::Result<()> {
            self.signal(false)?;
            let until = Instant::now() + Duration::from_secs(1);
            while !self.exited()? {
                if Instant::now() >= until {
                    return Err(io::Error::other("PTY leader exit deadline"));
                }
                std::thread::sleep(Duration::from_millis(5));
            }
            result.leader_exit_success = self.child.wait()?.success();
            self.reaped = true;
            result.leader_reaped = true;
            result.reaped_after_native_observation =
                result.original_group_exited && result.original_session_exited;
            Ok(())
        })();
        if let Err(error) = reaping {
            result.errors.push(error.to_string());
        }
        result
    }
}

#[cfg(target_os = "linux")]
type Birth = u64;
#[cfg(target_os = "macos")]
type Birth = (u64, u64);

#[cfg(any(target_os = "linux", target_os = "macos"))]
struct Process {
    birth: Birth,
    // Only original-session/group evidence belongs in the diagnostic.
    member: Option<Member>,
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn members_exited(
    leader: i32,
    after_snapshot: Option<SnapshotHook<'_>>,
) -> io::Result<Observation> {
    let mut pids = Vec::new();
    list_processes(&mut pids)?;
    if let Some(after_snapshot) = after_snapshot {
        after_snapshot(&pids)?;
    }
    let observed = observe_census(leader, &mut pids, list_processes)?;
    #[cfg(target_os = "macos")]
    if observed.complete() {
        // Never remove a group PID based on a later, racy ESRCH.
        darwin_pids(&mut pids, Some(leader))?;
        if pids.iter().any(|&pid| pid != leader) {
            return Ok(observed.incomplete("additional_group_pid"));
        }
    }
    Ok(observed)
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(super) fn observe_census(
    leader: i32,
    pids: &mut Vec<i32>,
    mut refresh: impl FnMut(&mut Vec<i32>) -> io::Result<()>,
) -> io::Result<Observation> {
    let mut observed = Observation {
        #[cfg(target_os = "linux")]
        method: "bounded_procfs_stat",
        #[cfg(target_os = "macos")]
        method: "bounded_libproc_session",
        original_group_exited: true,
        original_session_exited: true,
        members: Vec::new(),
        incomplete_reason: None,
    };
    let mut births = std::collections::HashMap::with_capacity(pids.len());
    // A launch during a long first scan need not invalidate all unrelated
    // observations. Classify newcomers once, then require a fresh closing
    // list after that classification. Never replace a recorded birth.
    for catch_up in [false, true] {
        let mut need_fresh_list = !catch_up;
        for &pid in pids.iter() {
            if catch_up && pid == leader {
                continue;
            }
            let recorded = births.entry(pid).or_insert(None);
            if recorded.is_some() {
                continue;
            }
            need_fresh_list = true;
            let Some(process) = process_status(pid, leader)? else {
                continue;
            };
            *recorded = Some(process.birth);
            if let Some(member) = process.member {
                if observed.members.len() == 4096 {
                    return Err(io::Error::other("native member bound exceeded"));
                }
                if member.process_group == leader {
                    observed.original_group_exited &= member.exited;
                }
                if member.session == leader {
                    observed.original_session_exited &= member.exited;
                }
                observed.members.push(member);
            }
        }
        if !observed.complete() {
            observed.incomplete_reason = Some("live_member");
            return Ok(observed);
        }
        if need_fresh_list {
            refresh(pids)?;
        }
    }

    // A worker can fork and disappear between enumeration and its lookup.
    // Every nonleader on the closing list needs a matching identity on
    // both sides. Only the waitable leader is pinned by WNOWAIT instead.
    for &pid in pids.iter() {
        if pid == leader {
            continue;
        }
        let birth = match births.get(&pid) {
            Some(Some(birth)) => birth,
            Some(None) => return Ok(observed.incomplete("initial_status_unavailable")),
            None => return Ok(observed.incomplete("unclassified_pid")),
        };
        let Some(process) = process_status(pid, leader)? else {
            return Ok(observed.incomplete("closing_status_unavailable"));
        };
        if process.birth != *birth {
            return Ok(observed.incomplete("changed_birth"));
        }
        if process.member.is_some_and(|member| !member.exited) {
            return Ok(observed.incomplete("live_closing_member"));
        }
    }
    Ok(observed)
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn list_processes(pids: &mut Vec<i32>) -> io::Result<()> {
    #[cfg(target_os = "macos")]
    darwin_pids(pids, None)?;
    #[cfg(target_os = "linux")]
    {
        pids.clear();
        for entry in std::fs::read_dir("/proc")? {
            if let Some(pid) = entry?.file_name().to_str().and_then(|s| s.parse().ok()) {
                if pids.len() == 65536 {
                    return Err(io::Error::other("native process table exceeds bound"));
                }
                pids.push(pid);
            }
        }
    }
    if !pids.contains(&(std::process::id() as i32)) {
        return Err(io::Error::other("native process table incomplete"));
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn process_status(pid: i32, leader: i32) -> io::Result<Option<Process>> {
    let mut bytes = Vec::new();
    let read = std::fs::File::open(format!("/proc/{pid}/stat"))
        .and_then(|file| file.take(4097).read_to_end(&mut bytes));
    if let Err(error) = read {
        if matches!(error.raw_os_error(), Some(libc::ENOENT | libc::ESRCH)) {
            return Ok(None);
        }
        return Err(error);
    }
    if bytes.len() > 4096 {
        return Err(io::Error::other("native process stat exceeds bound"));
    }
    let boundary = bytes
        .iter()
        .rposition(|byte| *byte == b')')
        .ok_or_else(|| io::Error::other("malformed native process stat"))?;
    let first_space = bytes
        .iter()
        .position(|byte| *byte == b' ')
        .ok_or_else(|| io::Error::other("native process identity missing"))?;
    let parsed_pid = std::str::from_utf8(&bytes[..first_space])
        .ok()
        .and_then(|v| v.parse::<i32>().ok());
    if parsed_pid != Some(pid) {
        return Err(io::Error::other("native process identity differs"));
    }
    let tail = std::str::from_utf8(&bytes[boundary + 1..]).map_err(io::Error::other)?;
    let mut fields = tail.split_whitespace();
    let state = fields.next();
    let pgrp = fields
        .nth(1)
        .and_then(|v| v.parse().ok())
        .ok_or_else(|| io::Error::other("native group missing"))?;
    let sid = fields
        .next()
        .and_then(|v| v.parse().ok())
        .ok_or_else(|| io::Error::other("native session missing"))?;
    // Field 22 (starttime) follows the session ID in field 6.
    let birth = fields
        .nth(15)
        .and_then(|v| v.parse().ok())
        .ok_or_else(|| io::Error::other("native process start missing"))?;
    Ok(Some(Process {
        birth,
        member: (pgrp == leader || sid == leader).then_some(Member {
            pid,
            process_group: pgrp,
            session: sid,
            exited: matches!(state, Some("Z" | "X" | "x")),
        }),
    }))
}

#[cfg(target_os = "macos")]
fn darwin_pids(pids: &mut Vec<i32>, group: Option<i32>) -> io::Result<()> {
    #[link(name = "proc")]
    extern "C" {
        fn proc_listpids(kind: u32, value: u32, buffer: *mut libc::c_void, size: i32) -> i32;
    }
    let (kind, value, limit) = match group {
        None => (1, 0, 65536),                    // PROC_ALL_PIDS
        Some(leader) => (2, leader as u32, 4096), // PROC_PGRP_ONLY
    };
    pids.resize(limit + 1, 0);
    let width = std::mem::size_of::<i32>() as i32;
    let capacity = pids.len() as i32 * width;
    // SAFETY: the buffer is writable for capacity bytes. libproc can return
    // zero both on error and for a genuinely empty process group.
    let used = unsafe {
        *libc::__error() = 0;
        proc_listpids(kind, value, pids.as_mut_ptr().cast(), capacity)
    };
    if used < 0
        || used >= capacity
        || used % width != 0
        || (used == 0 && (group.is_none() || io::Error::last_os_error().raw_os_error() != Some(0)))
    {
        return Err(io::Error::other(
            "native process table unavailable or exceeds bound",
        ));
    }
    pids.truncate((used / width) as usize);
    if pids.iter().any(|&pid| pid < 0) {
        return Err(io::Error::other("invalid native process identity"));
    }
    if group.is_none() {
        pids.retain(|&pid| pid != 0); // kernel_task
    }
    Ok(())
}

// Darwin can deny full BSD info even for unrelated system processes. Only a
// positively identified process outside BOTH ownership boundaries can use this
// path. Its birth still has to match on the fresh process list.
#[cfg(target_os = "macos")]
pub(super) fn protected_birth(
    pid: i32,
    leader: i32,
    after_header: Option<&mut dyn FnMut()>,
) -> io::Result<Option<Birth>> {
    use std::mem::{size_of, MaybeUninit};

    // A PID can disappear between any two lookups. Return no identity, not
    // an exclusion: members_exited still requires a complete fresh list.
    fn lookup_error() -> io::Result<Option<Birth>> {
        let error = io::Error::last_os_error();
        if error.raw_os_error() == Some(libc::ESRCH) {
            Ok(None)
        } else {
            Err(error)
        }
    }

    // sys/sysctl.h: kinfo_proc begins with extern_proc (sys/proc.h). Its
    // leading union holds p_starttime, followed by two pointers and p_flag
    // before p_stat and p_pid. Do not depend on the size of the opaque tail.
    #[repr(C)]
    struct ProcHeader {
        start: libc::timeval,
        _vmspace: usize,
        _sigacts: usize,
        _flags: libc::c_int,
        status: u8,
        pid: libc::pid_t,
    }
    #[repr(C)]
    struct Buffer {
        header: ProcHeader,
        _tail: [u8; 1024],
    }

    let mut mib = [libc::CTL_KERN, libc::KERN_PROC, libc::KERN_PROC_PID, pid];
    let mut buffer = MaybeUninit::<Buffer>::uninit();
    let mut len = size_of::<Buffer>();
    // SAFETY: the native buffer is aligned for the header and writable for
    // len bytes. This is a read-only request for one PID.
    let result = unsafe {
        libc::sysctl(
            mib.as_mut_ptr(),
            mib.len() as libc::c_uint,
            buffer.as_mut_ptr().cast(),
            &mut len,
            std::ptr::null_mut(),
            0,
        )
    };
    if result != 0 {
        return lookup_error();
    }
    if len == 0 {
        return Ok(None); // KERN_PROC_PID returned no record.
    }
    if !(size_of::<ProcHeader>()..=size_of::<Buffer>()).contains(&len) {
        return Err(io::Error::other("incomplete native process header"));
    }
    // SAFETY: the kernel returned the complete prefix; never read the tail.
    let info = unsafe { &(*buffer.as_ptr()).header };
    if info.pid != pid
        || !(1..=libc::SZOMB).contains(&u32::from(info.status))
        || info.start.tv_sec <= 0
        || !(0..1_000_000).contains(&info.start.tv_usec)
    {
        return Err(io::Error::other("invalid native process header"));
    }
    if let Some(after_header) = after_header {
        after_header();
    }
    let group = unsafe { libc::getpgid(pid) };
    if group < 0 {
        return lookup_error();
    }
    let session = unsafe { libc::getsid(pid) };
    if session < 0 {
        return lookup_error();
    }
    if group == 0 || session == 0 || group == leader || session == leader {
        return Err(io::Error::other("cannot exclude protected PTY member"));
    }
    Ok(Some((info.start.tv_sec as u64, info.start.tv_usec as u64)))
}

#[cfg(target_os = "macos")]
fn process_status(pid: i32, leader: i32) -> io::Result<Option<Process>> {
    let mut info = std::mem::MaybeUninit::<libc::proc_bsdinfo>::zeroed();
    let size = std::mem::size_of::<libc::proc_bsdinfo>() as i32;
    // SAFETY: request a complete proc_bsdinfo, including zombies. Only the
    // incarnation and original-session membership survive this call.
    let read = unsafe {
        *libc::__error() = 0;
        libc::proc_pidinfo(
            pid,
            libc::PROC_PIDTBSDINFO,
            1,
            info.as_mut_ptr().cast(),
            size,
        )
    };
    if read <= 0 {
        let error = io::Error::last_os_error();
        match error.raw_os_error() {
            Some(libc::ESRCH | libc::ENOENT) => return Ok(None),
            Some(libc::EPERM) => {
                return Ok(protected_birth(pid, leader, None)?.map(|birth| Process {
                    birth,
                    member: None,
                }));
            }
            Some(0) => {}
            _ => return Err(error),
        }
    }
    if read != size {
        return Err(io::Error::other("native process status unavailable"));
    }
    // SAFETY: libproc returned exactly one initialized native record.
    let info = unsafe { info.assume_init() };
    if info.pbi_pid != pid as u32 {
        return Err(io::Error::other("native process identity differs"));
    }
    let birth = (info.pbi_start_tvsec, info.pbi_start_tvusec);
    if !(1..=libc::SZOMB).contains(&info.pbi_status) || birth.0 == 0 || birth.1 >= 1_000_000 {
        return Err(io::Error::other(
            "invalid native process status or start time",
        ));
    }
    let exited = info.pbi_status == libc::SZOMB;
    let sid = unsafe { libc::getsid(pid) };
    if sid < 0 {
        let error = io::Error::last_os_error();
        if error.raw_os_error() != Some(libc::ESRCH) {
            return Err(error);
        }
        // getsid may no longer resolve a zombie. An unreadable live process
        // cannot be counted as accounted for on the closing list.
        return Ok(exited.then_some(Process {
            birth,
            member: None,
        }));
    }
    if info.pbi_pgid == leader as u32 && sid != leader {
        return Err(io::Error::other(
            "native member changed session during observation",
        ));
    }
    Ok(Some(Process {
        birth,
        member: (sid == leader).then_some(Member {
            pid,
            process_group: info.pbi_pgid as i32,
            session: sid,
            exited,
        }),
    }))
}

#[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
pub(super) fn live_member(pid: i32, leader: i32) -> io::Result<bool> {
    Ok(process_status(pid, leader)?
        .and_then(|process| process.member)
        .is_some_and(|member| !member.exited))
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn members_exited(_: i32, _: Option<SnapshotHook<'_>>) -> io::Result<Observation> {
    Err(io::Error::other(
        "native PTY observation unsupported on this Unix target",
    ))
}
