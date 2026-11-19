//! The Linux personality (ADR-0021): unmodified, statically linked Linux x86-64 programs
//! run as NOVA cells. A cell whose manifest says `abi = "linux"` is loaded with the Linux
//! process start-up (argc/argv/envp/auxv on the stack), and its `syscall` instructions are
//! answered here with Linux numbers and Linux semantics, on top of NOVA's own rules:
//!   * memory: anonymous mmap/brk within the same per-app quota; never writable+executable;
//!   * files: a read-only view of the program's own signed cell under `/cell/`, plus
//!     `/dev/null` and `/dev/urandom`; nothing else exists;
//!   * stdout/stderr become the app's output; stdin is empty;
//!   * threads (clone with CLONE_THREAD, futexes), multiplexed on the process's one CPU
//!     with 10 ms time slices; no processes, sockets or signals yet; anything not implemented fails with
//!     ENOSYS and is counted, so `run` shows exactly what a program wanted.
//! This is a translation layer, not a Linux kernel: like WSL 1 or FreeBSD's Linuxulator.

use super::*;
use crate::devices::net;

pub struct Linux {
    brk_start: u64,
    brk: u64,
    fs_base: u64,
    files: Vec<Option<File>>,
    partial: Vec<u8>,
    pub unsupported: Vec<(u64, u32)>,
    /// Page ranges that may be executable: loaded from signed files, never writable since.
    code: Vec<(u64, u64)>,
    later: Option<Later>,
    dirs: Vec<Option<Dir>>,
    /// Threads: the running one's id and exit-notify address; the others, saved.
    tid: u32,
    clear_tid: u64,
    others: Vec<Thread>,
    next_tid: u32,
    /// How the running thread gave up the CPU (set with Err(SWITCH)).
    pending: Option<Wait>,
    pub threads_made: u32,
    /// Hosts this program may connect to (`net` in its signed manifest): (name, port).
    net: Vec<(String, u16)>,
    /// The repository it may push to and the branch prefix (`repo` in its manifest).
    repo: Option<(String, String)>,
    /// Anonymous memory reserved but given pages only when touched: (start, end, prot).
    /// How often each system call was made (for the exit report of busy programs).
    calls: Vec<u32>,
    /// The last system calls (number, first two arguments, result), for diagnosing a program
    /// that ends badly: logged when a signal ends it.
    recent: alloc::collections::VecDeque<(u16, u64, u64, i64)>,
    /// Calls that failed: (number, errno) → (times, first arguments).
    failed: alloc::collections::BTreeMap<(u16, i64), (u32, u64, u64, String)>,
    /// The first system calls of the program (number, result), for comparing start-up with Linux.
    first: Vec<(u16, i64, String, u32)>,
    /// Private-folder files a dead child process changed, still to be saved (`take_unsaved`).
    unsaved: Vec<(String, Vec<u8>)>,
    /// The path of an open that finishes later (on the store), for /proc/self/fd/N.
    pending_path: Option<String>,
    pipes: Vec<Option<Pipe>>,
    epolls: Vec<Option<Epoll>>,
    /// The system call being answered (a blocked call is restarted with it).
    cur_nr: u64,
    /// Signals: the handlers (per program), and the running thread's mask, pending set and
    /// alternate stack (the others' are in their `Thread`).
    actions: Vec<SigAction>,
    sigmask: u64,
    sigpending: u64,
    altstack: (u64, u64),
    suspend_mask: Option<u64>,
    umask: u64,
    pub signals_delivered: u64,
    /// The family's private /tmp, in memory: path → contents (None: a folder). Gone when the
    /// cell's program ends.
    tmp: alloc::collections::BTreeMap<String, Option<Vec<u8>>>,
    tmp_bytes: usize,
    /// The running process's working directory (the others' are in `Swap`).
    cwd: String,
    /// Where the process starts after a successful execve.
    pub exec_ctx: Option<Ctx>,
    /// The process family: index 0 is the program the cell started.
    procs: Vec<PInfo>,
    swaps: Vec<Swap>,
    cur: usize,
    pub processes_made: u32,
    /// The terminal the family runs in (a terminal window), if any.
    tty: Option<alloc::boxed::Box<crate::tty::Tty>>,
    /// A terminal session shares the CPU with the desktop in turns: between turns it is
    /// parked (every thread saved), to run again at `wake_at` (0: only when kicked) or when
    /// the window kicks it (keys, a resize, output taken from a full queue).
    parked: bool,
    wake_at: u64,
    yield_at: u64,
    kick: bool,
    /// A session without a terminal (ADR-0028, Darwood's fetcher): it runs in turns like a
    /// terminal session, reads `stdin` as its standard input, and its standard output is
    /// kept as raw bytes (the run's result) instead of lines.
    session: bool,
    stdin: Vec<u8>,
    stdin_pos: usize,
    /// Raw standard output of a session, and whether it outgrew `SESSION_OUTPUT_MAX`.
    pub raw_out: Vec<u8>,
    pub raw_overflow: bool,
    /// Connections may reach only public addresses (the network service checks the address
    /// a name resolves to).
    public_only: bool,
}

/// The most a session may write to its standard output.
pub const SESSION_OUTPUT_MAX: usize = 8 << 20;

#[derive(Clone, Copy, Default)]
struct SigAction {
    handler: u64,
    flags: u64,
    restorer: u64,
    mask: u64,
}

const SIG_IGN: u64 = 1;
const SA_SIGINFO_RESTORER: u64 = 0x0400_0000;
const SA_ONSTACK: u64 = 0x0800_0000;
const SA_RESTART: u64 = 0x1000_0000;
const SA_NODEFER: u64 = 0x4000_0000;
const SA_RESETHAND: u64 = 0x8000_0000;
/// SIGKILL and SIGSTOP can't be caught, blocked or ignored.
const UNBLOCKABLE: u64 = (1 << 8) | (1 << 18);
const EINTR: i64 = -4;

fn bit(sig: u64) -> u64 {
    1u64 << (sig - 1)
}

/// What a signal does by default: true = end the program; false = nothing.
fn default_ends(sig: u64) -> bool {
    // SIGCHLD, SIGCONT, SIGURG, SIGWINCH; and the stop signals SIGTSTP, SIGTTIN, SIGTTOU
    // (NOVA has no job suspension yet, so stopping does nothing).
    !matches!(sig, 17 | 18 | 20 | 21 | 22 | 23 | 28)
}

fn sig_name(sig: u64) -> &'static str {
    match sig {
        1 => "SIGHUP",
        2 => "SIGINT",
        6 => "SIGABRT",
        9 => "SIGKILL",
        10 => "SIGUSR1",
        11 => "SIGSEGV",
        12 => "SIGUSR2",
        13 => "SIGPIPE",
        14 => "SIGALRM",
        15 => "SIGTERM",
        17 => "SIGCHLD",
        _ => "a signal",
    }
}

/// A thread of a Linux program that isn't running: its registers and SIMD state.
struct Thread {
    tid: u32,
    ctx: Ctx,
    fx: Box<Fx>,
    fs_base: u64,
    clear_tid: u64,
    wait: Wait,
    sigmask: u64,
    sigpending: u64,
    altstack: (u64, u64),
    /// Which process of the family (index into `Linux::procs`).
    proc: usize,
    /// The mask from before rt_sigsuspend (restored after the handler).
    suspend_mask: Option<u64>,
}

/// A Linux process of the family other than the running one keeps its tables here; the
/// running one's are in `Linux` and `Proc` (so the system calls need no changes).
#[derive(Default)]
struct Swap {
    files: Vec<Option<File>>,
    dirs: Vec<Option<Dir>>,
    epolls: Vec<Option<Epoll>>,
    brk_start: u64,
    brk: u64,
    code: Vec<(u64, u64)>,
    actions: Vec<SigAction>,
    space: Option<Space>,
    heap_next: u64,
    heap_used: u64,
    cwd: String,
}

#[derive(Clone, Copy, PartialEq)]
enum PState {
    Running,
    /// Ended; its parent hasn't collected the status yet (wait4).
    Zombie(u32),
    Reaped,
}

/// What every process of the family is, swapped in or not.
struct PInfo {
    pid: u32,
    parent: Option<usize>,
    state: PState,
    /// It runs on its parent's address space itself (vfork / posix_spawn) until exec.
    shares: bool,
    /// Process group and session (the terminal signals its foreground group).
    pgid: u32,
    sid: u32,
    /// The program it runs since an execve (None: the cell's own), and the path it was run
    /// by: what /proc/self/exe names and runs.
    exe: Option<(&'static [u8], String)>,
}

const MAX_PROCS: usize = 16;

#[derive(Clone, Copy, PartialEq)]
enum Wait {
    Ready,
    /// futex wait on `addr` for wake-ups matching `bits`; `until` 0 = no timeout.
    Futex {
        addr: u64,
        bits: u32,
        until: u64,
    },
    Sleep {
        until: u64,
    },
    /// Blocked in system call `nr`, which runs again when `cond` holds; at `until` (if not
    /// 0) it returns 0 instead (a timeout).
    Restart {
        cond: Cond,
        until: u64,
        nr: u64,
    },
    /// fork/vfork: until child process `child` runs another program or ends; then the call
    /// returns its pid.
    Vfork {
        child: usize,
    },
    Exited,
}

/// What `activate` does next after a thread gave up the CPU.
pub enum Next {
    /// `switch_at`: when to take the CPU back (a time slice, or the next sleeper's wake-up); 0 never.
    Run {
        ctx: Ctx,
        fs_base: u64,
        switch_at: u64,
        space: Space,
    },
    Idle(u64),
    Deadlock,
    /// A signal's default action ended the program.
    End,
    /// A terminal session's turn is over (or every thread waits): back to the desktop, to
    /// continue at this time (None: when the window has something for it).
    Park(Option<u64>),
}

/// Sentinel: the running thread gives up the CPU (`pending` says why).
pub const SWITCH: i64 = i64::MIN + 4;
/// Sentinel: the process now runs another program (`exec_ctx` holds where it starts).
pub const EXEC: i64 = i64::MIN + 5;
const EAGAIN: i64 = -11;
const ETIMEDOUT: i64 = -110;
pub const MAX_THREADS: usize = 64;

/// The shared Linux runtime (dynamic loader and C library), a signed cell of its own.
pub const RUNTIME_CELL: &str = "linux-runtime";
/// Where dynamically linked (position-independent) programs and their loader go.
pub const PROGRAM_BIAS: u64 = 0x0000_5555_0000_0000;
pub const LOADER_BIAS: u64 = 0x0000_5F00_0000_0000;

/// The runtime cell's copy of a library path like /lib/x86_64-linux-gnu/libc.so.6.
pub fn runtime_file(path: &str) -> Option<&'static [u8]> {
    const DIRS: [&str; 6] = [
        "/lib/x86_64-linux-gnu/",
        "/usr/lib/x86_64-linux-gnu/",
        "/lib64/",
        "/usr/lib64/",
        "/lib/",
        "/usr/lib/",
    ];
    let base = DIRS.iter().find_map(|d| path.strip_prefix(d))?;
    if base.is_empty() || base.contains('/') || base == "manifest.toml" {
        return None;
    }
    cells::read(&alloc::format!("{}/{}", RUNTIME_CELL, base))
}

struct File {
    data: &'static [u8],
    pos: usize,
    kind: Kind,
    /// A file in the app's private folder (/home), held in memory while open.
    /// A private-folder file's contents: shared by every descriptor dup'd from one open
    /// (Linux's open file description), so `> file 2>&1` writes one file.
    home: Option<HomeRef>,
    /// A TCP socket (apps whose manifest lists network hosts, ADR-0022 N2).
    sock: Option<Sock>,
    /// A file in the family's private /tmp: its path there.
    tkey: String,
    /// eventfd counter; O_NONBLOCK for pipes and eventfds; EFD_SEMAPHORE.
    count: u64,
    nonblock: bool,
    semaphore: bool,
    /// O_CLOEXEC: closed when the process runs another program.
    cloexec: bool,
    /// The path it was opened by (for /proc/self/fd/N).
    path: String,
    /// eventfd: writes so far (each is a new event for edge-triggered epoll).
    gen: u64,
}

/// A pipe between threads of one program (there are no other processes to share it with).
struct Pipe {
    /// Writes and reads so far (new events for edge-triggered epoll).
    gen: u64,
    buf: alloc::collections::VecDeque<u8>,
    readers: u32,
    writers: u32,
}
const PIPE_CAP: usize = 65536;
/// File descriptors per process (0–2 included).
/// Descriptors 0..MAX_FDS are files, sockets, pipes and the like (RLIMIT_NOFILE says 1024:
/// programs such as Bun put a descriptor at 1023); folder handles start at DIR_BASE.
const MAX_FDS: usize = 1024;
const DIR_BASE: usize = 1024;

struct Epoll {
    /// (fd, events wanted, the program's data word)
    items: Vec<(u64, u32, u64)>,
    /// Edge-triggered items (EPOLLET): what was last seen (events, the source's event count);
    /// such an item is reported only when that changes, as Linux reports only new events.
    seen: alloc::collections::BTreeMap<u64, (u32, u64)>,
}

/// What a thread blocked in a call that will be restarted waits for.
#[derive(Clone, Copy, PartialEq, Debug)]
enum Cond {
    Readable(u64),
    Writable(u64),
    Epoll(u64),
    /// wait4: a child (any if None) of process `of` has ended.
    Child {
        of: usize,
        pid: Option<u32>,
    },
    /// pause: only a signal ends the wait.
    Never,
    /// poll: any of these descriptors (bit n = fd n) readable / writable, or in error.
    Fds {
        r: u64,
        w: u64,
    },
}

struct Sock {
    conn: Option<net::Conn>,
    nonblock: bool,
    /// The last connection error (for SO_ERROR), 0 if none.
    error: i64,
    peer: ([u8; 4], u16),
    /// Readiness last seen from the network service (readable, writable, error bits).
    ready: (bool, bool, i16),
}

type HomeRef = alloc::sync::Arc<crate::sync::SpinLock<Home>>;

fn home_ref(h: Home) -> Option<HomeRef> {
    Some(alloc::sync::Arc::new(crate::sync::SpinLock::new(h)))
}

struct Home {
    key: String,
    buf: Vec<u8>,
    dirty: bool,
    writable: bool,
    append: bool,
    /// The file position, shared like the rest (Linux keeps it in the open file description).
    pos: usize,
}

/// A directory listing being read with getdents64.
struct Dir {
    names: Vec<(String, bool)>,
    next: usize,
    /// The path it was opened by (for /proc/self/fd/N).
    path: String,
}

impl File {
    /// Its contents, lent to `f`.
    fn with_bytes<R>(&self, f: impl FnOnce(&[u8]) -> R) -> R {
        match &self.home {
            Some(h) => f(&h.lock().buf),
            None => f(self.data),
        }
    }
    fn size(&self) -> usize {
        self.with_bytes(|b| b.len())
    }
    fn home_key(&self) -> Option<String> {
        self.home.as_ref().map(|h| h.lock().key.clone())
    }
    /// A small read-only file NOVA writes for the program (/etc/hosts and the like).
    fn generated(text: String) -> File {
        File {
            home: home_ref(Home {
                key: String::new(),
                buf: text.into_bytes(),
                dirty: false,
                writable: false,
                append: false,
                pos: 0,
            }),
            ..File::plain(&[], Kind::Home)
        }
    }
    fn plain(data: &'static [u8], kind: Kind) -> File {
        File {
            data,
            pos: 0,
            kind,
            home: None,
            sock: None,
            tkey: String::new(),
            count: 0,
            nonblock: false,
            semaphore: false,
            cloexec: false,
            path: String::new(),
            gen: 0,
        }
    }
}

/// Work a Linux call does after the process table is unlocked (it reaches the NOVA store,
/// which may run the disk driver).
pub enum Later {
    Open {
        key: String,
        flags: u64,
    },
    Flush {
        key: String,
        data: Vec<u8>,
    },
    Unlink {
        key: String,
    },
    Rename {
        from: String,
        to: String,
    },
    /// A folder in the private folder: made (`Mkdir`) or removed if empty (`Rmdir`).
    Mkdir {
        key: String,
    },
    Rmdir {
        key: String,
    },
    /// utimensat: set a private-folder entry's modification time (ns since 1970).
    Touch {
        key: String,
        t: i64,
    },
    /// dup2/dup3 onto the last descriptor of a changed private-folder file: save it first.
    FlushDup {
        key: String,
        data: Vec<u8>,
        old: u64,
        new: u64,
        cloexec: bool,
    },
    /// link(): the store has no hard links, so the new name gets a copy (what programs
    /// that write a temporary file and link it into place need).
    Link {
        from: String,
        to: String,
    },
    /// `statx`: answer in statx's layout.
    Stat {
        key: String,
        buf: u64,
        statx: bool,
    },
    List {
        prefix: String,
    },
    // Network: the kernel reaches the network service cell (nested), so unlocked.
    Connect {
        fd: u64,
        host: String,
        port: u16,
        nonblock: bool,
        public: bool,
    },
    Send {
        conn: net::Conn,
        data: Vec<u8>,
        nonblock: bool,
    },
    Recv {
        conn: net::Conn,
        max: usize,
        buf: u64,
        nonblock: bool,
    },
    Close {
        conn: net::Conn,
    },
    /// poll: (index in the pollfd array, socket, wanted events); `ready` = revents already
    /// known for the non-socket entries.
    Poll {
        fds: Vec<(usize, Option<net::Conn>, i16)>,
        ready: Vec<(usize, i16)>,
        ptr: u64,
        timeout_us: Option<u64>,
    },
    /// The NOVA repository (ADR-0023): read a log or a file / push the home folder.
    RepoRead {
        repo: String,
        what: String,
    },
    RepoPush {
        fd: u64,
        repo: String,
        prefix: String,
        author: String,
        request: Vec<u8>,
        buf: u64,
        n: usize,
    },
    /// epoll_wait on a set with sockets: refresh their readiness, then decide.
    EpollWait {
        epfd: u64,
        out: u64,
        max: usize,
        timeout_us: Option<u64>,
        conns: Vec<(usize, net::Conn)>,
    },
}

/// Sentinel: finish this call with `later` after unlocking.
pub const LATER: i64 = i64::MIN + 3;
/// Open directory handles a program may hold at once.
const MAX_DIR_HANDLES: usize = 64;
const EEXIST: i64 = -17;
const EISDIR: i64 = -21;
const ENOTDIR: i64 = -20;
const EFBIG: i64 = -27;
const MAX_HOME_FILE: usize = 4 << 20;

#[derive(Clone, Copy, PartialEq, Debug)]
enum Kind {
    Regular,
    Null,
    Random,
    Home,
    Directory,
    Socket,
    /// Standard input (empty) and output / error (the run's output), as on a terminal-less run.
    Stdin,
    Stdout,
    /// The terminal (`Linux::tty`): standard input, output and error of a terminal session,
    /// and /dev/tty.
    Tty,
    /// A file in the family's private, in-memory /tmp (`File::tkey` names it; `count` bit 0:
    /// opened for writing, bit 1: append).
    Tmp,
    /// /repo/push: the request is written, the answer read (ADR-0023).
    RepoPush,
    /// Read / write end of an in-program pipe (index into `pipes`).
    PipeR(usize),
    PipeW(usize),
    /// One end of a socketpair: it reads pipe `.0` and writes pipe `.1`.
    Pair(usize, usize),
    /// eventfd: a counter (in `File::count`).
    Event,
    /// An epoll instance (index into `epolls`).
    Epoll(usize),
}

const ENOENT: i64 = -2;
const EBADF: i64 = -9;
const EACCES: i64 = -13;
const EFAULT_: i64 = -14;
const EINVAL_: i64 = -22;
const EMFILE: i64 = -24;
const ENOTTY: i64 = -25;
const ESPIPE: i64 = -29;
const EROFS: i64 = -30;
const ENOSYS_: i64 = -38;

pub const STACK_PAGES_LINUX: u64 = 128; // 512 KiB

impl Linux {
    pub fn new(brk: u64) -> Linux {
        Linux {
            brk_start: brk,
            brk,
            fs_base: 0,
            files: alloc::vec![
                Some(File::plain(&[], Kind::Stdin)),
                Some(File::plain(&[], Kind::Stdout)),
                Some(File::plain(&[], Kind::Stdout))
            ],
            partial: Vec::new(),
            unsupported: Vec::new(),
            code: Vec::new(),
            later: None,
            dirs: Vec::new(),
            tid: 0,
            clear_tid: 0,
            others: Vec::new(),
            next_tid: 0,
            pending: None,
            threads_made: 1,
            net: Vec::new(),
            repo: None,
            calls: alloc::vec![0; 512],
            recent: alloc::collections::VecDeque::new(),
            failed: alloc::collections::BTreeMap::new(),
            pending_path: None,
            first: Vec::new(),
            unsaved: Vec::new(),
            pipes: Vec::new(),
            epolls: Vec::new(),
            cur_nr: 0,
            actions: alloc::vec![SigAction::default(); 65],
            sigmask: 0,
            sigpending: 0,
            altstack: (0, 0),
            suspend_mask: None,
            umask: 0o022,
            signals_delivered: 0,
            procs: Vec::new(),
            swaps: Vec::new(),
            cur: 0,
            processes_made: 1,
            exec_ctx: None,
            tmp: Default::default(),
            tmp_bytes: 0,
            cwd: String::from("/home"),
            tty: None,
            parked: false,
            wake_at: 0,
            yield_at: 0,
            kick: false,
            session: false,
            stdin: Vec::new(),
            stdin_pos: 0,
            raw_out: Vec::new(),
            raw_overflow: false,
            public_only: false,
        }
    }
    /// The network hosts from the manifest: `net = "api.anthropic.com:443 10.0.2.2:8080"`.
    /// Names are host names or dotted IPv4 addresses; at most 16 entries.
    pub fn set_net(&mut self, list: &str) {
        for item in list.split_whitespace().take(16) {
            let Some((h, port)) = item.rsplit_once(':') else {
                continue;
            };
            let Ok(port) = port.parse::<u16>() else {
                continue;
            };
            let ok = !h.is_empty()
                && h.len() <= 253
                && port != 0
                && h.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-');
            if ok {
                self.net.push((String::from(h).to_ascii_lowercase(), port));
            }
        }
    }
    /// `repo = "<repository> <branch prefix>"` from the signed manifest (ADR-0023).
    pub fn set_repo(&mut self, grant: &str) {
        let mut it = grant.split_whitespace();
        if let (Some(r), Some(pre), None) = (it.next(), it.next(), it.next()) {
            if crate::repo::valid_repo(r)
                && !pre.is_empty()
                && pre.len() <= 64
                && pre
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"/._-".contains(&b))
            {
                self.repo = Some((String::from(r), String::from(pre)));
            }
        }
    }
    pub fn fs_base(&self) -> u64 {
        self.fs_base
    }
    /// Pages the kernel loaded as code (the program and its loader).
    pub fn add_code(&mut self, start: u64, end: u64) {
        self.code.push((start, end));
    }
    fn is_code(&self, va: u64) -> bool {
        self.code.iter().any(|&(s, e)| va >= s && va < e)
    }
}

/// Build the Linux start-up stack below `top`: argc, argv, envp, auxv, strings, random
/// bytes. Returns the initial stack pointer. Writes through `space` (already mapped).
/// Write into a not-yet-running address space through its page tables.
fn poke(space: Space, va: u64, bytes: &[u8]) -> Result<(), &'static str> {
    let mut done = 0;
    while done < bytes.len() {
        let at = va + done as u64;
        let m = space.translate(at).ok_or("stack")?;
        let n = (PAGE - at % PAGE).min((bytes.len() - done) as u64) as usize;
        unsafe {
            core::ptr::copy_nonoverlapping(
                bytes[done..].as_ptr(),
                phys_to_virt(m.phys) as *mut u8,
                n,
            )
        };
        done += n;
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
#[allow(clippy::too_many_arguments)]
pub fn initial_stack(
    space: Space,
    top: u64,
    name: &str,
    args: &[&str],
    terminal: bool,
    extra_env: &[&str],
    entry: u64,
    phdr: u64,
    phnum: u64,
    base: u64,
) -> Result<u64, &'static str> {
    let mut argv: Vec<&str> = alloc::vec![name];
    argv.extend(args.iter().take(15).copied());
    // The default environment, with the manifest's entries replacing or adding names.
    let mut env: Vec<&str> = if terminal {
        TERMINAL_ENV.to_vec()
    } else {
        DEFAULT_ENV.to_vec()
    };
    for e in extra_env {
        let name = e.split('=').next().unwrap_or("");
        env.retain(|x| x.split('=').next() != Some(name));
        env.push(e);
    }
    initial_stack_with(space, top, &argv, Some(&env), entry, phdr, phnum, base)
}

/// The `env` field of a signed manifest: at most 16 `NAME=value` words, names of letters,
/// digits and `_`, never the dynamic loader's (`LD_*`: the loader would act on them).
pub fn manifest_env(field: &str) -> Result<Vec<String>, &'static str> {
    let mut out = Vec::new();
    for w in field.split_whitespace() {
        let (name, _) = w
            .split_once('=')
            .ok_or("manifest env: an entry is not NAME=value")?;
        if name.is_empty()
            || !name.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_')
            || name.as_bytes()[0].is_ascii_digit()
        {
            return Err("manifest env: bad name");
        }
        if name.starts_with("LD_") {
            return Err("manifest env: the dynamic loader's variables are not allowed");
        }
        if out.len() == 16 {
            return Err("manifest env: more than 16 entries");
        }
        out.push(String::from(w));
    }
    Ok(out)
}

/// argv/envp entries at most (each), and bytes in all, for a program started or exec'd.
const MAX_ARGS: usize = 256;
const MAX_ARG_BYTES: usize = 128 * 1024;

/// The default environment of a Linux program on NOVA.
const DEFAULT_ENV: [&str; 4] = [
    "HOME=/home",
    "PATH=/cell:/usr/bin:/bin",
    "TERM=dumb",
    "LANG=C.UTF-8",
];
/// ... and of one in a terminal window.
const TERMINAL_ENV: [&str; 4] = [
    "HOME=/home",
    "PATH=/cell:/usr/bin:/bin",
    "TERM=xterm-256color",
    "LANG=C.UTF-8",
];

/// The start-up stack with `argv` (argv[0] first) and `envp` (None: NOVA's default).
pub fn initial_stack_with(
    space: Space,
    top: u64,
    args: &[&str],
    envp: Option<&[&str]>,
    entry: u64,
    phdr: u64,
    phnum: u64,
    base: u64,
) -> Result<u64, &'static str> {
    let mut sp = top;
    let put = |bytes: &[u8], sp: &mut u64| -> Result<u64, &'static str> {
        *sp -= bytes.len() as u64;
        poke(space, *sp, bytes)?;
        Ok(*sp)
    };
    let mut rnd = [0u8; 16];
    random::fill(&mut rnd);
    let at_random = put(&rnd, &mut sp)?;
    let platform = put(b"x86_64\0", &mut sp)?;
    let mut argv = Vec::new();
    for a in args.iter().take(MAX_ARGS) {
        let mut s = Vec::from(a.as_bytes());
        s.push(0);
        argv.push(put(&s, &mut sp)?);
    }
    let mut envp_at = Vec::new();
    for e in envp.unwrap_or(&DEFAULT_ENV).iter().take(MAX_ARGS) {
        let mut s = Vec::from(e.as_bytes());
        s.push(0);
        envp_at.push(put(&s, &mut sp)?);
    }
    let envp = envp_at;
    sp &= !15;
    let aux: [(u64, u64); 16] = [
        (3, phdr),
        (4, 56),
        (5, phnum),
        (6, PAGE),
        (7, base),
        (8, 0),
        (9, entry),
        (11, 1000),
        (12, 1000),
        (13, 1000),
        (14, 1000),
        (15, platform),
        (16, 0),
        (17, 100),
        (23, 0),
        (25, at_random),
    ];
    let mut words: Vec<u64> = Vec::new();
    words.push(argv.len() as u64); // argc
    words.extend(argv.iter().copied());
    words.push(0);
    words.extend(envp.iter().copied());
    words.push(0);
    for (k, v) in aux {
        words.push(k);
        words.push(v);
    }
    words.push(0);
    words.push(0);
    if words.len() % 2 == 1 {
        words.push(0); // keep the final stack pointer 16-byte aligned
    }
    let mut bytes = Vec::with_capacity(words.len() * 8);
    for w in &words {
        bytes.extend_from_slice(&w.to_le_bytes());
    }
    sp -= bytes.len() as u64;
    poke(space, sp, &bytes)?;
    Ok(sp)
}

fn out(p: &mut Proc, bytes: &[u8]) {
    let lines = {
        let l = p.linux.as_mut().unwrap();
        if l.session {
            if l.raw_out.len() + bytes.len() > SESSION_OUTPUT_MAX {
                l.raw_overflow = true;
            } else {
                l.raw_out.extend_from_slice(bytes);
            }
            return;
        }
        l.partial.extend_from_slice(bytes);
        let mut lines = Vec::new();
        while let Some(i) = l.partial.iter().position(|&c| c == b'\n') {
            let line: Vec<u8> = l.partial.drain(..=i).collect();
            lines.push(String::from_utf8_lossy(&line[..line.len() - 1]).into_owned());
        }
        if l.partial.len() > 4096 {
            lines.push(String::from_utf8_lossy(&l.partial).into_owned());
            l.partial.clear();
        }
        lines
    };
    for t in lines {
        if p.output.len() < LINUX_OUTPUT_LINES {
            p.output.push(t);
        }
    }
}

pub const LINUX_OUTPUT_LINES: usize = 400;

// ---- the terminal (a session in a terminal window) ------------------------------------------

/// A terminal session's turn on the CPU before the desktop gets it back.
pub const TERM_TURN_US: u64 = 20_000;

/// `opt/nova/termturn=off`: the negative control (a terminal session keeps the CPU until it
/// waits; a busy one holds the desktop up to the watchdog).
pub static TURNS_OFF: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

pub fn init_terminal() {
    let mut b = [0u8; 8];
    let off =
        crate::fwcfg::read_file("opt/nova/termturn", &mut b).is_some_and(|n| &b[..n] == b"off");
    TURNS_OFF.store(off, Ordering::Relaxed);
}

impl Linux {
    pub fn terminal(&self) -> bool {
        self.tty.is_some()
    }
    /// Runs in turns (a terminal window or a session).
    fn turns(&self) -> bool {
        self.tty.is_some() || self.session
    }
    /// Make this a session (ADR-0028): `stdin` is its standard input, its output is raw.
    pub fn make_session(&mut self, stdin: &[u8]) {
        self.session = true;
        self.stdin = stdin.to_vec();
    }
    /// A per-run network grant (`net = "web"` in the manifest, ADR-0028): exactly one
    /// host and port, decided by the system for this run. `public_only`: connections may
    /// reach only public addresses.
    pub fn grant_web(&mut self, host: &str, port: u16, public_only: bool) {
        self.net.clear();
        self.set_net(&alloc::format!("{}:{}", host, port));
        self.public_only = public_only;
    }
}

/// The program runs in a terminal window: its standard input, output and error are the
/// terminal, its process group the foreground one.
pub fn attach_terminal(l: &mut Linux, cols: u16, rows: u16, pgrp: u32) {
    l.tty = Some(alloc::boxed::Box::new(crate::tty::Tty::new(
        cols, rows, pgrp,
    )));
    for fd in 0..3 {
        l.files[fd] = Some(File::plain(&[], Kind::Tty));
    }
}

/// Start a turn: returns whether the program was parked (resume by picking a thread).
pub fn begin_turn(p: &mut Proc) -> bool {
    let Some(l) = p.linux.as_mut().filter(|l| l.turns()) else {
        return false;
    };
    l.yield_at = if TURNS_OFF.load(Ordering::Relaxed) {
        0
    } else {
        time::now_us() + TERM_TURN_US
    };
    l.kick = false;
    core::mem::replace(&mut l.parked, false)
}

pub fn park(p: &mut Proc, wake: Option<u64>) {
    if let Some(l) = p.linux.as_mut() {
        l.parked = true;
        l.wake_at = wake.unwrap_or(0);
    }
}

/// Should a parked session get a turn now?
pub fn wants_turn(p: &Proc, now: u64) -> bool {
    p.linux
        .as_ref()
        .is_some_and(|l| l.parked && (l.kick || (l.wake_at != 0 && now >= l.wake_at)))
}

/// Keys from the window.
pub fn tty_input(p: &mut Proc, bytes: &[u8]) {
    let own = p.pid;
    let Some(l) = p.linux.as_mut() else { return };
    let Some(t) = l.tty.as_mut() else { return };
    t.input(bytes);
    let sigs = core::mem::take(&mut t.signals);
    for sig in sigs {
        tty_signal(l, own, sig as u64);
    }
    l.kick = true;
}

/// Output for the screen (at most `max` bytes).
pub fn tty_output(p: &mut Proc, max: usize) -> Vec<u8> {
    let Some(l) = p.linux.as_mut() else {
        return Vec::new();
    };
    let Some(t) = l.tty.as_mut() else {
        return Vec::new();
    };
    let n = t.output.len().min(max);
    if n == 0 {
        return Vec::new();
    }
    let full = !t.writable();
    let out: Vec<u8> = t.output.drain(..n).collect();
    t.gen += 1; // room to write: an event
    if full {
        l.kick = true; // a writer may be waiting for room
    }
    out
}

pub fn tty_resize(p: &mut Proc, cols: u16, rows: u16) {
    let own = p.pid;
    let Some(l) = p.linux.as_mut() else { return };
    let Some(t) = l.tty.as_mut() else { return };
    t.resize(cols, rows);
    let sigs = core::mem::take(&mut t.signals);
    for sig in sigs {
        tty_signal(l, own, sig as u64);
    }
    l.kick = true;
}

/// (foreground group, raw mode, echo) for the window's description.
pub fn tty_info(p: &Proc) -> Option<(u32, bool, bool)> {
    let t = p.linux.as_ref()?.tty.as_ref()?;
    Some((t.pgrp, !t.canonical(), t.lflag & crate::tty::ECHO != 0))
}

/// A signal from the keyboard (or a resize) to every process of the foreground group: one
/// of its threads that doesn't block it gets it pending (delivered as that thread resumes;
/// a thread waiting in a call stops waiting).
fn tty_signal(l: &mut Linux, own_pid: u32, sig: u64) {
    let pg = l.tty.as_ref().map_or(0, |t| t.pgrp);
    let targets: Vec<usize> = if l.procs.is_empty() {
        if pg == own_pid {
            alloc::vec![0]
        } else {
            Vec::new()
        }
    } else {
        (0..l.procs.len())
            .filter(|&k| l.procs[k].state == PState::Running && l.procs[k].pgid == pg)
            .collect()
    };
    let b = bit(sig);
    for k in targets {
        let acts = if k == l.cur {
            &l.actions
        } else {
            &l.swaps[k].actions
        };
        let act = acts.get(sig as usize).copied().unwrap_or_default();
        if act.handler == SIG_IGN || (act.handler == 0 && !default_ends(sig)) {
            continue;
        }
        let i = l
            .others
            .iter()
            .position(|t| t.proc == k && t.sigmask & b == 0)
            .or_else(|| l.others.iter().position(|t| t.proc == k));
        if let Some(i) = i {
            l.others[i].sigpending |= b;
        }
    }
}

/// (process index, process group, session) of `pid` (0: the caller).
fn group_of(p: &Proc, pid: u64) -> Result<(usize, u32, u32), i64> {
    let l = p.linux.as_ref().unwrap();
    if l.procs.is_empty() {
        return if pid == 0 || pid == p.pid as u64 {
            Ok((0, p.pid, p.pid))
        } else {
            Err(-3)
        };
    }
    let k = if pid == 0 {
        l.cur
    } else {
        l.procs
            .iter()
            .position(|i| i.pid as u64 == pid && i.state != PState::Reaped)
            .ok_or(-3i64)?
    };
    Ok((k, l.procs[k].pgid, l.procs[k].sid))
}

/// setpgid(pid, pgid): the caller or one of its children joins (or starts) a group of its session.
fn setpgid(p: &mut Proc, pid: u64, pgid: u64) -> Result<i64, i64> {
    ensure_family(p);
    let l = p.linux.as_mut().unwrap();
    let cur = l.cur;
    let k = if pid == 0 {
        cur
    } else {
        l.procs
            .iter()
            .position(|i| i.pid as u64 == pid && i.state == PState::Running)
            .ok_or(-3i64)?
    };
    if k != cur && l.procs[k].parent != Some(cur) {
        return Err(-3); // ESRCH
    }
    let new = if pgid == 0 {
        l.procs[k].pid
    } else {
        u32::try_from(pgid).map_err(|_| EINVAL_)?
    };
    if new == l.procs[k].pgid {
        return Ok(0);
    }
    let sid = l.procs[k].sid;
    if l.procs[k].pid == sid
        || (new != l.procs[k].pid
            && !l
                .procs
                .iter()
                .any(|i| i.pgid == new && i.sid == sid && i.state == PState::Running))
    {
        return Err(EPERM_);
    }
    l.procs[k].pgid = new;
    Ok(0)
}

fn tty_ioctl(p: &mut Proc, space: Space, fd: u64, req: u64, arg: u64) -> Result<i64, i64> {
    let wanted_group = if req == 0x5410 {
        Some(u32::from_le_bytes(
            copy_from_user(space, arg, 4)?.try_into().unwrap(),
        ))
    } else {
        None
    };
    let group_ok = wanted_group.is_some_and(|g| {
        let l = p.linux.as_ref().unwrap();
        if l.procs.is_empty() {
            g == p.pid
        } else {
            l.procs
                .iter()
                // A process that ended but isn't reaped yet still belongs to its group, as on Linux
                // (a pipeline's first command often ends before the shell hands it the terminal).
                .any(|i| i.pgid == g && matches!(i.state, PState::Running | PState::Zombie(_)))
        }
    });
    let leader = group_of(p, 0).map(|g| g.2).unwrap_or(p.pid);
    let l = p.linux.as_mut().unwrap();
    let t = l.tty.as_mut().ok_or(ENOTTY)?;
    match req {
        0x5401 => copy_to_user(space, arg, &t.termios()).map(|_| 0), // TCGETS
        0x5402..=0x5404 => {
            // TCSETS, TCSETSW (after output drains: it is queued in order anyway), TCSETSF (flush input)
            let b = copy_from_user(space, arg, 36)?;
            if req == 0x5404 {
                t.flush_input();
            }
            t.set_termios(&b);
            Ok(0)
        }
        0x5413 => copy_to_user(space, arg, &t.winsize()).map(|_| 0), // TIOCGWINSZ
        0x5414 => Ok(0), // TIOCSWINSZ: the window decides the size
        0x540F => copy_to_user(space, arg, &t.pgrp.to_le_bytes()).map(|_| 0), // TIOCGPGRP
        0x5410 => {
            // TIOCSPGRP: only to a group of this family
            if !group_ok {
                return Err(EPERM_);
            }
            t.pgrp = wanted_group.unwrap();
            Ok(0)
        }
        0x5429 => copy_to_user(space, arg, &leader.to_le_bytes()).map(|_| 0), // TIOCGSID
        0x541B => copy_to_user(space, arg, &(t.available() as i32).to_le_bytes()).map(|_| 0), // FIONREAD
        0x5411 => copy_to_user(space, arg, &(t.output.len() as i32).to_le_bytes()).map(|_| 0), // TIOCOUTQ
        0x540B => {
            // TCFLSH: 0 input, 1 output, 2 both
            if arg != 1 {
                t.flush_input();
            }
            if arg != 0 {
                t.output.clear();
            }
            Ok(0)
        }
        0x540E | 0x5422 | 0x5409 | 0x540A => Ok(0), // TIOCSCTTY, TIOCNOTTY, TCSBRK (tcdrain), TCXONC
        0x5421 => {
            // FIONBIO
            let on = u32::from_le_bytes(copy_from_user(space, arg, 4)?.try_into().unwrap()) != 0;
            if let Some(Some(f)) = l.files.get_mut(fd as usize) {
                f.nonblock = on;
            }
            Ok(0)
        }
        _ => Err(ENOTTY),
    }
}

/// Flush a final unterminated line when the program ends.
pub fn finish(p: &mut Proc) -> Vec<(String, Vec<u8>)> {
    if p.linux.is_none() {
        return Vec::new();
    }
    if p.exit_message
        .as_deref()
        .is_some_and(|m| m.contains("signal"))
        || EXIT_CODE.load(Ordering::Relaxed) != 0
    {
        // Ended by a signal: the system calls just before, to see why (results: negative is
        // -errno; LATER/SWITCH markers are NOVA's own).
        let l = p.linux.as_ref().unwrap();
        // Up to the first write to standard error (where a crash report usually starts).
        let upto = l
            .recent
            .iter()
            .position(|(n, a, _, _)| *n == 1 && *a == 2)
            .unwrap_or(l.recent.len());
        let from = upto.saturating_sub(48);
        let t: Vec<String> = l
            .recent
            .iter()
            .skip(from)
            .take(upto - from)
            .map(|(n, a, b, r)| alloc::format!("{}({:#x},{:#x})={}", n, a, b, r))
            .collect();
        let fails: Vec<String> = l
            .failed
            .iter()
            .map(|((n, e), (k, a, b, path))| {
                if path.is_empty() {
                    alloc::format!("{}={}×{} (first {:#x},{:#x})", n, e, k, a, b)
                } else {
                    alloc::format!("{}={}×{} (first {:?})", n, e, k, path)
                }
            })
            .collect();
        for (i, chunk) in fails.chunks(4).enumerate() {
            crate::klog!(
                "linux '{}' failed system calls [{}]: {}",
                p.name,
                i,
                chunk.join(" ")
            );
        }
        for (i, chunk) in t.chunks(6).enumerate() {
            crate::klog!(
                "linux '{}' last system calls [{}]: {}",
                p.name,
                i,
                chunk.join(" ")
            );
        }
    }
    {
        // `opt/nova/lxtrace=on` (diagnosis): the program's logged calls, with threads, at exit.
        let mut b = [0u8; 8];
        if crate::fwcfg::read_file("opt/nova/lxtrace", &mut b).is_some_and(|n| &b[..n] == b"on") {
            let l = p.linux.as_ref().unwrap();
            let main = p.pid as u32;
            let seq: Vec<String> = l
                .first
                .iter()
                .map(|(n, r, w, t)| {
                    if *t == main || *t == 0 {
                        alloc::format!("{}({})={}", n, w, r)
                    } else {
                        alloc::format!("t{}:{}({})={}", t, n, w, r)
                    }
                })
                .collect();
            for (i, chunk) in seq.chunks(12).enumerate() {
                crate::klog!("lxtrace '{}' [{}]: {}", p.name, i, chunk.join(" "));
            }
        }
    }
    // The whole family ends: process 0's memory is the one the task frees; the others first.
    if !p.linux.as_ref().unwrap().procs.is_empty() {
        unsafe { vmm::kernel_space().activate() };
        enter(p, 0);
        let l = p.linux.as_mut().unwrap();
        for k in (1..l.procs.len()).rev() {
            end_process(l, k, 0);
        }
    }
    cow_release(p.space);
    p.heap_used += lazy_release(p.space);
    let Some(l) = p.linux.as_mut() else {
        return Vec::new();
    };
    // A terminal session: what it printed that the window hasn't taken yet goes with the outcome.
    if let Some(t) = l.tty.take() {
        p.emitted = t.output;
    }
    let Some(l) = p.linux.as_mut() else {
        return Vec::new();
    };
    // Files still open with unsaved changes are written when the program ends (as on close).
    let dirty: Vec<(String, Vec<u8>)> = l
        .files
        .iter_mut()
        .filter_map(|f| f.take())
        .filter_map(|f| f.home)
        .filter_map(|h| {
            let mut g = h.lock();
            // Once per shared file: the first copy found clears the mark.
            g.dirty.then(|| {
                g.dirty = false;
                (g.key.clone(), g.buf.clone())
            })
        })
        .collect();
    let tail = core::mem::take(&mut l.partial);
    let missing: Vec<String> = l
        .unsupported
        .iter()
        .map(|(n, k)| alloc::format!("{}×{}", n, k))
        .collect();
    if !tail.is_empty() {
        p.output.push(String::from_utf8_lossy(&tail).into_owned());
    }
    if !missing.is_empty() && p.exit_message.is_none() {
        p.exit_message = Some(alloc::format!(
            "Linux system calls not supported yet (number×times): {}",
            missing.join(", ")
        ));
    }
    if p.syscalls > 100_000 {
        // A program that spent its time in system calls: say which.
        let mut top: Vec<(usize, u32)> = l
            .calls
            .iter()
            .copied()
            .enumerate()
            .filter(|(_, n)| *n > 0)
            .collect();
        top.sort_by(|x, y| y.1.cmp(&x.1));
        let t: Vec<String> = top
            .iter()
            .take(4)
            .map(|(n, k)| alloc::format!("{}×{}", n, k))
            .collect();
        let m = p.exit_message.take().map_or(String::new(), |m| m + "; ");
        p.exit_message = Some(alloc::format!(
            "{}busiest system calls (number×times): {}",
            m,
            t.join(", ")
        ));
    }
    dirty
}

/// Wake up to `n` threads waiting on the futex at `addr` (with a matching bitset).
fn futex_wake(l: &mut Linux, addr: u64, n: u64, mask: u32) -> i64 {
    let mut woken = 0;
    for t in l.others.iter_mut() {
        if woken as u64 >= n {
            break;
        }
        if let Wait::Futex { addr: a, bits, .. } = t.wait {
            if a == addr && bits & mask != 0 {
                t.wait = Wait::Ready;
                t.ctx.rax = 0;
                woken += 1;
            }
        }
    }
    if woken > 0 {
        start_slicing();
    }
    woken
}

/// Another thread became ready: give the running one a time slice from now.
fn start_slicing() {
    if SLICE_END_US.load(Ordering::Relaxed) == 0 {
        SLICE_END_US.store(time::now_us() + SLICE_US, Ordering::Relaxed);
        arm_watchdog();
    }
}

/// A timeout as microseconds on NOVA's clock: `ts` is a timespec, relative or absolute
/// (absolute on the wall clock if `realtime`, else on the monotonic clock).
fn until_us(space: Space, ts: u64, absolute: bool, realtime: bool) -> Result<u64, i64> {
    let t = copy_from_user(space, ts, 16).map_err(|_| EFAULT_)?;
    let sec = i64::from_le_bytes(t[0..8].try_into().unwrap());
    let nsec = i64::from_le_bytes(t[8..16].try_into().unwrap());
    if sec < 0 || !(0..1_000_000_000).contains(&nsec) {
        return Err(EINVAL_);
    }
    let us = (sec as u64)
        .saturating_mul(1_000_000)
        .saturating_add(nsec as u64 / 1000);
    let now = time::now_us();
    Ok(if !absolute {
        now.saturating_add(us).max(1)
    } else if realtime {
        let wall = time::unix_now().map_or(0, |s| s as u64 * 1_000_000 + now % 1_000_000);
        now.saturating_add(us.saturating_sub(wall)).max(1)
    } else {
        us.max(1)
    })
}

/// When the first thread sleeping or waiting with a timeout wakes.
fn first_wake(l: &Linux) -> Option<u64> {
    l.others
        .iter()
        .filter_map(|t| match t.wait {
            Wait::Futex { until, .. } if until != 0 => Some(until),
            Wait::Sleep { until } => Some(until),
            Wait::Restart { until, .. } if until != 0 => Some(until),
            _ => None,
        })
        .min()
}

/// Is any thread waiting on a socket (so readiness must be fetched while it waits)?
fn waits_on_net(l: &Linux) -> bool {
    l.others
        .iter()
        .any(|t| matches!(t.wait, Wait::Restart { cond, .. } if cond_net(l, cond)))
}

/// The running thread gave up the CPU with registers `out` (None: it was already put
/// away). Picks the next ready thread, round robin.
pub fn switch(p: &mut Proc, out: Option<Ctx>) -> Next {
    let mut saved_fx = None;
    if out.is_some() {
        let mut fx = clean_fx();
        fx.0.copy_from_slice(&p.fx.0);
        saved_fx = Some(fx);
    }
    let Some(l) = p.linux.as_mut() else {
        return Next::Deadlock;
    };
    if let (Some(ctx), Some(fx)) = (out, saved_fx) {
        let wait = l.pending.take().unwrap_or(Wait::Ready);
        if wait != Wait::Exited {
            l.others.push(Thread {
                tid: l.tid,
                ctx,
                fx,
                fs_base: l.fs_base,
                clear_tid: l.clear_tid,
                wait,
                sigmask: l.sigmask,
                sigpending: l.sigpending,
                altstack: l.altstack,
                proc: l.cur,
                suspend_mask: l.suspend_mask.take(),
            });
        }
    }
    let now = time::now_us();
    if l.turns() && l.yield_at != 0 && now >= l.yield_at {
        return Next::Park(Some(now)); // the turn is over: the desktop runs, then this again
    }
    // A thread with a signal it doesn't block stops waiting: its call returns EINTR (or,
    // for a handler with SA_RESTART, runs again after the handler).
    let acts = l.actions.clone();
    for t in l.others.iter_mut() {
        let due = t.sigpending & !t.sigmask;
        if due == 0 || matches!(t.wait, Wait::Ready | Wait::Exited | Wait::Vfork { .. }) {
            continue;
        }
        let sig = due.trailing_zeros() as usize + 1;
        let restart = acts[sig].flags & SA_RESTART != 0;
        match t.wait {
            Wait::Restart { nr, .. } if restart && nr != 130 && nr != 34 => {
                t.ctx.rip -= 2;
                t.ctx.rax = nr;
            }
            _ => t.ctx.rax = EINTR as u64,
        }
        t.wait = Wait::Ready;
    }
    // Blocked calls whose condition now holds run again; those past their time return 0.
    let waiting: Vec<(usize, Option<Cond>)> = l
        .others
        .iter()
        .map(|t| {
            (
                t.proc,
                if let Wait::Restart { cond, .. } = t.wait {
                    Some(cond)
                } else {
                    None
                },
            )
        })
        .collect();
    let holds: Vec<bool> = waiting
        .into_iter()
        .map(|(k, c)| c.is_some_and(|c| with_tables(l, k, |l| cond_holds(l, c))))
        .collect();
    // A thread waiting in fork/vfork goes on once its child runs another program or ends.
    let forks: Vec<Option<u32>> = l
        .others
        .iter()
        .map(|t| match t.wait {
            Wait::Vfork { child } if released(l, child) => Some(l.procs[child].pid),
            _ => None,
        })
        .collect();
    for (t, f) in l.others.iter_mut().zip(forks) {
        if let Some(pid) = f {
            t.wait = Wait::Ready;
            t.ctx.rax = pid as u64;
        }
    }
    for (t, h) in l.others.iter_mut().zip(holds) {
        if let Wait::Restart { until, nr, .. } = t.wait {
            if h {
                t.wait = Wait::Ready;
                t.ctx.rip -= 2; // back onto the `syscall` instruction
                t.ctx.rax = nr;
            } else if until != 0 && now >= until {
                t.wait = Wait::Ready;
                t.ctx.rax = 0;
            }
        }
    }
    for t in l.others.iter_mut() {
        match t.wait {
            Wait::Futex { until, .. } if until != 0 && now >= until => {
                t.wait = Wait::Ready;
                t.ctx.rax = ETIMEDOUT as u64;
            }
            Wait::Sleep { until } if now >= until => {
                t.wait = Wait::Ready;
                t.ctx.rax = 0;
            }
            _ => {}
        }
    }
    if let Some(i) = l.others.iter().position(|t| t.wait == Wait::Ready) {
        // A thread of another process: that process's tables and memory come in.
        let k = l.others[i].proc;
        if k != l.cur {
            enter(p, k);
            unsafe { p.space.activate() };
        }
        let l = p.linux.as_mut().unwrap();
        let mut t = l.others.remove(i);
        l.tid = t.tid;
        l.fs_base = t.fs_base;
        l.clear_tid = t.clear_tid;
        l.sigmask = t.sigmask;
        l.sigpending = t.sigpending;
        l.altstack = t.altstack;
        l.suspend_mask = t.suspend_mask;
        // Another thread ready, or one blocked on something this one may change: come back.
        let slice = if l
            .others
            .iter()
            .any(|t| t.wait == Wait::Ready || matches!(t.wait, Wait::Restart { .. }))
        {
            now + SLICE_US
        } else {
            u64::MAX
        };
        let mut at = first_wake(l).unwrap_or(u64::MAX).min(slice);
        if l.turns() && l.yield_at != 0 {
            at = at.min(l.yield_at); // a terminal session gives the CPU back after its turn
        }
        p.fx.0.copy_from_slice(&t.fx.0);
        // A signal waiting for this thread is delivered as it resumes.
        let mut fxb = [0u8; FX_MAX];
        fxb.copy_from_slice(&p.fx.0);
        match deliver(p, p.space, &mut t.ctx, &fxb) {
            Delivery::End if p.linux.as_ref().unwrap().cur != 0 => {
                // A signal's default action ends this child process, not the whole run.
                let code = EXIT_CODE.load(Ordering::Relaxed);
                let k = p.linux.as_ref().unwrap().cur;
                let parent = p.linux.as_ref().unwrap().procs[k].parent.unwrap_or(0);
                // Leave the dying process's page tables before they go, and run on the
                // parent's (the next thread picked may be the parent's, written to directly).
                unsafe { vmm::kernel_space().activate() };
                enter(p, parent);
                end_process(
                    p.linux.as_mut().unwrap(),
                    k,
                    (code.saturating_sub(128) & 0x7F) as u32,
                );
                unsafe { p.space.activate() };
                return switch(p, None);
            }
            Delivery::End => return Next::End,
            _ => {}
        }
        return Next::Run {
            ctx: t.ctx,
            fs_base: t.fs_base,
            switch_at: if at == u64::MAX { 0 } else { at },
            space: p.space,
        };
    }
    let mut first = first_wake(l);
    if waits_on_net(l) {
        first = Some(first.unwrap_or(u64::MAX).min(now + SLICE_US)); // look at the network again soon
    }
    if l.turns() {
        // Waiting (for keys, the screen, a timer or another thread) never holds the desktop up,
        // and isn't a deadlock: ^C can still interrupt it.
        return Next::Park(first);
    }
    match first {
        Some(u) => Next::Idle(u),
        None => {
            let who: Vec<String> = l
                .others
                .iter()
                .map(|t| match t.wait {
                    Wait::Futex { addr, .. } => {
                        alloc::format!("thread {} waits at {:#x}", t.tid, addr)
                    }
                    _ => alloc::format!("thread {}", t.tid),
                })
                .collect();
            p.exit_message = Some(who.join("; "));
            Next::Deadlock
        }
    }
}

// --- Pipes, eventfd, epoll: what event loops (libuv, Node.js) are built on ---------------

fn add_file(l: &mut Linux, f: File) -> Result<i64, i64> {
    if let Some(i) = l.files.iter().position(|x| x.is_none()) {
        l.files[i] = Some(f);
        return Ok(i as i64);
    }
    if l.files.len() >= MAX_FDS {
        return Err(EMFILE);
    }
    l.files.push(Some(f));
    Ok(l.files.len() as i64 - 1)
}

/// A second descriptor for the same open file (dup, fork). Pipes count their ends; files
/// that keep private state NOVA can't share yet (writable home files, sockets, eventfds,
/// epoll sets) can't be duplicated.
fn dup_file(l: &mut Linux, fd: u64) -> Result<File, i64> {
    let f = file_of(l, fd).ok_or(EBADF)?;
    let copy = match f.kind {
        Kind::Socket | Kind::Event | Kind::Epoll(_) | Kind::RepoPush => return Err(EINVAL_),
        _ => File {
            data: f.data,
            pos: f.pos,
            kind: f.kind,
            home: f.home.clone(),
            sock: None,
            tkey: f.tkey.clone(),
            count: f.count,
            nonblock: f.nonblock,
            semaphore: f.semaphore,
            cloexec: false,
            path: f.path.clone(),
            gen: f.gen,
        },
    };
    let (r, w) = pipe_ends(copy.kind);
    if let Some(Some(pp)) = r.and_then(|i| l.pipes.get_mut(i)) {
        pp.readers += 1;
    }
    if let Some(Some(pp)) = w.and_then(|i| l.pipes.get_mut(i)) {
        pp.writers += 1;
    }
    Ok(copy)
}

/// The pipes a descriptor reads from and writes to.
fn pipe_ends(k: Kind) -> (Option<usize>, Option<usize>) {
    match k {
        Kind::PipeR(i) => (Some(i), None),
        Kind::PipeW(i) => (None, Some(i)),
        Kind::Pair(r, w) => (Some(r), Some(w)),
        _ => (None, None),
    }
}

/// A descriptor for `k` was closed: count its pipe ends down (a pipe nobody holds is freed).
fn release_pipe_ends(l: &mut Linux, k: Kind) {
    let (r, w) = pipe_ends(k);
    for (i, reader) in [(r, true), (w, false)]
        .into_iter()
        .filter_map(|(i, rd)| i.map(|i| (i, rd)))
    {
        if let Some(Some(pp)) = l.pipes.get_mut(i) {
            if reader {
                pp.readers = pp.readers.saturating_sub(1);
            } else {
                pp.writers = pp.writers.saturating_sub(1);
            }
            pp.gen += 1; // the other end sees the change (end of file, EPIPE)
            if pp.readers == 0 && pp.writers == 0 {
                l.pipes[i] = None;
            }
        }
    }
}

/// Put `f` at descriptor `at` (dup2): the slot must be free (callers close it first).
fn place_file(l: &mut Linux, at: usize, f: File) -> Result<i64, i64> {
    if at >= MAX_FDS {
        return Err(EBADF);
    }
    while l.files.len() <= at {
        l.files.push(None);
    }
    l.files[at] = Some(f);
    Ok(at as i64)
}

/// Close descriptor `fd` without anything that needs the store or the network (pipes,
/// plain files, std streams). Err(EBUSY) for those that do.
fn close_simple(l: &mut Linux, fd: u64) -> Result<(), i64> {
    // Busy: a connection, or the last copy of a file with unsaved changes.
    let busy = file_of(l, fd).is_some_and(|f| {
        f.sock.as_ref().is_some_and(|s| s.conn.is_some())
            || f.home
                .as_ref()
                .is_some_and(|h| alloc::sync::Arc::strong_count(h) == 1 && h.lock().dirty)
    });
    if busy {
        return Err(-16);
    }
    let Some(f) = l.files.get_mut(fd as usize).and_then(|x| x.take()) else {
        return Err(EBADF);
    };
    match f.kind {
        Kind::PipeR(_) | Kind::PipeW(_) | Kind::Pair(..) => release_pipe_ends(l, f.kind),
        Kind::Epoll(i) => {
            if let Some(e) = l.epolls.get_mut(i) {
                *e = None;
            }
        }
        _ => {}
    }
    for e in l.epolls.iter_mut().flatten() {
        e.items.retain(|&(x, _, _)| x != fd);
    }
    Ok(())
}

fn file_of(l: &Linux, fd: u64) -> Option<&File> {
    l.files.get(fd as usize).and_then(|x| x.as_ref())
}

/// The thread waits until `cond`; its call runs again then (or returns 0 at `until`).
fn block(l: &mut Linux, cond: Cond, until: u64) -> i64 {
    l.pending = Some(Wait::Restart {
        cond,
        until,
        nr: l.cur_nr,
    });
    SWITCH
}

/// Is `fd` readable / writable now, and its error/hang-up bits (epoll's EPOLLERR|EPOLLHUP).
/// Sockets answer from the readiness last fetched from the network service.
fn fd_ready(l: &Linux, fd: u64) -> (bool, bool, u32) {
    let Some(f) = file_of(l, fd) else {
        return (false, false, 0);
    };
    match f.kind {
        Kind::Stdin => (true, false, 0),
        Kind::Stdout => (false, true, 0),
        Kind::Tty => l
            .tty
            .as_ref()
            .map_or((true, true, 0), |t| (t.readable(), t.writable(), 0)),
        Kind::Tmp => (true, true, 0),
        Kind::PipeR(i) => match l.pipes.get(i).and_then(|x| x.as_ref()) {
            Some(pp) => (
                !pp.buf.is_empty() || pp.writers == 0,
                false,
                if pp.writers == 0 { 0x10 } else { 0 },
            ),
            None => (true, false, 0x10),
        },
        Kind::PipeW(i) => match l.pipes.get(i).and_then(|x| x.as_ref()) {
            Some(pp) => (
                false,
                pp.buf.len() < PIPE_CAP || pp.readers == 0,
                if pp.readers == 0 { 0x8 } else { 0 },
            ),
            None => (false, true, 0x8),
        },
        Kind::Pair(r, w) => {
            // Readable: data, or the peer is gone (end of file, EPOLLHUP); writable: room.
            let (rd, hup) = match l.pipes.get(r).and_then(|x| x.as_ref()) {
                Some(pp) => (!pp.buf.is_empty() || pp.writers == 0, pp.writers == 0),
                None => (true, true),
            };
            let wr = l
                .pipes
                .get(w)
                .and_then(|x| x.as_ref())
                .map_or(true, |pp| pp.buf.len() < PIPE_CAP || pp.readers == 0);
            (rd, wr, if hup { 0x10 | 0x2000 } else { 0 })
        }
        Kind::Event => (f.count > 0, f.count < u64::MAX - 1, 0),
        Kind::Socket => {
            let s = f.sock.as_ref().unwrap();
            (s.ready.0, s.ready.1, s.ready.2 as u32)
        }
        Kind::Epoll(i) => (
            l.epolls.get(i).and_then(|x| x.as_ref()).is_some_and(|e| {
                e.items
                    .iter()
                    .any(|&(fd2, want, _)| fd2 != fd && epoll_report(l, e, fd2, want) != 0)
            }),
            false,
            0,
        ),
        _ => (true, true, 0),
    }
}

/// The epoll events an item reports now.
fn epoll_bits(l: &Linux, fd: u64, want: u32) -> u32 {
    if matches!(file_of(l, fd).map(|f| f.kind), Some(Kind::Epoll(_))) {
        return 0; // nested epoll sets: not followed
    }
    let (r, w, e) = fd_ready(l, fd);
    let mut ev = e;
    if r {
        ev |= 1 & want;
    }
    if w {
        ev |= 4 & want;
    }
    if e & 0x10 != 0 {
        ev |= 0x2000 & want; // EPOLLRDHUP
    }
    ev
}

fn cond_holds(l: &Linux, c: Cond) -> bool {
    match c {
        Cond::Readable(fd) => {
            let (r, _, e) = fd_ready(l, fd);
            r || e != 0
        }
        Cond::Writable(fd) => {
            let (_, w, e) = fd_ready(l, fd);
            w || e != 0
        }
        Cond::Epoll(ep) => fd_ready(l, ep).0,
        Cond::Child { of, pid } => l.procs.iter().any(|i| {
            i.parent == Some(of)
                && matches!(i.state, PState::Zombie(_))
                && pid.is_none_or(|x| i.pid == x)
        }),
        Cond::Never => false,
        Cond::Fds { r, w } => (0..64u64).any(|fd| {
            let (want_r, want_w) = (r & (1 << fd) != 0, w & (1 << fd) != 0);
            if !want_r && !want_w {
                return false;
            }
            let (rd, wr, e) = fd_ready(l, fd);
            (want_r && rd) || (want_w && wr) || e != 0
        }),
    }
}

/// Does the condition depend on a socket (whose readiness must be fetched from the network)?
fn cond_net(l: &Linux, c: Cond) -> bool {
    let is_sock = |fd: u64| file_of(l, fd).is_some_and(|f| f.kind == Kind::Socket);
    match c {
        Cond::Readable(fd) | Cond::Writable(fd) => is_sock(fd),
        Cond::Epoll(ep) => match file_of(l, ep).map(|f| f.kind) {
            Some(Kind::Epoll(i)) => l
                .epolls
                .get(i)
                .and_then(|x| x.as_ref())
                .is_some_and(|e| e.items.iter().any(|&(fd, _, _)| is_sock(fd))),
            _ => false,
        },
        Cond::Fds { r, w } => (0..64u64).any(|fd| (r | w) & (1 << fd) != 0 && is_sock(fd)),
        Cond::Child { .. } | Cond::Never => false,
    }
}

/// The sockets of a program (file index, connection).
fn sockets(l: &Linux) -> Vec<(usize, net::Conn)> {
    l.files
        .iter()
        .enumerate()
        .filter_map(|(i, f)| {
            f.as_ref()
                .and_then(|f| f.sock.as_ref())
                .and_then(|s| s.conn)
                .map(|c| (i, c))
        })
        .collect()
}

fn store_readiness(l: &mut Linux, fresh: &[(usize, net::Conn, (bool, bool, i16))]) {
    for &(i, c, r) in fresh {
        if let Some(Some(f)) = l.files.get_mut(i) {
            if let Some(s) = f.sock.as_mut() {
                if s.conn == Some(c) {
                    s.ready = r;
                }
            }
        }
    }
}

/// While threads wait on sockets: fetch every socket's readiness from the network service
/// (with the process table unlocked), then store it. Called by `activate` between threads.
pub fn refresh_sockets(pid: u32) {
    let conns = match PROCS
        .lock()
        .iter()
        .find(|p| p.pid == pid)
        .and_then(|p| p.linux.as_ref())
    {
        Some(l)
            if l.others
                .iter()
                .any(|t| matches!(t.wait, Wait::Restart { cond, .. } if cond_net(l, cond))) =>
        {
            sockets(l)
        }
        _ => return,
    };
    let fresh: Vec<(usize, net::Conn, (bool, bool, i16))> = conns
        .into_iter()
        .map(|(i, c)| (i, c, readiness(c)))
        .collect();
    if let Some(l) = PROCS
        .lock()
        .iter_mut()
        .find(|p| p.pid == pid)
        .and_then(|p| p.linux.as_mut())
    {
        store_readiness(l, &fresh);
    }
}

/// A source's event count (new data, a write to an eventfd, keys, output taken): each
/// change is an edge for EPOLLET.
fn fd_gen(l: &Linux, fd: u64) -> u64 {
    match file_of(l, fd) {
        Some(f) => match f.kind {
            Kind::Event => f.gen,
            Kind::PipeR(i) | Kind::PipeW(i) => {
                l.pipes.get(i).and_then(|x| x.as_ref()).map_or(0, |p| p.gen)
            }
            Kind::Pair(r, w) => [r, w]
                .iter()
                .map(|&i| l.pipes.get(i).and_then(|x| x.as_ref()).map_or(0, |p| p.gen))
                .sum(),
            Kind::Tty => l.tty.as_ref().map_or(0, |t| t.gen),
            _ => 0,
        },
        None => 0,
    }
}

const EPOLLET: u32 = 1 << 31;

/// The events epoll would report for an item now (0: none): level-triggered, whatever is
/// ready; edge-triggered, only if something new happened since it was last reported.
fn epoll_report(l: &Linux, e: &Epoll, fd: u64, want: u32) -> u32 {
    let bits = epoll_bits(l, fd, want);
    if bits == 0 || want & EPOLLET == 0 {
        return bits;
    }
    if e.seen.get(&fd) == Some(&(bits, fd_gen(l, fd))) {
        return 0;
    }
    bits
}

/// Write up to `max` ready epoll events to `out`; returns how many.
fn epoll_collect(l: &mut Linux, space: Space, ep: usize, out: u64, max: usize) -> Result<i64, i64> {
    let items = l
        .epolls
        .get(ep)
        .and_then(|x| x.as_ref())
        .ok_or(EBADF)?
        .items
        .clone();
    let mut n = 0usize;
    for (k, &(fd, want, data)) in items.iter().enumerate() {
        if n >= max {
            break;
        }
        let ev = {
            let e = l.epolls.get(ep).and_then(|x| x.as_ref()).ok_or(EBADF)?;
            epoll_report(l, e, fd, want)
        };
        if want & EPOLLET != 0 {
            // Remember what was seen (reported or not ready), so only a change is an edge.
            let key = (epoll_bits(l, fd, want), fd_gen(l, fd));
            if ev != 0 || key.0 == 0 {
                if let Some(Some(e)) = l.epolls.get_mut(ep) {
                    e.seen.insert(fd, key);
                }
            }
        }
        if ev == 0 {
            continue;
        }
        let mut rec = [0u8; 12];
        rec[0..4].copy_from_slice(&ev.to_le_bytes());
        rec[4..12].copy_from_slice(&data.to_le_bytes());
        copy_to_user(space, out + n as u64 * 12, &rec)?;
        n += 1;
        if want & (1 << 30) != 0 {
            // EPOLLONESHOT: reported once, then quiet until re-armed with EPOLL_CTL_MOD
            if let Some(Some(e)) = l.epolls.get_mut(ep) {
                e.items[k].1 = 0;
            }
        }
    }
    Ok(n as i64)
}

fn epoll_index(l: &Linux, epfd: u64) -> Result<usize, i64> {
    match file_of(l, epfd).map(|f| f.kind) {
        Some(Kind::Epoll(i)) => Ok(i),
        Some(_) => Err(EINVAL_),
        None => Err(EBADF),
    }
}

// --- Network (ADR-0022 N2) -------------------------------------------------------------

const EPERM_: i64 = -1;
const EAFNOSUPPORT: i64 = -97;
const ENOTSOCK: i64 = -88;
const EINPROGRESS: i64 = -115;
const ECONNREFUSED: i64 = -111;
const ENOTCONN: i64 = -107;
const EISCONN: i64 = -106;
const EPIPE: i64 = -32;

fn dotted4(h: &str) -> Option<[u8; 4]> {
    let mut o = [0u8; 4];
    let mut it = h.split('.');
    for b in o.iter_mut() {
        *b = it.next()?.parse().ok()?;
    }
    it.next().is_none().then_some(o)
}

/// The names (not addresses) in the allow-list, in order: name k answers as 100.64.0.(k+1).
fn net_names(l: &Linux) -> Vec<String> {
    let mut v: Vec<String> = Vec::new();
    for (h, _) in &l.net {
        if dotted4(h).is_none() && !v.contains(h) {
            v.push(h.clone());
        }
    }
    v
}

/// /etc/hosts for the program: its allowed names, at stand-in addresses. Name lookups never
/// leave the cell: there is no name server, so other names simply don't exist.
fn etc_hosts(l: &Linux) -> String {
    let mut t = String::from("127.0.0.1 localhost\n");
    for (k, n) in net_names(l).iter().enumerate() {
        t.push_str(&alloc::format!("100.64.0.{} {}\n", k + 1, n));
    }
    t
}

/// Which allowed host an address and port stand for, if any.
fn allowed_host(l: &Linux, ip: [u8; 4], port: u16) -> Option<String> {
    let host = if ip[0] == 100 && ip[1] == 64 && ip[2] == 0 && ip[3] >= 1 {
        net_names(l).get(ip[3] as usize - 1)?.clone()
    } else {
        alloc::format!("{}.{}.{}.{}", ip[0], ip[1], ip[2], ip[3])
    };
    if net::POLICY_OFF.load(Ordering::Relaxed) {
        return Some(host); // negative control: no allow-list
    }
    l.net
        .iter()
        .any(|(h, p)| *h == host && *p == port)
        .then_some(host)
}

fn sock_of(l: &mut Linux, fd: u64) -> Result<&mut Sock, i64> {
    let f = l
        .files
        .get_mut(fd as usize)
        .and_then(|x| x.as_mut())
        .ok_or(EBADF)?;
    f.sock.as_mut().ok_or(ENOTSOCK)
}

fn is_socket(l: &Linux, fd: u64) -> bool {
    l.files
        .get(fd as usize)
        .and_then(|x| x.as_ref())
        .is_some_and(|f| f.sock.is_some())
}

/// Wait for the network up to `us` microseconds. Waiting isn't CPU time: the program's CPU
/// budget moves on by the time spent.
fn net_wait(us: u64) {
    let t0 = time::now_us();
    net::wait_a_bit(us);
    DEADLINE_US.fetch_add(time::now_us() - t0, Ordering::Relaxed);
}

const CONNECT_TIMEOUT_US: u64 = 20_000_000;
const BLOCK_LIMIT_US: u64 = 60_000_000;

/// Readiness of a socket for poll: (readable, writable, error/hang-up bits).
fn readiness(c: net::Conn) -> (bool, bool, i16) {
    match net::readiness(c) {
        Ok((st, r, w)) => match st {
            net::ST_OPEN => (r, w, 0),
            net::ST_CLOSED => (true, false, 0x10),
            net::ST_FAILED | net::ST_NONE => (true, false, 0x18),
            _ => (false, false, 0),
        },
        Err(_) => (true, false, 0x18),
    }
}

// --- Processes (ADR-0022): fork, exec of the cell's own signed programs, wait -------------

/// Forked children map their parent's pages read-only until they write: (va → the rights
/// the page really has). Kept by address space, outside the process table, so the page-fault
/// path can copy a page without it.
static COW: crate::sync::SpinLock<Vec<(u64, alloc::collections::BTreeMap<u64, u64>)>> =
    crate::sync::SpinLock::new(Vec::new());

fn cow_set(space: Space, va: u64, flags: u64) {
    let mut t = COW.lock();
    let i = match t.iter().position(|(r, _)| *r == space.root) {
        Some(i) => i,
        None => {
            t.push((space.root, alloc::collections::BTreeMap::new()));
            t.len() - 1
        }
    };
    t[i].1.insert(va, flags);
}

fn cow_release(space: Space) {
    COW.lock().retain(|(r, _)| *r != space.root);
}

/// A write to a page shared since a fork: the writer gets its own copy (or, if the other
/// side already copied it, the page simply becomes writable again).
pub fn cow_fault(space: Space, addr: u64) -> bool {
    let va = addr & !(PAGE - 1);
    let flags = {
        let mut t = COW.lock();
        let Some((_, m)) = t.iter_mut().find(|(r, _)| *r == space.root) else {
            return false;
        };
        let Some(f) = m.remove(&va) else { return false };
        f
    };
    let Some(m) = space.translate(va) else {
        return false;
    };
    let frame = m.phys & !(PAGE - 1);
    if super::frame_users(frame) <= 1 {
        let _ = space.unmap(va);
        return space.map(va, frame, flags).is_ok();
    }
    let mut page = alloc::vec![0u8; PAGE as usize];
    unsafe {
        core::ptr::copy_nonoverlapping(
            phys_to_virt(frame) as *const u8,
            page.as_mut_ptr(),
            PAGE as usize,
        )
    };
    let _ = space.unmap(va);
    super::release_frame(frame); // one user fewer (never the last: others still map it)
    map_fresh(space, va, flags, &page).is_ok()
}

/// Start the family bookkeeping (the cell's program is process 0) the first time it's needed.
fn ensure_family(p: &mut Proc) {
    let pid = p.pid;
    let l = p.linux.as_mut().unwrap();
    if l.procs.is_empty() {
        l.procs.push(PInfo {
            pid,
            parent: None,
            state: PState::Running,
            shares: false,
            pgid: pid,
            sid: pid,
            exe: None,
        });
        l.swaps.push(Swap::default());
        l.cur = 0;
    }
}

/// Make process `k` the running one: its tables into `Linux` and `Proc`, the old one's out.
fn enter(p: &mut Proc, k: usize) {
    let Proc {
        linux,
        space,
        heap_next,
        heap_used,
        ..
    } = p;
    let l = linux.as_mut().unwrap();
    if l.cur == k || k >= l.swaps.len() {
        return;
    }
    let cur = l.cur;
    use core::mem::take;
    l.swaps[cur] = Swap {
        files: take(&mut l.files),
        dirs: take(&mut l.dirs),
        epolls: take(&mut l.epolls),
        brk_start: l.brk_start,
        brk: l.brk,
        code: take(&mut l.code),
        actions: take(&mut l.actions),
        space: Some(*space),
        heap_next: *heap_next,
        heap_used: *heap_used,
        cwd: take(&mut l.cwd),
    };
    let n = take(&mut l.swaps[k]);
    l.files = n.files;
    l.dirs = n.dirs;
    l.epolls = n.epolls;
    l.brk_start = n.brk_start;
    l.brk = n.brk;
    l.code = n.code;
    l.actions = n.actions;
    l.cwd = n.cwd;
    if let Some(sp) = n.space {
        *space = sp;
    }
    *heap_next = n.heap_next;
    *heap_used = n.heap_used;
    l.cur = k;
}

/// With process `k`'s descriptor tables in place (for checking what its threads wait on).
fn with_tables<R>(l: &mut Linux, k: usize, f: impl FnOnce(&Linux) -> R) -> R {
    if k == l.cur || k >= l.swaps.len() {
        return f(l);
    }
    core::mem::swap(&mut l.files, &mut l.swaps[k].files);
    core::mem::swap(&mut l.epolls, &mut l.swaps[k].epolls);
    let r = f(l);
    core::mem::swap(&mut l.files, &mut l.swaps[k].files);
    core::mem::swap(&mut l.epolls, &mut l.swaps[k].epolls);
    r
}

/// A frame the running process no longer maps: freed unless another process maps it too.
fn release_frame(_l: &mut Linux, frame: u64) {
    super::release_frame(frame);
}

/// Process `k` (a vfork child) stops running on its parent's memory.
fn stop_borrowing(l: &mut Linux, k: usize) {
    l.procs[k].shares = false;
}

/// Has the vfork child `k` let go of its parent's memory (so the parent can go on)?
fn released(l: &Linux, k: usize) -> bool {
    l.procs
        .get(k)
        .is_none_or(|i| !i.shares || i.state != PState::Running)
}

/// End process `k` of the family (not process 0: that ends the whole run) with wait
/// status `status`: close its files, free its memory, make it a zombie for its parent and
/// tell the parent (SIGCHLD). The caller makes sure process `k` isn't the one swapped in.
fn end_process(l: &mut Linux, k: usize, status: u32) {
    let Some(info) = l.procs.get(k) else { return };
    if info.state != PState::Running || k == 0 {
        return;
    }
    let swap = core::mem::take(&mut l.swaps[k]);
    // Its threads stop.
    l.others.retain(|t| t.proc != k);
    // Its descriptors close (pipe ends count down, so readers see the end).
    for f in swap.files.into_iter().flatten() {
        match f.kind {
            Kind::PipeR(_) | Kind::PipeW(_) | Kind::Pair(..) => release_pipe_ends(l, f.kind),
            _ => {}
        }
        // A private-folder file it changed and nobody else holds: saved at the family's next
        // system call (the store is reached only unlocked).
        if let Some(h) = f.home {
            if alloc::sync::Arc::strong_count(&h) == 1 {
                let mut g = h.lock();
                if g.dirty && !g.key.is_empty() && l.unsaved.len() < 64 {
                    g.dirty = false;
                    l.unsaved.push((g.key.clone(), core::mem::take(&mut g.buf)));
                }
            }
        }
    }
    // Its memory.
    let shares = l.procs[k].shares;
    if let Some(sp) = swap.space {
        if !shares {
            lazy_release(sp);
            cow_release(sp);
            super::destroy(sp);
        }
    }
    stop_borrowing(l, k);
    l.procs[k].state = PState::Zombie(status);
    // SIGCHLD to the parent (to one of its threads not running now, or the running one).
    if let Some(pk) = l.procs[k].parent {
        // A waiting thread of the parent first (the running thread may be the child's own,
        // ending now); else the parent's running thread.
        if let Some(t) = l
            .others
            .iter_mut()
            .find(|t| t.proc == pk && t.wait != Wait::Exited)
        {
            t.sigpending |= bit(17);
        } else if pk == l.cur {
            l.sigpending |= bit(17);
        }
    }
}

/// The running thread's process ends (exit_group, or its last thread exits) with `status`.
/// Process 0 ending ends the run (Err(EXIT)); a child process becomes a zombie and another
/// thread runs (Err(SWITCH)).
fn exit_process(p: &mut Proc, status: u32) -> i64 {
    let k = p.linux.as_ref().unwrap().cur;
    if k == 0 || p.linux.as_ref().unwrap().procs.is_empty() {
        EXIT_CODE.store(
            ((status >> 8) & 0xFF) as u64
                | if status & 0x7F != 0 {
                    128 + (status & 0x7F) as u64
                } else {
                    0
                },
            Ordering::Relaxed,
        );
        return i64::MIN + 2;
    }
    // Leave the dying process's page tables before they go.
    unsafe { vmm::kernel_space().activate() };
    let parent = p.linux.as_ref().unwrap().procs[k].parent.unwrap_or(0);
    enter(p, parent);
    let l = p.linux.as_mut().unwrap();
    end_process(l, k, status);
    l.pending = Some(Wait::Exited);
    SWITCH
}

/// Read a NULL-terminated array of strings (argv / envp) from the program.
fn read_strings(space: Space, ptr: u64, total: &mut usize) -> Result<Vec<String>, i64> {
    let mut out = Vec::new();
    if ptr == 0 {
        return Ok(out);
    }
    for i in 0..MAX_ARGS as u64 {
        let p = u64::from_le_bytes(copy_from_user(space, ptr + i * 8, 8)?.try_into().unwrap());
        if p == 0 {
            return Ok(out);
        }
        let s = read_path(space, p).map_err(|_| EFAULT_)?;
        *total += s.len() + 1;
        if *total > MAX_ARG_BYTES {
            return Err(-7); // E2BIG
        }
        out.push(s);
    }
    Err(-7)
}

/// Which signed program a path names: the cell's own files (`/cell/...`) or the runtime's
/// tools (`/bin/x`, `/usr/bin/x` from the runtime cell's `bin/`). Anything else, notably
/// files the app wrote itself, is never run: NOVA runs only signed code.
/// The runtime's own tool `t`, or one of BusyBox's commands (BusyBox picks by argv[0]).
fn runtime_tool(t: &str) -> Option<&'static [u8]> {
    if t.is_empty() || t.contains('/') || t == "applets" {
        return None;
    }
    cells::read(&alloc::format!("{}/bin/{}", RUNTIME_CELL, t)).or_else(|| {
        let list = cells::read(&alloc::format!("{}/bin/applets", RUNTIME_CELL))?;
        let known = core::str::from_utf8(list).ok()?.lines().any(|x| x == t);
        known
            .then(|| cells::read(&alloc::format!("{}/bin/busybox", RUNTIME_CELL)))
            .flatten()
    })
}

/// /bin/x, /usr/bin/x, /sbin/x, /usr/sbin/x → x.
fn tool_name(path: &str) -> Option<&str> {
    path.strip_prefix("/usr/bin/")
        .or_else(|| path.strip_prefix("/bin/"))
        .or_else(|| path.strip_prefix("/usr/sbin/"))
        .or_else(|| path.strip_prefix("/sbin/"))
}

fn exec_target(p: &Proc, space: Space, path: &str) -> Result<&'static [u8], i64> {
    let own = p
        .linux
        .as_ref()
        .and_then(|l| l.procs.get(l.cur))
        .and_then(|i| i.exe.as_ref())
        .map(|e| e.0);
    let bytes = if path == "/proc/self/exe" || path == "/proc/thread-self/exe" {
        // The program this process runs: runtimes start copies of themselves this way (Bun
        // runs ripgrep so, BusyBox its applets).
        own.or_else(|| super::program_elf(&p.name))
    } else if path == "/cell/app.elf" {
        // The cell's program (another cell's when its manifest names one with `program`).
        super::program_elf(&p.name)
    } else if let Some(rel) = path.strip_prefix("/cell/") {
        if rel.is_empty() || rel.contains("..") || rel == "manifest.toml" {
            return Err(EACCES_);
        }
        cells::read(&alloc::format!("{}/{}", p.name, rel))
    } else if let Some(t) = path
        .strip_prefix("/usr/bin/")
        .or_else(|| path.strip_prefix("/bin/"))
        .or_else(|| path.strip_prefix("/usr/sbin/"))
        .or_else(|| path.strip_prefix("/sbin/"))
    {
        if t.is_empty() || t.contains('/') {
            return Err(ENOENT);
        }
        runtime_tool(t)
    } else {
        None
    };
    match bytes {
        Some(b) => Ok(b),
        None => {
            // A file that exists but isn't signed program code (the app's own folder, say).
            let _ = space;
            if path.starts_with("/home/") || !path.starts_with('/') || path.starts_with("/tmp/") {
                Err(EACCES_)
            } else {
                Err(ENOENT)
            }
        }
    }
}

/// execve: replace the running process's program with a signed one. Returns the start-up
/// registers (the caller resumes the thread there).
fn exec(
    p: &mut Proc,
    space: Space,
    path_ptr: u64,
    argv_ptr: u64,
    envp_ptr: u64,
) -> Result<Ctx, i64> {
    if p.caps & super::CAP_PROCESSES == 0 {
        return Err(ENOSYS_);
    }
    let path = path_at(p, space, path_ptr)?;
    let mut total = 0;
    let mut argv = read_strings(space, argv_ptr, &mut total)?;
    let envp = read_strings(space, envp_ptr, &mut total)?;
    let mut elf = exec_target(p, space, &path)?;
    let mut exe_path = path.clone();
    // A script: "#!interpreter [arg]" (one level).
    if elf.starts_with(b"#!") {
        let line_end = elf
            .iter()
            .position(|&b| b == b'\n')
            .unwrap_or(elf.len())
            .min(256);
        let line = core::str::from_utf8(&elf[2..line_end])
            .map_err(|_| -8i64)?
            .trim();
        let mut it = line.splitn(2, ' ');
        let interp = it.next().unwrap_or("");
        let opt = it.next().map(|x| String::from(x.trim()));
        let ielf = exec_target(p, space, interp)?;
        let mut a = alloc::vec![String::from(interp)];
        if let Some(o) = opt {
            a.push(o);
        }
        a.push(path.clone());
        a.extend(argv.into_iter().skip(1));
        argv = a;
        elf = ielf;
        exe_path = String::from(interp);
    }
    if !elf.starts_with(b"\x7fELF") {
        return Err(-8); // ENOEXEC
    }
    if argv.is_empty() {
        argv.push(path.clone());
    }
    let img = super::linux_image(elf, &argv, &envp).map_err(|_| -8i64)?;
    // The point of no return: the old program goes.
    ensure_family(p);
    let k = p.linux.as_ref().unwrap().cur;
    let old = p.space;
    unsafe { vmm::kernel_space().activate() };
    {
        let l = p.linux.as_mut().unwrap();
        let shares = l.procs[k].shares;
        if !shares {
            lazy_release(old);
            cow_release(old);
            super::destroy(old);
        }
        stop_borrowing(l, k);
        // Files marked close-on-exec close; handlers reset (ignored signals stay ignored).
        let doomed: Vec<u64> = l
            .files
            .iter()
            .enumerate()
            .filter(|(_, f)| f.as_ref().is_some_and(|f| f.cloexec))
            .map(|(i, _)| i as u64)
            .collect();
        for fd in doomed {
            if close_simple(l, fd).is_err() {
                l.files[fd as usize] = None; // a socket or unsaved file: just dropped
            }
        }
        for a in l.actions.iter_mut() {
            if a.handler > 1 {
                *a = SigAction::default();
            }
        }
        l.altstack = (0, 0);
        l.fs_base = 0;
        l.clear_tid = 0;
        l.brk_start = img.brk;
        l.brk = img.brk;
        l.code = img.code;
        l.others.retain(|t| t.proc != k); // other threads of the old program end
        let exe_path = if exe_path.starts_with("/proc/") {
            l.procs[k]
                .exe
                .as_ref()
                .map_or_else(|| String::from("/cell/app.elf"), |e| e.1.clone())
        } else {
            exe_path
        };
        l.procs[k].exe = Some((elf, exe_path));
    }
    p.space = img.space;
    p.heap_next = HEAP_REGION + (random::u64() % (1 << 18)) * PAGE;
    p.heap_used = 0;
    unsafe { img.space.activate() };
    Ok(Ctx {
        rip: img.rip,
        rsp: img.rsp,
        rflags: 0x202,
        ..Default::default()
    })
}

/// fork / vfork / clone without CLONE_VM's thread semantics: a new process in the family.
/// `shared`: the child runs on the parent's memory itself (vfork, posix_spawn) until it runs
/// another program; otherwise it maps the parent's pages read-only and copies on write.
/// Either way the calling thread waits until the child runs another program or ends.
fn fork(
    p: &mut Proc,
    space: Space,
    f: &SyscallFrame,
    shared: bool,
    stack: u64,
    flags: u64,
) -> Result<i64, i64> {
    if p.caps & super::CAP_PROCESSES == 0 {
        return Err(ENOSYS_);
    }
    ensure_family(p);
    let running = p
        .linux
        .as_ref()
        .unwrap()
        .procs
        .iter()
        .filter(|i| i.state == PState::Running)
        .count();
    if running >= MAX_PROCS {
        return Err(EAGAIN);
    }
    let parent_k = p.linux.as_ref().unwrap().cur;
    // The child's memory: every page shared, read-only on both sides until one writes.
    let child_space = if shared {
        space
    } else {
        let cs = super::new_user_space().map_err(|_| -12i64)?;
        // Pages still shared from an earlier fork are read-only now but writable really.
        let pending: alloc::collections::BTreeMap<u64, u64> = COW
            .lock()
            .iter()
            .find(|(r, _)| *r == space.root)
            .map(|(_, m)| m.clone())
            .unwrap_or_default();
        for (va, pte) in super::user_pages(space) {
            let frame = pte & vmm::ADDR_MASK;
            let fl = pending
                .get(&va)
                .copied()
                .unwrap_or(pte & (USER | WRITABLE | NO_EXECUTE));
            let ro = fl & !WRITABLE;
            if cs.map(va, frame, ro).is_err() {
                super::destroy(cs);
                return Err(-12);
            }
            super::share_frame(frame);
            if fl & WRITABLE != 0 {
                cow_set(cs, va, fl);
                let _ = space.unmap(va);
                let _ = space.map(va, frame, ro);
                cow_set(space, va, fl);
            }
        }
        unsafe { space.activate() }; // the parent's old writable mappings leave the TLB
                                     // Reserved-but-untouched memory stays reserved in the child.
        let (regions, files) = with_lazy(space, |z| (z.regions.clone(), z.files.clone()));
        with_lazy(cs, |z| {
            z.regions = regions;
            z.files = files;
        });
        cs
    };
    let l = p.linux.as_mut().unwrap();
    if l.next_tid == 0 {
        l.next_tid = p.pid * 1000 + 1;
    }
    let pid = l.next_tid;
    l.next_tid += 1;
    // Descriptors: copies (pipes count their ends); ones that can't be shared stay behind.
    let mut files = Vec::new();
    for fd in 0..l.files.len() as u64 {
        files.push(if file_of(l, fd).is_some() {
            dup_file(l, fd).ok().map(|mut x| {
                x.cloexec = file_of(l, fd).is_some_and(|o| o.cloexec);
                x
            })
        } else {
            None
        });
    }
    let k = l.procs.len();
    let (pgid, sid) = (l.procs[parent_k].pgid, l.procs[parent_k].sid);
    let exe = l.procs[parent_k].exe.clone();
    l.procs.push(PInfo {
        pid,
        parent: Some(parent_k),
        state: PState::Running,
        shares: shared,
        pgid,
        sid,
        exe,
    });
    l.swaps.push(Swap {
        files,
        dirs: Vec::new(),
        epolls: Vec::new(),
        brk_start: l.brk_start,
        brk: l.brk,
        code: l.code.clone(),
        actions: l.actions.clone(),
        space: Some(child_space),
        heap_next: p.heap_next,
        heap_used: 0,
        cwd: l.cwd.clone(),
    });
    l.processes_made += 1;
    // The child's one thread: where the parent was, with fork returning 0.
    let mut ctx = frame_ctx(f, 0);
    if stack != 0 {
        ctx.rsp = stack;
    }
    let fs_base = if flags & 0x80000 != 0 {
        f.r8
    } else {
        l.fs_base
    };
    let clear_tid = if flags & 0x200000 != 0 { f.r10 } else { 0 };
    let sigmask = l.sigmask;
    l.others.push(Thread {
        tid: pid,
        ctx,
        fx: clean_fx(),
        fs_base,
        clear_tid,
        wait: Wait::Ready,
        sigmask,
        sigpending: 0,
        altstack: (0, 0),
        proc: k,
        suspend_mask: None,
    });
    if flags & 0x100000 != 0 && f.rdx != 0 {
        copy_to_user(space, f.rdx, &pid.to_le_bytes())?; // CLONE_PARENT_SETTID
    }
    if flags & 0x1000000 != 0 && f.r10 != 0 {
        // CLONE_CHILD_SETTID: in the child's memory (its own copy of that page).
        if !shared {
            cow_fault(child_space, f.r10);
        }
        let _ = poke(child_space, f.r10, &pid.to_le_bytes());
    }
    if shared {
        // vfork / posix_spawn: the child runs on this memory: wait until it lets go.
        l.pending = Some(Wait::Vfork { child: k });
        return Err(SWITCH);
    }
    start_slicing();
    Ok(pid as i64)
}

/// wait4(pid, status, options): collect an ended child.
fn wait_child(
    p: &mut Proc,
    space: Space,
    want: i64,
    status_ptr: u64,
    options: u64,
) -> Result<i64, i64> {
    ensure_family(p);
    let l = p.linux.as_mut().unwrap();
    let me = l.cur;
    let pid = if want > 0 { Some(want as u32) } else { None };
    let mine: Vec<usize> = (0..l.procs.len())
        .filter(|&k| l.procs[k].parent == Some(me) && pid.is_none_or(|x| l.procs[k].pid == x))
        .collect();
    if mine.iter().all(|&k| l.procs[k].state == PState::Reaped) {
        return Err(-10); // ECHILD
    }
    if let Some(&k) = mine
        .iter()
        .find(|&&k| matches!(l.procs[k].state, PState::Zombie(_)))
    {
        let PState::Zombie(st) = l.procs[k].state else {
            unreachable!()
        };
        l.procs[k].state = PState::Reaped;
        if status_ptr != 0 {
            copy_to_user(space, status_ptr, &st.to_le_bytes())?;
        }
        return Ok(l.procs[k].pid as i64);
    }
    if options & 1 != 0 {
        return Ok(0); // WNOHANG
    }
    Err(block(l, Cond::Child { of: me, pid }, 0))
}

// --- Signals ---------------------------------------------------------------------------

pub enum Delivery {
    None,
    Delivered,
    /// The default action ends the program (exit code and message are set).
    End,
}

/// Is a signal waiting that the running thread doesn't block?
pub fn signal_due(p: &Proc) -> bool {
    p.linux
        .as_ref()
        .is_some_and(|l| l.sigpending & !l.sigmask != 0)
}

/// Raise `sig` for the running thread.
fn raise(l: &mut Linux, sig: u64) {
    if (1..=64).contains(&sig) {
        l.sigpending |= bit(sig);
    }
}

/// Deliver the first pending, unblocked signal to the thread whose registers are `ctx` and
/// whose SIMD state is `fx`: build Linux's signal frame on its stack and point it at the
/// handler. Ignored signals are dropped; a default action that ends the program says so.
/// The next signal due would end a child process (not the family's first): that must
/// happen on the thread-switch path, which ends just that process (see `switch`).
pub fn child_would_end(p: &mut Proc) -> bool {
    let Some(l) = p.linux.as_mut() else {
        return false;
    };
    let due = l.sigpending & !l.sigmask;
    if l.cur == 0 || due == 0 {
        return false;
    }
    let sig = due.trailing_zeros() as u64 + 1;
    let act = l.actions[sig as usize];
    let ends = !(act.handler == SIG_IGN || (act.handler == 0 && !default_ends(sig)))
        && (act.handler == 0 || act.flags & SA_SIGINFO_RESTORER == 0);
    if ends {
        l.pending = Some(Wait::Ready); // the thread gives up the CPU, ready to run
    }
    ends
}

pub fn deliver(p: &mut Proc, space: Space, ctx: &mut Ctx, fx: &[u8; FX_MAX]) -> Delivery {
    loop {
        let Some(l) = p.linux.as_mut() else {
            return Delivery::None;
        };
        let due = l.sigpending & !l.sigmask;
        if due == 0 {
            return Delivery::None;
        }
        let sig = due.trailing_zeros() as u64 + 1;
        l.sigpending &= !bit(sig);
        let act = l.actions[sig as usize];
        if act.handler == SIG_IGN || (act.handler == 0 && !default_ends(sig)) {
            continue;
        }
        if act.handler == 0 || act.flags & SA_SIGINFO_RESTORER == 0 {
            // Default action, or a handler without a way back (Linux requires a restorer).
            EXIT_CODE.store(128 + sig, Ordering::Relaxed);
            if p.exit_message.is_none() {
                p.exit_message = Some(alloc::format!(
                    "ended by signal {} ({})",
                    sig,
                    sig_name(sig)
                ));
            }
            return Delivery::End;
        }
        // Where the frame goes: the alternate stack if asked for and not already on it.
        let (alt_sp, alt_size) = l.altstack;
        let on_alt = alt_size != 0 && ctx.rsp > alt_sp && ctx.rsp <= alt_sp + alt_size;
        let mut sp = if act.flags & SA_ONSTACK != 0 && alt_size != 0 && !on_alt {
            alt_sp + alt_size
        } else {
            ctx.rsp.wrapping_sub(128)
        };
        // The SIMD state, as Linux lays it out: an XSAVE area with its software bytes and the
        // closing magic word (glibc and the program read it back), or an FXSAVE image.
        let xcr0 = XSAVE_FEATURES.load(Ordering::Relaxed);
        let size = FX_SIZE.load(Ordering::Relaxed) as usize;
        let mut fp = alloc::vec![0u8; if xcr0 != 0 { size + 4 } else { 512 }];
        fp[..512].copy_from_slice(&fx[..512]);
        if xcr0 != 0 {
            fp[512..size].copy_from_slice(&fx[512..size]);
            fp[464..468].copy_from_slice(&FP_XSTATE_MAGIC1.to_le_bytes());
            fp[468..472].copy_from_slice(&((size + 4) as u32).to_le_bytes()); // extended_size
            fp[472..480].copy_from_slice(&xcr0.to_le_bytes()); // xfeatures
            fp[480..484].copy_from_slice(&(size as u32).to_le_bytes()); // xstate_size
            fp[size..size + 4].copy_from_slice(&FP_XSTATE_MAGIC2.to_le_bytes());
        }
        sp = (sp - fp.len() as u64) & !63;
        let fx_at = sp;
        const FRAME: u64 = 8 + 304 + 128;
        sp = ((sp - FRAME) & !15) - 8; // the handler starts as if called: (rsp + 8) % 16 == 0
        let uc = sp + 8;
        let info = uc + 304;
        let mut f = [0u8; FRAME as usize];
        f[0..8].copy_from_slice(&act.restorer.to_le_bytes());
        // ucontext: flags, link, uc_stack, mcontext, sigmask.
        let o = 8;
        if xcr0 != 0 {
            f[o..o + 8].copy_from_slice(&1u64.to_le_bytes()); // UC_FP_XSTATE
        }
        f[o + 16..o + 24].copy_from_slice(&alt_sp.to_le_bytes());
        f[o + 24..o + 28].copy_from_slice(
            &(if alt_size == 0 {
                2u32
            } else if on_alt {
                1
            } else {
                0
            })
            .to_le_bytes(),
        );
        f[o + 32..o + 40].copy_from_slice(&alt_size.to_le_bytes());
        let m = o + 40;
        let regs = [
            ctx.r8, ctx.r9, ctx.r10, ctx.r11, ctx.r12, ctx.r13, ctx.r14, ctx.r15, ctx.rdi, ctx.rsi,
            ctx.rbp, ctx.rbx, ctx.rdx, ctx.rax, ctx.rcx, ctx.rsp, ctx.rip, ctx.rflags,
        ];
        for (k, v) in regs.iter().enumerate() {
            f[m + k * 8..m + k * 8 + 8].copy_from_slice(&v.to_le_bytes());
        }
        f[m + 144..m + 146].copy_from_slice(&0x23u16.to_le_bytes()); // cs
        f[m + 150..m + 152].copy_from_slice(&0x1Bu16.to_le_bytes()); // ss
                                                                     // The mask to restore after the handler: the one from before rt_sigsuspend, if any.
        let back = l.suspend_mask.take().unwrap_or(l.sigmask);
        f[m + 176..m + 184].copy_from_slice(&back.to_le_bytes()); // oldmask
        f[m + 184..m + 192].copy_from_slice(&fx_at.to_le_bytes()); // fpstate
        f[o + 296..o + 304].copy_from_slice(&back.to_le_bytes()); // uc_sigmask
                                                                  // siginfo: signo, errno, code (SI_TKILL), pid.
        let i = 8 + 304;
        f[i..i + 4].copy_from_slice(&(sig as i32).to_le_bytes());
        f[i + 8..i + 12].copy_from_slice(&(-6i32).to_le_bytes());
        f[i + 16..i + 20].copy_from_slice(&(p.pid as i32).to_le_bytes());
        if copy_to_user(space, fx_at, &fp).is_err() || copy_to_user(space, sp, &f).is_err() {
            // No room for the frame: Linux ends the program with SIGSEGV.
            EXIT_CODE.store(128 + 11, Ordering::Relaxed);
            p.exit_message = Some(alloc::format!(
                "couldn't deliver signal {} (no stack room): ended",
                sig
            ));
            return Delivery::End;
        }
        let l = p.linux.as_mut().unwrap();
        l.sigmask |= act.mask
            | if act.flags & SA_NODEFER == 0 {
                bit(sig)
            } else {
                0
            };
        l.sigmask &= !UNBLOCKABLE;
        if act.flags & SA_RESETHAND != 0 {
            l.actions[sig as usize] = SigAction::default();
        }
        l.signals_delivered += 1;
        ctx.rsp = sp;
        ctx.rip = act.handler;
        ctx.rdi = sig;
        ctx.rsi = info;
        ctx.rdx = uc;
        ctx.rax = 0;
        ctx.rflags &= !0x400; // DF clear on entry, as the ABI requires
        return Delivery::Delivered;
    }
}

/// rt_sigreturn: the handler returned (its `ret` popped the restorer address): restore the
/// registers, mask and SIMD state saved in the frame. The program wrote that frame, so every
/// value is checked: user addresses only, user flags only.
pub fn sigreturn(p: &mut Proc, space: Space, rsp: u64) -> Result<(Ctx, [u8; FX_MAX]), i64> {
    let uc = rsp; // the frame started 8 bytes below: [restorer][ucontext...]
    let raw = copy_from_user(space, uc, 304)?;
    let q = |k: usize| u64::from_le_bytes(raw[40 + k * 8..48 + k * 8].try_into().unwrap());
    let ctx = Ctx {
        r8: q(0),
        r9: q(1),
        r10: q(2),
        r11: q(3),
        r12: q(4),
        r13: q(5),
        r14: q(6),
        r15: q(7),
        rdi: q(8),
        rsi: q(9),
        rbp: q(10),
        rbx: q(11),
        rdx: q(12),
        rax: q(13),
        rcx: q(14),
        rsp: q(15),
        rip: q(16),
        rflags: q(17) & 0xCD5,
    };
    if !is_canonical_user(ctx.rip) || !is_canonical_user(ctx.rsp) {
        return Err(EFAULT_);
    }
    let fpstate = q(23);
    let mut fx = [0u8; FX_MAX];
    if fpstate != 0 {
        fx[..512].copy_from_slice(&copy_from_user(space, fpstate, 512)?);
        // MXCSR reserved bits set would fault in the kernel's restore: keep them clear.
        let mx = u32::from_le_bytes(fx[24..28].try_into().unwrap()) & 0xFFFF;
        fx[24..28].copy_from_slice(&mx.to_le_bytes());
        fx[28..32].copy_from_slice(&0xFFFFu32.to_le_bytes());
        let xcr0 = XSAVE_FEATURES.load(Ordering::Relaxed);
        if xcr0 != 0 {
            // The extended state is taken only if the frame says it holds it, exactly as this
            // CPU lays it out. The header that steers XRSTOR is always NOVA's own: the x87
            // and SSE parts from the legacy area, AVX only if the frame says it is in use.
            let size = FX_SIZE.load(Ordering::Relaxed) as usize;
            let w = |a: usize| u32::from_le_bytes(fx[a..a + 4].try_into().unwrap());
            let mut bv = 0b11u64;
            if w(464) == FP_XSTATE_MAGIC1 && w(468) as usize == size + 4 && w(480) as usize == size
            {
                let ext = copy_from_user(space, fpstate + 512, (size - 512 + 4) as u64)?;
                if u32::from_le_bytes(ext[size - 512..].try_into().unwrap()) == FP_XSTATE_MAGIC2 {
                    let user_bv = u64::from_le_bytes(ext[0..8].try_into().unwrap());
                    fx[576..size].copy_from_slice(&ext[64..size - 512]);
                    bv |= user_bv & xcr0;
                }
            }
            fx[464..512].fill(0);
            fx[512..576].fill(0);
            fx[512..520].copy_from_slice(&bv.to_le_bytes());
        }
    } else {
        fx.copy_from_slice(&p.fx.0);
    }
    let mask = u64::from_le_bytes(raw[296..304].try_into().unwrap());
    let l = p.linux.as_mut().unwrap();
    l.sigmask = mask & !UNBLOCKABLE;
    Ok((ctx, fx))
}

/// The software bytes that mark an XSAVE area in a signal frame (Linux's values).
const FP_XSTATE_MAGIC1: u32 = 0x4650_5853;
const FP_XSTATE_MAGIC2: u32 = 0x4650_5845;

/// The store namespace of a Linux app's private folder.
/// Files a dead child process left changed: the caller saves them, unlocked.
pub fn take_unsaved(p: &mut Proc) -> Vec<(String, Vec<u8>)> {
    p.linux
        .as_mut()
        .map(|l| core::mem::take(&mut l.unsaved))
        .unwrap_or_default()
}

/// Save them (the store is reached here, with the process table unlocked).
pub fn save_unsaved(ns: &str, files: Vec<(String, Vec<u8>)>) {
    for (key, data) in files {
        if crate::storage::put(ns, &key, &data).is_ok() {
            touch(ns, &key, None);
        }
    }
}

pub fn folder(name: &str) -> String {
    alloc::format!("linux:{}", name)
}

/// Finish a call that needed the store, with the process table unlocked. `p` is relocked
/// by the caller around `apply`.
pub fn run_later(ns: &str, l: &Later) -> Outcome {
    use crate::storage;
    match l {
        Later::Connect {
            fd,
            host,
            port,
            nonblock,
            public,
        } => {
            let c = match net::open_with(host, *port, *public) {
                Ok(c) => c,
                Err(_) => {
                    return Outcome::Connected {
                        fd: *fd,
                        conn: None,
                        result: ECONNREFUSED,
                    }
                }
            };
            if *nonblock {
                return Outcome::Connected {
                    fd: *fd,
                    conn: Some(c),
                    result: EINPROGRESS,
                };
            }
            let end = time::now_us() + CONNECT_TIMEOUT_US;
            loop {
                match net::state(c) {
                    Ok(net::ST_OPEN) | Ok(net::ST_CLOSED) => {
                        return Outcome::Connected {
                            fd: *fd,
                            conn: Some(c),
                            result: 0,
                        }
                    }
                    Ok(net::ST_FAILED) | Ok(net::ST_NONE) | Err(_) => {
                        net::close(c);
                        return Outcome::Connected {
                            fd: *fd,
                            conn: None,
                            result: ECONNREFUSED,
                        };
                    }
                    _ => {}
                }
                if time::now_us() > end {
                    net::close(c);
                    return Outcome::Connected {
                        fd: *fd,
                        conn: None,
                        result: -110,
                    };
                }
                net_wait(10_000);
            }
        }
        Later::Send {
            conn,
            data,
            nonblock,
        } => {
            let end = time::now_us() + BLOCK_LIMIT_US;
            let mut sent = 0;
            loop {
                match net::state(*conn) {
                    Ok(net::ST_OPEN) => {}
                    Ok(net::ST_CLOSED) | Ok(net::ST_FAILED) | Ok(net::ST_NONE) | Err(_) => {
                        return if sent > 0 {
                            Outcome::Ok(sent as i64)
                        } else {
                            Outcome::Err(EPIPE)
                        };
                    }
                    _ => {
                        return if *nonblock {
                            Outcome::Err(EAGAIN)
                        } else {
                            Outcome::Err(ENOTCONN)
                        }
                    }
                }
                match net::send(*conn, &data[sent..]) {
                    Ok(n) => sent += n,
                    Err(_) => {
                        return if sent > 0 {
                            Outcome::Ok(sent as i64)
                        } else {
                            Outcome::Err(EPIPE)
                        }
                    }
                }
                if sent >= data.len() || (*nonblock && sent > 0) {
                    return Outcome::Ok(sent as i64);
                }
                if *nonblock {
                    return Outcome::Err(EAGAIN);
                }
                if time::now_us() > end {
                    return if sent > 0 {
                        Outcome::Ok(sent as i64)
                    } else {
                        Outcome::Err(EAGAIN)
                    };
                }
                net_wait(5_000);
            }
        }
        Later::Recv {
            conn,
            max,
            buf,
            nonblock,
        } => {
            let end = time::now_us() + BLOCK_LIMIT_US;
            loop {
                match net::recv(*conn, *max) {
                    Ok((d, st)) => {
                        if !d.is_empty() {
                            return Outcome::Received { data: d, buf: *buf };
                        }
                        match st {
                            net::ST_CLOSED => return Outcome::Ok(0),
                            net::ST_FAILED | net::ST_NONE => return Outcome::Err(-104), // ECONNRESET
                            _ => {}
                        }
                    }
                    Err(_) => return Outcome::Err(-104),
                }
                if *nonblock {
                    return Outcome::Err(EAGAIN);
                }
                if time::now_us() > end {
                    return Outcome::Err(EAGAIN); // as with SO_RCVTIMEO: NOVA never blocks forever
                }
                net_wait(5_000);
            }
        }
        Later::Close { conn } => {
            net::close(*conn);
            Outcome::Ok(0)
        }
        Later::RepoRead { repo, what } => match repo_read(repo, what) {
            Ok(text) => Outcome::Generated { data: text },
            Err(e) => Outcome::Err(e),
        },
        Later::RepoPush {
            fd,
            repo,
            prefix,
            author,
            request,
            buf,
            n,
        } => {
            let text = match repo_push(ns, repo, prefix, author, request) {
                Ok(id) => alloc::format!("ok {}\n", id),
                Err(e) => alloc::format!("refused: {}\n", e),
            };
            Outcome::RepoDone {
                fd: *fd,
                text: text.into_bytes(),
                buf: *buf,
                n: *n,
            }
        }
        Later::EpollWait {
            epfd,
            out,
            max,
            timeout_us,
            conns,
        } => {
            let fresh = conns.iter().map(|&(i, c)| (i, c, readiness(c))).collect();
            Outcome::EpollReady {
                fresh,
                epfd: *epfd,
                out: *out,
                max: *max,
                timeout_us: *timeout_us,
            }
        }
        Later::Poll {
            fds,
            ready,
            ptr,
            timeout_us,
        } => {
            let end = timeout_us.map(|t| time::now_us().saturating_add(t));
            loop {
                let mut out: Vec<(usize, i16)> = ready.clone();
                for (i, c, want) in fds {
                    let Some(c) = c else {
                        out.push((*i, 0x20)); // POLLNVAL-ish: a socket that never connected
                        continue;
                    };
                    let (r, w, e) = readiness(*c);
                    let mut ev = e;
                    if r && want & 1 != 0 {
                        ev |= 1;
                    }
                    if w && want & 4 != 0 {
                        ev |= 4;
                    }
                    if ev != 0 {
                        out.push((*i, ev));
                    }
                }
                let n = out.iter().filter(|(_, e)| *e != 0).count();
                if n > 0 || end.is_some_and(|e| time::now_us() >= e) {
                    return Outcome::Polled {
                        revents: out,
                        ptr: *ptr,
                    };
                }
                let left = end.map_or(BLOCK_LIMIT_US, |e| e.saturating_sub(time::now_us()));
                net_wait(left.min(5_000).max(1));
            }
        }
        Later::Open { key, flags } => {
            let existing = storage::get(ns, key);
            let creating = existing.is_none();
            if creating && flags & 0x40 == 0 {
                // Maybe it's a folder.
                let pre = alloc::format!("{}/", key);
                if storage::list(ns).iter().any(|(k, _)| k.starts_with(&pre)) {
                    return Outcome::Err(EISDIR);
                }
                return Outcome::Err(ENOENT);
            }
            if !creating && flags & 0xC0 == 0xC0 {
                return Outcome::Err(EEXIST);
            }
            let buf = if flags & 0x200 != 0 && flags & 3 != 0 {
                Vec::new()
            } else {
                existing.unwrap_or_default()
            };
            if creating || (flags & 0x200 != 0 && flags & 3 != 0) {
                if is_folder(ns, key) {
                    return Outcome::Err(EISDIR);
                }
                if storage::put(ns, key, &buf).is_err() {
                    return Outcome::Err(EROFS); // no NOVA store on this machine
                }
                touch(ns, key, None);
            }
            Outcome::Opened {
                key: key.clone(),
                buf,
                flags: *flags,
            }
        }
        Later::Flush { key, data } => match storage::put(ns, key, data) {
            Ok(()) => {
                touch(ns, key, None);
                Outcome::Ok(0)
            }
            Err(_) => Outcome::Err(-28),
        },
        Later::Unlink { key } => match storage::delete(ns, key) {
            Ok(true) => {
                forget_time(ns, key);
                Outcome::Ok(0)
            }
            Ok(false) if is_folder(ns, key) => Outcome::Err(EISDIR),
            Ok(false) => Outcome::Err(ENOENT),
            Err(_) => Outcome::Err(EROFS),
        },
        Later::Rename { from, to } => {
            let Some(v) = storage::get(ns, from) else {
                return rename_folder(ns, from, to);
            };
            if is_folder(ns, to) {
                return Outcome::Err(EISDIR);
            }
            if storage::put(ns, to, &v).is_err() {
                return Outcome::Err(EROFS);
            }
            let _ = storage::delete(ns, from);
            let t = mtime_of(ns, from);
            touch(ns, to, Some(t));
            forget_time(ns, from);
            Outcome::Ok(0)
        }
        Later::Mkdir { key } => {
            if key.is_empty() || storage::get(ns, key).is_some() || is_folder(ns, key) {
                return Outcome::Err(EEXIST);
            }
            if let Some((parent, _)) = key.rsplit_once('/') {
                if storage::get(ns, parent).is_some() {
                    return Outcome::Err(ENOTDIR);
                }
                if !is_folder(ns, parent) {
                    return Outcome::Err(ENOENT);
                }
            }
            // An empty folder is kept as a marker record "<folder>/" (no value).
            match storage::put(ns, &alloc::format!("{}/", key), &[]) {
                Ok(()) => {
                    touch(ns, key, None);
                    Outcome::Ok(0)
                }
                Err(_) => Outcome::Err(EROFS),
            }
        }
        Later::Rmdir { key } => {
            if key.is_empty() {
                return Outcome::Err(-16); // EBUSY: the private folder itself
            }
            if storage::get(ns, key).is_some() {
                return Outcome::Err(ENOTDIR);
            }
            let marker = alloc::format!("{}/", key);
            let keys = storage::list(ns);
            if keys
                .iter()
                .any(|(k, _)| k.starts_with(&marker) && k.len() > marker.len())
            {
                return Outcome::Err(-39); // ENOTEMPTY
            }
            match storage::delete(ns, &marker) {
                Ok(true) => {
                    forget_time(ns, key);
                    Outcome::Ok(0)
                }
                Ok(false) => Outcome::Err(ENOENT),
                Err(_) => Outcome::Err(EROFS),
            }
        }
        Later::Link { from, to } => {
            let Some(v) = storage::get(ns, from) else {
                return Outcome::Err(if is_folder(ns, from) { EPERM_ } else { ENOENT });
            };
            if storage::get(ns, to).is_some() || is_folder(ns, to) {
                return Outcome::Err(EEXIST);
            }
            if storage::put(ns, to, &v).is_err() {
                return Outcome::Err(EROFS);
            }
            touch(ns, to, Some(mtime_of(ns, from)));
            Outcome::Ok(0)
        }
        Later::FlushDup {
            key,
            data,
            old,
            new,
            cloexec,
        } => match storage::put(ns, key, data) {
            Ok(()) => {
                touch(ns, key, None);
                Outcome::Dup {
                    old: *old,
                    new: *new,
                    cloexec: *cloexec,
                }
            }
            Err(_) => Outcome::Err(-28),
        },
        Later::Touch { key, t } => {
            if key.is_empty() || storage::get(ns, key).is_some() || is_folder(ns, key) {
                touch(ns, key, Some(*t));
                Outcome::Ok(0)
            } else {
                Outcome::Err(ENOENT)
            }
        }
        Later::Stat { key, buf, statx } => {
            if key.is_empty() {
                return Outcome::Stat {
                    st: stat_buf(Some(Kind::Directory), 4096, 1),
                    buf: *buf,
                    statx: *statx,
                };
            }
            if let Some(v) = storage::get(ns, key) {
                let st = with_mtime(
                    stat_buf(Some(Kind::Home), v.len() as u64, hash_key(key)),
                    mtime_of(ns, key),
                );
                return Outcome::Stat {
                    st,
                    buf: *buf,
                    statx: *statx,
                };
            }
            if is_folder(ns, key) {
                let st = with_mtime(
                    stat_buf(Some(Kind::Directory), 4096, hash_key(key)),
                    mtime_of(ns, key),
                );
                return Outcome::Stat {
                    st,
                    buf: *buf,
                    statx: *statx,
                };
            }
            Outcome::Err(ENOENT)
        }
        Later::List { prefix } => {
            let pre = if prefix.is_empty() {
                String::new()
            } else {
                alloc::format!("{}/", prefix)
            };
            let keys = storage::list(ns);
            if !prefix.is_empty() && keys.iter().any(|(k, _)| k == prefix) {
                return Outcome::Err(ENOTDIR);
            }
            let mut names: Vec<(String, bool)> =
                alloc::vec![(String::from("."), true), (String::from(".."), true)];
            for (k, _) in &keys {
                if let Some(rest) = k.strip_prefix(&pre) {
                    let (first, is_dir) = match rest.split_once('/') {
                        Some((f, _)) => (f, true),
                        None => (rest, false),
                    };
                    if !first.is_empty() && !names.iter().any(|(n, _)| n == first) {
                        names.push((String::from(first), is_dir));
                    }
                }
            }
            if !prefix.is_empty() && names.len() == 2 {
                return Outcome::Err(ENOENT);
            }
            names[2..].sort();
            Outcome::Listed { names }
        }
    }
}

pub enum Outcome {
    Generated {
        data: Vec<u8>,
    },
    RepoDone {
        fd: u64,
        text: Vec<u8>,
        buf: u64,
        n: usize,
    },
    EpollReady {
        fresh: Vec<(usize, net::Conn, (bool, bool, i16))>,
        epfd: u64,
        out: u64,
        max: usize,
        timeout_us: Option<u64>,
    },
    Connected {
        fd: u64,
        conn: Option<net::Conn>,
        result: i64,
    },
    Received {
        data: Vec<u8>,
        buf: u64,
    },
    Polled {
        revents: Vec<(usize, i16)>,
        ptr: u64,
    },
    Ok(i64),
    Err(i64),
    Opened {
        key: String,
        buf: Vec<u8>,
        flags: u64,
    },
    Stat {
        st: [u8; 144],
        buf: u64,
        statx: bool,
    },
    Listed {
        names: Vec<(String, bool)>,
    },
    /// dup2 onto a changed private-folder file: it was saved; now place the copy.
    Dup {
        old: u64,
        new: u64,
        cloexec: bool,
    },
}

/// Apply a finished store operation to the process (relocked). Returns the call's result.
pub fn apply(p: &mut Proc, space: Space, o: Outcome) -> i64 {
    let v = apply_inner(p, space, o);
    if let Some(l) = p.linux.as_mut() {
        // The diagnostic log shows the call's real result, not "finished later".
        let tid = l.tid;
        if let Some(e) = l
            .first
            .iter_mut()
            .rev()
            .take(64)
            .find(|e| e.1 == LATER && e.3 == tid)
        {
            e.1 = v;
        }
        if let Some(path) = l.pending_path.take() {
            if v >= 0 {
                set_fd_path(l, v, path);
            }
        }
    }
    v
}

fn set_fd_path(l: &mut Linux, fd: i64, path: String) {
    if fd >= DIR_BASE as i64 {
        if let Some(Some(d)) = l.dirs.get_mut(fd as usize - DIR_BASE) {
            d.path = path;
        }
    } else if let Some(Some(f)) = l.files.get_mut(fd as usize) {
        f.path = path;
    }
}

/// What /proc/self/fd/N names: the path it was opened by, or what Linux shows for the rest.
fn fd_link(l: &Linux, fd: u64) -> Option<String> {
    if fd as usize >= DIR_BASE {
        return l.dirs.get(fd as usize - DIR_BASE)?.as_ref().map(|d| {
            if d.path.is_empty() {
                String::from("/")
            } else {
                d.path.clone()
            }
        });
    }
    let f = l.files.get(fd as usize)?.as_ref()?;
    if !f.path.is_empty() {
        return Some(f.path.clone());
    }
    Some(match f.kind {
        Kind::Tty => String::from("/dev/tty"),
        Kind::Null => String::from("/dev/null"),
        Kind::Random => String::from("/dev/urandom"),
        Kind::PipeR(i) | Kind::PipeW(i) => alloc::format!("pipe:[{}]", 4000 + i),
        Kind::Pair(r, _) => alloc::format!("socket:[{}]", 6000 + r),
        Kind::Tmp => alloc::format!("/tmp/{}", f.tkey),
        Kind::Home => alloc::format!("/home/{}", f.home_key().unwrap_or_default()),
        _ if f.sock.is_some() => alloc::format!("socket:[{}]", 5000 + fd),
        _ => alloc::format!("anon_inode:[{}]", fd),
    })
}

fn apply_inner(p: &mut Proc, space: Space, o: Outcome) -> i64 {
    match o {
        Outcome::Generated { data } => {
            let l = p.linux.as_mut().unwrap();
            match add_file(
                l,
                File {
                    home: home_ref(Home {
                        key: String::new(),
                        buf: data,
                        dirty: false,
                        writable: false,
                        append: false,
                        pos: 0,
                    }),
                    ..File::plain(&[], Kind::Home)
                },
            ) {
                Ok(fd) => fd,
                Err(e) => e,
            }
        }
        Outcome::RepoDone { fd, text, buf, n } => {
            let l = p.linux.as_mut().unwrap();
            let Some(Some(f)) = l.files.get_mut(fd as usize) else {
                return EBADF;
            };
            let k = n.min(text.len());
            f.count = 1; // answered: later reads continue through the answer
            f.pos = k;
            if let Some(h) = f.home.as_ref() {
                h.lock().buf = text.clone();
            }
            match copy_to_user(space, buf, &text[..k]) {
                Ok(()) => k as i64,
                Err(e) => e,
            }
        }
        Outcome::EpollReady {
            fresh,
            epfd,
            out,
            max,
            timeout_us,
        } => {
            let l = p.linux.as_mut().unwrap();
            store_readiness(l, &fresh);
            let ep = match epoll_index(l, epfd) {
                Ok(e) => e,
                Err(e) => return e,
            };
            match epoll_collect(l, space, ep, out, max) {
                Ok(n) if n > 0 || timeout_us == Some(0) => n,
                Ok(_) => {
                    // Nothing yet: this thread waits (the caller switches threads).
                    let until = timeout_us.map_or(0, |t| time::now_us() + t.max(1));
                    block(l, Cond::Epoll(epfd), until)
                }
                Err(e) => e,
            }
        }
        Outcome::Connected { fd, conn, result } => {
            let l = p.linux.as_mut().unwrap();
            match sock_of(l, fd) {
                Ok(s) => {
                    s.conn = conn;
                    s.error = if result == EINPROGRESS { 0 } else { result };
                    result
                }
                // The program closed the socket meanwhile (another thread): the connection is
                // left to the service (never reach a driver with the process table locked).
                Err(e) => e,
            }
        }
        Outcome::Received { data, buf } => match copy_to_user(space, buf, &data) {
            Ok(()) => data.len() as i64,
            Err(e) => e,
        },
        Outcome::Polled { revents, ptr } => {
            let mut n = 0;
            for (i, ev) in &revents {
                let at = ptr + *i as u64 * 8 + 6;
                if copy_to_user(space, at, &ev.to_le_bytes()).is_err() {
                    return EFAULT_;
                }
                if *ev != 0 {
                    n += 1;
                }
            }
            n
        }
        Outcome::Ok(v) => v,
        Outcome::Dup { old, new, cloexec } => {
            let l = p.linux.as_mut().unwrap();
            match dup_file(l, old) {
                Ok(mut f) => {
                    f.cloexec = cloexec;
                    if file_of(l, new).is_some() && close_simple(l, new).is_err() {
                        return -16;
                    }
                    place_file(l, new as usize, f).unwrap_or_else(|e| e)
                }
                Err(e) => e,
            }
        }
        Outcome::Err(e) => e,
        Outcome::Stat { st, buf, statx } => match if statx {
            copy_to_user(space, buf, &statx_of(&st))
        } else {
            copy_to_user(space, buf, &st)
        } {
            Ok(()) => 0,
            Err(e) => e,
        },
        Outcome::Opened { key, buf, flags } => {
            let l = p.linux.as_mut().unwrap();
            let pos = if flags & 0x400 != 0 { buf.len() } else { 0 };
            let f = File {
                data: &[],
                pos,
                kind: Kind::Home,
                home: home_ref(Home {
                    key,
                    buf,
                    dirty: false,
                    writable: flags & 3 != 0,
                    append: flags & 0x400 != 0,
                    pos,
                }),
                sock: None,
                tkey: String::new(),
                count: 0,
                nonblock: false,
                semaphore: false,
                cloexec: flags & 0x80000 != 0,
                path: String::new(),
                gen: 0,
            };
            if let Some(i) = l.files.iter().position(|x| x.is_none()) {
                l.files[i] = Some(f);
                return i as i64;
            }
            if l.files.len() >= MAX_FDS {
                return EMFILE;
            }
            l.files.push(Some(f));
            l.files.len() as i64 - 1
        }
        Outcome::Listed { names } => {
            let l = p.linux.as_mut().unwrap();
            let d = Dir {
                names,
                next: 0,
                path: String::new(),
            };
            if let Some(i) = l.dirs.iter().position(|x| x.is_none()) {
                l.dirs[i] = Some(d);
                return i as i64 + DIR_BASE as i64;
            }
            if l.dirs.len() >= MAX_DIR_HANDLES {
                return EMFILE;
            }
            l.dirs.push(Some(d));
            l.dirs.len() as i64 + DIR_BASE as i64 - 1
        }
    }
}

/// Take the pending store operation of `p`.
pub fn take_later(p: &mut Proc) -> Option<Later> {
    p.linux.as_mut().and_then(|l| l.later.take())
}

fn read_path(space: Space, ptr: u64) -> Result<String, i64> {
    let mut path = Vec::new();
    for i in 0..1024u64 {
        let b = copy_from_user(space, ptr + i, 1).map_err(|_| EFAULT_)?[0];
        if b == 0 {
            break;
        }
        path.push(b);
    }
    String::from_utf8(path).map_err(|_| ENOENT)
}

// --- The family's private /tmp ------------------------------------------------------------

/// unlink / rmdir in /tmp.
fn tmp_remove(l: &mut Linux, path: &str, dir: bool) -> Result<i64, i64> {
    match l.tmp.get(path) {
        None if path == "/tmp" => Err(-16),
        None => Err(ENOENT),
        Some(None) if !dir => Err(EISDIR),
        Some(Some(_)) if dir => Err(ENOTDIR),
        Some(None) => {
            let pre = alloc::format!("{}/", path);
            if l.tmp.keys().any(|k| k.starts_with(&pre)) {
                return Err(-39); // ENOTEMPTY
            }
            l.tmp.remove(path);
            Ok(0)
        }
        Some(Some(_)) => {
            if let Some(Some(d)) = l.tmp.remove(path) {
                l.tmp_bytes -= d.len();
            }
            Ok(0)
        }
    }
}

const TMP_BYTES: usize = 64 << 20;
const TMP_ENTRIES: usize = 4096;

fn is_tmp(path: &str) -> bool {
    path == "/tmp" || path.starts_with("/tmp/")
}

fn tmp_parent_ok(l: &Linux, path: &str) -> bool {
    match path.rsplit_once('/') {
        Some(("/tmp", _)) => true,
        Some((parent, _)) => matches!(l.tmp.get(parent), Some(None)),
        None => false,
    }
}

fn tmp_stat(l: &Linux, path: &str) -> Option<Result<[u8; 144], i64>> {
    if !is_tmp(path) {
        return None;
    }
    if path == "/tmp" {
        return Some(Ok(stat_buf(Some(Kind::Directory), 4096, 0x7E)));
    }
    Some(match l.tmp.get(path) {
        Some(Some(d)) => Ok(stat_buf(Some(Kind::Tmp), d.len() as u64, hash_key(path))),
        Some(None) => Ok(stat_buf(Some(Kind::Directory), 4096, hash_key(path))),
        None => Err(ENOENT),
    })
}

/// open() in /tmp: create, truncate, append; or a folder listing.
fn tmp_open(l: &mut Linux, path: &str, flags: u64) -> Result<i64, i64> {
    let dir = path == "/tmp" || matches!(l.tmp.get(path), Some(None));
    if dir {
        if flags & 3 != 0 {
            return Err(EISDIR);
        }
        let pre = if path == "/tmp" {
            String::from("/tmp/")
        } else {
            alloc::format!("{}/", path)
        };
        let mut names: Vec<(String, bool)> =
            alloc::vec![(String::from("."), true), (String::from(".."), true)];
        for (k, v) in l.tmp.iter() {
            if let Some(rest) = k.strip_prefix(&pre) {
                if !rest.contains('/') {
                    names.push((String::from(rest), v.is_none()));
                }
            }
        }
        let d = Dir {
            names,
            next: 0,
            path: String::new(),
        };
        if let Some(i) = l.dirs.iter().position(|x| x.is_none()) {
            l.dirs[i] = Some(d);
            return Ok(i as i64 + DIR_BASE as i64);
        }
        if l.dirs.len() >= MAX_DIR_HANDLES {
            return Err(EMFILE);
        }
        l.dirs.push(Some(d));
        return Ok(l.dirs.len() as i64 + DIR_BASE as i64 - 1);
    }
    if flags & 0x10000 != 0 {
        // O_DIRECTORY: a file is "not a directory"; nothing at all is "no such file".
        return Err(if l.tmp.contains_key(path) {
            ENOTDIR
        } else {
            ENOENT
        });
    }
    match l.tmp.get_mut(path) {
        Some(Some(data)) => {
            if flags & 0xC0 == 0xC0 {
                return Err(EEXIST);
            }
            if flags & 0x200 != 0 && flags & 3 != 0 {
                l.tmp_bytes -= data.len();
                data.clear();
            }
        }
        _ => {
            if flags & 0x40 == 0 {
                return Err(ENOENT);
            }
            if !tmp_parent_ok(l, path) {
                return Err(ENOENT);
            }
            if l.tmp.len() >= TMP_ENTRIES || path.len() > 200 {
                return Err(-28);
            }
            l.tmp.insert(String::from(path), Some(Vec::new()));
        }
    }
    let f = File {
        tkey: String::from(path),
        count: (flags & 3 != 0) as u64 | if flags & 0x400 != 0 { 2 } else { 0 },
        cloexec: flags & 0x80000 != 0,
        ..File::plain(&[], Kind::Tmp)
    };
    add_file(l, f)
}

/// `raw` as an absolute path with `.` and `..` resolved (relative paths start at the working
/// directory). There are no links, so this is exactly what the path names.
fn normalize(cwd: &str, raw: &str) -> String {
    let mut parts: Vec<&str> = Vec::new();
    let joined;
    let full = if raw.starts_with('/') {
        raw
    } else {
        joined = alloc::format!("{}/{}", cwd, raw);
        joined.as_str()
    };
    for c in full.split('/') {
        match c {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            x => parts.push(x),
        }
    }
    let mut out = String::from("/");
    out.push_str(&parts.join("/"));
    out
}

/// A path argument, made absolute.
fn path_at(p: &Proc, space: Space, ptr: u64) -> Result<String, i64> {
    let raw = read_path(space, ptr)?;
    if raw.is_empty() {
        return Err(ENOENT);
    }
    // "/proc/self/fd/N/rest": a path inside the folder descriptor N names (Bun makes nested
    // folders this way).
    if let Some(after) = raw
        .strip_prefix("/proc/self/fd/")
        .or_else(|| raw.strip_prefix("/proc/thread-self/fd/"))
    {
        if let Some((n, rest)) = after.split_once('/') {
            let base = n
                .parse::<u64>()
                .ok()
                .and_then(|fd| p.linux.as_ref().and_then(|l| fd_link(l, fd)))
                .ok_or(ENOENT)?;
            if !base.starts_with('/') {
                return Err(ENOTDIR);
            }
            return Ok(normalize("/", &alloc::format!("{}/{}", base, rest)));
        }
    }
    Ok(normalize(
        p.linux.as_ref().map_or("/home", |l| l.cwd.as_str()),
        &raw,
    ))
}

/// A path in the app's private folder: `/home/...`, or relative (the working directory is
/// /home). Returns the key inside the folder ("" for the folder itself). No `.`/`..`.
/// Only apps granted `store` have the folder; for others these paths stay read-only/absent.
fn home_path(p: &Proc, space: Space, ptr: u64) -> Result<Option<String>, i64> {
    if p.caps & super::CAP_STORE == 0 {
        return Ok(None);
    }
    let path = path_at(p, space, ptr)?;
    let rel = if path == "/home" {
        ""
    } else if let Some(r) = path.strip_prefix("/home/") {
        r
    } else {
        return Ok(None);
    };
    let parts: Vec<&str> = rel.split('/').filter(|c| !c.is_empty()).collect();
    if parts.iter().any(|c| *c == "." || *c == "..") {
        return Err(ENOENT);
    }
    let key = parts.join("/");
    if key.len() > 150 {
        return Err(-36); // ENAMETOOLONG
    }
    Ok(Some(key))
}

pub const EACCES_: i64 = -13;

fn repo_read(repo: &str, what: &str) -> Result<Vec<u8>, i64> {
    if let Some(branch) = what.strip_prefix("log/") {
        let log = crate::repo::log(repo, branch, 500).map_err(|_| ENOENT)?;
        if log.is_empty() {
            return Err(ENOENT);
        }
        let mut t = String::new();
        for e in log {
            let first = e.message.lines().next().unwrap_or("");
            t.push_str(&alloc::format!(
                "{} {} {} files: {}\n",
                crate::repo::hex(&e.id),
                e.time,
                e.files,
                first
            ));
        }
        return Ok(t.into_bytes());
    }
    if let Some(spec) = what.strip_prefix("show/") {
        let (w, path) = spec.split_once(':').ok_or(ENOENT)?;
        return crate::repo::show(repo, w, path).map_err(|_| ENOENT);
    }
    Err(ENOENT)
}

/// A push request: "branch <name>\nfrom <folder in /home, or .>\n\n<message>". Records that
/// folder of the app's own home as a new commit on the branch.
fn repo_push(
    home_ns: &str,
    repo: &str,
    prefix: &str,
    _author: &str,
    request: &[u8],
) -> Result<String, String> {
    let text = core::str::from_utf8(request).map_err(|_| String::from("the request isn't text"))?;
    let (head, message) = text
        .split_once("\n\n")
        .ok_or_else(|| String::from("the request needs a blank line before the message"))?;
    let mut branch = None;
    let mut from = None;
    for line in head.lines() {
        match line.split_once(' ') {
            Some(("branch", b)) => branch = Some(b.trim()),
            Some(("from", f)) => from = Some(f.trim()),
            _ => return Err(alloc::format!("unknown request line '{}'", line)),
        }
    }
    let branch = branch.ok_or_else(|| String::from("no branch"))?;
    if !crate::repo::valid_branch(branch) {
        return Err(String::from("bad branch name"));
    }
    if !branch.starts_with(prefix) {
        return Err(alloc::format!(
            "this app may only push to branches starting '{}'",
            prefix
        ));
    }
    let from = from.unwrap_or(".");
    let pre = if from == "." || from.is_empty() {
        String::new()
    } else {
        if !crate::repo::valid_path(from) {
            return Err(String::from("bad folder name"));
        }
        alloc::format!("{}/", from)
    };
    let mut files = Vec::new();
    for (k, _) in crate::storage::list(home_ns) {
        if k.ends_with('/') {
            continue; // an empty folder's marker: git keeps files, not folders
        }
        if let Some(rel) = k.strip_prefix(pre.as_str()) {
            if let Some(v) = crate::storage::get(home_ns, &k) {
                files.push((String::from(rel), v));
            }
        }
    }
    if files.is_empty() {
        return Err(alloc::format!("nothing in /home/{}", from));
    }
    files.sort();
    let author = home_ns.strip_prefix("linux:").unwrap_or(home_ns);
    crate::repo::commit(repo, branch, &files, author, message).map(|id| crate::repo::hex(&id))
}

/// `/repo/push`, `/repo/log/<branch>`, `/repo/show/<branch or commit>:<path>`: only for
/// programs whose manifest grants a repository. Returns what after `/repo/`.
fn repo_path(p: &Proc, space: Space, ptr: u64) -> Result<Option<String>, i64> {
    let has = p.linux.as_ref().is_some_and(|l| l.repo.is_some());
    let path = path_at(p, space, ptr)?;
    let Some(rest) = path.strip_prefix("/repo/") else {
        return Ok(None);
    };
    if !has {
        return Err(ENOENT);
    }
    if rest == "push" || rest.starts_with("log/") || rest.starts_with("show/") {
        return Ok(Some(String::from(rest)));
    }
    Err(ENOENT)
}

fn hash_key(k: &str) -> u64 {
    k.bytes().fold(0xcbf29ce484222325u64, |h, b| {
        (h ^ b as u64).wrapping_mul(0x100000001b3)
    })
}

fn open_path(p: &Proc, space: Space, path_ptr: u64) -> Result<File, i64> {
    let full = path_at(p, space, path_ptr)?;
    let path = full.as_str();
    match path {
        "/dev/null" => return Ok(File::plain(&[], Kind::Null)),
        "/dev/urandom" | "/dev/random" => return Ok(File::plain(&[], Kind::Random)),
        "/proc/self/maps" | "/proc/thread-self/maps" => return Ok(File::generated(proc_maps(p))),
        // What runtimes read about themselves and the machine, from NOVA's own figures.
        "/proc/self/statm" | "/proc/thread-self/statm" => {
            return Ok(File::generated(proc_statm(p)))
        }
        "/proc/self/stat" | "/proc/thread-self/stat" => {
            return Ok(File::generated(proc_stat_self(p)))
        }
        "/proc/meminfo" => return Ok(File::generated(proc_meminfo())),
        "/proc/version" => {
            return Ok(File::generated(String::from(
                "Linux version 6.8.0-nova (nova@nova) (NOVA's Linux personality) #1 SMP\n",
            )))
        }
        "/sys/devices/system/cpu/online"
        | "/sys/devices/system/cpu/possible"
        | "/sys/devices/system/cpu/present" => return Ok(File::generated(String::from("0\n"))),
        "/proc/stat" => return Ok(File::generated(proc_stat())),
        "/proc/cpuinfo" => return Ok(File::generated(proc_cpuinfo())),
        "/dev/tty" => {
            // The family's terminal, if it runs in one (ENXIO otherwise, as on Linux).
            return if p.linux.as_ref().is_some_and(|l| l.tty.is_some()) {
                Ok(File::plain(&[], Kind::Tty))
            } else {
                Err(-6)
            };
        }
        _ => {}
    }
    if let Some(l) = p.linux.as_ref().filter(|l| !l.net.is_empty()) {
        match path {
            "/etc/hosts" => return Ok(File::generated(etc_hosts(l))),
            "/etc/nsswitch.conf" => return Ok(File::generated(String::from("hosts: files\n"))),
            "/etc/resolv.conf" => {
                return Ok(File::generated(String::from(
                    "# no name server: allowed hosts are in /etc/hosts\n",
                )))
            }
            _ => {}
        }
    }
    if path == "/etc/ssl/certs/ca-certificates.crt" || path == "/usr/lib/ssl/cert.pem" {
        // The public CA roots (Mozilla's list), from the signed runtime cell.
        if let Some(data) = cells::read(&alloc::format!("{}/ca-certificates.crt", RUNTIME_CELL)) {
            return Ok(File::plain(data, Kind::Regular));
        }
    }
    if let Some(data) = runtime_file(path) {
        return Ok(File::plain(data, Kind::Regular));
    }
    let rel = path.strip_prefix("/cell/").ok_or(ENOENT)?;
    if rel.is_empty() || rel.contains("..") || rel.starts_with('/') {
        return Err(ENOENT);
    }
    let data = if rel == "app.elf" {
        super::program_elf(&p.name)
    } else {
        cells::read(&alloc::format!("{}/{}", p.name, rel))
    }
    .ok_or(ENOENT)?;
    Ok(File::plain(data, Kind::Regular))
}

/// The folders a Linux program can see (read-only): `stat` says they are folders.
const KNOWN_DIRS: [&str; 16] = [
    "/",
    "/cell",
    "/lib",
    "/lib64",
    "/usr",
    "/usr/lib",
    "/usr/lib64",
    "/lib/x86_64-linux-gnu",
    "/usr/lib/x86_64-linux-gnu",
    "/etc",
    "/etc/ssl",
    "/etc/ssl/certs",
    "/dev",
    "/usr/lib/ssl",
    "/bin",
    "/usr/bin",
];

/// What a read-only system folder lists: (name, is a folder). None: not one NOVA lists.
fn system_listing(p: &Proc, path: &str) -> Option<Vec<(String, bool)>> {
    let dirs = |v: &[&str]| {
        v.iter()
            .map(|n| (String::from(*n), true))
            .collect::<Vec<_>>()
    };
    let mut names: Vec<(String, bool)> = match path {
        "/" => dirs(&["bin", "cell", "dev", "etc", "home", "lib", "tmp", "usr"]),
        "/usr" => dirs(&["bin", "lib"]),
        "/cell" => {
            // The cell's own signed files (folders for names with a '/').
            let mut v: Vec<(String, bool)> = Vec::new();
            for e in cells::entries(&p.name) {
                let (top, dir) = match e.split_once('/') {
                    Some((t, _)) => (t, true),
                    None => (e, false),
                };
                if !v.iter().any(|(n, _)| n == top) {
                    v.push((String::from(top), dir));
                }
            }
            v
        }
        "/bin" | "/usr/bin" => {
            // The runtime's tools: BusyBox's commands.
            let list = cells::read(&alloc::format!("{}/bin/applets", RUNTIME_CELL))
                .and_then(|b| core::str::from_utf8(b).ok())
                .unwrap_or("");
            list.lines()
                .filter(|l| !l.is_empty() && !l.contains('/'))
                .map(|l| (String::from(l), false))
                .collect()
        }
        "/dev" => {
            let mut v = alloc::vec![
                (String::from("null"), false),
                (String::from("random"), false),
                (String::from("urandom"), false)
            ];
            if p.linux.as_ref().is_some_and(|l| l.tty.is_some()) {
                v.push((String::from("tty"), false));
            }
            v
        }
        "/lib"
        | "/lib64"
        | "/usr/lib"
        | "/usr/lib64"
        | "/lib/x86_64-linux-gnu"
        | "/usr/lib/x86_64-linux-gnu" => cells::entries(RUNTIME_CELL)
            .into_iter()
            .filter(|e| {
                !e.contains('/')
                    && *e != "manifest.toml"
                    && !e.starts_with("COPYRIGHT")
                    && !e.ends_with(".crt")
            })
            .map(|e| (String::from(e), false))
            .collect(),
        _ => return None,
    };
    names.sort();
    names.insert(0, (String::from(".."), true));
    names.insert(0, (String::from("."), true));
    Some(names)
}

/// A folder handle (fds from DIR_BASE) for a listing.
fn add_dir(l: &mut Linux, names: Vec<(String, bool)>) -> Result<i64, i64> {
    let d = Dir {
        names,
        next: 0,
        path: String::new(),
    };
    if let Some(i) = l.dirs.iter().position(|x| x.is_none()) {
        l.dirs[i] = Some(d);
        return Ok(i as i64 + DIR_BASE as i64);
    }
    if l.dirs.len() >= MAX_DIR_HANDLES {
        return Err(EMFILE);
    }
    l.dirs.push(Some(d));
    Ok(l.dirs.len() as i64 + DIR_BASE as i64 - 1)
}

/// stat of a path (not in /home): a known folder, or a file the program can open.
fn stat_path(p: &Proc, space: Space, ptr: u64) -> Result<[u8; 144], i64> {
    let path = path_at(p, space, ptr)?;
    let trimmed = path.as_str();
    if let Some(l) = p.linux.as_ref() {
        if let Some(st) = tmp_stat(l, trimmed) {
            return st;
        }
    }
    if let Some(k) = KNOWN_DIRS.iter().position(|d| *d == trimmed) {
        return Ok(stat_buf(Some(Kind::Directory), 4096, 0xD1 + k as u64));
    }
    if let Some(bin) = tool_name(trimmed).and_then(runtime_tool) {
        // A system tool: a program (read and run, never written).
        let mut st = stat_buf(Some(Kind::Regular), bin.len() as u64, hash_key(trimmed));
        st[24..28].copy_from_slice(&0o100555u32.to_le_bytes());
        return Ok(st);
    }
    let file = open_path(p, space, ptr)?;
    Ok(stat_buf(
        Some(file.kind),
        file.size() as u64,
        file.data.as_ptr() as u64 ^ file.home_key().map_or(0, |k| hash_key(&k)),
    ))
}

fn fd_stat(l: &Linux, fd: u64) -> Result<[u8; 144], i64> {
    if fd >= DIR_BASE as u64 {
        return l
            .dirs
            .get(fd as usize - DIR_BASE)
            .and_then(|x| x.as_ref())
            .map(|_| stat_buf(Some(Kind::Directory), 4096, 1))
            .ok_or(EBADF);
    }
    let file = file_of(l, fd).ok_or(EBADF)?;
    if matches!(file.kind, Kind::Stdin | Kind::Stdout) {
        return Ok(stat_buf(None, 0, 0));
    }
    if file.kind == Kind::Tmp {
        let size = l
            .tmp
            .get(&file.tkey)
            .and_then(|d| d.as_ref())
            .map_or(0, |d| d.len());
        return Ok(stat_buf(Some(Kind::Tmp), size as u64, hash_key(&file.tkey)));
    }
    Ok(stat_buf(
        Some(file.kind),
        file.size() as u64,
        file.data.as_ptr() as u64 ^ file.home_key().map_or(0, |k| hash_key(&k)) ^ fd,
    ))
}

/// The same facts in `statx` layout (256 bytes).
fn statx_of(st: &[u8; 144]) -> [u8; 256] {
    let mut x = [0u8; 256];
    x[0..4].copy_from_slice(&0x7FFu32.to_le_bytes()); // stx_mask: the basic stats
    x[4..8].copy_from_slice(&st[56..60]); // blksize
    x[16..20].copy_from_slice(&st[16..20]); // nlink
    x[20..24].copy_from_slice(&st[28..32]); // uid
    x[24..28].copy_from_slice(&st[32..36]); // gid
    x[28..30].copy_from_slice(&st[24..26]); // mode
    x[32..40].copy_from_slice(&st[8..16]); // ino
    x[40..48].copy_from_slice(&st[48..56]); // size
    x[48..56].copy_from_slice(&st[64..72]); // blocks
                                            // atime, btime, ctime, mtime: {i64 sec, u32 nsec, pad}
    for (off, src) in [(64, 72), (80, 104), (96, 104), (112, 88)] {
        x[off..off + 8].copy_from_slice(&st[src..src + 8]);
        x[off + 8..off + 12].copy_from_slice(&st[src + 8..src + 12]);
    }
    x
}

/// Modification times of private-folder entries, kept while NOVA runs: (namespace, key) →
/// nanoseconds since 1970. The store keeps no times, so after a restart an entry shows the
/// boot time until it changes (KNOWN_LIMITATIONS).
static MTIMES: crate::sync::SpinLock<alloc::collections::BTreeMap<(String, String), i64>> =
    crate::sync::SpinLock::new(alloc::collections::BTreeMap::new());
const MAX_MTIMES: usize = 4096;

fn now_ns() -> i64 {
    let boot = crate::facts().boot_unix_time.max(0);
    boot.saturating_mul(1_000_000_000)
        .saturating_add((time::now_us() as i64).saturating_mul(1000))
}

fn touch(ns: &str, key: &str, t: Option<i64>) {
    let mut m = MTIMES.lock();
    let k = (String::from(ns), String::from(key));
    if m.len() >= MAX_MTIMES && !m.contains_key(&k) {
        return; // bounded: such entries show the boot time
    }
    m.insert(k, t.unwrap_or_else(now_ns));
}

fn forget_time(ns: &str, key: &str) {
    MTIMES.lock().remove(&(String::from(ns), String::from(key)));
}

fn mtime_of(ns: &str, key: &str) -> i64 {
    MTIMES
        .lock()
        .get(&(String::from(ns), String::from(key)))
        .copied()
        .unwrap_or_else(|| {
            crate::facts()
                .boot_unix_time
                .max(0)
                .saturating_mul(1_000_000_000)
        })
}

/// A folder of the private folder: one with a marker record or with anything in it.
fn is_folder(ns: &str, key: &str) -> bool {
    use crate::storage;
    if key.is_empty() {
        return true;
    }
    let pre = alloc::format!("{}/", key);
    storage::list(ns).iter().any(|(k, _)| k.starts_with(&pre))
}

/// rename() of a folder: every record under it moves.
fn rename_folder(ns: &str, from: &str, to: &str) -> Outcome {
    use crate::storage;
    if from.is_empty() || to.is_empty() || !is_folder(ns, from) {
        return Outcome::Err(ENOENT);
    }
    if to.starts_with(&alloc::format!("{}/", from)) {
        return Outcome::Err(EINVAL_);
    }
    if storage::get(ns, to).is_some() {
        return Outcome::Err(ENOTDIR);
    }
    let (pf, pt) = (alloc::format!("{}/", from), alloc::format!("{}/", to));
    let keys = storage::list(ns);
    if keys
        .iter()
        .any(|(k, _)| k.starts_with(&pt) && k.len() > pt.len())
    {
        return Outcome::Err(-39); // ENOTEMPTY
    }
    for (k, _) in keys.iter().filter(|(k, _)| k.starts_with(&pf)) {
        let Some(v) = storage::get(ns, k) else {
            continue;
        };
        let nk = alloc::format!("{}{}", pt, &k[pf.len()..]);
        if storage::put(ns, &nk, &v).is_err() {
            return Outcome::Err(EROFS);
        }
        let _ = storage::delete(ns, k);
    }
    let t = mtime_of(ns, from);
    touch(ns, to, Some(t));
    forget_time(ns, from);
    Outcome::Ok(0)
}

/// Put a modification time (ns since 1970) into a stat buffer; access and change times match.
fn with_mtime(mut st: [u8; 144], t: i64) -> [u8; 144] {
    let (sec, nsec) = (t.div_euclid(1_000_000_000), t.rem_euclid(1_000_000_000));
    for off in [72, 88, 104] {
        st[off..off + 8].copy_from_slice(&sec.to_le_bytes());
        st[off + 8..off + 16].copy_from_slice(&nsec.to_le_bytes());
    }
    st
}

fn stat_buf(kind: Option<Kind>, size: u64, id: u64) -> [u8; 144] {
    let mut s = [0u8; 144];
    // A device and inode number per file: the dynamic loader uses them to tell libraries apart.
    s[0..8].copy_from_slice(&0x4E4Fu64.to_le_bytes());
    s[8..16].copy_from_slice(&id.max(1).to_le_bytes());
    let mode: u32 = match kind {
        Some(Kind::Regular) => 0o100444,
        Some(Kind::Home) => 0o100644,
        Some(Kind::Directory) => 0o40755,
        Some(Kind::Tmp) => 0o100644,
        Some(Kind::PipeR(_)) | Some(Kind::PipeW(_)) => 0o10600,
        Some(Kind::Socket) | Some(Kind::Pair(..)) => 0o140777,
        Some(Kind::Event) | Some(Kind::Epoll(_)) => 0o600,
        _ => 0o20620, // a character device (the terminal, /dev/null)
    };
    s[24..28].copy_from_slice(&mode.to_le_bytes()); // st_mode
    s[16..24].copy_from_slice(&1u64.to_le_bytes()); // st_nlink
    s[28..32].copy_from_slice(&1000u32.to_le_bytes());
    s[32..36].copy_from_slice(&1000u32.to_le_bytes());
    s[48..56].copy_from_slice(&size.to_le_bytes()); // st_size
    s[56..64].copy_from_slice(&4096u64.to_le_bytes()); // st_blksize
    s[64..72].copy_from_slice(&size.div_ceil(512).to_le_bytes()); // st_blocks
    with_mtime(
        s,
        crate::facts()
            .boot_unix_time
            .max(0)
            .saturating_mul(1_000_000_000),
    )
}

/// Addresses a program may map, protect and unmap: its image, libraries and heap, below
/// the grow region (never the stack, the module or anything above).
fn in_program_range(a: u64, bytes: u64) -> bool {
    a >= LINUX_LOAD_MIN && a.checked_add(bytes).is_some_and(|e| e <= GROW_REGION.0)
}

/// Memory a Linux program may have in use at once (pages actually touched). Address space
/// it only reserves (as V8 and other runtimes do, by the gigabyte) costs nothing.
const LINUX_QUOTA: u64 = 768 << 20;
const MAX_LAZY: usize = 4096;

/// Reserved-but-untouched anonymous memory of each Linux program, by address space. Kept
/// outside the process table so a page fault (or a system call copying into such memory)
/// can be served without it.
struct Lazy {
    root: u64,
    regions: Vec<(u64, u64, u64)>,
    committed: u64,
    /// Pages whose contents came from a file (the program, its loader, libraries and other
    /// private file mappings). MADV_DONTNEED gives such a page back its file contents on
    /// Linux, never zeros, so NOVA leaves them as they are.
    files: Vec<(u64, u64)>,
}
const MAX_FILE_RANGES: usize = 4096;

/// [s, e) holds a file's contents (see `Lazy::files`).
pub fn note_file_pages(space: Space, s: u64, e: u64) {
    if e <= s {
        return;
    }
    with_lazy(space, |z| {
        if z.files.len() < MAX_FILE_RANGES {
            z.files
                .push((s & !(PAGE - 1), (e + PAGE - 1) & !(PAGE - 1)));
        }
    })
}

fn forget_file_pages(space: Space, s: u64, e: u64) {
    with_lazy(space, |z| {
        let mut kept = Vec::with_capacity(z.files.len() + 1);
        for &(a, b) in &z.files {
            if b <= s || a >= e {
                kept.push((a, b));
            } else {
                if a < s {
                    kept.push((a, s));
                }
                if b > e {
                    kept.push((e, b));
                }
            }
        }
        z.files = kept;
    })
}
static LAZY: crate::sync::SpinLock<Vec<Lazy>> = crate::sync::SpinLock::new(Vec::new());

fn with_lazy<R>(space: Space, f: impl FnOnce(&mut Lazy) -> R) -> R {
    let mut t = LAZY.lock();
    let i = match t.iter().position(|z| z.root == space.root) {
        Some(i) => i,
        None => {
            t.push(Lazy {
                root: space.root,
                regions: Vec::new(),
                committed: 0,
                files: Vec::new(),
            });
            t.len() - 1
        }
    };
    f(&mut t[i])
}

/// Forget [s, e) in the lazy-region list (splitting regions that straddle it).
fn lazy_remove(space: Space, s: u64, e: u64) {
    with_lazy(space, |z| {
        let mut kept = Vec::with_capacity(z.regions.len() + 1);
        for &(a, b, pr) in &z.regions {
            if b <= s || a >= e {
                kept.push((a, b, pr));
            } else {
                if a < s {
                    kept.push((a, s, pr));
                }
                if b > e {
                    kept.push((e, b, pr));
                }
            }
        }
        z.regions = kept;
    })
}

fn lazy_add(space: Space, s: u64, e: u64, prot: u64) -> Result<(), i64> {
    lazy_remove(space, s, e);
    with_lazy(space, |z| {
        if z.regions.len() >= MAX_LAZY {
            return Err(-12);
        }
        z.regions.push((s, e, prot));
        Ok(())
    })
}

fn lazy_overlaps(space: Space, a: u64, e: u64) -> Vec<(u64, u64)> {
    with_lazy(space, |z| {
        z.regions
            .iter()
            .filter(|&&(s1, e1, _)| s1 < e && e1 > a)
            .map(|&(s1, e1, _)| (s1.max(a), e1.min(e)))
            .collect()
    })
}

/// A touch of `addr` in reserved memory the program may use: map a zeroed page there (never
/// executable: anonymous memory is never code). False: a real fault.
pub fn fault_in(space: Space, addr: u64, write: bool) -> bool {
    let va = addr & !(PAGE - 1);
    let mut t = LAZY.lock();
    let Some(z) = t.iter_mut().find(|z| z.root == space.root) else {
        return false;
    };
    let Some(&(_, _, prot)) = z.regions.iter().find(|&&(a, b, _)| va >= a && va < b) else {
        return false;
    };
    if prot & 3 == 0
        || (write && prot & 2 == 0)
        || space.translate(va).is_some()
        || z.committed + PAGE > LINUX_QUOTA
    {
        return false;
    }
    let fl = USER | NO_EXECUTE | if prot & 2 != 0 { WRITABLE } else { 0 };
    if map_fresh(space, va, fl, &[]).is_err() {
        return false;
    }
    z.committed += PAGE;
    true
}

/// The program ended: forget its reservations. Returns the bytes it had touched.
pub fn lazy_release(space: Space) -> u64 {
    let mut t = LAZY.lock();
    match t.iter().position(|z| z.root == space.root) {
        Some(i) => t.swap_remove(i).committed,
        None => 0,
    }
}

/// /proc/self/maps, as NOVA knows the process's memory: its code (the program, the loader
/// and libraries), its heap, reserved anonymous memory and the main thread's stack. glibc
/// reads it to find the main thread's stack (pthread_getattr_np); runtimes check their stack
/// against it.
fn proc_maps(p: &Proc) -> String {
    let Some(l) = p.linux.as_ref() else {
        return String::new();
    };
    let space = p.space;
    let mut v: Vec<(u64, u64, &str, &str)> = Vec::new();
    for &(s, e) in &l.code {
        v.push((s & !(PAGE - 1), (e + PAGE - 1) & !(PAGE - 1), "r-xp", ""));
    }
    if l.brk > l.brk_start {
        v.push((
            l.brk_start & !(PAGE - 1),
            (l.brk + PAGE - 1) & !(PAGE - 1),
            "rw-p",
            "[heap]",
        ));
    }
    for (s, e, prot) in with_lazy(space, |z| z.regions.clone()) {
        let perm = match prot & 3 {
            0 => "---p",
            1 => "r--p",
            _ => "rw-p",
        };
        v.push((s, e, perm, ""));
    }
    // The main thread's stack: the mapped pages around where it started.
    let sp = p.stack_top & !(PAGE - 1);
    if space.translate(sp).is_some() {
        let (mut lo, mut hi) = (sp, sp + PAGE);
        while lo > PAGE && space.translate(lo - PAGE).is_some() && sp - lo < (64 << 20) {
            lo -= PAGE;
        }
        while space.translate(hi).is_some() && hi - sp < (64 << 20) {
            hi += PAGE;
        }
        v.push((lo, hi, "rw-p", "[stack]"));
    }
    v.sort();
    let mut out = String::new();
    for (s, e, perm, name) in v.iter().take(4096) {
        out.push_str(&alloc::format!(
            "{:012x}-{:012x} {} 00000000 00:00 0 {}\n",
            s,
            e,
            perm,
            name
        ));
    }
    out
}

/// What each thread waits for, and the latest system calls (agent `lx-state`, a porting aid).
pub fn describe_state(p: &Proc) -> String {
    let Some(l) = p.linux.as_ref() else {
        return String::from("not a Linux program");
    };
    let now = time::now_us();
    let mut out = String::new();
    for t in &l.others {
        let w = match &t.wait {
            Wait::Ready => String::from("ready"),
            Wait::Futex { addr, until, .. } => alloc::format!(
                "futex {:#x}{}",
                addr,
                if *until == 0 {
                    String::new()
                } else {
                    alloc::format!(" (timeout in {} ms)", until.saturating_sub(now) / 1000)
                }
            ),
            Wait::Sleep { until } => {
                alloc::format!("sleep ({} ms left)", until.saturating_sub(now) / 1000)
            }
            Wait::Restart { cond, until, nr } => alloc::format!(
                "call {} until {:?}{}",
                nr,
                cond,
                if *until == 0 {
                    String::new()
                } else {
                    alloc::format!(" (timeout in {} ms)", until.saturating_sub(now) / 1000)
                }
            ),
            Wait::Vfork { child } => alloc::format!("vfork child {}", child),
            Wait::Exited => String::from("exited"),
        };
        out.push_str(&alloc::format!(
            "tid {} proc {} rip {:#x}: {}\n",
            t.tid,
            t.proc,
            t.ctx.rip,
            w
        ));
    }
    for (i, e) in l.epolls.iter().enumerate() {
        let Some(e) = e else { continue };
        let items: Vec<String> = e
            .items
            .iter()
            .map(|&(fd, ev, _)| {
                let (r, w, x) = fd_ready(l, fd);
                let kind = file_of(l, fd)
                    .map(|f| alloc::format!("{:?}", f.kind))
                    .unwrap_or_else(|| String::from("?"));
                alloc::format!(
                    "fd {} {} wants {:#x} now r{} w{} e{:#x}",
                    fd,
                    kind,
                    ev,
                    r as u8,
                    w as u8,
                    x
                )
            })
            .collect();
        out.push_str(&alloc::format!("epoll set {}: {}\n", i, items.join("; ")));
    }
    let fails: Vec<String> = l
        .failed
        .iter()
        .map(|((n, e), (k, _, _, path))| alloc::format!("{}={}×{} {}", n, e, k, path))
        .collect();
    out.push_str(&alloc::format!("failed calls: {}\n", fails.join("; ")));
    let main = p.pid as u32;
    let seq: Vec<String> = l
        .first
        .iter()
        .map(|(n, r, w, t)| {
            if *t == main || *t == 0 {
                alloc::format!("{}({})={}", n, w, r)
            } else {
                alloc::format!("t{}:{}({})={}", t, n, w, r)
            }
        })
        .collect();
    out.push_str(&alloc::format!("first calls: {}\n", seq.join(" ")));
    let recent: Vec<String> = l
        .recent
        .iter()
        .rev()
        .take(24)
        .map(|(n, a, b, r)| alloc::format!("{}({:#x},{:#x})={}", n, a, b, r))
        .collect();
    out.push_str(&alloc::format!(
        "latest calls (newest first): {}",
        recent.join(" ")
    ));
    out
}

/// /proc/self/statm: sizes in pages (total, resident, shared, text, lib, data, dirty).
fn proc_statm(p: &Proc) -> String {
    let Some(l) = p.linux.as_ref() else {
        return String::from("0 0 0 0 0 0 0\n");
    };
    let code: u64 = l.code.iter().map(|&(s, e)| e - s).sum::<u64>() / PAGE;
    let lazy = with_lazy(p.space, |z| {
        (
            z.regions.iter().map(|&(s, e, _)| e - s).sum::<u64>(),
            z.committed,
        )
    });
    let data = (p.heap_used + lazy.1) / PAGE;
    let total = code + (p.heap_used + lazy.0) / PAGE;
    alloc::format!("{} {} {} {} 0 {} 0\n", total, code + data, code, code, data)
}

/// /proc/self/stat: Linux's 52 fields, from NOVA's own figures (times in 1/100 s).
fn proc_stat_self(p: &Proc) -> String {
    let Some(l) = p.linux.as_ref() else {
        return String::new();
    };
    let pid = l.procs.get(l.cur).map_or(p.pid, |i| i.pid);
    let ppid = l
        .procs
        .get(l.cur)
        .and_then(|i| i.parent)
        .map_or(1, |pk| l.procs[pk].pid);
    let threads = 1 + l.others.iter().filter(|t| t.proc == l.cur).count();
    let ticks = time::now_us().saturating_sub(p.started_us) / 10_000;
    let start = p.started_us / 10_000;
    let mut name: String = p
        .name
        .chars()
        .filter(|c| c.is_ascii_graphic())
        .take(15)
        .collect();
    if name.is_empty() {
        name.push('?');
    }
    let statm = proc_statm(p);
    let mut it = statm.split_whitespace();
    let total: u64 = it.next().and_then(|x| x.parse().ok()).unwrap_or(0);
    let rss: u64 = it.next().and_then(|x| x.parse().ok()).unwrap_or(0);
    alloc::format!(
        "{} ({}) R {} {} {} 0 -1 4194304 0 0 0 0 {} 0 0 0 20 0 {} 0 {} {} {} 18446744073709551615 0 0 0 0 0 0 0 0 0 0 0 0 17 0 0 0 0 0 0 0 0 0 0 0 0 0 0\n",
        pid, name, ppid, pid, pid, ticks, threads, start, total * PAGE, rss
    )
}

fn proc_meminfo() -> String {
    let st = pmm::stats();
    let total = st.usable_bytes.min(LINUX_QUOTA * 2) / 1024;
    let free = st.free_bytes.min(total * 1024) / 1024;
    alloc::format!("MemTotal:       {} kB\nMemFree:        {} kB\nMemAvailable:   {} kB\nBuffers:               0 kB\nCached:                0 kB\nSwapTotal:             0 kB\nSwapFree:              0 kB\n", total, free, free)
}

/// /proc/stat: one CPU (NOVA gives a program one), its time in hundredths of a second.
fn proc_stat() -> String {
    let t = time::now_us() / 10_000;
    alloc::format!("cpu  {} 0 0 0 0 0 0 0 0 0\ncpu0 {} 0 0 0 0 0 0 0 0 0\nbtime 0\nprocesses 1\nprocs_running 1\nprocs_blocked 0\n", t, t)
}

fn proc_cpuinfo() -> String {
    String::from("processor\t: 0\nvendor_id\t: NOVA\nmodel name\t: NOVA virtual CPU\ncpu MHz\t\t: 2000.000\nflags\t\t: fpu sse sse2 ssse3 sse4_1 sse4_2 avx avx2\n\n")
}

/// abort(): log the return addresses on the thread's stack that point into the program's
/// code, to symbolise on the build machine (`addr2line -f -e <program>`). A porting aid.
fn abort_backtrace(p: &Proc, space: Space, rsp: u64) {
    let Some(l) = p.linux.as_ref() else { return };
    let Ok(st) = copy_from_user(space, rsp, 16384) else {
        return;
    };
    let hits: Vec<String> = st
        .chunks(8)
        .map(|w| u64::from_le_bytes(w.try_into().unwrap()))
        .filter(|v| l.code.iter().any(|&(s, e)| *v >= s && *v < e))
        .take(40)
        .map(|v| alloc::format!("{:#x}", v))
        .collect();
    for (i, c) in hits.chunks(10).enumerate() {
        crate::klog!("linux '{}' abort() stack [{}]: {}", p.name, i, c.join(" "));
    }
}

/// MADV_DONTNEED: reserved (lazy) pages go back to NOVA, and come back as fresh zero pages
/// if touched again; other pages read back as zeros. A page shared since a fork stops being
/// shared on this side (the other side keeps its copy).
fn dont_need(p: &mut Proc, space: Space, a: u64, bytes: u64) {
    let zero = [0u8; PAGE as usize];
    for i in 0..bytes / PAGE {
        let va = a + i * PAGE;
        if space.translate(va).is_none() {
            continue;
        }
        let (lazy, file) = with_lazy(space, |z| {
            (
                z.regions.iter().any(|&(s, e, _)| va >= s && va < e),
                z.files.iter().any(|&(s, e)| va >= s && va < e),
            )
        });
        if file {
            // A file's page: Linux would read it in again; its contents are those already.
            continue;
        }
        if !lazy {
            let _ = copy_to_user(space, va, &zero);
            continue;
        }
        if let Some((_, m)) = COW.lock().iter_mut().find(|(r, _)| *r == space.root) {
            m.remove(&va);
        }
        if let Some(frame) = space.unmap(va) {
            if let Some(l) = p.linux.as_mut() {
                release_frame(l, frame);
            } else {
                pmm::free(frame, 1);
            }
            with_lazy(space, |z| z.committed = z.committed.saturating_sub(PAGE));
        }
    }
}

fn unmap_range(p: &mut Proc, space: Space, a: u64, bytes: u64) {
    forget_file_pages(space, a, a + bytes);
    for i in 0..bytes / PAGE {
        let va = a + i * PAGE;
        if let Some(frame) = space.unmap(va) {
            if let Some(l) = p.linux.as_mut() {
                release_frame(l, frame);
            } else {
                pmm::free(frame, 1);
            }
            let lazy = with_lazy(space, |z| {
                let hit = z.regions.iter().any(|&(s, e, _)| va >= s && va < e);
                if hit {
                    z.committed = z.committed.saturating_sub(PAGE);
                }
                hit
            });
            if !lazy {
                p.heap_used = p.heap_used.saturating_sub(PAGE);
            }
        }
    }
    if let Some(l) = p.linux.as_mut() {
        l.code.retain(|&(s, e)| e <= a || s >= a + bytes);
    }
    lazy_remove(space, a, a + bytes);
}

/// Map `bytes` of fresh zeroed memory for the program (quota-checked). Returns its address.
fn map_anon(p: &mut Proc, space: Space, bytes: u64) -> Result<u64, i64> {
    let bytes = bytes.checked_add(PAGE - 1).ok_or(EINVAL_)? & !(PAGE - 1);
    if bytes == 0 || p.heap_used + bytes > LINUX_QUOTA {
        return Err(-12);
    }
    let va = p.heap_next;
    for i in 0..bytes / PAGE {
        if map_fresh(space, va + i * PAGE, USER | WRITABLE | NO_EXECUTE, &[]).is_err() {
            p.heap_used += i * PAGE;
            return Err(-12);
        }
    }
    p.heap_next += bytes + PAGE;
    p.heap_used += bytes;
    Ok(va)
}

fn read_fd(p: &mut Proc, space: Space, fd: u64, buf: u64, len: u64) -> Result<i64, i64> {
    let l = p.linux.as_mut().unwrap();
    let file = l
        .files
        .get_mut(fd as usize)
        .and_then(|x| x.as_mut())
        .ok_or(EBADF)?;
    let n = len.min(1 << 20) as usize;
    match file.kind {
        Kind::Null => Ok(0),
        Kind::Stdin => {
            let rest = &l.stdin[l.stdin_pos.min(l.stdin.len())..];
            let k = rest.len().min(n);
            copy_to_user(space, buf, &rest[..k])?;
            l.stdin_pos += k;
            Ok(k as i64)
        }
        Kind::Stdout => Err(EBADF),
        Kind::Tty => {
            let nb = file.nonblock;
            let Some(t) = l.tty.as_mut() else {
                return Ok(0);
            };
            match t.read(n) {
                crate::tty::Read::Data(d) => {
                    copy_to_user(space, buf, &d)?;
                    Ok(d.len() as i64)
                }
                crate::tty::Read::Eof => Ok(0),
                crate::tty::Read::Wait(_) if nb => Err(EAGAIN),
                crate::tty::Read::Wait(us) => {
                    let until = us.map_or(0, |u| time::now_us() + u.max(1));
                    Err(block(l, Cond::Readable(fd), until))
                }
            }
        }
        Kind::Random => {
            let mut b = alloc::vec![0u8; n];
            random::fill(&mut b);
            copy_to_user(space, buf, &b)?;
            Ok(n as i64)
        }
        Kind::Directory => Err(EISDIR),
        Kind::Epoll(_) => Err(EINVAL_),
        Kind::Tmp => {
            let key = file.tkey.clone();
            let pos = file.pos;
            let data = match l.tmp.get(&key) {
                Some(Some(d)) => d,
                _ => return Ok(0), // removed meanwhile: reads as empty, as an unlinked file would
            };
            let start = pos.min(data.len());
            let take = n.min(data.len() - start);
            let chunk = data[start..start + take].to_vec();
            copy_to_user(space, buf, &chunk)?;
            if let Some(Some(f)) = l.files.get_mut(fd as usize) {
                f.pos = start + take;
            }
            Ok(take as i64)
        }
        Kind::RepoPush if file.count == 0 => {
            // The first read sends the request written so far; the answer comes back.
            let request = file
                .home
                .as_ref()
                .map(|h| h.lock().buf.clone())
                .unwrap_or_default();
            let Some((repo, prefix)) = l.repo.clone() else {
                return Err(EBADF);
            };
            l.later = Some(Later::RepoPush {
                fd,
                repo,
                prefix,
                author: String::new(),
                request,
                buf,
                n: n.min(4096),
            });
            Err(LATER)
        }
        Kind::Event => {
            if n < 8 {
                return Err(EINVAL_);
            }
            if file.count == 0 {
                return if file.nonblock {
                    Err(EAGAIN)
                } else {
                    Err(block(l, Cond::Readable(fd), 0))
                };
            }
            let v = if file.semaphore { 1 } else { file.count };
            file.count -= v;
            copy_to_user(space, buf, &v.to_le_bytes())?;
            Ok(8)
        }
        Kind::PipeR(i) | Kind::Pair(i, _) => {
            let nb = file.nonblock;
            let Some(pp) = l.pipes.get_mut(i).and_then(|x| x.as_mut()) else {
                return Ok(0);
            };
            if pp.buf.is_empty() {
                if pp.writers == 0 {
                    return Ok(0);
                }
                return if nb {
                    Err(EAGAIN)
                } else {
                    Err(block(l, Cond::Readable(fd), 0))
                };
            }
            let k = n.min(pp.buf.len());
            let bytes: Vec<u8> = pp.buf.drain(..k).collect();
            pp.gen += 1;
            copy_to_user(space, buf, &bytes)?;
            Ok(k as i64)
        }
        Kind::PipeW(_) => Err(EBADF),
        Kind::Socket => {
            let s = file.sock.as_ref().unwrap();
            let Some(conn) = s.conn else {
                return Err(ENOTCONN);
            };
            l.later = Some(Later::Recv {
                conn,
                max: n.min(65536),
                buf,
                nonblock: s.nonblock,
            });
            Err(LATER)
        }
        Kind::Home if file.home.is_some() => {
            let mut h = file.home.as_ref().unwrap().lock();
            let pos = h.pos;
            let take = n.min(h.buf.len().saturating_sub(pos));
            copy_to_user(space, buf, &h.buf[pos..pos + take])?;
            h.pos += take;
            file.pos = h.pos;
            Ok(take as i64)
        }
        Kind::Regular | Kind::Home | Kind::RepoPush => {
            let pos = file.pos;
            let take = file.with_bytes(|data| {
                let take = n.min(data.len().saturating_sub(pos));
                copy_to_user(space, buf, &data[pos..pos + take]).map(|_| take)
            })?;
            file.pos += take;
            Ok(take as i64)
        }
    }
}

fn write_fd(p: &mut Proc, fd: u64, data: &[u8]) -> Result<i64, i64> {
    if let Some(nb) = file_of(p.linux.as_ref().unwrap(), fd)
        .filter(|f| f.kind == Kind::Tty)
        .map(|f| f.nonblock)
    {
        let l = p.linux.as_mut().unwrap();
        let Some(t) = l.tty.as_mut() else {
            return Err(EBADF);
        };
        let k = t.write(data);
        if k == 0 && !data.is_empty() {
            // The screen is behind: wait until the window has taken some output.
            return if nb {
                Err(EAGAIN)
            } else {
                Err(block(l, Cond::Writable(fd), 0))
            };
        }
        return Ok(k as i64);
    }
    if file_of(p.linux.as_ref().unwrap(), fd).is_some_and(|f| f.kind == Kind::Stdout) {
        out(p, data);
        return Ok(data.len() as i64);
    }
    let l = p.linux.as_mut().unwrap();
    let f = l
        .files
        .get_mut(fd as usize)
        .and_then(|x| x.as_mut())
        .ok_or(EBADF)?;
    match f.kind {
        Kind::Null => Ok(data.len() as i64),
        Kind::Stdin => Err(EBADF),
        Kind::Tmp => {
            if f.count & 1 == 0 {
                return Err(EBADF);
            }
            let key = f.tkey.clone();
            let append = f.count & 2 != 0;
            let pos = f.pos;
            let used = l.tmp_bytes;
            let Some(Some(buf)) = l.tmp.get_mut(&key) else {
                return Err(ENOENT);
            };
            let at = if append { buf.len() } else { pos };
            let end = at + data.len();
            let grow = end.saturating_sub(buf.len());
            if used + grow > TMP_BYTES {
                return Err(-28); // ENOSPC: /tmp is limited
            }
            if buf.len() < end {
                buf.resize(end, 0);
            }
            buf[at..end].copy_from_slice(data);
            l.tmp_bytes += grow;
            if let Some(Some(f)) = l.files.get_mut(fd as usize) {
                f.pos = end;
            }
            Ok(data.len() as i64)
        }
        Kind::RepoPush => {
            let mut h = f.home.as_ref().unwrap().lock();
            if f.count != 0 || h.buf.len() + data.len() > 8192 {
                return Err(EINVAL_); // already sent, or a request too long
            }
            h.buf.extend_from_slice(data);
            Ok(data.len() as i64)
        }
        Kind::Event => {
            if data.len() < 8 {
                return Err(EINVAL_);
            }
            let v = u64::from_le_bytes(data[..8].try_into().unwrap());
            if v == u64::MAX {
                return Err(EINVAL_);
            }
            if f.count.checked_add(v).map_or(true, |t| t > u64::MAX - 1) {
                return if f.nonblock {
                    Err(EAGAIN)
                } else {
                    Err(block(l, Cond::Writable(fd), 0))
                };
            }
            f.count += v;
            f.gen += 1;
            Ok(8)
        }
        Kind::PipeW(i) | Kind::Pair(_, i) => {
            let nb = f.nonblock;
            let Some(pp) = l.pipes.get_mut(i).and_then(|x| x.as_mut()) else {
                return Err(EPIPE);
            };
            if pp.readers == 0 {
                raise(l, 13); // SIGPIPE (ends the program unless it's caught or ignored)
                return Err(EPIPE);
            }
            let room = PIPE_CAP - pp.buf.len();
            if room == 0 {
                return if nb {
                    Err(EAGAIN)
                } else {
                    Err(block(l, Cond::Writable(fd), 0))
                };
            }
            let k = data.len().min(room);
            pp.buf.extend(&data[..k]);
            pp.gen += 1;
            Ok(k as i64)
        }
        Kind::Socket => {
            let s = f.sock.as_ref().unwrap();
            let Some(conn) = s.conn else {
                return Err(ENOTCONN);
            };
            l.later = Some(Later::Send {
                conn,
                data: data[..data.len().min(65536)].to_vec(),
                nonblock: s.nonblock,
            });
            Err(LATER)
        }
        Kind::Home => {
            let mut h = f.home.as_ref().unwrap().lock();
            let pos = h.pos;
            if !h.writable {
                return Err(EBADF);
            }
            let at = if h.append { h.buf.len() } else { pos };
            if at + data.len() > MAX_HOME_FILE {
                return Err(EFBIG);
            }
            if h.buf.len() < at + data.len() {
                h.buf.resize(at + data.len(), 0);
            }
            h.buf[at..at + data.len()].copy_from_slice(data);
            h.dirty = true;
            h.pos = at + data.len();
            f.pos = h.pos;
            Ok(data.len() as i64)
        }
        _ => Err(EBADF),
    }
}

/// Answer one Linux system call. Err(i64::MIN) asks the caller to end the program.
pub fn syscall(p: &mut Proc, space: Space, f: &SyscallFrame) -> Result<i64, i64> {
    // Linux declares these calls' first argument `unsigned int fd`: only its low 32 bits
    // count (Bun, for one, passes descriptors with tag bits above them).
    let masked;
    let f = if matches!(
        f.rax,
        0 | 1
            | 3
            | 5
            | 8
            | 16
            | 17
            | 18
            | 19
            | 20
            | 72
            | 73
            | 74
            | 75
            | 77
            | 78
            | 81
            | 91
            | 93
            | 217
            | 295
            | 296
            | 327
            | 328
    ) && f.rdi >> 32 != 0
    {
        masked = SyscallFrame {
            rdi: f.rdi & 0xFFFF_FFFF,
            ..*f
        };
        &masked
    } else {
        f
    };
    // Everything read from the caller's memory is read before the call: a call may replace
    // the address space (execve) or switch to another process of the family.
    let path_arg = match f.rax {
        2 | 4 | 6 | 21 | 89 | 90 | 137 | 80 | 83 | 84 | 87 | 59 => Some(f.rdi),
        257 | 262 | 267 | 268 | 269 | 332 | 258 | 263 | 439 | 322 => Some(f.rsi),
        _ => None,
    };
    let logging = p.linux.as_ref().is_some_and(|l| l.first.len() < 40000)
        && !matches!(f.rax, 228 | 202 | 14 | 39 | 186 | 28 | 441 | 13);
    let shown = if logging || path_arg.is_some() {
        path_arg.map(|ptr| peek_path(space, ptr))
    } else {
        None
    };
    let opened = if f.rax == 2 || f.rax == 257 {
        path_at(p, space, if f.rax == 2 { f.rdi } else { f.rsi }).ok()
    } else {
        None
    };
    let r = syscall_inner(p, space, f);
    if let Some(path) = opened {
        // Remember what an open opened (now, or when it finishes on the store).
        let l = p.linux.as_mut().unwrap();
        match r {
            Ok(fd) => set_fd_path(l, fd, path),
            Err(LATER) => l.pending_path = Some(path),
            _ => {}
        }
    }
    if let Some(l) = p.linux.as_mut() {
        if l.recent.len() == 256 {
            l.recent.pop_front();
        }
        let v = match r {
            Ok(v) => v,
            Err(e) => e,
        };
        l.recent.push_back((f.rax as u16, f.rdi, f.rsi, v));
        if logging {
            let what = match &shown {
                Some(s) => s.clone(),
                None => alloc::format!("{:#x},{:#x}", f.rdi, f.rsi),
            };
            let tid = l.tid;
            l.first.push((f.rax as u16, v, what, tid));
        }
        if (-4095..0).contains(&v) && l.failed.len() < 64
            || l.failed.contains_key(&(f.rax as u16, v))
        {
            // For calls that take a path, the path (the first time), to see what was looked for.
            let key = (f.rax as u16, v);
            if !l.failed.contains_key(&key) {
                let path = shown.clone().unwrap_or_default();
                l.failed.insert(key, (0, f.rdi, f.rsi, path));
            }
            let e = l.failed.get_mut(&key).unwrap();
            e.0 = e.0.saturating_add(1);
        }
    }
    r
}

/// Up to 96 bytes of a path argument, for diagnostics: read a page at a time, so it never
/// touches memory past the string's own page unless the string goes on there.
fn peek_path(space: Space, ptr: u64) -> String {
    let mut out = Vec::new();
    let mut at = ptr;
    while out.len() < 96 {
        let room = (PAGE - (at & (PAGE - 1))).min(96 - out.len() as u64);
        let Ok(chunk) = copy_from_user(space, at, room) else {
            break;
        };
        match chunk.iter().position(|&c| c == 0) {
            Some(n) => {
                out.extend_from_slice(&chunk[..n]);
                break;
            }
            None => out.extend_from_slice(&chunk),
        }
        at += room;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn syscall_inner(p: &mut Proc, space: Space, f: &SyscallFrame) -> Result<i64, i64> {
    let (nr, a, b, c, d) = (f.rax, f.rdi, f.rsi, f.rdx, f.r10);
    if (nr == 234 && c == 6) || ((nr == 62 || nr == 200) && b == 6) {
        abort_backtrace(p, space, f.rsp);
    }
    if let Some(l) = p.linux.as_mut() {
        l.cur_nr = nr;
        if let Some(c) = l.calls.get_mut(nr as usize) {
            *c = c.saturating_add(1);
        }
        if l.tid == 0 {
            l.tid = p.pid; // the first thread's id is the process id, as on Linux
        }
    }
    match nr {
        0 => read_fd(p, space, a, b, c),
        19 => {
            // readv(fd, iov, n): one read per piece, stopping at a short read
            let cnt = c.min(64);
            let iov = copy_from_user(space, b, cnt * 16)?;
            let mut total = 0i64;
            for k in 0..cnt as usize {
                let base = u64::from_le_bytes(iov[k * 16..k * 16 + 8].try_into().unwrap());
                let len = u64::from_le_bytes(iov[k * 16 + 8..k * 16 + 16].try_into().unwrap());
                if len == 0 {
                    continue;
                }
                let got = read_fd(p, space, a, base, len)?;
                total += got;
                if (got as u64) < len {
                    break;
                }
            }
            Ok(total)
        }
        1 => {
            // write
            let data = copy_from_user(space, b, c.min(1 << 20))?;
            write_fd(p, a, &data)
        }
        20 => {
            // writev(fd, iov, n)
            let cnt = c.min(64);
            let iov = copy_from_user(space, b, cnt * 16)?;
            if is_socket(p.linux.as_ref().unwrap(), a) {
                // A socket takes the pieces as one send.
                let mut all = Vec::new();
                for k in 0..cnt as usize {
                    let base = u64::from_le_bytes(iov[k * 16..k * 16 + 8].try_into().unwrap());
                    let len = u64::from_le_bytes(iov[k * 16 + 8..k * 16 + 16].try_into().unwrap())
                        .min(65536 - all.len() as u64);
                    all.extend_from_slice(&copy_from_user(space, base, len)?);
                }
                return write_fd(p, a, &all);
            }
            let mut total = 0i64;
            for k in 0..cnt as usize {
                let base = u64::from_le_bytes(iov[k * 16..k * 16 + 8].try_into().unwrap());
                let len = u64::from_le_bytes(iov[k * 16 + 8..k * 16 + 16].try_into().unwrap())
                    .min(1 << 20);
                if len > 0 {
                    let data = copy_from_user(space, base, len)?;
                    match write_fd(p, a, &data) {
                        Ok(n) => {
                            total += n;
                            if (n as u64) < len {
                                break;
                            }
                        }
                        Err(e) if total == 0 => return Err(e),
                        Err(_) => {
                            // Some pieces were written: report those instead of waiting (the
                            // call must not be restarted, so it isn't left waiting).
                            p.linux.as_mut().unwrap().pending = None;
                            break;
                        }
                    }
                }
            }
            Ok(total)
        }
        2 | 257 => {
            // open(path, flags) / openat(dirfd, path, flags)
            let (path, flags) = if nr == 2 { (a, b) } else { (b, c) };
            if let Some(req) = repo_path(p, space, path)? {
                let l = p.linux.as_mut().unwrap();
                if req == "push" {
                    if flags & 3 == 0 {
                        return Err(EACCES_);
                    }
                    let f = File {
                        home: home_ref(Home {
                            key: String::new(),
                            buf: Vec::new(),
                            dirty: false,
                            writable: true,
                            append: true,
                            pos: 0,
                        }),
                        ..File::plain(&[], Kind::RepoPush)
                    };
                    return add_file(l, f);
                }
                let (r, _) = l.repo.clone().unwrap();
                l.later = Some(Later::RepoRead { repo: r, what: req });
                return Err(LATER);
            }
            let full = path_at(p, space, path)?;
            if is_tmp(&full) {
                return tmp_open(p.linux.as_mut().unwrap(), &full, flags);
            }
            if let Some(rel) = home_path(p, space, path)? {
                // The app's private folder: finished after unlocking (the store may read the disk).
                if rel.is_empty() || flags & 0x10000 != 0 {
                    p.linux.as_mut().unwrap().later = Some(Later::List { prefix: rel });
                } else {
                    p.linux.as_mut().unwrap().later = Some(Later::Open { key: rel, flags });
                }
                return Err(LATER);
            }
            if flags & 3 != 0
                && !matches!(
                    full.as_str(),
                    "/dev/null" | "/dev/tty" | "/dev/zero" | "/dev/full"
                )
            {
                return Err(EROFS); // every other file here is read-only (devices excepted)
            }
            if let Some(names) = system_listing(p, &full) {
                return add_dir(p.linux.as_mut().unwrap(), names);
            }
            let mut file = open_path(p, space, path)?;
            file.cloexec = flags & 0x80000 != 0;
            file.nonblock = flags & 0x800 != 0; // O_NONBLOCK
            let l = p.linux.as_mut().unwrap();
            if let Some(i) = l.files.iter().position(|x| x.is_none()) {
                l.files[i] = Some(file);
                return Ok(i as i64);
            }
            if l.files.len() >= MAX_FDS {
                return Err(EMFILE);
            }
            l.files.push(Some(file));
            Ok(l.files.len() as i64 - 1)
        }
        3 => {
            // close
            if a >= DIR_BASE as u64 {
                // A directory handle.
                let l = p.linux.as_mut().unwrap();
                return match l.dirs.get_mut(a as usize - DIR_BASE) {
                    Some(x @ Some(_)) => {
                        *x = None;
                        Ok(0)
                    }
                    _ => Err(EBADF),
                };
            }
            let l = p.linux.as_mut().unwrap();
            match l.files.get_mut(a as usize) {
                Some(x @ Some(_)) => {
                    let f = x.take().unwrap();
                    match f.kind {
                        Kind::PipeR(_) | Kind::PipeW(_) | Kind::Pair(..) => {
                            release_pipe_ends(l, f.kind)
                        }
                        Kind::Epoll(i) => {
                            if let Some(e) = l.epolls.get_mut(i) {
                                *e = None;
                            }
                        }
                        _ => {}
                    }
                    // An epoll set forgets a closed file (as on Linux, once its last copy closes).
                    for e in l.epolls.iter_mut().flatten() {
                        e.items.retain(|&(fd, _, _)| fd != a);
                    }
                    if let Some(conn) = f.sock.and_then(|s| s.conn) {
                        l.later = Some(Later::Close { conn });
                        return Err(LATER);
                    }
                    if let Some(h) = f.home {
                        // The last descriptor of a changed file saves it.
                        if alloc::sync::Arc::strong_count(&h) == 1 {
                            let mut g = h.lock();
                            if g.dirty {
                                g.dirty = false;
                                l.later = Some(Later::Flush {
                                    key: g.key.clone(),
                                    data: core::mem::take(&mut g.buf),
                                });
                                return Err(LATER);
                            }
                        }
                    }
                    Ok(0)
                }
                _ => Err(EBADF),
            }
        }
        4 | 6 if home_path(p, space, a)?.is_some() => {
            p.linux.as_mut().unwrap().later = Some(Later::Stat {
                key: home_path(p, space, a)?.unwrap(),
                buf: b,
                statx: false,
            });
            Err(LATER)
        }
        262 if d & 0x1000 == 0 && home_path(p, space, b)?.is_some() => {
            p.linux.as_mut().unwrap().later = Some(Later::Stat {
                key: home_path(p, space, b)?.unwrap(),
                buf: c,
                statx: false,
            });
            Err(LATER)
        }
        5 if a >= DIR_BASE as u64 => {
            copy_to_user(space, b, &stat_buf(Some(Kind::Directory), 4096, 1))?;
            Ok(0)
        }
        87 | 263 => {
            // unlink(path) / unlinkat(dirfd, path, flags: AT_REMOVEDIR = rmdir)
            let ptr = if nr == 87 { a } else { b };
            let full = path_at(p, space, ptr)?;
            if is_tmp(&full) {
                return tmp_remove(
                    p.linux.as_mut().unwrap(),
                    &full,
                    nr == 263 && c & 0x200 != 0,
                );
            }
            match home_path(p, space, ptr)? {
                Some(k) if nr == 263 && c & 0x200 != 0 => {
                    p.linux.as_mut().unwrap().later = Some(Later::Rmdir { key: k });
                    Err(LATER)
                }
                Some(k) if !k.is_empty() => {
                    p.linux.as_mut().unwrap().later = Some(Later::Unlink { key: k });
                    Err(LATER)
                }
                _ => Err(EROFS),
            }
        }
        82 | 264 | 316 => {
            // rename(old, new) / renameat(_, old, _, new) / renameat2
            let (o, n) = if nr == 82 { (a, b) } else { (b, d) };
            let (fo, fnew) = (path_at(p, space, o)?, path_at(p, space, n)?);
            if is_tmp(&fo) || is_tmp(&fnew) {
                if !(is_tmp(&fo) && is_tmp(&fnew)) {
                    return Err(-18); // EXDEV: /tmp is its own place
                }
                let l = p.linux.as_mut().unwrap();
                let Some(Some(data)) = l.tmp.remove(&fo) else {
                    return Err(ENOENT);
                };
                if !tmp_parent_ok(l, &fnew) || matches!(l.tmp.get(&fnew), Some(None)) {
                    l.tmp.insert(fo, Some(data));
                    return Err(ENOENT);
                }
                if let Some(Some(old)) = l.tmp.insert(fnew, Some(data)) {
                    l.tmp_bytes -= old.len();
                }
                return Ok(0);
            }
            match (home_path(p, space, o)?, home_path(p, space, n)?) {
                (Some(x), Some(y)) if !x.is_empty() && !y.is_empty() => {
                    p.linux.as_mut().unwrap().later = Some(Later::Rename { from: x, to: y });
                    Err(LATER)
                }
                _ => Err(EROFS),
            }
        }
        83 | 258 => {
            // mkdir: folders exist as soon as something is put in them
            let ptr = if nr == 83 { a } else { b };
            let full = path_at(p, space, ptr)?;
            if is_tmp(&full) {
                let l = p.linux.as_mut().unwrap();
                if full == "/tmp" || l.tmp.contains_key(&full) {
                    return Err(EEXIST);
                }
                if !tmp_parent_ok(l, &full) {
                    return Err(ENOENT);
                }
                if l.tmp.len() >= TMP_ENTRIES || full.len() > 200 {
                    return Err(-28);
                }
                l.tmp.insert(full, None);
                return Ok(0);
            }
            match home_path(p, space, ptr)? {
                Some(k) => {
                    p.linux.as_mut().unwrap().later = Some(Later::Mkdir { key: k });
                    Err(LATER)
                }
                None if full == "/" || KNOWN_DIRS.contains(&full.as_str()) => Err(EEXIST),
                None => Err(EROFS),
            }
        }
        74 | 75 => {
            // fsync / fdatasync: write a private-folder file through to the store now
            let l = p.linux.as_mut().unwrap();
            let f = l
                .files
                .get_mut(a as usize)
                .and_then(|x| x.as_mut())
                .ok_or(EBADF)?;
            let flush = f.home.as_ref().and_then(|h| {
                let mut g = h.lock();
                g.dirty.then(|| {
                    g.dirty = false;
                    (g.key.clone(), g.buf.clone())
                })
            });
            match flush {
                Some((key, data)) => {
                    l.later = Some(Later::Flush { key, data });
                    Err(LATER)
                }
                None => Ok(0),
            }
        }
        217 => {
            // getdents64(fd, buf, count)
            let l = p.linux.as_mut().unwrap();
            let dir = l
                .dirs
                .get_mut((a as usize).wrapping_sub(DIR_BASE))
                .and_then(|x| x.as_mut())
                .ok_or(EBADF)?;
            let mut out = Vec::new();
            while dir.next < dir.names.len() {
                let (name, is_dir) = &dir.names[dir.next];
                let reclen = (19 + name.len() + 1 + 7) & !7;
                if out.len() + reclen > c as usize {
                    break;
                }
                let mut rec = alloc::vec![0u8; reclen];
                rec[0..8].copy_from_slice(&(hash_key(name) | 1).to_le_bytes());
                rec[8..16].copy_from_slice(&((dir.next + 1) as u64).to_le_bytes());
                rec[16..18].copy_from_slice(&(reclen as u16).to_le_bytes());
                rec[18] = if *is_dir { 4 } else { 8 };
                rec[19..19 + name.len()].copy_from_slice(name.as_bytes());
                out.extend_from_slice(&rec);
                dir.next += 1;
            }
            if out.is_empty() && dir.next < dir.names.len() {
                return Err(EINVAL_);
            }
            copy_to_user(space, b, &out)?;
            Ok(out.len() as i64)
        }
        4 | 6 => {
            // stat / lstat(path, buf)
            let st = stat_path(p, space, a)?;
            copy_to_user(space, b, &st)?;
            Ok(0)
        }
        332 => {
            // statx(dirfd, path, flags, mask, buf)
            let empty = c & 0x1000 != 0 && copy_from_user(space, b, 1).map_or(true, |x| x[0] == 0);
            let st = if empty {
                fd_stat(p.linux.as_ref().unwrap(), a)?
            } else {
                match home_path(p, space, b)? {
                    Some(key) => {
                        // The home folder is on the store: answered after the table is unlocked.
                        p.linux.as_mut().unwrap().later = Some(Later::Stat {
                            key,
                            buf: f.r8,
                            statx: true,
                        });
                        return Err(LATER);
                    }
                    None => stat_path(p, space, b)?,
                }
            };
            copy_to_user(space, f.r8, &statx_of(&st))?;
            Ok(0)
        }
        5 | 262 => {
            // fstat(fd, buf) / newfstatat(fd, "", buf, AT_EMPTY_PATH)
            let (fd, buf) = if nr == 5 { (a, b) } else { (a, c) };
            if nr == 262 && d & 0x1000 == 0 {
                let st = stat_path(p, space, b)?;
                copy_to_user(space, c, &st)?;
                return Ok(0);
            }
            let st = fd_stat(p.linux.as_ref().unwrap(), fd)?;
            copy_to_user(space, buf, &st)?;
            Ok(0)
        }
        8 => {
            // lseek(fd, off, whence)
            let l = p.linux.as_mut().unwrap();
            let tsize = file_of(l, a)
                .filter(|f| f.kind == Kind::Tmp)
                .and_then(|f| l.tmp.get(&f.tkey))
                .map(|d| d.as_ref().map_or(0, |d| d.len()));
            let file = l
                .files
                .get_mut(a as usize)
                .and_then(|x| x.as_mut())
                .ok_or(EBADF)?;
            if !matches!(file.kind, Kind::Regular | Kind::Home | Kind::Tmp) {
                return Err(ESPIPE);
            }
            let base = match c {
                0 => 0i64,
                1 => file.home.as_ref().map_or(file.pos, |h| h.lock().pos) as i64,
                2 => tsize.unwrap_or(file.size()) as i64,
                _ => return Err(EINVAL_),
            };
            let at = base
                .checked_add(b as i64)
                .filter(|&x| x >= 0)
                .ok_or(EINVAL_)?;
            file.pos = at as usize;
            if let Some(h) = file.home.as_ref() {
                h.lock().pos = at as usize;
            }
            Ok(at)
        }
        9 => {
            // mmap(addr, len, prot, flags, fd, off). Anonymous memory, or a private copy of a
            // signed file (how the dynamic loader brings in libraries). Never writable and
            // executable at once; executable only for pages copied from signed files.
            let (addr, len, prot, flags, fd, off) = (a, b, c, d, f.r8, f.r9);
            if prot & 6 == 6 {
                return Err(EACCES);
            }
            let anon = flags & 0x20 != 0;
            if prot & 4 != 0 && anon {
                return Err(EACCES);
            }
            if flags & 0x01 != 0 && !anon {
                return Err(EACCES); // shared file mappings: every file here is read-only
            }
            let bytes = len.checked_add(PAGE - 1).ok_or(EINVAL_)? & !(PAGE - 1);
            if bytes == 0 || off % PAGE != 0 {
                return Err(EINVAL_);
            }
            let owned: Vec<u8>;
            let data: &[u8] = if anon {
                &[]
            } else {
                let l = p.linux.as_ref().unwrap();
                let file = l
                    .files
                    .get(fd as usize)
                    .and_then(|x| x.as_ref())
                    .ok_or(EBADF)?;
                match file.kind {
                    Kind::Regular => file.data,
                    // The app's own files: a private copy, never executable (they aren't signed).
                    Kind::Home if prot & 4 == 0 => {
                        owned = file.with_bytes(|b| b.to_vec());
                        &owned
                    }
                    Kind::Tmp if prot & 4 == 0 => {
                        owned = l
                            .tmp
                            .get(&file.tkey)
                            .and_then(|d| d.clone())
                            .unwrap_or_default();
                        &owned
                    }
                    _ => return Err(EACCES),
                }
            };
            if !anon && p.heap_used + bytes > LINUX_QUOTA {
                return Err(-12);
            }
            if anon && bytes > 64 << 30 {
                return Err(-12);
            }
            let fixed = flags & 0x10 != 0;
            let va = if fixed {
                if addr % PAGE != 0 || !in_program_range(addr, bytes) {
                    return Err(EINVAL_);
                }
                unmap_range(p, space, addr, bytes);
                addr
            } else {
                let v = p.heap_next;
                if v.checked_add(bytes + PAGE)
                    .map_or(true, |e| e > GROW_REGION.0)
                {
                    return Err(-12);
                }
                p.heap_next += bytes + PAGE;
                v
            };
            if anon {
                // Reserved now, given pages when first touched.
                lazy_add(space, va, va + bytes, prot & 3)?;
                return Ok(va as i64);
            }
            let fl = USER
                | if prot & 2 != 0 { WRITABLE } else { 0 }
                | if prot & 4 != 0 { 0 } else { NO_EXECUTE };
            for i in 0..bytes / PAGE {
                let mut page = [0u8; PAGE as usize];
                let at = (off + i * PAGE) as usize;
                if at < data.len() {
                    let n = (data.len() - at).min(PAGE as usize);
                    page[..n].copy_from_slice(&data[at..at + n]);
                }
                if map_fresh(space, va + i * PAGE, fl, &page).is_err() {
                    return Err(-12);
                }
            }
            p.heap_used += bytes;
            note_file_pages(
                space,
                va,
                va + (data.len().saturating_sub(off as usize) as u64).min(bytes),
            );
            if prot & 4 != 0 {
                p.linux.as_mut().unwrap().code.push((va, va + bytes));
            }
            Ok(va as i64)
        }
        10 => {
            // mprotect(addr, len, prot): never W+X; execute only on pages that came from signed
            // files and were never writable since; PROT_NONE unmaps.
            let bytes = b.checked_add(PAGE - 1).ok_or(EINVAL_)? & !(PAGE - 1);
            // Refusing execute comes first: wherever it is, data never becomes code.
            if c & 6 == 6
                || (c & 4 != 0
                    && (0..bytes / PAGE).any(|i| !p.linux.as_ref().unwrap().is_code(a + i * PAGE)))
            {
                return Err(EACCES);
            }
            if a % PAGE != 0 || !in_program_range(a, bytes) {
                return Err(EINVAL_);
            }
            // PROT_NONE keeps the contents (as on Linux): the pages just stop being the
            // program's to touch (kernel-only) until it allows them again.
            let fl = if c & 7 == 0 {
                NO_EXECUTE
            } else {
                USER | if c & 2 != 0 { WRITABLE } else { 0 }
                    | if c & 4 != 0 { 0 } else { NO_EXECUTE }
            };
            {
                // Reserved memory follows the new rights when its pages are first touched.
                for (s1, e1) in lazy_overlaps(space, a, a + bytes) {
                    lazy_add(space, s1, e1, c & 3)?;
                }
            }
            for i in 0..bytes / PAGE {
                let va = a + i * PAGE;
                if let Some(frame) = space.unmap(va) {
                    if super::frame_users(frame) > 1 && fl & WRITABLE != 0 {
                        // Shared since a fork: read-only until this side writes (its copy).
                        space.map(va, frame, fl & !WRITABLE).map_err(|_| -12i64)?;
                        cow_set(space, va, fl);
                    } else {
                        space.map(va, frame, fl).map_err(|_| -12i64)?;
                    }
                }
            }
            if c & 2 != 0 {
                // Once writable, never code again.
                let l = p.linux.as_mut().unwrap();
                let (s0, e0) = (a, a + bytes);
                let mut kept = Vec::new();
                for &(s1, e1) in &l.code {
                    if e1 <= s0 || s1 >= e0 {
                        kept.push((s1, e1));
                    } else {
                        if s1 < s0 {
                            kept.push((s1, s0));
                        }
                        if e1 > e0 {
                            kept.push((e0, e1));
                        }
                    }
                }
                l.code = kept;
            }
            Ok(0)
        }
        11 => {
            // munmap
            let bytes = b.checked_add(PAGE - 1).ok_or(EINVAL_)? & !(PAGE - 1);
            if a % PAGE != 0 || !in_program_range(a, bytes) {
                return Err(EINVAL_);
            }
            unmap_range(p, space, a, bytes);
            Ok(0)
        }
        327 => {
            // preadv2(fd, iov, n, offset, flags): readv at an offset (-1: at the file position)
            if f.r8 == u64::MAX || f.r10 == u64::MAX {
                // RWF_NOWAIT (8): this read never waits, as if the descriptor were non-blocking.
                if f.r9 & 8 != 0 {
                    let l = p.linux.as_mut().unwrap();
                    let fl = l
                        .files
                        .get_mut(a as usize)
                        .and_then(|x| x.as_mut())
                        .ok_or(EBADF)?;
                    let was = fl.nonblock;
                    fl.nonblock = true;
                    let r = syscall_inner(p, space, &SyscallFrame { rax: 19, ..*f });
                    if let Some(Some(fl)) = p.linux.as_mut().unwrap().files.get_mut(a as usize) {
                        fl.nonblock = was;
                    }
                    return r;
                }
                return syscall_inner(p, space, &SyscallFrame { rax: 19, ..*f });
            }
            let cnt = c.min(64);
            let iov = copy_from_user(space, b, cnt * 16)?;
            let mut total = 0u64;
            for k in 0..cnt as usize {
                let base = u64::from_le_bytes(iov[k * 16..k * 16 + 8].try_into().unwrap());
                let len = u64::from_le_bytes(iov[k * 16 + 8..k * 16 + 16].try_into().unwrap());
                if len == 0 {
                    continue;
                }
                let got = syscall_inner(
                    p,
                    space,
                    &SyscallFrame {
                        rax: 17,
                        rdi: a,
                        rsi: base,
                        rdx: len,
                        r10: d.wrapping_add(total),
                        ..*f
                    },
                )? as u64;
                total += got;
                if got < len {
                    break;
                }
            }
            Ok(total as i64)
        }
        91 => {
            // fchmod(fd, mode): NOVA has no permission bits. The app's own files (home, /tmp)
            // accept it; signed read-only files refuse it, as a file one doesn't own would.
            let l = p.linux.as_ref().unwrap();
            match file_of(l, a) {
                None if (a as usize) >= DIR_BASE
                    && l.dirs
                        .get(a as usize - DIR_BASE)
                        .is_some_and(|x| x.is_some()) =>
                {
                    Ok(0)
                }
                None => Err(EBADF),
                Some(f) if f.kind == Kind::Regular => Err(EPERM_),
                Some(_) => Ok(0),
            }
        }
        90 | 268 | 452 => {
            // chmod(path, mode) / fchmodat(dirfd, path, mode[, flags]): as fchmod, by path
            let ptr = if nr == 90 { a } else { b };
            let full = path_at(p, space, ptr)?;
            if home_path(p, space, ptr)?.is_some() {
                return Ok(0);
            }
            stat_path(p, space, ptr)?;
            if full == "/tmp" || full.starts_with("/tmp/") {
                Ok(0)
            } else {
                Err(EPERM_)
            }
        }
        137 | 138 => {
            // statfs(path, buf) / fstatfs(fd, buf): /tmp is in memory (64 MiB), the home folder
            // is on the store, everything else is read-only.
            let (kind, buf) = if nr == 137 {
                let full = path_at(p, space, a)?;
                let k = if home_path(p, space, a)?.is_some() {
                    2
                } else {
                    stat_path(p, space, a)?;
                    if full == "/tmp" || full.starts_with("/tmp/") {
                        1
                    } else {
                        0
                    }
                };
                (k, b)
            } else {
                let l = p.linux.as_ref().unwrap();
                let k = match file_of(l, a) {
                    Some(f) if f.kind == Kind::Tmp => 1,
                    Some(f) if f.kind == Kind::Home => 2,
                    Some(_) => 0,
                    None if (a as usize) >= DIR_BASE
                        && l.dirs
                            .get(a as usize - DIR_BASE)
                            .is_some_and(|x| x.is_some()) =>
                    {
                        0
                    }
                    None => return Err(EBADF),
                };
                (k, b)
            };
            let l = p.linux.as_ref().unwrap();
            let (ftype, blocks, free, flags): (u64, u64, u64, u64) = match kind {
                1 => (
                    0x0102_1994,
                    TMP_BYTES as u64 / PAGE,
                    (TMP_BYTES as u64).saturating_sub(l.tmp_bytes as u64) / PAGE,
                    0,
                ),
                2 => (0xEF53, 1 << 20, 1 << 19, 0),
                _ => (0xEF53, 1 << 18, 0, 1), // ST_RDONLY
            };
            let mut st = [0u8; 120];
            let vals = [
                ftype, PAGE, blocks, free, free, 65536, 32768, 0, 255, PAGE, flags,
            ];
            for (i, v) in vals.iter().enumerate() {
                st[i * 8..i * 8 + 8].copy_from_slice(&v.to_le_bytes());
            }
            copy_to_user(space, buf, &st)?;
            Ok(0)
        }
        17 => {
            // pread64(fd, buf, count, offset): read without moving the file position
            let l = p.linux.as_mut().unwrap();
            let tdata = file_of(l, a)
                .filter(|f| f.kind == Kind::Tmp)
                .and_then(|f| l.tmp.get(&f.tkey))
                .and_then(|d| d.clone());
            let file = l
                .files
                .get_mut(a as usize)
                .and_then(|x| x.as_mut())
                .ok_or(EBADF)?;
            if file.kind != Kind::Regular && file.kind != Kind::Home && file.kind != Kind::Tmp {
                return Err(ESPIPE);
            }
            let copy = |data: &[u8]| {
                let start = (d as usize).min(data.len());
                let take = (c.min(1 << 20) as usize).min(data.len() - start);
                copy_to_user(space, b, &data[start..start + take]).map(|_| take)
            };
            let take = match &tdata {
                Some(t) => copy(t)?,
                None => file.with_bytes(copy)?,
            };
            Ok(take as i64)
        }
        25 => {
            // mremap(old, old_size, new_size, flags): grow by moving (MREMAP_MAYMOVE) or shrink
            let (old, osz, nsz) = (
                a,
                (b + PAGE - 1) & !(PAGE - 1),
                (c + PAGE - 1) & !(PAGE - 1),
            );
            if old % PAGE != 0
                || osz == 0
                || nsz == 0
                || old < HEAP_REGION
                || old.checked_add(osz).map_or(true, |e| e > GROW_REGION.0)
            {
                return Err(EINVAL_);
            }
            if nsz <= osz {
                lazy_remove(space, old + nsz, old + osz);
                for i in nsz / PAGE..osz / PAGE {
                    if let Some(fr) = space.unmap(old + i * PAGE) {
                        release_frame(p.linux.as_mut().unwrap(), fr);
                        p.heap_used = p.heap_used.saturating_sub(PAGE);
                    }
                }
                return Ok(old as i64);
            }
            if d & 1 == 0 {
                return Err(-12);
            }
            let new = map_anon(p, space, nsz)?;
            lazy_remove(space, old, old + osz);
            for i in 0..osz / PAGE {
                let (src, dst) = (
                    space.translate(old + i * PAGE),
                    space.translate(new + i * PAGE),
                );
                if let (Some(s), Some(t)) = (src, dst) {
                    unsafe {
                        core::ptr::copy_nonoverlapping(
                            phys_to_virt(s.phys) as *const u8,
                            phys_to_virt(t.phys) as *mut u8,
                            PAGE as usize,
                        )
                    };
                }
                if let Some(fr) = space.unmap(old + i * PAGE) {
                    release_frame(p.linux.as_mut().unwrap(), fr);
                    p.heap_used = p.heap_used.saturating_sub(PAGE);
                }
            }
            Ok(new as i64)
        }
        12 => {
            // brk(addr)
            let l = p.linux.as_ref().unwrap();
            let (start, cur) = (l.brk_start, l.brk);
            if a == 0 || a < start || a > start + LINUX_QUOTA {
                return Ok(cur as i64);
            }
            let (old_end, new_end) = ((cur + PAGE - 1) & !(PAGE - 1), (a + PAGE - 1) & !(PAGE - 1));
            if new_end > old_end {
                if p.heap_used + (new_end - old_end) > LINUX_QUOTA {
                    return Ok(cur as i64);
                }
                let mut va = old_end;
                while va < new_end {
                    if space.translate(va).is_none()
                        && map_fresh(space, va, USER | WRITABLE | NO_EXECUTE, &[]).is_err()
                    {
                        return Ok(cur as i64);
                    }
                    va += PAGE;
                }
                p.heap_used += new_end - old_end;
            }
            p.linux.as_mut().unwrap().brk = a;
            Ok(a as i64)
        }
        13 => {
            // rt_sigaction(sig, act, oldact, sigsetsize)
            if a == 0 || a > 64 || d != 8 {
                return Err(EINVAL_);
            }
            let l = p.linux.as_mut().unwrap();
            let old = l.actions[a as usize];
            if c != 0 {
                let mut o = [0u8; 32];
                o[0..8].copy_from_slice(&old.handler.to_le_bytes());
                o[8..16].copy_from_slice(&old.flags.to_le_bytes());
                o[16..24].copy_from_slice(&old.restorer.to_le_bytes());
                o[24..32].copy_from_slice(&old.mask.to_le_bytes());
                copy_to_user(space, c, &o)?;
            }
            if b != 0 {
                if bit(a) & UNBLOCKABLE != 0 {
                    return Err(EINVAL_);
                }
                let n = copy_from_user(space, b, 32)?;
                let g = |k: usize| u64::from_le_bytes(n[k * 8..k * 8 + 8].try_into().unwrap());
                let act = SigAction {
                    handler: g(0),
                    flags: g(1),
                    restorer: g(2),
                    mask: g(3) & !UNBLOCKABLE,
                };
                if act.handler > 1
                    && (!is_canonical_user(act.handler) || !is_canonical_user(act.restorer))
                {
                    return Err(EFAULT_);
                }
                l.actions[a as usize] = act;
            }
            Ok(0)
        }
        14 => {
            // rt_sigprocmask(how, set, oldset, sigsetsize)
            let l = p.linux.as_mut().unwrap();
            if c != 0 {
                copy_to_user(space, c, &l.sigmask.to_le_bytes())?;
            }
            if b != 0 {
                let set = u64::from_le_bytes(copy_from_user(space, b, 8)?.try_into().unwrap());
                l.sigmask = match a {
                    0 => l.sigmask | set,
                    1 => l.sigmask & !set,
                    2 => set,
                    _ => return Err(EINVAL_),
                } & !UNBLOCKABLE;
            }
            Ok(0)
        }
        127 => {
            // rt_sigpending(set, size)
            let l = p.linux.as_ref().unwrap();
            copy_to_user(space, a, &(l.sigpending & l.sigmask).to_le_bytes())?;
            Ok(0)
        }
        131 => {
            // sigaltstack(ss, old)
            let l = p.linux.as_mut().unwrap();
            if b != 0 {
                let mut o = [0u8; 24];
                o[0..8].copy_from_slice(&l.altstack.0.to_le_bytes());
                o[8..12].copy_from_slice(&(if l.altstack.1 == 0 { 2u32 } else { 0 }).to_le_bytes());
                o[16..24].copy_from_slice(&l.altstack.1.to_le_bytes());
                copy_to_user(space, b, &o)?;
            }
            if a != 0 {
                let n = copy_from_user(space, a, 24)?;
                let sp = u64::from_le_bytes(n[0..8].try_into().unwrap());
                let flags = u32::from_le_bytes(n[8..12].try_into().unwrap());
                let size = u64::from_le_bytes(n[16..24].try_into().unwrap());
                if flags & 2 != 0 {
                    l.altstack = (0, 0);
                } else {
                    if size < 2048 || !in_program_range(sp, size) {
                        return Err(-12); // ENOMEM: too small, or not the program's memory
                    }
                    l.altstack = (sp, size);
                }
            }
            Ok(0)
        }
        16 if c != 0 && b == 0x5421 => {
            // ioctl(FIONBIO) on a socket
            let on = u32::from_le_bytes(copy_from_user(space, c, 4)?.try_into().unwrap()) != 0;
            sock_of(p.linux.as_mut().unwrap(), a)?.nonblock = on;
            Ok(0)
        }
        16 if file_of(p.linux.as_ref().unwrap(), a).is_some_and(|f| f.kind == Kind::Tty) => {
            tty_ioctl(p, space, a, b, c)
        }
        16 => Err(ENOTTY), // ioctl: stdout is not a terminal (as when redirected)
        109 => setpgid(p, a, b),
        111 => Ok(group_of(p, 0)?.1 as i64), // getpgrp
        121 => Ok(group_of(p, a)?.1 as i64), // getpgid
        124 => Ok(group_of(p, a)?.2 as i64), // getsid
        112 => {
            // setsid: a new session and group led by the caller (not by a group leader)
            ensure_family(p);
            let l = p.linux.as_mut().unwrap();
            let k = l.cur;
            let me = l.procs[k].pid;
            if l.procs
                .iter()
                .any(|i| i.pgid == me && i.state == PState::Running)
            {
                return Err(EPERM_);
            }
            l.procs[k].pgid = me;
            l.procs[k].sid = me;
            Ok(me as i64)
        }
        21 | 269 | 439 => {
            // access(path) / faccessat(dirfd, path) / faccessat2: does it exist
            let ptr = if nr == 21 { a } else { b };
            let full = path_at(p, space, ptr)?;
            if let Some(st) = p.linux.as_ref().and_then(|l| tmp_stat(l, &full)) {
                return st.map(|_| 0);
            }
            stat_path(p, space, ptr).map(|_| 0)
        }
        84 => {
            // rmdir(path)
            let full = path_at(p, space, a)?;
            if is_tmp(&full) {
                return tmp_remove(p.linux.as_mut().unwrap(), &full, true);
            }
            match home_path(p, space, a)? {
                Some(k) => {
                    p.linux.as_mut().unwrap().later = Some(Later::Rmdir { key: k });
                    Err(LATER)
                }
                None => Err(EROFS),
            }
        }
        77 if file_of(p.linux.as_ref().unwrap(), a).is_some_and(|f| f.kind == Kind::Home) => {
            // ftruncate of a home-folder file: it is held while open and saved when closed
            let l = p.linux.as_mut().unwrap();
            let hr = l
                .files
                .get(a as usize)
                .and_then(|x| x.as_ref())
                .and_then(|f| f.home.clone())
                .ok_or(EBADF)?;
            let mut h = hr.lock();
            if !h.writable {
                return Err(EINVAL_); // Linux: not open for writing
            }
            let n = usize::try_from(b).map_err(|_| EINVAL_)?;
            if n > MAX_HOME_FILE {
                return Err(EFBIG);
            }
            h.buf.resize(n, 0);
            h.dirty = true;
            Ok(0)
        }
        76 | 77 => {
            // truncate(path, len) / ftruncate(fd, len): /tmp files
            let l_key = if nr == 77 {
                file_of(p.linux.as_ref().unwrap(), a)
                    .filter(|f| f.kind == Kind::Tmp)
                    .map(|f| f.tkey.clone())
            } else {
                Some(path_at(p, space, a)?).filter(|x| is_tmp(x))
            };
            let Some(key) = l_key else {
                return Err(EINVAL_);
            };
            let l = p.linux.as_mut().unwrap();
            let used = l.tmp_bytes;
            let Some(Some(d)) = l.tmp.get_mut(&key) else {
                return Err(ENOENT);
            };
            let n = b as usize;
            if n > d.len() && used + (n - d.len()) > TMP_BYTES {
                return Err(-27); // EFBIG
            }
            let old = d.len();
            d.resize(n, 0);
            l.tmp_bytes = used - old + n;
            Ok(0)
        }
        80 => {
            // chdir(path): a folder this program can see
            let full = path_at(p, space, a)?;
            let ok = full == "/"
                || KNOWN_DIRS.contains(&full.as_str())
                || full == "/tmp"
                || p.linux
                    .as_ref()
                    .is_some_and(|l| matches!(l.tmp.get(&full), Some(None)))
                || (p.caps & super::CAP_STORE != 0
                    && (full == "/home" || full.starts_with("/home/")));
            if !ok {
                return Err(ENOENT);
            }
            p.linux.as_mut().unwrap().cwd = full;
            Ok(0)
        }
        24 => {
            // sched_yield: let another ready thread run
            let l = p.linux.as_mut().unwrap();
            if l.others.iter().any(|t| t.wait == Wait::Ready) {
                l.pending = Some(Wait::Ready);
                return Err(SWITCH);
            }
            Ok(0)
        }
        35 | 230 => {
            // nanosleep(req, rem) / clock_nanosleep(clock, flags, req, rem)
            let until = if nr == 35 {
                until_us(space, a, false, false)?
            } else {
                until_us(space, c, b & 1 != 0, a == 0)?
            };
            if until <= time::now_us() {
                return Ok(0);
            }
            p.linux.as_mut().unwrap().pending = Some(Wait::Sleep { until });
            Err(SWITCH)
        }
        39 => {
            // getpid: the running process of the family
            let l = p.linux.as_ref().unwrap();
            Ok(l.procs.get(l.cur).map_or(p.pid, |i| i.pid) as i64)
        }
        186 => Ok(p.linux.as_ref().unwrap().tid as i64), // gettid
        110 => {
            // getppid: its parent in the family (the cell's program: 1)
            let l = p.linux.as_ref().unwrap();
            Ok(l.procs
                .get(l.cur)
                .and_then(|i| i.parent)
                .map_or(1, |pk| l.procs[pk].pid) as i64)
        }
        57 | 58 => fork(p, space, f, nr == 58, 0, 0x11), // fork, vfork (SIGCHLD)
        34 => Err(block(p.linux.as_mut().unwrap(), Cond::Never, 0)), // pause: until a signal
        40 => {
            // sendfile(out, in, offset, count): copy between descriptors
            let l = p.linux.as_mut().unwrap();
            let f = file_of(l, b).ok_or(EBADF)?;
            let data: Vec<u8> = match f.kind {
                Kind::Tmp => l
                    .tmp
                    .get(&f.tkey)
                    .and_then(|d| d.clone())
                    .unwrap_or_default(),
                Kind::Regular | Kind::Home => f.with_bytes(|b| b.to_vec()),
                _ => return Err(EINVAL_),
            };
            let start = if c != 0 {
                u64::from_le_bytes(copy_from_user(space, c, 8)?.try_into().unwrap()) as usize
            } else {
                f.pos
            };
            let start = start.min(data.len());
            let take = (d as usize).min(data.len() - start).min(1 << 20);
            let n = write_fd(p, a, &data[start..start + take])?;
            let l = p.linux.as_mut().unwrap();
            if c != 0 {
                copy_to_user(space, c, &((start as u64) + n as u64).to_le_bytes())?;
            } else if let Some(Some(f)) = l.files.get_mut(b as usize) {
                f.pos = start + n as usize;
            }
            Ok(n)
        }
        130 => {
            // rt_sigsuspend(mask, size): wait for a signal with this mask, then the old one back
            let set = u64::from_le_bytes(copy_from_user(space, a, 8)?.try_into().unwrap());
            let l = p.linux.as_mut().unwrap();
            l.suspend_mask = Some(l.sigmask);
            l.sigmask = set & !UNBLOCKABLE;
            if l.sigpending & !l.sigmask != 0 {
                return Err(EINTR); // one is already waiting: delivered as this returns
            }
            Err(block(l, Cond::Never, 0))
        }
        95 => {
            // umask(mask): kept, though NOVA's files have no permission bits
            let l = p.linux.as_mut().unwrap();
            let old = l.umask;
            l.umask = a & 0o777;
            Ok(old as i64)
        }
        105 | 106 | 113 | 114 | 117 | 119 => {
            // setuid / setgid / setreuid / setregid / setresuid / setresgid: only to itself
            if [a, b, c]
                .iter()
                .take(if nr <= 106 {
                    1
                } else if nr <= 114 {
                    2
                } else {
                    3
                })
                .all(|&x| x == 1000 || x == u64::MAX || x == 0xFFFF_FFFF)
            {
                Ok(0)
            } else {
                Err(EPERM_)
            }
        }
        157 => {
            // prctl: the thread name; everything else isn't offered
            match a {
                15 => Ok(0), // PR_SET_NAME
                16 => {
                    copy_to_user(space, b, b"nova\0\0\0\0\0\0\0\0\0\0\0\0")?;
                    Ok(0)
                }
                _ => Err(EINVAL_),
            }
        }
        59 | 322 => {
            // execve(path, argv, envp) / execveat(dirfd, path, argv, envp, flags)
            let (pa, av, ev) = if nr == 59 { (a, b, c) } else { (b, c, d) };
            let ctx = exec(p, space, pa, av, ev)?;
            p.linux.as_mut().unwrap().exec_ctx = Some(ctx);
            Err(EXEC)
        }
        61 => wait_child(p, space, a as i32 as i64, b, c), // wait4(pid, status, options, rusage)
        102 | 104 | 107 | 108 => Ok(1000),                 // getuid, getgid, geteuid, getegid
        60 if {
            let l = p.linux.as_ref().unwrap();
            l.others.iter().any(|t| t.proc == l.cur)
        } =>
        {
            // exit: this thread only. Its id slot is cleared and a joiner woken.
            let l = p.linux.as_mut().unwrap();
            if l.clear_tid != 0 && copy_to_user(space, l.clear_tid, &0u32.to_le_bytes()).is_ok() {
                let at = l.clear_tid;
                futex_wake(l, at, 1, !0);
            }
            l.pending = Some(Wait::Exited);
            Err(SWITCH)
        }
        60 | 231 => Err(exit_process(p, ((a & 0xFF) << 8) as u32)),
        56 => {
            // clone(flags, stack, parent_tid, child_tid, tls): threads only, never processes.
            const THREAD: u64 = 0x100 | 0x200 | 0x400 | 0x800 | 0x10000; // VM FS FILES SIGHAND THREAD
            if a & 0x10000 == 0 {
                // Not a thread: a new process (fork, or vfork/posix_spawn with CLONE_VM).
                return fork(p, space, f, a & 0x100 != 0, b, a);
            }
            if a & THREAD != THREAD {
                return Err(ENOSYS_);
            }
            if a & 0x80000 != 0 && !is_canonical_user(f.r8) {
                return Err(EINVAL_);
            }
            if !is_canonical_user(b) || b == 0 {
                return Err(EINVAL_);
            }
            let l = p.linux.as_mut().unwrap();
            if l.others.len() + 1 >= MAX_THREADS {
                return Err(EAGAIN);
            }
            if l.next_tid == 0 {
                l.next_tid = p.pid * 1000 + 1;
            }
            let tid = l.next_tid;
            l.next_tid += 1;
            if a & 0x100000 != 0 {
                copy_to_user(space, c, &tid.to_le_bytes())?; // CLONE_PARENT_SETTID
            }
            if a & 0x1000000 != 0 {
                copy_to_user(space, d, &tid.to_le_bytes())?; // CLONE_CHILD_SETTID
            }
            let mut ctx = frame_ctx(f, 0);
            ctx.rsp = b;
            let fs_base = if a & 0x80000 != 0 { f.r8 } else { l.fs_base };
            let clear_tid = if a & 0x200000 != 0 { d } else { 0 };
            // A new thread inherits the mask; nothing pending; no alternate stack.
            let sigmask = l.sigmask;
            let proc = l.cur;
            l.others.push(Thread {
                tid,
                ctx,
                fx: clean_fx(),
                fs_base,
                clear_tid,
                wait: Wait::Ready,
                sigmask,
                sigpending: 0,
                altstack: (0, 0),
                proc,
                suspend_mask: None,
            });
            l.threads_made += 1;
            start_slicing();
            Ok(tid as i64)
        }
        435 => Err(ENOSYS_), // clone3: C libraries fall back to clone
        32 => {
            // dup(fd)
            let l = p.linux.as_mut().unwrap();
            let f = dup_file(l, a)?;
            add_file(l, f)
        }
        33 | 292 => {
            // dup2(old, new) / dup3(old, new, flags)
            let l = p.linux.as_mut().unwrap();
            if file_of(l, a).is_none() {
                return Err(EBADF);
            }
            if a == b {
                return if nr == 292 {
                    Err(EINVAL_)
                } else {
                    Ok(b as i64)
                };
            }
            if b as usize >= MAX_FDS {
                return Err(EBADF);
            }
            let mut f = dup_file(l, a)?;
            f.cloexec = nr == 292 && c & 0x80000 != 0;
            if file_of(l, b).is_some() {
                if let Err(e) = close_simple(l, b) {
                    // The target is the last copy of a changed private-folder file: it is
                    // saved first (on the store, unlocked), then the copy is placed.
                    let home = file_of(l, b)
                        .and_then(|t| t.home.clone())
                        .filter(|_| e == -16);
                    release_pipe_ends(l, f.kind); // the copy made above is not placed yet
                    let Some(h) = home else { return Err(e) };
                    let (key, data) = {
                        let mut g = h.lock();
                        g.dirty = false;
                        (g.key.clone(), g.buf.clone())
                    };
                    l.files[b as usize] = None;
                    for e in l.epolls.iter_mut().flatten() {
                        e.items.retain(|&(x, _, _)| x != b);
                    }
                    l.later = Some(Later::FlushDup {
                        key,
                        data,
                        old: a,
                        new: b,
                        cloexec: f.cloexec,
                    });
                    return Err(LATER);
                }
            }
            place_file(l, b as usize, f)
        }
        436 => {
            // close_range(first, last, flags): CLOSE_RANGE_CLOEXEC marks instead of closing
            let l = p.linux.as_mut().unwrap();
            let last = (b as usize).min(MAX_FDS - 1);
            for fd in a as usize..=last {
                if c & 4 != 0 {
                    if let Some(Some(f)) = l.files.get_mut(fd) {
                        f.cloexec = true;
                    }
                } else if file_of(l, fd as u64).is_some() {
                    let _ = close_simple(l, fd as u64); // sockets and unsaved files stay open
                }
            }
            Ok(0)
        }
        41 => {
            // socket(domain, type, protocol): IPv4 TCP only, and only with `net` hosts.
            let l = p.linux.as_mut().unwrap();
            if l.net.is_empty() {
                return Err(ENOSYS_);
            }
            if a != 2 || b & 0xF != 1 || (c != 0 && c != 6) {
                return Err(EAFNOSUPPORT); // no UDP (so no DNS of its own), no IPv6, no raw sockets
            }
            let f = File {
                sock: Some(Sock {
                    conn: None,
                    nonblock: b & 0x800 != 0,
                    error: 0,
                    peer: ([0; 4], 0),
                    ready: (false, true, 0x10),
                }),
                cloexec: b & 0x80000 != 0,
                ..File::plain(&[], Kind::Socket)
            };
            if let Some(i) = l.files.iter().position(|x| x.is_none()) {
                l.files[i] = Some(f);
                return Ok(i as i64);
            }
            if l.files.len() >= MAX_FDS {
                return Err(EMFILE);
            }
            l.files.push(Some(f));
            Ok(l.files.len() as i64 - 1)
        }
        42 => {
            // connect(fd, sockaddr_in, len): only to the hosts and ports the manifest names
            let sa = copy_from_user(space, b, c.clamp(2, 16))?;
            if c < 16 || u16::from_le_bytes([sa[0], sa[1]]) != 2 {
                return Err(EAFNOSUPPORT);
            }
            let port = u16::from_be_bytes([sa[2], sa[3]]);
            let ip = [sa[4], sa[5], sa[6], sa[7]];
            let l = p.linux.as_mut().unwrap();
            let s = sock_of(l, a)?;
            if s.conn.is_some() {
                return Err(EISCONN);
            }
            let nonblock = s.nonblock;
            s.peer = (ip, port);
            let Some(host) = allowed_host(l, ip, port) else {
                sock_of(l, a)?.error = EPERM_;
                return Err(EPERM_); // not on the program's list: blocked, as by a firewall
            };
            let public = l.public_only;
            l.later = Some(Later::Connect {
                fd: a,
                host,
                port,
                nonblock,
                public,
            });
            Err(LATER)
        }
        44 | 45
            if file_of(p.linux.as_ref().unwrap(), a)
                .is_some_and(|x| matches!(x.kind, Kind::Pair(..))) =>
        {
            // send/recv on a socketpair end: its pipes, with MSG_DONTWAIT (0x40) as a
            // non-blocking call and MSG_NOSIGNAL (0x4000) as no SIGPIPE.
            if nr == 45 && d & 2 != 0 {
                return Err(ENOSYS_); // MSG_PEEK isn't supported yet
            }
            let l = p.linux.as_mut().unwrap();
            let fl = l
                .files
                .get_mut(a as usize)
                .and_then(|x| x.as_mut())
                .ok_or(EBADF)?;
            let was = fl.nonblock;
            if d & 0x40 != 0 {
                fl.nonblock = true;
            }
            let r = if nr == 45 {
                read_fd(p, space, a, b, c)
            } else {
                let data = copy_from_user(space, b, c.min(65536))?;
                let masked = p.linux.as_ref().unwrap().sigpending & bit(13);
                let r = write_fd(p, a, &data);
                if d & 0x4000 != 0 && masked == 0 {
                    p.linux.as_mut().unwrap().sigpending &= !bit(13); // MSG_NOSIGNAL: no SIGPIPE
                }
                r
            };
            if let Some(Some(fl)) = p.linux.as_mut().unwrap().files.get_mut(a as usize) {
                fl.nonblock = was;
            }
            r
        }
        44 => {
            // sendto(fd, buf, len, flags, addr, alen): connected sockets only
            if f.r8 != 0 {
                return Err(EISCONN);
            }
            let data = copy_from_user(space, b, c.min(65536))?;
            if !is_socket(p.linux.as_ref().unwrap(), a) {
                return Err(ENOTSOCK);
            }
            write_fd(p, a, &data)
        }
        45 => {
            // recvfrom(fd, buf, len, flags, addr, alen)
            if !is_socket(p.linux.as_ref().unwrap(), a) {
                return Err(ENOTSOCK);
            }
            if d & 2 != 0 {
                return Err(ENOSYS_); // MSG_PEEK isn't supported yet
            }
            read_fd(p, space, a, b, c)
        }
        48 => {
            sock_of(p.linux.as_mut().unwrap(), a)?;
            Ok(0) // shutdown: the connection ends at close
        }
        51 | 52 => {
            // getsockname / getpeername(fd, addr, alen)
            let s = sock_of(p.linux.as_mut().unwrap(), a)?;
            let (ip, port) = if nr == 52 {
                s.peer
            } else {
                ([10, 0, 2, 15], 0)
            };
            if nr == 52 && s.conn.is_none() {
                return Err(ENOTCONN);
            }
            let mut sa = [0u8; 16];
            sa[0..2].copy_from_slice(&2u16.to_le_bytes());
            sa[2..4].copy_from_slice(&port.to_be_bytes());
            sa[4..8].copy_from_slice(&ip);
            copy_to_user(space, b, &sa)?;
            copy_to_user(space, c, &16u32.to_le_bytes())?;
            Ok(0)
        }
        54 => {
            sock_of(p.linux.as_mut().unwrap(), a)?;
            Ok(0) // setsockopt: options are accepted (no-delay, keep-alive, buffer sizes)
        }
        55 => {
            // getsockopt(fd, level, name, val, len): SO_ERROR reports a failed connect
            let s = sock_of(p.linux.as_mut().unwrap(), a)?;
            let v: i32 = if b == 1 && c == 4 {
                let e = s.error;
                s.error = 0;
                (-e) as i32
            } else {
                0
            };
            copy_to_user(space, d, &v.to_le_bytes())?;
            copy_to_user(space, f.r8, &4u32.to_le_bytes())?;
            Ok(0)
        }
        23 | 270 => {
            // select(n, read, write, except, timeval) / pselect6(n, read, write, except, timespec, sigmask)
            let e = f.r8;
            let n = a.min(1024);
            let words = n.div_ceil(64);
            let get = |ptr: u64| -> Result<Vec<u64>, i64> {
                if ptr == 0 || words == 0 {
                    return Ok(alloc::vec![0; words as usize]);
                }
                let raw = copy_from_user(space, ptr, words * 8)?;
                Ok(raw
                    .chunks(8)
                    .map(|c| u64::from_le_bytes(c.try_into().unwrap()))
                    .collect())
            };
            let (rs, ws) = (get(b)?, get(c)?);
            let timeout_us = if e == 0 {
                None
            } else if nr == 23 {
                let t = copy_from_user(space, e, 16)?;
                let sec = i64::from_le_bytes(t[0..8].try_into().unwrap());
                let usec = i64::from_le_bytes(t[8..16].try_into().unwrap());
                if sec < 0 || !(0..1_000_000).contains(&usec) {
                    return Err(EINVAL_);
                }
                Some(
                    (sec as u64)
                        .saturating_mul(1_000_000)
                        .saturating_add(usec as u64),
                )
            } else {
                Some(until_us(space, e, false, false)?.saturating_sub(time::now_us()))
            };
            let l = p.linux.as_mut().unwrap();
            let mut ro = alloc::vec![0u64; words as usize];
            let mut wo = alloc::vec![0u64; words as usize];
            let mut count = 0i64;
            for fd in 0..n {
                let (wr, ww) = (
                    rs[(fd / 64) as usize] >> (fd % 64) & 1 != 0,
                    ws[(fd / 64) as usize] >> (fd % 64) & 1 != 0,
                );
                if !wr && !ww {
                    continue;
                }
                if file_of(l, fd).is_none() {
                    return Err(EBADF);
                }
                let (r, w, err) = fd_ready(l, fd);
                if wr && (r || err != 0) {
                    ro[(fd / 64) as usize] |= 1 << (fd % 64);
                    count += 1;
                }
                if ww && (w || err != 0) {
                    wo[(fd / 64) as usize] |= 1 << (fd % 64);
                    count += 1;
                }
            }
            if count == 0 && timeout_us != Some(0) && n <= 64 && words > 0 {
                let until = timeout_us.map_or(0, |t| time::now_us() + t.max(1));
                return Err(block(l, Cond::Fds { r: rs[0], w: ws[0] }, until));
            }
            let put = |ptr: u64, v: &[u64]| -> Result<(), i64> {
                if ptr != 0 && words > 0 {
                    let bytes: Vec<u8> = v.iter().flat_map(|x| x.to_le_bytes()).collect();
                    copy_to_user(space, ptr, &bytes)?;
                }
                Ok(())
            };
            put(b, &ro)?;
            put(c, &wo)?;
            put(d, &alloc::vec![0; words as usize])?; // no exceptional conditions
            Ok(count)
        }
        7 | 271 => {
            // poll(fds, n, timeout_ms) / ppoll(fds, n, timespec, sigmask)
            let n = b.min(64);
            let raw = copy_from_user(space, a, n * 8)?;
            let timeout_us = if nr == 7 {
                let ms = c as i32;
                if ms < 0 {
                    None
                } else {
                    Some(ms as u64 * 1000)
                }
            } else if c == 0 {
                None
            } else {
                Some(until_us(space, c, false, false)?.saturating_sub(time::now_us()))
            };
            let l = p.linux.as_mut().unwrap();
            let mut socks = Vec::new();
            let mut ready = Vec::new();
            let (mut wait_r, mut wait_w) = (0u64, 0u64);
            for i in 0..n as usize {
                let fd = i32::from_le_bytes(raw[i * 8..i * 8 + 4].try_into().unwrap());
                let want = i16::from_le_bytes(raw[i * 8 + 4..i * 8 + 6].try_into().unwrap());
                if fd < 0 {
                    continue;
                }
                let fd = fd as u64;
                if is_socket(l, fd) {
                    socks.push((i, sock_of(l, fd)?.conn, want));
                } else if l.files.get(fd as usize).is_some_and(|x| x.is_some()) {
                    // What the descriptor really is ready for (a terminal waits for keys, a pipe
                    // for its writer); errors and hang-ups are reported whatever was asked.
                    let (r, w, e) = fd_ready(l, fd);
                    let ev =
                        (if r { 1 } else { 0 } | if w { 4 } else { 0 }) & want | (e as i16 & 0x18);
                    ready.push((i, ev));
                    if fd < 64 {
                        if want & 1 != 0 {
                            wait_r |= 1 << fd;
                        }
                        if want & 4 != 0 {
                            wait_w |= 1 << fd;
                        }
                    } else {
                        wait_r = u64::MAX; // a descriptor past 63 can't be waited on: don't wait
                    }
                } else if l
                    .dirs
                    .get((fd as usize).wrapping_sub(DIR_BASE))
                    .is_some_and(|x| x.is_some())
                {
                    ready.push((i, want & 5));
                } else {
                    ready.push((i, 0x20)); // POLLNVAL
                }
            }
            for i in 0..n as usize {
                copy_to_user(space, a + i as u64 * 8 + 6, &0i16.to_le_bytes())?;
            }
            if socks.is_empty() {
                let k = ready.iter().filter(|(_, ev)| *ev != 0).count() as i64;
                if k == 0 && timeout_us != Some(0) && wait_r != u64::MAX && (wait_r | wait_w) != 0 {
                    // Nothing ready: wait until one is (the call runs again), or time out (0).
                    let until = timeout_us.map_or(0, |t| time::now_us() + t.max(1));
                    return Err(block(
                        l,
                        Cond::Fds {
                            r: wait_r,
                            w: wait_w,
                        },
                        until,
                    ));
                }
                for (i, ev) in &ready {
                    copy_to_user(space, a + *i as u64 * 8 + 6, &ev.to_le_bytes())?;
                }
                return Ok(k);
            }
            l.later = Some(Later::Poll {
                fds: socks,
                ready,
                ptr: a,
                timeout_us,
            });
            Err(LATER)
        }
        28 => {
            // madvise(addr, len, advice), as Linux: any page-aligned range of the program's,
            // the advice values Linux knows. MADV_DONTNEED / MADV_FREE give pages back.
            let bytes = b.checked_add(PAGE - 1).ok_or(EINVAL_)? & !(PAGE - 1);
            if a % PAGE != 0 || (bytes != 0 && !in_program_range(a, bytes)) {
                return Err(EINVAL_);
            }
            match c {
                0..=3 | 9..=23 | 25 => Ok(0), // hints: nothing to do here
                4 | 8 | 24 => {
                    dont_need(p, space, a, bytes);
                    Ok(0)
                }
                _ => Err(EINVAL_),
            }
        }
        63 => {
            // uname: six 65-byte fields
            let mut u = [0u8; 390];
            for (i, s) in ["Linux", "nova", "6.1.0-nova", "#1 NOVA", "x86_64", "(none)"]
                .iter()
                .enumerate()
            {
                u[i * 65..i * 65 + s.len()].copy_from_slice(s.as_bytes());
            }
            copy_to_user(space, a, &u)?;
            Ok(0)
        }
        72 => {
            // fcntl: duplicate, close-on-exec, O_NONBLOCK
            let l = p.linux.as_mut().unwrap();
            let open = l.files.get(a as usize).is_some_and(|x| x.is_some())
                || l.dirs
                    .get((a as usize).wrapping_sub(DIR_BASE))
                    .is_some_and(|x| x.is_some());
            if !open {
                return Err(EBADF);
            }
            match b {
                0 | 1030 => {
                    // F_DUPFD / F_DUPFD_CLOEXEC: the lowest free descriptor >= c
                    let mut f = dup_file(l, a)?;
                    f.cloexec = b == 1030;
                    let at = (c as usize..MAX_FDS)
                        .find(|&i| l.files.get(i).map_or(true, |x| x.is_none()))
                        .ok_or(EMFILE)?;
                    return place_file(l, at, f);
                }
                1 => return Ok(file_of(l, a).map_or(0, |f| f.cloexec as i64)), // F_GETFD
                2 => {
                    if let Some(Some(f)) = l.files.get_mut(a as usize) {
                        f.cloexec = c & 1 != 0; // F_SETFD
                    }
                    return Ok(0);
                }
                _ => {}
            }
            match (b, sock_of(l, a)) {
                (3, Ok(s)) => Ok(2 | if s.nonblock { 0x800 } else { 0 }), // F_GETFL: O_RDWR
                (4, Ok(s)) => {
                    s.nonblock = c & 0x800 != 0; // F_SETFL
                    Ok(0)
                }
                (3 | 4, _) => {
                    // Other descriptors: O_NONBLOCK is the one status flag that changes anything.
                    let f = l
                        .files
                        .get_mut(a as usize)
                        .and_then(|x| x.as_mut())
                        .ok_or(EBADF)?;
                    if b == 4 {
                        f.nonblock = c & 0x800 != 0;
                        return Ok(0);
                    }
                    let mode = match f.kind {
                        Kind::Stdout | Kind::PipeW(_) => 1,
                        Kind::Tty | Kind::Event | Kind::Null | Kind::Pair(..) => 2,
                        Kind::Home if f.home.as_ref().is_some_and(|h| h.lock().writable) => 2,
                        Kind::Tmp if f.count & 1 != 0 => 2,
                        _ => 0,
                    };
                    Ok(mode | if f.nonblock { 0x800 } else { 0 })
                }
                _ => Ok(0),
            }
        }
        79 => {
            // getcwd(buf, size)
            let mut cwd = p.linux.as_ref().unwrap().cwd.clone().into_bytes();
            cwd.push(0);
            if (b as usize) < cwd.len() {
                return Err(-34); // ERANGE
            }
            copy_to_user(space, a, &cwd)?;
            Ok(cwd.len() as i64)
        }
        96 => {
            // gettimeofday(tv, tz)
            let us =
                time::unix_now().map_or(0, |s| s * 1_000_000 + (time::now_us() % 1_000_000) as i64);
            let mut t = [0u8; 16];
            t[..8].copy_from_slice(&(us / 1_000_000).to_le_bytes());
            t[8..].copy_from_slice(&(us % 1_000_000).to_le_bytes());
            if a != 0 {
                copy_to_user(space, a, &t)?;
            }
            Ok(0)
        }
        158 => {
            // arch_prctl
            match a {
                0x1002 if is_canonical_user(b) => {
                    p.linux.as_mut().unwrap().fs_base = b;
                    unsafe { arch::wrmsr(MSR_FS_BASE, b) };
                    Ok(0)
                }
                0x1003 => {
                    let v = p.linux.as_ref().unwrap().fs_base;
                    copy_to_user(space, b, &v.to_le_bytes())?;
                    Ok(0)
                }
                _ => Err(EINVAL_),
            }
        }
        53 => {
            // socketpair(domain, type, protocol, sv): a local stream pair, as two pipes (one
            // each way) inside this program's family. Nothing outside the cell is reached.
            if a != 1 {
                return Err(EAFNOSUPPORT);
            }
            if b & 0xF != 1 || c != 0 {
                return Err(-93); // EPROTONOSUPPORT: only SOCK_STREAM
            }
            let l = p.linux.as_mut().unwrap();
            let mut idx = [0usize; 2];
            for slot in idx.iter_mut() {
                let i = match l.pipes.iter().position(|x| x.is_none()) {
                    Some(i) => i,
                    None if l.pipes.len() < 32 => {
                        l.pipes.push(None);
                        l.pipes.len() - 1
                    }
                    None => return Err(EMFILE),
                };
                l.pipes[i] = Some(Pipe {
                    gen: 0,
                    buf: alloc::collections::VecDeque::new(),
                    readers: 1,
                    writers: 1,
                });
                *slot = i;
            }
            let nb = b & 0x800 != 0;
            let ce = b & 0x80000 != 0;
            let x = add_file(
                l,
                File {
                    nonblock: nb,
                    cloexec: ce,
                    ..File::plain(&[], Kind::Pair(idx[0], idx[1]))
                },
            );
            let y = x.and_then(|_| {
                add_file(
                    l,
                    File {
                        nonblock: nb,
                        cloexec: ce,
                        ..File::plain(&[], Kind::Pair(idx[1], idx[0]))
                    },
                )
            });
            let (Ok(x), Ok(y)) = (x, y) else {
                if let Ok(x) = x {
                    l.files[x as usize] = None;
                }
                l.pipes[idx[0]] = None;
                l.pipes[idx[1]] = None;
                return Err(EMFILE);
            };
            let mut out = [0u8; 8];
            out[..4].copy_from_slice(&(x as i32).to_le_bytes());
            out[4..].copy_from_slice(&(y as i32).to_le_bytes());
            copy_to_user(space, d, &out)?;
            Ok(0)
        }
        22 | 293 => {
            // pipe(fds) / pipe2(fds, flags): a pipe between this program's threads
            let flags = if nr == 293 { b } else { 0 };
            let l = p.linux.as_mut().unwrap();
            let i = match l.pipes.iter().position(|x| x.is_none()) {
                Some(i) => i,
                None if l.pipes.len() < 32 => {
                    l.pipes.push(None);
                    l.pipes.len() - 1
                }
                None => return Err(EMFILE),
            };
            l.pipes[i] = Some(Pipe {
                gen: 0,
                buf: alloc::collections::VecDeque::new(),
                readers: 1,
                writers: 1,
            });
            let nb = flags & 0x800 != 0;
            let ce = flags & 0x80000 != 0;
            let r = add_file(
                l,
                File {
                    nonblock: nb,
                    cloexec: ce,
                    ..File::plain(&[], Kind::PipeR(i))
                },
            );
            let w = r.and_then(|_| {
                add_file(
                    l,
                    File {
                        nonblock: nb,
                        cloexec: ce,
                        ..File::plain(&[], Kind::PipeW(i))
                    },
                )
            });
            let (Ok(r), Ok(w)) = (r, w) else {
                return Err(EMFILE);
            };
            let mut out = [0u8; 8];
            out[..4].copy_from_slice(&(r as i32).to_le_bytes());
            out[4..].copy_from_slice(&(w as i32).to_le_bytes());
            copy_to_user(space, a, &out)?;
            Ok(0)
        }
        284 | 290 => {
            // eventfd(initval) / eventfd2(initval, flags)
            let flags = if nr == 290 { b } else { 0 };
            let l = p.linux.as_mut().unwrap();
            add_file(
                l,
                File {
                    count: a & 0xFFFF_FFFF,
                    nonblock: flags & 0x800 != 0,
                    semaphore: flags & 1 != 0,
                    cloexec: flags & 0x80000 != 0,
                    ..File::plain(&[], Kind::Event)
                },
            )
        }
        213 | 291 => {
            // epoll_create(size) / epoll_create1(flags)
            let l = p.linux.as_mut().unwrap();
            let i = match l.epolls.iter().position(|x| x.is_none()) {
                Some(i) => i,
                None if l.epolls.len() < 16 => {
                    l.epolls.push(None);
                    l.epolls.len() - 1
                }
                None => return Err(EMFILE),
            };
            l.epolls[i] = Some(Epoll {
                items: Vec::new(),
                seen: alloc::collections::BTreeMap::new(),
            });
            add_file(l, File::plain(&[], Kind::Epoll(i)))
        }
        233 => {
            // epoll_ctl(epfd, op, fd, event)
            let l = p.linux.as_mut().unwrap();
            let ep = epoll_index(l, a)?;
            let open = file_of(l, c).is_some();
            if !open {
                return Err(EBADF);
            }
            if c == a {
                return Err(EINVAL_);
            }
            let (want, data) = if b == 2 {
                (0, 0)
            } else {
                let ev = copy_from_user(space, d, 12)?;
                (
                    u32::from_le_bytes(ev[0..4].try_into().unwrap()),
                    u64::from_le_bytes(ev[4..12].try_into().unwrap()),
                )
            };
            let e = l.epolls[ep].as_mut().ok_or(EBADF)?;
            e.seen.remove(&c); // added, changed or removed: the next event is new
            let at = e.items.iter().position(|&(fd, _, _)| fd == c);
            match (b, at) {
                (1, Some(_)) => Err(EEXIST),
                (1, None) if e.items.len() >= 256 => Err(-28),
                (1, None) => {
                    e.items.push((c, want, data));
                    Ok(0)
                }
                (2, Some(k)) => {
                    e.items.remove(k);
                    Ok(0)
                }
                (3, Some(k)) => {
                    e.items[k] = (c, want, data);
                    Ok(0)
                }
                (2 | 3, None) => Err(ENOENT),
                _ => Err(EINVAL_),
            }
        }
        232 | 281 | 441 => {
            // epoll_wait(epfd, events, max, timeout_ms) / epoll_pwait / epoll_pwait2(.., timespec)
            if c == 0 || c > 1024 {
                return Err(EINVAL_);
            }
            let timeout_us = if nr == 441 {
                if d == 0 {
                    None
                } else {
                    Some(until_us(space, d, false, false)?.saturating_sub(time::now_us()))
                }
            } else {
                let ms = d as i32;
                if ms < 0 {
                    None
                } else {
                    Some(ms as u64 * 1000)
                }
            };
            let l = p.linux.as_mut().unwrap();
            let ep = epoll_index(l, a)?;
            if cond_net(l, Cond::Epoll(a)) {
                // Fetch the sockets' readiness from the network service first (unlocked).
                l.later = Some(Later::EpollWait {
                    epfd: a,
                    out: b,
                    max: c as usize,
                    timeout_us,
                    conns: sockets(l),
                });
                return Err(LATER);
            }
            let n = epoll_collect(l, space, ep, b, c as usize)?;
            if n > 0 || timeout_us == Some(0) {
                return Ok(n);
            }
            let until = timeout_us.map_or(0, |t| time::now_us() + t.max(1));
            Err(block(l, Cond::Epoll(a), until))
        }
        229 => {
            // clock_getres(clock, res): nanosecond resolution
            if b != 0 {
                let mut t = [0u8; 16];
                t[8..].copy_from_slice(&1i64.to_le_bytes());
                copy_to_user(space, b, &t)?;
            }
            Ok(0)
        }
        62 | 200 | 234 => {
            // kill(pid, sig) / tkill(tid, sig) / tgkill(tgid, tid, sig): only to itself; a
            // signal (no handlers yet) ends the program, as its default action would.
            let (target, sig) = match nr {
                62 => (a, b),
                200 => (a, b),
                _ => (b, c),
            };
            let l = p.linux.as_mut().unwrap();
            // Another process of the family (kill(pid)): its threads get it, or, with no
            // handler and a default action that ends it, it ends now.
            if nr == 62 && target != 0 {
                if let Some(k) = l
                    .procs
                    .iter()
                    .position(|i| i.pid as u64 == target && i.state == PState::Running)
                {
                    if k != l.cur {
                        if sig == 0 {
                            return Ok(0);
                        }
                        let act = l.swaps[k]
                            .actions
                            .get(sig as usize)
                            .copied()
                            .unwrap_or_default();
                        if act.handler == SIG_IGN || (act.handler == 0 && !default_ends(sig)) {
                            return Ok(0);
                        }
                        if act.handler == 0 || bit(sig) & UNBLOCKABLE != 0 {
                            if k == 0 {
                                return Err(EPERM_); // the cell's own program ends only by itself
                            }
                            end_process(l, k, (sig & 0x7F) as u32);
                        } else if let Some(t) = l.others.iter_mut().find(|t| t.proc == k) {
                            t.sigpending |= bit(sig);
                        }
                        return Ok(0);
                    }
                }
            }
            let me = target == p.pid as u64
                || target == l.tid as u64
                || l.others.iter().any(|t| t.tid as u64 == target)
                || (nr == 62 && target == 0)
                || l.procs.get(l.cur).is_some_and(|i| i.pid as u64 == target);
            if !me {
                return Err(-3); // ESRCH: nothing else is reachable
            }
            if sig == 0 {
                return Ok(0);
            }
            if sig > 64 {
                return Err(EINVAL_);
            }
            // To another thread of this program: pending there, delivered when it runs. (A
            // thread is named by its thread ID; the main thread's equals the process ID, so a
            // signal from another thread to the process ID goes to the main thread.)
            let l = p.linux.as_mut().unwrap();
            if nr != 62 && target != l.tid as u64 {
                if let Some(t) = l.others.iter_mut().find(|t| t.tid as u64 == target) {
                    t.sigpending |= bit(sig);
                    return Ok(0);
                }
            }
            // A caught (or ignored) signal: pending for this thread, handled as the call returns.
            let act = l.actions[sig as usize];
            if bit(sig) & UNBLOCKABLE == 0 && (act.handler != 0 || !default_ends(sig)) {
                raise(l, sig);
                return Ok(0);
            }
            if p.linux.as_ref().unwrap().cur != 0 {
                return Err(exit_process(p, (sig & 0x7F) as u32)); // a child process ends; the run goes on
            }
            EXIT_CODE.store(128 + sig, Ordering::Relaxed);
            if p.exit_message.is_none() {
                let name = match sig {
                    6 => "SIGABRT",
                    9 => "SIGKILL",
                    11 => "SIGSEGV",
                    15 => "SIGTERM",
                    _ => "a signal",
                };
                p.exit_message = Some(alloc::format!("ended by signal {} ({})", sig, name));
            }
            Err(i64::MIN + 2)
        }
        99 => {
            // sysinfo(info): uptime and memory as this program sees it (its own limit)
            let mut t = [0u8; 112];
            t[0..8].copy_from_slice(&((time::now_us() / 1_000_000) as i64).to_le_bytes());
            // The machine's memory, but never more than one Linux program may use on NOVA
            // (runtimes size their heaps from this; a made-up small figure makes some give up).
            let st = pmm::stats();
            let total = st.usable_bytes.min(LINUX_QUOTA * 2);
            let free = st.free_bytes.min(total);
            t[32..40].copy_from_slice(&total.to_le_bytes()); // totalram
            t[40..48].copy_from_slice(&free.to_le_bytes()); // freeram
            t[80..82].copy_from_slice(&1u16.to_le_bytes()); // procs
            t[104..108].copy_from_slice(&1u32.to_le_bytes()); // mem_unit
            copy_to_user(space, a, &t)?;
            Ok(0)
        }
        201 => {
            // time(tloc): the result is also stored at tloc when given (OpenSSL relies on it)
            let t = time::unix_now().unwrap_or(0);
            if a != 0 {
                copy_to_user(space, a, &t.to_le_bytes())?;
            }
            Ok(t)
        }
        202 => {
            // futex(addr, op, val, timeout, addr2, val3): private wait and wake.
            let cmd = b & 0x7F;
            match cmd {
                0 | 9 => {
                    if a & 3 != 0 {
                        return Err(EINVAL_);
                    }
                    let bits = if cmd == 9 { f.r9 as u32 } else { !0 };
                    if bits == 0 {
                        return Err(EINVAL_);
                    }
                    let cur = u32::from_le_bytes(copy_from_user(space, a, 4)?.try_into().unwrap());
                    if cur != c as u32 {
                        return Err(EAGAIN);
                    }
                    let until = if d == 0 {
                        0
                    } else {
                        until_us(space, d, cmd == 9, b & 256 != 0)?
                    };
                    p.linux.as_mut().unwrap().pending = Some(Wait::Futex {
                        addr: a,
                        bits,
                        until,
                    });
                    Err(SWITCH)
                }
                1 | 10 => {
                    let mask = if cmd == 10 { f.r9 as u32 } else { !0 };
                    if mask == 0 {
                        return Err(EINVAL_);
                    }
                    Ok(futex_wake(p.linux.as_mut().unwrap(), a, c, mask))
                }
                3 | 4 => {
                    // requeue / cmp_requeue(addr, val = wake count, val2 = move count, addr2, val3)
                    if cmd == 4 {
                        let cur =
                            u32::from_le_bytes(copy_from_user(space, a, 4)?.try_into().unwrap());
                        if cur != f.r9 as u32 {
                            return Err(EAGAIN);
                        }
                    }
                    if f.r8 & 3 != 0 || a & 3 != 0 {
                        return Err(EINVAL_);
                    }
                    let l = p.linux.as_mut().unwrap();
                    let woken = futex_wake(l, a, c, !0);
                    let mut moved = 0i64;
                    for t in l.others.iter_mut() {
                        if moved as u64 >= d {
                            break;
                        }
                        if let Wait::Futex { addr, .. } = &mut t.wait {
                            if *addr == a {
                                *addr = f.r8;
                                moved += 1;
                            }
                        }
                    }
                    Ok(if cmd == 4 { woken + moved } else { woken })
                }
                _ => Err(ENOSYS_),
            }
        }
        218 => {
            // set_tid_address
            let l = p.linux.as_mut().unwrap();
            if l.tid == 0 {
                l.tid = p.pid;
            }
            l.clear_tid = a;
            Ok(l.tid as i64)
        }
        228 => {
            // clock_gettime(clock, ts)
            let ns: i64 = match a {
                0 | 5 | 8 | 11 => time::unix_now().map_or(0, |s| {
                    s * 1_000_000_000 + (time::now_us() % 1_000_000) as i64 * 1000
                }),
                _ => time::now_us() as i64 * 1000,
            };
            let mut t = [0u8; 16];
            t[..8].copy_from_slice(&(ns / 1_000_000_000).to_le_bytes());
            t[8..].copy_from_slice(&(ns % 1_000_000_000).to_le_bytes());
            copy_to_user(space, b, &t)?;
            Ok(0)
        }
        98 => {
            // getrusage(who, usage): CPU time as wall time since start (NOVA charges a program
            // its time slices, not finer), peak memory as what the program has in use.
            if !matches!(a as i64, 0 | -1 | 1) {
                return Err(EINVAL_);
            }
            let mut r = [0u8; 144];
            if a as i64 != -1 {
                let us = time::now_us().saturating_sub(p.started_us);
                r[0..8].copy_from_slice(&((us / 1_000_000) as i64).to_le_bytes());
                r[8..16].copy_from_slice(&((us % 1_000_000) as i64).to_le_bytes());
                let kb = (p.heap_used + with_lazy(space, |z| z.committed)) / 1024;
                r[32..40].copy_from_slice(&(kb as i64).to_le_bytes()); // ru_maxrss, KiB
            }
            copy_to_user(space, b, &r)?;
            Ok(0)
        }
        273 => Ok(0), // set_robust_list
        221 => Ok(0), // fadvise64: advice taken
        204 => {
            // sched_getaffinity(pid, len, mask): one CPU
            if b < 8 {
                return Err(EINVAL_);
            }
            copy_to_user(space, c, &1u64.to_le_bytes())?;
            Ok(8)
        }
        89 | 267 => {
            // readlink(path, buf, size) / readlinkat(dirfd, path, buf, size): NOVA has no
            // symbolic links. /proc/self/exe names the running program; any other path that
            // exists is "not a link" (EINVAL), as on Linux.
            let (ptr, buf, size) = if nr == 89 { (a, b, c) } else { (b, c, d) };
            let full = path_at(p, space, ptr)?;
            let link = if full == "/proc/self/exe" || full == "/proc/thread-self/exe" {
                let l = p.linux.as_ref().unwrap();
                Some(
                    l.procs
                        .get(l.cur)
                        .and_then(|i| i.exe.as_ref())
                        .map_or_else(|| String::from("/cell/app.elf"), |e| e.1.clone()),
                )
            } else if let Some(n) = full
                .strip_prefix("/proc/self/fd/")
                .or_else(|| full.strip_prefix("/proc/thread-self/fd/"))
            {
                Some(
                    n.parse::<u64>()
                        .ok()
                        .and_then(|fd| fd_link(p.linux.as_ref().unwrap(), fd))
                        .ok_or(ENOENT)?,
                )
            } else {
                None
            };
            if let Some(target) = link {
                let n = target.len().min(size as usize);
                copy_to_user(space, buf, &target.as_bytes()[..n])?;
                return Ok(n as i64);
            }
            if home_path(p, space, ptr)?.is_some() || stat_path(p, space, ptr).is_ok() {
                return Err(EINVAL_);
            }
            Err(ENOENT)
        }
        86 | 265 => {
            // link(old, new) / linkat(_, old, _, new, flags): within the private folder only
            let (o, n) = if nr == 86 { (a, b) } else { (b, d) };
            match (home_path(p, space, o)?, home_path(p, space, n)?) {
                (Some(x), Some(y)) if !x.is_empty() && !y.is_empty() => {
                    p.linux.as_mut().unwrap().later = Some(Later::Link { from: x, to: y });
                    Err(LATER)
                }
                (_, Some(_)) | (Some(_), _) => Err(-18), // EXDEV: across places
                _ => Err(EPERM_),
            }
        }
        26 => {
            // msync(addr, len, flags): NOVA has no shared file mappings, so nothing to write
            // back; the checks are Linux's.
            if a % PAGE != 0 || c & !7 != 0 || c & 5 == 5 {
                return Err(EINVAL_);
            }
            Ok(0)
        }
        280 => {
            // utimensat(dirfd, path, times, flags): modification times in the private folder
            const UTIME_NOW: i64 = 0x3fff_ffff;
            const UTIME_OMIT: i64 = 0x3fff_fffe;
            let t = if c == 0 {
                None
            } else {
                let raw = copy_from_user(space, c, 32)?;
                let sec = i64::from_le_bytes(raw[16..24].try_into().unwrap());
                let nsec = i64::from_le_bytes(raw[24..32].try_into().unwrap());
                match nsec {
                    UTIME_OMIT => return Ok(0),
                    UTIME_NOW => None,
                    0..=999_999_999 => Some(sec.saturating_mul(1_000_000_000).saturating_add(nsec)),
                    _ => return Err(EINVAL_),
                }
            };
            let t = t.unwrap_or_else(now_ns);
            if b == 0 {
                // futimens(fd, times)
                let l = p.linux.as_ref().unwrap();
                let f = file_of(l, a).ok_or(EBADF)?;
                return match f.home_key() {
                    Some(key) if f.kind == Kind::Home => {
                        p.linux.as_mut().unwrap().later = Some(Later::Touch { key, t });
                        Err(LATER)
                    }
                    _ => Ok(0),
                };
            }
            let full = path_at(p, space, b)?;
            if is_tmp(&full) {
                let l = p.linux.as_ref().unwrap();
                return if full == "/tmp" || l.tmp.contains_key(&full) {
                    Ok(0)
                } else {
                    Err(ENOENT)
                };
            }
            match home_path(p, space, b)? {
                Some(k) => {
                    p.linux.as_mut().unwrap().later = Some(Later::Touch { key: k, t });
                    Err(LATER)
                }
                None => Err(EROFS),
            }
        }
        334 => Err(ENOSYS_), // rseq: optional (glibc carries on without it)
        302 => {
            // prlimit64(pid, resource, new, old): report the stack size, accept nothing new
            if d != 0 {
                let mut r = [0u8; 16];
                let v: u64 = match b {
                    3 => STACK_PAGES_LINUX * PAGE, // RLIMIT_STACK
                    7 => 1024,                     // RLIMIT_NOFILE (programs scan up to it)
                    _ => u64::MAX,
                };
                r[..8].copy_from_slice(&v.to_le_bytes());
                r[8..].copy_from_slice(&v.to_le_bytes());
                copy_to_user(space, d, &r)?;
            }
            Ok(0)
        }
        318 => {
            // getrandom(buf, len, flags)
            let n = b.min(1 << 16) as usize;
            let mut buf = alloc::vec![0u8; n];
            random::fill(&mut buf);
            copy_to_user(space, a, &buf)?;
            Ok(n as i64)
        }
        _ => {
            let l = p.linux.as_mut().unwrap();
            if let Some(i) = l.unsupported.iter().position(|(n, _)| *n == nr) {
                l.unsupported[i].1 += 1;
            } else if l.unsupported.len() < 32 {
                l.unsupported.push((nr, 1));
            }
            Err(ENOSYS_)
        }
    }
}
