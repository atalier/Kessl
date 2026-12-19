//! Native crashes: an access violation or another fatal exception (in our code, the C encoder
//! bridge, a driver) ends the process without a panic. An unhandled-exception filter hands it
//! to a thread started beforehand ("kessl-crash": a sound stack, and minidumps are best written
//! from another thread than the crashed one), which
//!
//! 1. unwinds the crashed thread from the exception's context, with the x64 unwind tables of
//!    each module (exact frames, no stack scanning);
//! 2. writes a record (`crash-<time>-<pid>.json`: exception, frames and their modules, the last
//!    log lines) and a minidump (`.dmp`, for WinDbg) to the crash folder;
//! 3. sends the report, with function names and lines for our executable (from its PDB), and
//!    deletes the record once sent.
//!
//! Without the user's consent to send reports, it only writes the minidump.
//!
//! A record that could not be sent is sent by a later run ([`send_pending`]). The crashed
//! process is in an unknown state: the filter only stores the exception and waits for the
//! thread, at most [`HANDLING`]; if that runs out, Windows ends the process as without a
//! filter. Only x64 Windows (the release target); elsewhere, panics alone are reported.

use super::recent::{self, Line};
use sentry::protocol::{Addr, Event, Exception, Frame, Level, Map, Mechanism, Stacktrace, ThreadId, Value};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Longest wait for the crash thread, from the filter.
const HANDLING: Duration = Duration::from_secs(30);
const MAX_FRAMES: usize = 100;
/// Records and minidumps kept in the crash folder (the newest).
const KEEP_RECORDS: usize = 20;
const KEEP_DUMPS: usize = 5;
/// A record younger than this may still be being sent by its crashed process.
const SETTLED: Duration = Duration::from_secs(120);

/// What the crash thread writes, and a later run sends if needed.
#[derive(Debug, Serialize, Deserialize)]
struct Record {
    release: String,
    /// The commit of the build (empty: unknown, or a record of an older version).
    #[serde(default)]
    commit: String,
    /// Of the executable: PE TimeDateStamp and SizeOfImage (its symbols are only for it).
    build: String,
    mode: String,
    /// Unix time, in seconds.
    time: u64,
    code: u32,
    address: u64,
    /// The exception's parameters (access violation: 0 read, 1 write, 8 execute; the address).
    params: Vec<u64>,
    thread_id: u32,
    thread_name: Option<String>,
    /// Where the executable was loaded in the crashed process.
    exe_base: u64,
    modules: Vec<Module>,
    /// Innermost first.
    frames: Vec<NativeFrame>,
    log: Vec<Line>,
    minidump: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
struct Module {
    base: u64,
    path: String,
}

#[derive(Debug, Serialize, Deserialize)]
struct NativeFrame {
    ip: u64,
    /// Index in `modules`.
    module: Option<usize>,
}

fn release() -> String {
    concat!(env!("CARGO_PKG_NAME"), "@", env!("CARGO_PKG_VERSION")).to_string()
}

/// Sends the records earlier runs could not send (call from a thread that may wait).
pub fn send_pending(dir: &Path) {
    let Ok(entries) = std::fs::read_dir(dir) else { return };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.extension().is_none_or(|e| e != "json") {
            continue;
        }
        let settled = entry.metadata().and_then(|m| m.modified()).is_ok_and(|t| t.elapsed().is_ok_and(|age| age > SETTLED));
        if !settled {
            continue;
        }
        match std::fs::read(&path).map_err(anyhow::Error::from).and_then(|b| Ok(serde_json::from_slice::<Record>(&b)?)) {
            Ok(record) => {
                tracing::info!("sending the report of an earlier crash ({})", path.display());
                if send(&record) {
                    let _ = std::fs::remove_file(&path);
                }
            }
            Err(e) => {
                tracing::warn!("unreadable crash record {}: {e:#}", path.display());
                let _ = std::fs::remove_file(&path);
            }
        }
    }
}

/// Sends a record's report; true once it is out (or the server refused it).
fn send(record: &Record) -> bool {
    sentry::capture_event(event(record));
    sentry::Hub::current().client().is_some_and(|c| c.flush(Some(Duration::from_secs(10))))
}

fn code_name(code: u32) -> &'static str {
    match code {
        0xC000_0005 => "EXCEPTION_ACCESS_VIOLATION",
        0xC000_0006 => "EXCEPTION_IN_PAGE_ERROR",
        0xC000_001D => "EXCEPTION_ILLEGAL_INSTRUCTION",
        0xC000_008C..=0xC000_0093 => "EXCEPTION_FLOAT",
        0xC000_0094 => "EXCEPTION_INT_DIVIDE_BY_ZERO",
        0xC000_0095 => "EXCEPTION_INT_OVERFLOW",
        0xC000_0096 => "EXCEPTION_PRIV_INSTRUCTION",
        0xC000_00FD => "EXCEPTION_STACK_OVERFLOW",
        0xC000_0374 => "STATUS_HEAP_CORRUPTION",
        0xC000_0409 => "STATUS_STACK_BUFFER_OVERRUN",
        0x8000_0002 => "EXCEPTION_DATATYPE_MISALIGNMENT",
        0x8000_0003 => "EXCEPTION_BREAKPOINT",
        0xE06D_7363 => "C++ exception",
        _ => "unhandled exception",
    }
}

fn file_name(path: &str) -> &str {
    path.rsplit(['\\', '/']).next().unwrap_or(path)
}

/// The functions at an address of this executable (from kessl.pdb), with their files and
/// lines: the inlined ones first, then the one the code belongs to. `caller`: a return address
/// (the resolver steps back into the call; the crash address itself must not move).
fn symbolize(addr: u64, caller: bool, frame: &Frame) -> Vec<Frame> {
    let mut frames = Vec::new();
    let addr = if caller { addr } else { addr + 1 };
    backtrace::resolve(addr as *mut std::ffi::c_void, |symbol| {
        let Some(name) = symbol.name() else { return };
        let path = symbol.filename();
        frames.push(Frame {
            function: Some(format!("{name:#}")),
            abs_path: path.map(|p| p.display().to_string()),
            filename: path.and_then(|p| p.file_name()).map(|f| f.to_string_lossy().into_owned()),
            lineno: symbol.lineno().map(u64::from),
            colno: symbol.colno().map(u64::from),
            ..frame.clone()
        });
    });
    frames
}

/// The report of a record.
fn event(r: &Record) -> Event<'static> {
    let (exe_base, build) = platform::exe_build();
    // the executable's own symbols: only if it is the build that crashed
    let symbols = r.build == build && exe_base != 0;
    let mut frames: Vec<Frame> = Vec::new(); // innermost first, for now
    for (i, f) in r.frames.iter().enumerate() {
        let mut frame = Frame { instruction_addr: Some(Addr(f.ip)), ..Default::default() };
        let Some(module) = f.module.and_then(|m| r.modules.get(m)) else {
            frames.push(frame);
            continue;
        };
        let offset = f.ip - module.base;
        frame.package = Some(module.path.clone());
        frame.image_addr = Some(Addr(module.base));
        if module.base == r.exe_base {
            if symbols {
                let resolved = symbolize(exe_base + offset, i > 0, &frame);
                if !resolved.is_empty() {
                    frames.extend(resolved);
                    continue;
                }
            }
        } else {
            frame.in_app = Some(false);
        }
        frame.function = Some(format!("{}+0x{offset:x}", file_name(&module.path)));
        frames.push(frame);
    }
    // where: our innermost function, else the innermost one
    let place = (frames.iter().find_map(|f| f.function.as_deref().filter(|n| super::ours(n))))
        .or_else(|| frames.first().and_then(|f| f.function.as_deref()))
        .map_or_else(|| format!("0x{:x}", r.address), str::to_string);
    let what = match (r.code, r.params.as_slice()) {
        (0xC000_0005 | 0xC000_0006, [kind, target, ..]) => {
            let op = match kind {
                0 => "read of",
                1 => "write to",
                8 => "execution of",
                _ => "access to",
            };
            // small addresses (a null pointer and an offset) say something; others group apart
            if *target < 0x10000 { format!("{op} address {target:#x} ") } else { format!("{op} an invalid address ") }
        }
        _ => String::new(),
    };
    frames.reverse(); // the innermost frame last
    let mut data = Map::new();
    data.insert("code".into(), Value::from(format!("0x{:08X}", r.code)));
    let exception = Exception {
        ty: code_name(r.code).into(),
        value: Some(format!("{what}in {place}")),
        stacktrace: Some(Stacktrace { frames, ..Default::default() }),
        mechanism: Some(Mechanism {
            ty: "native".into(),
            description: Some("unhandled Windows exception".into()),
            handled: Some(false),
            data,
            ..Default::default()
        }),
        thread_id: Some(ThreadId::Int(r.thread_id.into())),
        ..Default::default()
    };
    let mut tags = Map::new();
    tags.insert("mode".to_string(), r.mode.clone());
    tags.insert("crash".to_string(), "native".to_string());
    // the crashed build's, which may not be this one's: always set, so before_send keeps it
    let commit = if r.commit.is_empty() { "unknown" } else { r.commit.as_str() };
    tags.insert("commit".to_string(), commit.to_string());
    if let Some(name) = &r.thread_name {
        tags.insert("thread".to_string(), name.clone());
    }
    let mut extra = Map::new();
    extra.insert("exception_code".into(), Value::from(format!("0x{:08X}", r.code)));
    extra.insert("exception_address".into(), Value::from(format!("0x{:x}", r.address)));
    extra.insert("exception_params".into(), Value::from(r.params.iter().map(|p| format!("0x{p:x}")).collect::<Vec<_>>()));
    extra.insert("build".into(), Value::from(r.build.clone()));
    extra.insert("modules".into(), Value::from(r.modules.iter().map(|m| format!("{} @ 0x{:x}", m.path, m.base)).collect::<Vec<_>>()));
    if let Some(dump) = &r.minidump {
        extra.insert("minidump".into(), Value::from(format!("%LOCALAPPDATA%\\kessl\\crashes\\{dump}")));
    }
    Event {
        level: Level::Fatal,
        timestamp: UNIX_EPOCH + Duration::from_secs(r.time),
        release: Some(r.release.clone().into()),
        exception: vec![exception].into(),
        breadcrumbs: recent::to_breadcrumbs(&r.log).into(),
        tags,
        extra,
        ..Default::default()
    }
}

/// Keeps the newest records and minidumps.
fn prune(dir: &Path) {
    let Ok(entries) = std::fs::read_dir(dir) else { return };
    let mut names: Vec<String> = entries.flatten().filter_map(|e| e.file_name().into_string().ok()).collect();
    names.sort_unstable_by(|a, b| b.cmp(a)); // crash-<time>-…: newest first
    for (ext, keep) in [(".json", KEEP_RECORDS), (".dmp", KEEP_DUMPS)] {
        for old in names.iter().filter(|n| n.starts_with("crash-") && n.ends_with(ext)).skip(keep) {
            let _ = std::fs::remove_file(dir.join(old));
        }
    }
}

/// After the crash: record, minidump, report (on the crash thread). Without the user's consent,
/// the minidump alone: it stays on this computer.
fn handle(dir: &Path, mode: &str, crash: platform::Crash) {
    let time = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs());
    let _ = std::fs::create_dir_all(dir);
    let stem = format!("crash-{time}-{}", std::process::id());
    let dump = format!("{stem}.dmp");
    if !super::consent() {
        platform::write_minidump(&dir.join(&dump), &crash);
        prune(dir);
        return;
    }
    let (exe_base, build) = platform::exe_build();
    let mut record = Record {
        release: release(),
        commit: super::COMMIT.to_string(),
        build,
        mode: mode.to_string(),
        time,
        code: crash.code,
        address: crash.address,
        params: crash.params.clone(),
        thread_id: crash.thread_id,
        thread_name: platform::thread_name(crash.thread_id),
        exe_base,
        modules: Vec::new(),
        frames: Vec::new(),
        log: recent::snapshot(),
        minidump: None,
    };
    for ip in platform::unwind(&crash) {
        let module = platform::module_at(ip).map(|(base, path)| match record.modules.iter().position(|m| m.base == base) {
            Some(i) => i,
            None => {
                record.modules.push(Module { base, path });
                record.modules.len() - 1
            }
        });
        record.frames.push(NativeFrame { ip, module });
    }
    let path = dir.join(format!("{stem}.json"));
    let save = |r: &Record| serde_json::to_vec(r).map(|json| std::fs::write(&path, json));
    let _ = save(&record);
    if platform::write_minidump(&dir.join(&dump), &crash) {
        record.minidump = Some(dump);
        let _ = save(&record);
    }
    prune(dir);
    if super::enabled() && send(&record) {
        let _ = std::fs::remove_file(&path);
    }
}

/// Installs the filter and starts the crash thread.
pub fn install(dir: PathBuf, mode: &'static str) {
    if let Err(e) = platform::install(move |crash| handle(&dir, mode, crash)) {
        tracing::warn!("native crashes will not be reported: {e:#}");
    }
}

#[cfg(all(windows, target_arch = "x86_64"))]
mod platform {
    use super::{HANDLING, MAX_FRAMES};
    use std::ffi::c_void;
    use std::path::Path;
    use std::sync::atomic::{AtomicBool, AtomicPtr, AtomicU32, AtomicUsize, Ordering::SeqCst};
    use windows::Win32::Foundation::{CloseHandle, HANDLE, HLOCAL, HMODULE, LocalFree, WAIT_OBJECT_0};
    use windows::Win32::System::Diagnostics::Debug::{
        CONTEXT, EXCEPTION_CONTINUE_SEARCH, EXCEPTION_EXECUTE_HANDLER, EXCEPTION_POINTERS, IMAGE_NT_HEADERS64,
        MINIDUMP_EXCEPTION_INFORMATION, MINIDUMP_TYPE, MiniDumpNormal, MiniDumpWithIndirectlyReferencedMemory,
        MiniDumpWithThreadInfo, MiniDumpWithUnloadedModules, ReadProcessMemory, RtlLookupFunctionEntry, RtlVirtualUnwind,
        SetUnhandledExceptionFilter, UNW_FLAG_NHANDLER,
    };
    use windows::Win32::System::LibraryLoader::{
        GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS, GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT, GetModuleFileNameW,
        GetModuleHandleExW, GetModuleHandleW, GetProcAddress, LOAD_LIBRARY_SEARCH_SYSTEM32, LoadLibraryExW,
    };
    use windows::Win32::System::Memory::{MEM_COMMIT, MEMORY_BASIC_INFORMATION, PAGE_GUARD, PAGE_NOACCESS, VirtualQuery};
    use windows::Win32::System::SystemServices::IMAGE_DOS_HEADER;
    use windows::Win32::System::Threading::{
        CreateEventW, GetCurrentProcess, GetCurrentProcessId, GetCurrentThreadId, GetThreadDescription, INFINITE, OpenThread,
        SetEvent, THREAD_QUERY_LIMITED_INFORMATION, WaitForSingleObject,
    };
    use windows::core::{BOOL, PCWSTR, s, w};

    /// A crash, as the filter caught it.
    pub struct Crash {
        pub code: u32,
        pub address: u64,
        pub params: Vec<u64>,
        pub thread_id: u32,
        pointers: *mut EXCEPTION_POINTERS,
        context: CONTEXT,
    }

    type MiniDumpWriteDump = unsafe extern "system" fn(
        HANDLE,
        u32,
        HANDLE,
        MINIDUMP_TYPE,
        *const MINIDUMP_EXCEPTION_INFORMATION,
        *const c_void,
        *const c_void,
    ) -> BOOL;

    static CRASHING: AtomicBool = AtomicBool::new(false);
    static POINTERS: AtomicPtr<EXCEPTION_POINTERS> = AtomicPtr::new(std::ptr::null_mut());
    static CRASHED_THREAD: AtomicU32 = AtomicU32::new(0);
    static HANDLER_THREAD: AtomicU32 = AtomicU32::new(0);
    /// Event handles: the filter wakes the crash thread, which says when it is done.
    static WAKE: AtomicUsize = AtomicUsize::new(0);
    static DONE: AtomicUsize = AtomicUsize::new(0);
    static MINIDUMP: AtomicUsize = AtomicUsize::new(0);

    fn handle(h: &AtomicUsize) -> HANDLE {
        HANDLE(h.load(SeqCst) as *mut c_void)
    }

    pub fn install(on_crash: impl FnOnce(Crash) + Send + 'static) -> anyhow::Result<()> {
        unsafe {
            WAKE.store(CreateEventW(None, false, false, PCWSTR::null())?.0 as usize, SeqCst);
            DONE.store(CreateEventW(None, true, false, PCWSTR::null())?.0 as usize, SeqCst);
            // from System32 only, now (not in a crashed process)
            if let Ok(dbghelp) = LoadLibraryExW(w!("dbghelp.dll"), None, LOAD_LIBRARY_SEARCH_SYSTEM32)
                && let Some(write) = GetProcAddress(dbghelp, s!("MiniDumpWriteDump"))
            {
                MINIDUMP.store(write as usize, SeqCst);
            }
        }
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::Builder::new().name("kessl-crash".into()).stack_size(1 << 20).spawn(move || {
            let _ = tx.send(unsafe { GetCurrentThreadId() });
            unsafe { WaitForSingleObject(handle(&WAKE), INFINITE) };
            let pointers = POINTERS.load(SeqCst);
            if !pointers.is_null() {
                // SAFETY: the crashed thread waits in the filter: its exception stays valid
                let crash = unsafe {
                    let record = &*(*pointers).ExceptionRecord;
                    let count = (record.NumberParameters as usize).min(record.ExceptionInformation.len());
                    Crash {
                        code: record.ExceptionCode.0 as u32,
                        address: record.ExceptionAddress as u64,
                        params: record.ExceptionInformation[..count].iter().map(|p| *p as u64).collect(),
                        thread_id: CRASHED_THREAD.load(SeqCst),
                        pointers,
                        context: *(*pointers).ContextRecord,
                    }
                };
                on_crash(crash);
            }
            let _ = unsafe { SetEvent(handle(&DONE)) };
        })?;
        HANDLER_THREAD.store(rx.recv()?, SeqCst);
        unsafe { SetUnhandledExceptionFilter(Some(filter)) };
        Ok(())
    }

    /// Hands the crash to the crash thread and waits for it.
    unsafe extern "system" fn filter(pointers: *const EXCEPTION_POINTERS) -> i32 {
        let wait = HANDLING.as_millis() as u32;
        let me = unsafe { GetCurrentThreadId() };
        if me == HANDLER_THREAD.load(SeqCst) {
            return EXCEPTION_CONTINUE_SEARCH; // the crash thread itself crashed
        }
        if CRASHING.swap(true, SeqCst) {
            // another thread crashed first: let its report finish
            unsafe { WaitForSingleObject(handle(&DONE), wait) };
            return EXCEPTION_CONTINUE_SEARCH;
        }
        CRASHED_THREAD.store(me, SeqCst);
        POINTERS.store(pointers as *mut _, SeqCst);
        unsafe {
            let _ = SetEvent(handle(&WAKE));
            if WaitForSingleObject(handle(&DONE), wait) == WAIT_OBJECT_0 {
                EXCEPTION_EXECUTE_HANDLER // ends the process, with the exception code
            } else {
                EXCEPTION_CONTINUE_SEARCH
            }
        }
    }

    /// The memory at `addr` can be read (a stack pointer still points into a stack).
    fn readable(addr: u64) -> bool {
        let mut info = MEMORY_BASIC_INFORMATION::default();
        let size = std::mem::size_of::<MEMORY_BASIC_INFORMATION>();
        let found = unsafe { VirtualQuery(Some(addr as *const c_void), &mut info, size) } != 0;
        found && info.State == MEM_COMMIT && info.Protect.0 != 0 && info.Protect.0 & (PAGE_GUARD.0 | PAGE_NOACCESS.0) == 0
    }

    fn read_u64(addr: u64) -> Option<u64> {
        let mut value = 0u64;
        let buffer = (&raw mut value).cast::<c_void>();
        unsafe { ReadProcessMemory(GetCurrentProcess(), addr as *const c_void, buffer, 8, None) }.ok()?;
        Some(value)
    }

    /// The crashed thread's return addresses, from the exception's context: innermost first.
    pub fn unwind(crash: &Crash) -> Vec<u64> {
        let mut context = crash.context;
        let mut ips = Vec::new();
        while ips.len() < MAX_FRAMES {
            let (ip, sp) = (context.Rip, context.Rsp);
            if ip == 0 {
                break;
            }
            ips.push(ip);
            if !readable(sp) {
                break;
            }
            // a return address follows its call, which may end its function
            let pc = if ips.len() == 1 { ip } else { ip - 1 };
            let mut image_base = 0u64;
            let function = unsafe { RtlLookupFunctionEntry(pc, &mut image_base, None) };
            if function.is_null() {
                // a leaf function, or a call to a bad address: the return address is on top
                let Some(ret) = read_u64(sp) else { break };
                context.Rip = ret;
                context.Rsp = sp + 8;
            } else {
                let (mut data, mut frame) = (std::ptr::null_mut(), 0u64);
                unsafe { RtlVirtualUnwind(UNW_FLAG_NHANDLER, image_base, pc, function, &mut context, &mut data, &mut frame, None) };
            }
            if context.Rsp <= sp {
                break; // no progress: a damaged stack
            }
        }
        ips
    }

    /// Base address and path of the module holding `addr`.
    pub fn module_at(addr: u64) -> Option<(u64, String)> {
        let mut module = HMODULE::default();
        let flags = GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT;
        unsafe { GetModuleHandleExW(flags, PCWSTR(addr as *const u16), &mut module) }.ok()?;
        let mut path = [0u16; 1024];
        let len = unsafe { GetModuleFileNameW(Some(module), &mut path) } as usize;
        Some((module.0 as u64, String::from_utf16_lossy(&path[..len.min(path.len())])))
    }

    pub fn thread_name(id: u32) -> Option<String> {
        unsafe {
            let thread = OpenThread(THREAD_QUERY_LIMITED_INFORMATION, false, id).ok()?;
            let name = GetThreadDescription(thread);
            let _ = CloseHandle(thread);
            let name = name.ok()?;
            let text = name.to_string().ok();
            let _ = LocalFree(Some(HLOCAL(name.0.cast())));
            text.filter(|t| !t.is_empty())
        }
    }

    /// Load address and build of the executable (PE TimeDateStamp, SizeOfImage).
    pub fn exe_build() -> (u64, String) {
        let Ok(module) = (unsafe { GetModuleHandleW(PCWSTR::null()) }) else { return (0, String::new()) };
        let base = module.0 as usize;
        // SAFETY: the headers of a loaded image
        unsafe {
            let dos = &*(base as *const IMAGE_DOS_HEADER);
            let nt = &*((base + dos.e_lfanew as usize) as *const IMAGE_NT_HEADERS64);
            (base as u64, format!("{:08X}{:x}", nt.FileHeader.TimeDateStamp, nt.OptionalHeader.SizeOfImage))
        }
    }

    pub fn write_minidump(path: &Path, crash: &Crash) -> bool {
        let write = MINIDUMP.load(SeqCst);
        if write == 0 {
            return false;
        }
        // SAFETY: MiniDumpWriteDump's address, from dbghelp
        let write: MiniDumpWriteDump = unsafe { std::mem::transmute(write) };
        let Ok(file) = std::fs::File::create(path) else { return false };
        let exception =
            MINIDUMP_EXCEPTION_INFORMATION { ThreadId: crash.thread_id, ExceptionPointers: crash.pointers, ClientPointers: false.into() };
        let kind = MiniDumpNormal.0 | MiniDumpWithThreadInfo.0 | MiniDumpWithUnloadedModules.0 | MiniDumpWithIndirectlyReferencedMemory.0;
        use std::os::windows::io::AsRawHandle;
        let written = unsafe {
            write(
                GetCurrentProcess(),
                GetCurrentProcessId(),
                HANDLE(file.as_raw_handle()),
                MINIDUMP_TYPE(kind),
                &exception,
                std::ptr::null(),
                std::ptr::null(),
            )
        }
        .as_bool();
        drop(file);
        if !written {
            let _ = std::fs::remove_file(path);
        }
        written
    }
}

#[cfg(not(all(windows, target_arch = "x86_64")))]
mod platform {
    use std::path::Path;

    pub struct Crash {
        pub code: u32,
        pub address: u64,
        pub params: Vec<u64>,
        pub thread_id: u32,
    }

    pub fn install(_on_crash: impl FnOnce(Crash) + Send + 'static) -> anyhow::Result<()> {
        Ok(())
    }

    pub fn unwind(_: &Crash) -> Vec<u64> {
        Vec::new()
    }

    pub fn module_at(_: u64) -> Option<(u64, String)> {
        None
    }

    pub fn thread_name(_: u32) -> Option<String> {
        None
    }

    pub fn exe_build() -> (u64, String) {
        (0, String::new())
    }

    pub fn write_minidump(_: &Path, _: &Crash) -> bool {
        false
    }
}
