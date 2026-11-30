//! t13 av_guard：AddVectoredExceptionHandler + MiniDumpWriteDump 取证五件套。
//!
//! 命中 AV（0xC0000005）时：记 pid/tid/fault ip/rw/addr 到 C:\CrashDumps\*.txt，
//! 写 MiniDump，然后 EXCEPTION_CONTINUE_SEARCH 放行给 WER（不吞异常）。
//! 本机 WER LocalDumps 未配置（需管理员），此模块是替代取证路径。
//!
//! F6（rev-t14）：VEH handler 在崩溃现场执行，进程堆可能已损坏——
//! **handler 内严禁堆分配与 std::fs 文件 I/O**（旧实现 format! + fs::write +
//! Vec 路径会在堆损坏时二次 AV 死锁重入）。现改为：
//! - 全部输出进预分配的固定栈缓冲（手写数字格式化，无 format!/alloc）；
//! - 路径以 UTF-16 手工写入固定 [u16; N] 缓冲；
//! - 文本落盘用 CreateFileW + WriteFile 原生句柄（内核调用，不经 CRT 堆）。
//! - 防重入（IN_HANDLER）与 5 次封顶（AV_COUNT）保留。

use std::sync::atomic::{AtomicU32, Ordering};
use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
use windows_sys::Win32::System::Diagnostics::Debug::EXCEPTION_POINTERS;
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, WriteFile, FILE_ATTRIBUTE_NORMAL, FILE_SHARE_READ, OPEN_ALWAYS,
};
use windows_sys::Win32::System::Diagnostics::Debug::{
    AddVectoredExceptionHandler, MiniDumpWriteDump, CONTEXT,
};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, GetCurrentProcessId, GetCurrentThreadId};

static AV_COUNT: AtomicU32 = AtomicU32::new(0);
static IN_HANDLER: AtomicU32 = AtomicU32::new(0);

const STATUS_ACCESS_VIOLATION: i32 = 0xC0000005u32 as i32;
const EXCEPTION_CONTINUE_SEARCH: i32 = 0;
const GENERIC_WRITE: u32 = 0x4000_0000;

pub fn install() {
    unsafe {
        AddVectoredExceptionHandler(1, Some(av_handler));
    }
    eprintln!("[av_guard] vectored exception handler installed (AV -> minidump @ C:\\CrashDumps, F6 no-alloc handler)");
}

/// 把 u64 十进制写入固定缓冲（无堆分配；溢出安全：调用方保证余量）。
fn push_u64_dec(buf: &mut [u8], n: &mut usize, v: u64) {
    if *n + 20 > buf.len() {
        return;
    }
    if v == 0 {
        buf[*n] = b'0';
        *n += 1;
        return;
    }
    let start = *n;
    let mut x = v;
    while x > 0 {
        buf[*n] = b'0' + (x % 10) as u8;
        *n += 1;
        x /= 10;
    }
    buf[start..*n].reverse();
}

/// 把 u64 十六进制（带 0x 前缀）写入固定缓冲。
fn push_u64_hex(buf: &mut [u8], n: &mut usize, v: u64) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    if *n + 2 + 16 > buf.len() {
        return;
    }
    buf[*n] = b'0';
    buf[*n + 1] = b'x';
    *n += 2;
    let mut started = false;
    for shift in (0..64).step_by(4).rev() {
        let d = ((v >> shift) & 0xf) as usize;
        if d == 0 && !started && shift != 0 {
            continue;
        }
        started = true;
        buf[*n] = HEX[d];
        *n += 1;
    }
    if !started {
        buf[*n] = b'0';
        *n += 1;
    }
}

/// 把 ASCII 字面量写入 UTF-16 固定缓冲（路径构造，无堆分配）。
fn push_ascii_wide(buf: &mut [u16], n: &mut usize, s: &[u8]) {
    for &c in s {
        if *n + 1 >= buf.len() {
            return;
        }
        buf[*n] = c as u16;
        *n += 1;
    }
}

fn push_u64_dec_wide(buf: &mut [u16], n: &mut usize, v: u32) {
    let mut tmp = [0u8; 10];
    let mut m = 0usize;
    push_u64_dec(&mut tmp, &mut m, v as u64);
    for &c in &tmp[..m] {
        if *n + 1 >= buf.len() {
            return;
        }
        buf[*n] = c as u16;
        *n += 1;
    }
}

/// 打开 C:\CrashDumps\cm941_av_<pid>_<tid>_<n>.<ext>（固定缓冲路径，无堆分配）。
unsafe fn open_crash_file(ext: &[u8], pid: u32, tid: u32, n: u32) -> windows_sys::Win32::Foundation::HANDLE {
    let mut path = [0u16; 160];
    let mut pl = 0usize;
    push_ascii_wide(&mut path, &mut pl, b"C:\\CrashDumps\\cm941_av_");
    push_u64_dec_wide(&mut path, &mut pl, pid);
    push_ascii_wide(&mut path, &mut pl, b"_");
    push_u64_dec_wide(&mut path, &mut pl, tid);
    push_ascii_wide(&mut path, &mut pl, b"_");
    push_u64_dec_wide(&mut path, &mut pl, n);
    push_ascii_wide(&mut path, &mut pl, b".");
    push_ascii_wide(&mut path, &mut pl, ext);
    path[pl] = 0;
    CreateFileW(
        path.as_ptr(),
        GENERIC_WRITE,
        FILE_SHARE_READ,
        std::ptr::null(),
        OPEN_ALWAYS,
        FILE_ATTRIBUTE_NORMAL,
        std::ptr::null_mut(),
    )
}

unsafe extern "system" fn av_handler(ep: *mut EXCEPTION_POINTERS) -> i32 {
    if ep.is_null() || (*ep).ExceptionRecord.is_null() { return EXCEPTION_CONTINUE_SEARCH; }
    // F9：防重入 + 封顶（每次 AV 都写盘可能级联）
    if IN_HANDLER.swap(1, Ordering::Relaxed) == 1 { return EXCEPTION_CONTINUE_SEARCH; }
    let rec = &*(*ep).ExceptionRecord;
    if rec.ExceptionCode != STATUS_ACCESS_VIOLATION {
        IN_HANDLER.store(0, Ordering::Relaxed);
        return EXCEPTION_CONTINUE_SEARCH;
    }
    let n = AV_COUNT.fetch_add(1, Ordering::Relaxed);
    if n >= 5 { IN_HANDLER.store(0, Ordering::Relaxed); return EXCEPTION_CONTINUE_SEARCH; } // F9 封顶
    let pid = GetCurrentProcessId();
    let tid = GetCurrentThreadId();
    let ip: u64 = if !(*ep).ContextRecord.is_null() { fault_ip(*(*ep).ContextRecord) } else { 0 };
    let rw = rec.ExceptionInformation[0] as u64;
    let fault_addr = rec.ExceptionInformation[1] as u64;
    let utc = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);

    // F6：文本五件套——固定栈缓冲 + 原生句柄（无 format!/fs::write/堆分配）
    let mut line = [0u8; 256];
    let mut ll = 0usize;
    push_ascii_wide_u8(&mut line, &mut ll, b"pid=");
    push_u64_dec(&mut line, &mut ll, pid as u64);
    push_ascii_wide_u8(&mut line, &mut ll, b" tid=");
    push_u64_dec(&mut line, &mut ll, tid as u64);
    push_ascii_wide_u8(&mut line, &mut ll, b" code=0xC0000005 fault_ip=");
    push_u64_hex(&mut line, &mut ll, ip);
    push_ascii_wide_u8(&mut line, &mut ll, b" rw=");
    push_u64_dec(&mut line, &mut ll, rw);
    push_ascii_wide_u8(&mut line, &mut ll, b" addr=");
    push_u64_hex(&mut line, &mut ll, fault_addr);
    push_ascii_wide_u8(&mut line, &mut ll, b" utc=");
    push_u64_dec(&mut line, &mut ll, utc);
    push_ascii_wide_u8(&mut line, &mut ll, b"\n");
    let txt = open_crash_file(b"txt", pid, tid, n);
    if txt != INVALID_HANDLE_VALUE {
        let mut written: u32 = 0;
        WriteFile(txt, line.as_ptr(), ll as u32, &mut written, std::ptr::null_mut());
        CloseHandle(txt);
    }

    // 2) MiniDump（MiniDumpWriteDump 内部分配不可避免；路径仍走固定缓冲）
    let dump = open_crash_file(b"dmp", pid, tid, n);
    if dump != INVALID_HANDLE_VALUE {
        MiniDumpWriteDump(
            GetCurrentProcess(),
            pid,
            dump,
            0, // MiniDumpNormal
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null(),
        );
        CloseHandle(dump);
    }
    IN_HANDLER.store(0, Ordering::Relaxed);

    EXCEPTION_CONTINUE_SEARCH
}

/// ASCII 直写 u8 缓冲。
fn push_ascii_wide_u8(buf: &mut [u8], n: &mut usize, s: &[u8]) {
    for &c in s {
        if *n >= buf.len() {
            return;
        }
        buf[*n] = c;
        *n += 1;
    }
}

#[cfg(target_arch = "x86_64")]
unsafe fn fault_ip(ctx: CONTEXT) -> u64 { ctx.Rip }

#[cfg(not(target_arch = "x86_64"))]
unsafe fn fault_ip(_ctx: CONTEXT) -> u64 { 0 }
