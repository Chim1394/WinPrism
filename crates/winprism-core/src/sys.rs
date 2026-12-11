//! Small zero-dependency Win32 helpers shared by every WinPrism crate.
//!
//! Security invariants enforced here (see `docs/DEVELOPMENT.md`):
//! - System tools are ALWAYS launched by absolute `System32` path, never by bare name,
//!   so a planted `reg.exe` next to a portable `winprism.exe` can never be executed.
//! - Administrator detection reads the process token; it never depends on a service being up.
//! - Session secrets come from the OS CSPRNG, never from clock/PID arithmetic.

use std::os::windows::process::CommandExt;
use std::path::PathBuf;
use std::process::Command;

pub const CREATE_NO_WINDOW: u32 = 0x0800_0000;

const TOKEN_QUERY: u32 = 0x0008;
const TOKEN_ELEVATION_CLASS: u32 = 20;
const TH32CS_SNAPPROCESS: u32 = 0x0000_0002;
const INVALID_HANDLE_VALUE: isize = -1;
const BCRYPT_USE_SYSTEM_PREFERRED_RNG: u32 = 0x0000_0002;

#[repr(C)]
struct ProcessEntry32W {
    dw_size: u32,
    cnt_usage: u32,
    th32_process_id: u32,
    th32_default_heap_id: usize,
    th32_module_id: u32,
    cnt_threads: u32,
    th32_parent_process_id: u32,
    pc_pri_class_base: i32,
    dw_flags: u32,
    sz_exe_file: [u16; 260],
}

#[link(name = "kernel32")]
extern "system" {
    fn GetSystemDirectoryW(lp_buffer: *mut u16, u_size: u32) -> u32;
    fn GetCurrentProcess() -> isize;
    fn CloseHandle(h: isize) -> i32;
    fn CreateToolhelp32Snapshot(dw_flags: u32, th32_process_id: u32) -> isize;
    fn Process32FirstW(h_snapshot: isize, lppe: *mut ProcessEntry32W) -> i32;
    fn Process32NextW(h_snapshot: isize, lppe: *mut ProcessEntry32W) -> i32;
}

#[link(name = "advapi32")]
extern "system" {
    fn OpenProcessToken(process_handle: isize, desired_access: u32, token_handle: *mut isize) -> i32;
    fn GetTokenInformation(
        token_handle: isize,
        token_information_class: u32,
        token_information: *mut std::ffi::c_void,
        token_information_length: u32,
        return_length: *mut u32,
    ) -> i32;
}

#[link(name = "bcrypt")]
extern "system" {
    fn BCryptGenRandom(h_algorithm: *mut std::ffi::c_void, pb_buffer: *mut u8, cb_buffer: u32, dw_flags: u32) -> i32;
}

/// Returns the real Windows system directory (normally `C:\Windows\System32`) via the Win32 API.
pub fn system32_dir() -> PathBuf {
    let mut buf = [0u16; 512];
    // SAFETY: `buf` is a valid writable UTF-16 buffer of the stated length.
    let n = unsafe { GetSystemDirectoryW(buf.as_mut_ptr(), buf.len() as u32) } as usize;
    if n > 0 && n < buf.len() {
        PathBuf::from(String::from_utf16_lossy(&buf[..n]))
    } else {
        PathBuf::from(r"C:\Windows\System32")
    }
}

/// Absolute path of a Microsoft system tool, e.g. `system32_exe("reg")` -> `C:\Windows\System32\reg.exe`.
pub fn system32_exe(name: &str) -> PathBuf {
    let file = if name.to_ascii_lowercase().ends_with(".exe") {
        name.to_string()
    } else {
        format!("{}.exe", name)
    };
    system32_dir().join(file)
}

/// The ONLY sanctioned way to launch a Windows system tool: absolute System32 path, no console window.
pub fn system_command(name: &str) -> Command {
    let mut cmd = Command::new(system32_exe(name));
    cmd.creation_flags(CREATE_NO_WINDOW);
    cmd
}

/// True if the current process token is elevated (UAC "Run as administrator").
pub fn is_process_elevated() -> bool {
    let mut token: isize = 0;
    // SAFETY: GetCurrentProcess returns a pseudo-handle; `token` is a valid out pointer.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
        return false;
    }
    let mut elevation: u32 = 0;
    let mut ret_len: u32 = 0;
    // SAFETY: TOKEN_ELEVATION is a single DWORD; buffer and length match.
    let ok = unsafe {
        GetTokenInformation(
            token,
            TOKEN_ELEVATION_CLASS,
            &mut elevation as *mut u32 as *mut std::ffi::c_void,
            std::mem::size_of::<u32>() as u32,
            &mut ret_len,
        )
    };
    // SAFETY: `token` was opened above and is closed exactly once.
    unsafe { CloseHandle(token) };
    ok != 0 && elevation != 0
}

/// Fills a fixed-size buffer from the operating system CSPRNG. Returns `None` if the OS call fails.
pub fn os_random_bytes<const N: usize>() -> Option<[u8; N]> {
    let mut buf = [0u8; N];
    // SAFETY: `buf` is valid for N bytes; a null algorithm handle is allowed with the system-preferred flag.
    let status = unsafe {
        BCryptGenRandom(
            std::ptr::null_mut(),
            buf.as_mut_ptr(),
            N as u32,
            BCRYPT_USE_SYSTEM_PREFERRED_RNG,
        )
    };
    if status == 0 {
        Some(buf)
    } else {
        None
    }
}

/// Lists running processes as `(pid, image_name)` through the ToolHelp snapshot API
/// (no child process is spawned, so polling this is cheap).
pub fn list_processes() -> Vec<(u32, String)> {
    let mut out = Vec::new();
    // SAFETY: plain snapshot creation; the handle is validated before use.
    let snap = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    if snap == INVALID_HANDLE_VALUE || snap == 0 {
        return out;
    }
    // SAFETY: an all-zero PROCESSENTRY32W is a valid initial value once dw_size is set.
    let mut entry: ProcessEntry32W = unsafe { std::mem::zeroed() };
    entry.dw_size = std::mem::size_of::<ProcessEntry32W>() as u32;
    // SAFETY: `snap` is a valid snapshot handle and `entry` has dw_size set.
    let mut more = unsafe { Process32FirstW(snap, &mut entry) } != 0;
    while more {
        let end = entry
            .sz_exe_file
            .iter()
            .position(|&c| c == 0)
            .unwrap_or(entry.sz_exe_file.len());
        let name = String::from_utf16_lossy(&entry.sz_exe_file[..end]);
        if !name.is_empty() {
            out.push((entry.th32_process_id, name));
        }
        // SAFETY: same handle/entry as above.
        more = unsafe { Process32NextW(snap, &mut entry) } != 0;
    }
    // SAFETY: `snap` is closed exactly once.
    unsafe { CloseHandle(snap) };
    out
}

#[cfg(test)]
mod sys_tests {
    use super::*;

    #[test]
    fn system_tools_resolve_to_absolute_system32_paths() {
        let reg = system32_exe("reg");
        assert!(reg.is_absolute(), "system tools must be absolute: {:?}", reg);
        assert!(reg.to_string_lossy().to_lowercase().ends_with(r"\system32\reg.exe"));
        assert_eq!(system32_exe("sc.exe"), system32_dir().join("sc.exe"));
    }

    #[test]
    fn os_random_tokens_are_unique() {
        let a: [u8; 32] = os_random_bytes().expect("OS CSPRNG must be available");
        let b: [u8; 32] = os_random_bytes().expect("OS CSPRNG must be available");
        assert_ne!(a, b);
        assert_ne!(a, [0u8; 32]);
    }

    #[test]
    fn process_snapshot_sees_current_process() {
        let me = std::process::id();
        assert!(list_processes().iter().any(|(pid, _)| *pid == me));
    }
}
