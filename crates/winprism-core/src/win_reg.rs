//! Zero-dependency native Windows UTF-16 Registry reader via `advapi32.dll`.
//! Eliminates `reg.exe` console-codepage corruption (`???` on Chinese paths/names)
//! and eliminates all console-window flashes.

use std::ffi::OsStr;
use std::os::windows::ffi::OsStrExt;

pub const HKEY_CLASSES_ROOT: isize = 0x8000_0000u32 as isize;
pub const HKEY_CURRENT_USER: isize = 0x8000_0001u32 as isize;
pub const HKEY_LOCAL_MACHINE: isize = 0x8000_0002u32 as isize;

const KEY_READ: u32 = 0x0002_0019;
const REG_SZ: u32 = 1;
const REG_EXPAND_SZ: u32 = 2;
const REG_BINARY: u32 = 3;
const REG_DWORD: u32 = 4;
const REG_QWORD: u32 = 11;
const ERROR_SUCCESS: i32 = 0;
const ERROR_MORE_DATA: i32 = 234;
const ERROR_NO_MORE_ITEMS: i32 = 259;

#[link(name = "advapi32")]
extern "system" {
    fn RegOpenKeyExW(
        hkey: isize,
        lp_sub_key: *const u16,
        ul_options: u32,
        sam_desired: u32,
        phk_result: *mut isize,
    ) -> i32;

    fn RegCloseKey(hkey: isize) -> i32;

    fn RegEnumKeyExW(
        hkey: isize,
        dw_index: u32,
        lp_name: *mut u16,
        lpcch_name: *mut u32,
        lp_reserved: *mut u32,
        lp_class: *mut u16,
        lpcch_class: *mut u32,
        lpft_last_write_time: *mut [u32; 2],
    ) -> i32;

    fn RegEnumValueW(
        hkey: isize,
        dw_index: u32,
        lp_value_name: *mut u16,
        lpcch_value_name: *mut u32,
        lp_reserved: *mut u32,
        lp_type: *mut u32,
        lp_data: *mut u8,
        lpcb_data: *mut u32,
    ) -> i32;

    fn RegQueryValueExW(
        hkey: isize,
        lp_value_name: *const u16,
        lp_reserved: *mut u32,
        lp_type: *mut u32,
        lp_data: *mut u8,
        lpcb_data: *mut u32,
    ) -> i32;
}

fn to_wide_null(s: &str) -> Vec<u16> {
    OsStr::new(s).encode_wide().chain(std::iter::once(0)).collect()
}

fn decode_utf16_bytes(bytes: &[u8]) -> String {
    let mut u16s = Vec::with_capacity(bytes.len() / 2);
    for chunk in bytes.chunks_exact(2) {
        u16s.push(u16::from_le_bytes([chunk[0], chunk[1]]));
    }
    while u16s.last() == Some(&0) {
        u16s.pop();
    }
    String::from_utf16_lossy(&u16s)
}

#[derive(Debug, Clone)]
pub enum RegValue {
    Str(String),
    Dword(u32),
    Binary(Vec<u8>),
}

pub struct RegKey {
    handle: isize,
}

impl Drop for RegKey {
    fn drop(&mut self) {
        unsafe {
            RegCloseKey(self.handle);
        }
    }
}

pub fn parse_hive_path(full_path: &str) -> Option<(isize, &str)> {
    let s = full_path.trim();
    if let Some(rest) = s.strip_prefix(r"HKLM\").or_else(|| s.strip_prefix(r"HKEY_LOCAL_MACHINE\")) {
        Some((HKEY_LOCAL_MACHINE, rest))
    } else if let Some(rest) = s.strip_prefix(r"HKCU\").or_else(|| s.strip_prefix(r"HKEY_CURRENT_USER\")) {
        Some((HKEY_CURRENT_USER, rest))
    } else if let Some(rest) = s.strip_prefix(r"HKCR\").or_else(|| s.strip_prefix(r"HKEY_CLASSES_ROOT\")) {
        Some((HKEY_CLASSES_ROOT, rest))
    } else {
        None
    }
}

impl RegKey {
    pub fn open(root: isize, subkey: &str) -> Option<Self> {
        let wide = to_wide_null(subkey);
        let mut handle: isize = 0;
        let status = unsafe { RegOpenKeyExW(root, wide.as_ptr(), 0, KEY_READ, &mut handle) };
        if status == ERROR_SUCCESS {
            Some(Self { handle })
        } else {
            None
        }
    }

    pub fn open_path(full_path: &str) -> Option<Self> {
        let (root, sub) = parse_hive_path(full_path)?;
        Self::open(root, sub)
    }

    pub fn open_subkey(&self, subkey: &str) -> Option<Self> {
        Self::open(self.handle, subkey)
    }

    pub fn enum_subkeys(&self) -> Vec<String> {
        let mut result = Vec::new();
        let mut idx = 0u32;
        let mut buf = vec![0u16; 512];
        loop {
            let mut len = buf.len() as u32;
            let status = unsafe {
                RegEnumKeyExW(
                    self.handle,
                    idx,
                    buf.as_mut_ptr(),
                    &mut len,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                )
            };
            if status == ERROR_NO_MORE_ITEMS {
                break;
            }
            if status == ERROR_SUCCESS {
                let n = (len as usize).min(buf.len());
                result.push(String::from_utf16_lossy(&buf[..n]));
            }
            idx += 1;
        }
        result
    }

    pub fn enum_values(&self) -> Vec<(String, RegValue)> {
        let mut result = Vec::new();
        let mut idx = 0u32;
        let mut name_buf = vec![0u16; 512];
        let mut data_buf = vec![0u8; 4096];
        loop {
            let mut name_len = name_buf.len() as u32;
            let mut data_len = data_buf.len() as u32;
            let mut val_type = 0u32;
            let mut status = unsafe {
                RegEnumValueW(
                    self.handle,
                    idx,
                    name_buf.as_mut_ptr(),
                    &mut name_len,
                    std::ptr::null_mut(),
                    &mut val_type,
                    data_buf.as_mut_ptr(),
                    &mut data_len,
                )
            };
            if status == ERROR_MORE_DATA {
                if data_len as usize > data_buf.len() {
                    data_buf.resize(data_len as usize + 64, 0);
                }
                if name_buf.len() < 4096 {
                    name_buf.resize(4096, 0);
                }
                name_len = name_buf.len() as u32;
                data_len = data_buf.len() as u32;
                status = unsafe {
                    RegEnumValueW(
                        self.handle,
                        idx,
                        name_buf.as_mut_ptr(),
                        &mut name_len,
                        std::ptr::null_mut(),
                        &mut val_type,
                        data_buf.as_mut_ptr(),
                        &mut data_len,
                    )
                };
            }
            if status == ERROR_NO_MORE_ITEMS {
                break;
            }
            if status == ERROR_SUCCESS {
                let nl = (name_len as usize).min(name_buf.len());
                let dl = (data_len as usize).min(data_buf.len());
                let name = String::from_utf16_lossy(&name_buf[..nl]);
                let slice = &data_buf[..dl];
                let val = match val_type {
                    REG_SZ | REG_EXPAND_SZ => Some(RegValue::Str(decode_utf16_bytes(slice))),
                    REG_DWORD if slice.len() >= 4 => {
                        Some(RegValue::Dword(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]])))
                    }
                    REG_BINARY => Some(RegValue::Binary(slice.to_vec())),
                    _ => None,
                };
                if let Some(v) = val {
                    result.push((name, v));
                }
            }
            idx += 1;
        }
        result
    }

    /// Returns true if the named value exists and is stored as REG_EXPAND_SZ
    /// (needed so a rollback can restore the value with its original type).
    pub fn is_expand_string(&self, value_name: &str) -> bool {
        let wide = to_wide_null(value_name);
        let mut val_type = 0u32;
        let mut data_len = 0u32;
        // SAFETY: size-probe call with null data buffer; `wide` is NUL-terminated.
        let status = unsafe {
            RegQueryValueExW(
                self.handle,
                wide.as_ptr(),
                std::ptr::null_mut(),
                &mut val_type,
                std::ptr::null_mut(),
                &mut data_len,
            )
        };
        status == ERROR_SUCCESS && val_type == REG_EXPAND_SZ
    }

    pub fn get_string(&self, value_name: &str) -> Option<String> {
        let wide = to_wide_null(value_name);
        let mut val_type = 0u32;
        let mut data_len = 0u32;
        let status = unsafe {
            RegQueryValueExW(
                self.handle,
                wide.as_ptr(),
                std::ptr::null_mut(),
                &mut val_type,
                std::ptr::null_mut(),
                &mut data_len,
            )
        };
        if status != ERROR_SUCCESS || data_len == 0 || (val_type != REG_SZ && val_type != REG_EXPAND_SZ) {
            return None;
        }
        let mut buf = vec![0u8; data_len as usize + 4];
        for _ in 0..3 {
            let mut len2 = buf.len() as u32;
            let st2 = unsafe {
                RegQueryValueExW(
                    self.handle,
                    wide.as_ptr(),
                    std::ptr::null_mut(),
                    &mut val_type,
                    buf.as_mut_ptr(),
                    &mut len2,
                )
            };
            if st2 == ERROR_MORE_DATA && (len2 as usize) > buf.len() {
                buf.resize(len2 as usize + 4, 0);
                continue;
            }
            if st2 == ERROR_SUCCESS {
                let dl = (len2 as usize).min(buf.len());
                let s = decode_utf16_bytes(&buf[..dl]);
                return if s.is_empty() { None } else { Some(s) };
            }
            return None;
        }
        None
    }

    pub fn get_dword(&self, value_name: &str) -> Option<u32> {
        let wide = to_wide_null(value_name);
        let mut val_type = 0u32;
        let mut data = [0u8; 4];
        let mut data_len = 4u32;
        let status = unsafe {
            RegQueryValueExW(
                self.handle,
                wide.as_ptr(),
                std::ptr::null_mut(),
                &mut val_type,
                data.as_mut_ptr(),
                &mut data_len,
            )
        };
        if status == ERROR_SUCCESS && val_type == REG_DWORD && data_len >= 4 {
            Some(u32::from_le_bytes(data))
        } else {
            None
        }
    }

    pub fn get_qword(&self, value_name: &str) -> Option<u64> {
        let wide = to_wide_null(value_name);
        let mut val_type = 0u32;
        let mut data = [0u8; 8];
        let mut data_len = 8u32;
        // SAFETY: `wide` is NUL-terminated and `data` is an 8-byte stack buffer matching `data_len`.
        let status = unsafe {
            RegQueryValueExW(
                self.handle,
                wide.as_ptr(),
                std::ptr::null_mut(),
                &mut val_type,
                data.as_mut_ptr(),
                &mut data_len,
            )
        };
        if status == ERROR_SUCCESS && val_type == REG_QWORD && data_len >= 8 {
            Some(u64::from_le_bytes(data))
        } else {
            None
        }
    }
}
