//! C ABI bridge for CloverGram's persistent chat folder ordering engine.

pub mod argon2id;
pub mod order;
pub mod store;
pub mod vault;

use std::ffi::CStr;
use std::os::raw::c_char;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::PathBuf;
use std::slice;

use order::OrderError;
use store::StoreError;
use vault::VaultError;

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CloverStatus {
    Ok = 0,
    NullArg = 1,
    InvalidArg = 2,
    BufferTooSmall = 3,
    OutOfBounds = 4,
    Locked = 5,
    NotFound = 6,
    NotInitialized = 7,
    IoError = 8,
    Panic = 9,
    WrongCode = 10,
    BadFormat = 11,
    AlreadyExists = 12,
    VaultLocked = 13,
    KeyfileRequired = 14,
    RateLimited = 15,
}

fn map_vault_err(err: VaultError) -> CloverStatus {
    match err {
        VaultError::NotInitialized => CloverStatus::NotInitialized,
        VaultError::AlreadyExists => CloverStatus::AlreadyExists,
        VaultError::NotFound => CloverStatus::NotFound,
        VaultError::Locked => CloverStatus::VaultLocked,
        VaultError::WrongCode => CloverStatus::WrongCode,
        VaultError::BadFormat => CloverStatus::BadFormat,
        VaultError::InvalidArg => CloverStatus::InvalidArg,
        VaultError::KeyfileRequired => CloverStatus::KeyfileRequired,
        VaultError::RateLimited => CloverStatus::RateLimited,
        VaultError::Io(_) => CloverStatus::IoError,
    }
}

unsafe fn read_u8_slice<'a>(ptr: *const u8, len: usize) -> Result<&'a [u8], CloverStatus> {
    if len == 0 {
        return Ok(&[]);
    }
    if ptr.is_null() {
        return Err(CloverStatus::NullArg);
    }
    if len > isize::MAX as usize {
        return Err(CloverStatus::InvalidArg);
    }
    Ok(slice::from_raw_parts(ptr, len))
}

unsafe fn write_u8_slice(
    src: &[u8],
    out_buf: *mut u8,
    out_cap: usize,
    out_len: *mut usize,
) -> CloverStatus {
    if !out_len.is_null() {
        *out_len = src.len();
    }
    if src.is_empty() {
        return CloverStatus::Ok;
    }
    if out_buf.is_null() {
        return CloverStatus::NullArg;
    }
    if out_cap < src.len() {
        return CloverStatus::BufferTooSmall;
    }
    let dst = slice::from_raw_parts_mut(out_buf, src.len());
    dst.copy_from_slice(src);
    CloverStatus::Ok
}

fn map_order_err(err: OrderError) -> CloverStatus {
    match err {
        OrderError::OutOfBounds => CloverStatus::OutOfBounds,
        OrderError::Locked => CloverStatus::Locked,
        OrderError::NotFound => CloverStatus::NotFound,
    }
}

fn map_store_err(err: StoreError) -> CloverStatus {
    match err {
        StoreError::NotInitialized => CloverStatus::NotInitialized,
        StoreError::Io(_) => CloverStatus::IoError,
    }
}

unsafe fn read_i32_slice<'a>(ptr: *const i32, len: usize) -> Result<&'a [i32], CloverStatus> {
    if len == 0 {
        return Ok(&[]);
    }
    if ptr.is_null() {
        return Err(CloverStatus::NullArg);
    }
    if len > isize::MAX as usize / std::mem::size_of::<i32>() {
        return Err(CloverStatus::InvalidArg);
    }
    Ok(slice::from_raw_parts(ptr, len))
}

unsafe fn write_i32_slice(
    src: &[i32],
    out_ids: *mut i32,
    out_cap: usize,
    out_len: *mut usize,
) -> CloverStatus {
    if !out_len.is_null() {
        *out_len = src.len();
    }
    if src.is_empty() {
        return CloverStatus::Ok;
    }
    if out_ids.is_null() {
        return CloverStatus::NullArg;
    }
    if out_cap < src.len() {
        return CloverStatus::BufferTooSmall;
    }
    let dst = slice::from_raw_parts_mut(out_ids, src.len());
    dst.copy_from_slice(src);
    CloverStatus::Ok
}

fn guard_ffi(f: impl FnOnce() -> CloverStatus) -> CloverStatus {
    match catch_unwind(AssertUnwindSafe(f)) {
        Ok(status) => status,
        Err(_) => CloverStatus::Panic,
    }
}

#[no_mangle]
pub extern "C" fn clover_schema_version() -> u32 {
    store::SCHEMA_VERSION
}

/// Initialize or switch the storage directory (`tdata`) used for persistence.
#[no_mangle]
pub unsafe extern "C" fn clover_init_store(storage_dir_utf8: *const c_char) -> CloverStatus {
    guard_ffi(|| {
        if storage_dir_utf8.is_null() {
            return CloverStatus::NullArg;
        }
        let Ok(dir_str) = CStr::from_ptr(storage_dir_utf8).to_str() else {
            return CloverStatus::InvalidArg;
        };
        if dir_str.is_empty() {
            return CloverStatus::InvalidArg;
        }
        let dir = PathBuf::from(dir_str);
        store::init_store(dir.clone());
        vault::set_storage_dir(dir);
        CloverStatus::Ok
    })
}

#[no_mangle]
pub extern "C" fn clover_has_saved_order(user_id: u64) -> i32 {
    match catch_unwind(|| store::get_order(user_id).map_or(0, |v| if v.is_empty() { 0 } else { 1 }))
    {
        Ok(v) => v,
        Err(_) => 0,
    }
}

#[no_mangle]
pub unsafe extern "C" fn clover_load_order(
    user_id: u64,
    out_ids: *mut i32,
    out_cap: usize,
    out_len: *mut usize,
) -> CloverStatus {
    guard_ffi(|| {
        let saved = store::get_order(user_id).unwrap_or_default();
        write_i32_slice(&saved, out_ids, out_cap, out_len)
    })
}

#[no_mangle]
pub unsafe extern "C" fn clover_save_order(
    user_id: u64,
    ids: *const i32,
    len: usize,
) -> CloverStatus {
    guard_ffi(|| {
        let slice = match read_i32_slice(ids, len) {
            Ok(s) => s,
            Err(err) => return err,
        };
        match store::set_order(user_id, slice) {
            Ok(()) => CloverStatus::Ok,
            Err(err) => map_store_err(err),
        }
    })
}

#[no_mangle]
pub extern "C" fn clover_reset_order(user_id: u64) -> CloverStatus {
    guard_ffi(|| match store::reset_order(user_id) {
        Ok(()) => CloverStatus::Ok,
        Err(err) => map_store_err(err),
    })
}

#[no_mangle]
pub unsafe extern "C" fn clover_apply_order(
    user_id: u64,
    current_ids: *const i32,
    len: usize,
    out_ids: *mut i32,
    out_cap: usize,
    out_len: *mut usize,
    out_changed: *mut i32,
) -> CloverStatus {
    guard_ffi(|| {
        let current = match read_i32_slice(current_ids, len) {
            Ok(s) => s,
            Err(err) => return err,
        };
        let saved = store::get_order(user_id).unwrap_or_default();
        let (merged, changed) = order::merge_order(current, &saved);
        if !out_changed.is_null() {
            *out_changed = if changed { 1 } else { 0 };
        }
        write_i32_slice(&merged, out_ids, out_cap, out_len)
    })
}

#[no_mangle]
pub unsafe extern "C" fn clover_reorder_and_save(
    user_id: u64,
    current_ids: *const i32,
    len: usize,
    from_index: usize,
    to_index: usize,
    unlocked_limit: usize,
    out_ids: *mut i32,
    out_cap: usize,
    out_len: *mut usize,
) -> CloverStatus {
    guard_ffi(|| {
        let current = match read_i32_slice(current_ids, len) {
            Ok(s) => s,
            Err(err) => return err,
        };
        let reordered = match order::reorder(current, from_index, to_index, unlocked_limit) {
            Ok(v) => v,
            Err(err) => return map_order_err(err),
        };
        if let Err(err) = store::set_order(user_id, &reordered) {
            return map_store_err(err);
        }
        write_i32_slice(&reordered, out_ids, out_cap, out_len)
    })
}

#[no_mangle]
pub unsafe extern "C" fn clover_move_relative_and_save(
    user_id: u64,
    current_ids: *const i32,
    len: usize,
    filter_id: i32,
    delta: i32,
    unlocked_limit: usize,
    out_ids: *mut i32,
    out_cap: usize,
    out_len: *mut usize,
) -> CloverStatus {
    guard_ffi(|| {
        let current = match read_i32_slice(current_ids, len) {
            Ok(s) => s,
            Err(err) => return err,
        };
        let reordered = match order::move_relative(current, filter_id, delta, unlocked_limit) {
            Ok(v) => v,
            Err(err) => return map_order_err(err),
        };
        if let Err(err) = store::set_order(user_id, &reordered) {
            return map_store_err(err);
        }
        write_i32_slice(&reordered, out_ids, out_cap, out_len)
    })
}

#[no_mangle]
pub unsafe extern "C" fn clover_build_server_order(
    local_ids: *const i32,
    len: usize,
    is_premium: i32,
    out_ids: *mut i32,
    out_cap: usize,
    out_len: *mut usize,
) -> CloverStatus {
    guard_ffi(|| {
        let local = match read_i32_slice(local_ids, len) {
            Ok(s) => s,
            Err(err) => return err,
        };
        let server = order::build_server_order(local, is_premium != 0);
        write_i32_slice(&server, out_ids, out_cap, out_len)
    })
}

#[no_mangle]
pub extern "C" fn clover_vault_exists() -> i32 {
    match catch_unwind(|| if vault::exists() { 1 } else { 0 }) {
        Ok(v) => v,
        Err(_) => 0,
    }
}

#[no_mangle]
pub extern "C" fn clover_vault_is_unlocked() -> i32 {
    match catch_unwind(|| if vault::is_unlocked() { 1 } else { 0 }) {
        Ok(v) => v,
        Err(_) => 0,
    }
}

#[no_mangle]
pub extern "C" fn clover_vault_has_legacy_tdf() -> i32 {
    match catch_unwind(|| if vault::has_legacy_tdf() { 1 } else { 0 }) {
        Ok(v) => v,
        Err(_) => 0,
    }
}

#[no_mangle]
pub extern "C" fn clover_vault_get_remember_local() -> i32 {
    match catch_unwind(|| if vault::get_remember_local() { 1 } else { 0 }) {
        Ok(v) => v,
        Err(_) => 0,
    }
}

#[no_mangle]
pub extern "C" fn clover_vault_try_auto_unlock() -> CloverStatus {
    guard_ffi(|| match vault::try_auto_unlock() {
        Ok(()) => CloverStatus::Ok,
        Err(err) => map_vault_err(err),
    })
}

#[no_mangle]
pub unsafe extern "C" fn clover_vault_unlock(code: *const u8, code_len: usize) -> CloverStatus {
    guard_ffi(|| {
        let bytes = match read_u8_slice(code, code_len) {
            Ok(s) => s,
            Err(err) => return err,
        };
        match vault::unlock_vault(bytes) {
            Ok(()) => CloverStatus::Ok,
            Err(err) => map_vault_err(err),
        }
    })
}

#[no_mangle]
pub unsafe extern "C" fn clover_vault_create(
    code: *const u8,
    code_len: usize,
    remember_local: i32,
    out_migrated: *mut usize,
) -> CloverStatus {
    guard_ffi(|| {
        let bytes = match read_u8_slice(code, code_len) {
            Ok(s) => s,
            Err(err) => return err,
        };
        match vault::create_vault(bytes, remember_local != 0) {
            Ok(n) => {
                if !out_migrated.is_null() {
                    *out_migrated = n;
                }
                CloverStatus::Ok
            }
            Err(err) => map_vault_err(err),
        }
    })
}

#[no_mangle]
pub unsafe extern "C" fn clover_vault_change_code(
    old_code: *const u8,
    old_len: usize,
    new_code: *const u8,
    new_len: usize,
) -> CloverStatus {
    guard_ffi(|| {
        let old_bytes = match read_u8_slice(old_code, old_len) {
            Ok(s) => s,
            Err(err) => return err,
        };
        let new_bytes = match read_u8_slice(new_code, new_len) {
            Ok(s) => s,
            Err(err) => return err,
        };
        match vault::change_code(old_bytes, new_bytes) {
            Ok(()) => CloverStatus::Ok,
            Err(err) => map_vault_err(err),
        }
    })
}

#[no_mangle]
pub extern "C" fn clover_vault_set_remember_local(remember_local: i32) -> CloverStatus {
    guard_ffi(|| match vault::set_remember_local(remember_local != 0) {
        Ok(()) => CloverStatus::Ok,
        Err(err) => map_vault_err(err),
    })
}

#[no_mangle]
pub extern "C" fn clover_vault_lock() -> CloverStatus {
    guard_ffi(|| {
        vault::lock_vault();
        CloverStatus::Ok
    })
}

#[no_mangle]
pub extern "C" fn clover_vault_version() -> u32 {
    catch_unwind(vault::vault_version).unwrap_or(0)
}

#[no_mangle]
pub extern "C" fn clover_vault_requires_keyfile() -> i32 {
    match catch_unwind(|| if vault::requires_keyfile() { 1 } else { 0 }) {
        Ok(v) => v,
        Err(_) => 0,
    }
}

#[no_mangle]
pub extern "C" fn clover_vault_lockout_remaining_secs() -> u32 {
    catch_unwind(vault::lockout_remaining_secs).unwrap_or(0)
}

#[no_mangle]
pub unsafe extern "C" fn clover_vault_generate_keyfile(
    out_buf: *mut u8,
    out_cap: usize,
) -> CloverStatus {
    guard_ffi(|| {
        if out_buf.is_null() {
            return CloverStatus::NullArg;
        }
        if out_cap == 0 || out_cap > isize::MAX as usize {
            return CloverStatus::InvalidArg;
        }
        let dst = slice::from_raw_parts_mut(out_buf, out_cap);
        match vault::fill_random_bytes(dst) {
            Ok(()) => CloverStatus::Ok,
            Err(err) => map_vault_err(err),
        }
    })
}

#[no_mangle]
pub unsafe extern "C" fn clover_vault_unlock_v2(
    code: *const u8,
    code_len: usize,
    keyfile: *const u8,
    keyfile_len: usize,
) -> CloverStatus {
    guard_ffi(|| {
        let code_bytes = match read_u8_slice(code, code_len) {
            Ok(s) => s,
            Err(err) => return err,
        };
        let kf_bytes = match read_u8_slice(keyfile, keyfile_len) {
            Ok(s) => s,
            Err(err) => return err,
        };
        match vault::unlock_vault_v2(code_bytes, kf_bytes) {
            Ok(()) => CloverStatus::Ok,
            Err(err) => map_vault_err(err),
        }
    })
}

#[no_mangle]
pub unsafe extern "C" fn clover_vault_create_v2(
    code: *const u8,
    code_len: usize,
    keyfile: *const u8,
    keyfile_len: usize,
    remember_local: i32,
    out_migrated: *mut usize,
) -> CloverStatus {
    guard_ffi(|| {
        let code_bytes = match read_u8_slice(code, code_len) {
            Ok(s) => s,
            Err(err) => return err,
        };
        let kf_bytes = match read_u8_slice(keyfile, keyfile_len) {
            Ok(s) => s,
            Err(err) => return err,
        };
        match vault::create_vault_v2(code_bytes, kf_bytes, remember_local != 0) {
            Ok(n) => {
                if !out_migrated.is_null() {
                    *out_migrated = n;
                }
                CloverStatus::Ok
            }
            Err(err) => map_vault_err(err),
        }
    })
}

#[no_mangle]
pub unsafe extern "C" fn clover_vault_change_code_v2(
    old_code: *const u8,
    old_len: usize,
    old_kf: *const u8,
    old_kf_len: usize,
    new_code: *const u8,
    new_len: usize,
    new_kf: *const u8,
    new_kf_len: usize,
) -> CloverStatus {
    guard_ffi(|| {
        let old_c = match read_u8_slice(old_code, old_len) {
            Ok(s) => s,
            Err(err) => return err,
        };
        let old_k = match read_u8_slice(old_kf, old_kf_len) {
            Ok(s) => s,
            Err(err) => return err,
        };
        let new_c = match read_u8_slice(new_code, new_len) {
            Ok(s) => s,
            Err(err) => return err,
        };
        let new_k = match read_u8_slice(new_kf, new_kf_len) {
            Ok(s) => s,
            Err(err) => return err,
        };
        match vault::change_code_v2(old_c, old_k, new_c, new_k) {
            Ok(()) => CloverStatus::Ok,
            Err(err) => map_vault_err(err),
        }
    })
}

#[no_mangle]
pub unsafe extern "C" fn clover_vault_seal_tdf_payload(
    version: i32,
    plain: *const u8,
    plain_len: usize,
    out_buf: *mut u8,
    out_cap: usize,
    out_len: *mut usize,
) -> CloverStatus {
    guard_ffi(|| {
        let bytes = match read_u8_slice(plain, plain_len) {
            Ok(s) => s,
            Err(err) => return err,
        };
        match vault::seal_tdf_payload(version, bytes) {
            Ok(sealed) => write_u8_slice(&sealed, out_buf, out_cap, out_len),
            Err(err) => map_vault_err(err),
        }
    })
}

#[no_mangle]
pub unsafe extern "C" fn clover_vault_open_clv_payload(
    version: i32,
    sealed: *const u8,
    sealed_len: usize,
    out_buf: *mut u8,
    out_cap: usize,
    out_len: *mut usize,
) -> CloverStatus {
    guard_ffi(|| {
        let bytes = match read_u8_slice(sealed, sealed_len) {
            Ok(s) => s,
            Err(err) => return err,
        };
        match vault::open_clv_payload(version, bytes) {
            Ok(plain) => write_u8_slice(&plain, out_buf, out_cap, out_len),
            Err(err) => map_vault_err(err),
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::CString;
    use std::sync::Mutex;
    use std::time::{SystemTime, UNIX_EPOCH};

    // Global store/vault tests must not race each other.
    pub(crate) static FFI_TEST_LOCK: Mutex<()> = Mutex::new(());

    fn temp_store_dir(name: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!(
            "clover_ffi_test_{}_{}_{}",
            name,
            std::process::id(),
            nanos
        ))
    }

    #[test]
    fn ffi_end_to_end_across_reinit() {
        let _guard = FFI_TEST_LOCK.lock().unwrap();
        let dir = temp_store_dir("reinit");
        let dir_c = CString::new(dir.to_str().unwrap()).unwrap();
        unsafe {
            assert_eq!(clover_init_store(dir_c.as_ptr()), CloverStatus::Ok);
            assert_eq!(clover_has_saved_order(12345), 0);

            let current = [0i32, 2, 3, 4, 5];
            let mut out = [0i32; 8];
            let mut out_len = 0usize;
            assert_eq!(
                clover_reorder_and_save(
                    12345,
                    current.as_ptr(),
                    current.len(),
                    0,
                    3,
                    5,
                    out.as_mut_ptr(),
                    out.len(),
                    &mut out_len
                ),
                CloverStatus::Ok
            );
            assert_eq!(&out[..out_len], &[2, 3, 4, 0, 5]);
            assert_eq!(clover_has_saved_order(12345), 1);

            // Simulate restart by reinitializing store from disk.
            assert_eq!(clover_init_store(dir_c.as_ptr()), CloverStatus::Ok);
            assert_eq!(clover_has_saved_order(12345), 1);
            assert_eq!(clover_has_saved_order(99999), 0);

            let server_fresh = [0i32, 2, 3, 4, 5, 6];
            let mut changed = 0i32;
            assert_eq!(
                clover_apply_order(
                    12345,
                    server_fresh.as_ptr(),
                    server_fresh.len(),
                    out.as_mut_ptr(),
                    out.len(),
                    &mut out_len,
                    &mut changed
                ),
                CloverStatus::Ok
            );
            assert_eq!(changed, 1);
            assert_eq!(&out[..out_len], &[2, 3, 4, 0, 5, 6]);

            // Relative left move of folder 0 ("Все")
            assert_eq!(
                clover_move_relative_and_save(
                    12345,
                    out.as_ptr(),
                    out_len,
                    0,
                    -1,
                    6,
                    out.as_mut_ptr(),
                    out.len(),
                    &mut out_len
                ),
                CloverStatus::Ok
            );
            assert_eq!(&out[..out_len], &[2, 3, 0, 4, 5, 6]);

            // Build non-premium server order: 0 moved to front only for RPC.
            let mut server_out = [0i32; 8];
            let mut server_len = 0usize;
            assert_eq!(
                clover_build_server_order(
                    out.as_ptr(),
                    out_len,
                    0,
                    server_out.as_mut_ptr(),
                    server_out.len(),
                    &mut server_len
                ),
                CloverStatus::Ok
            );
            assert_eq!(&server_out[..server_len], &[0, 2, 3, 4, 5, 6]);

            // Reset clears persistence.
            assert_eq!(clover_reset_order(12345), CloverStatus::Ok);
            assert_eq!(clover_has_saved_order(12345), 0);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn ffi_rejects_null_and_small_buffer() {
        let _guard = FFI_TEST_LOCK.lock().unwrap();
        unsafe {
            assert_eq!(clover_init_store(std::ptr::null()), CloverStatus::NullArg);
            assert_eq!(
                clover_save_order(1, std::ptr::null(), 3),
                CloverStatus::NullArg
            );
            let local = [2i32, 0, 3];
            let mut tiny = [0i32; 2];
            let mut out_len = 0usize;
            assert_eq!(
                clover_build_server_order(
                    local.as_ptr(),
                    local.len(),
                    0,
                    tiny.as_mut_ptr(),
                    tiny.len(),
                    &mut out_len
                ),
                CloverStatus::BufferTooSmall
            );
            assert_eq!(out_len, 3);
        }
    }
}
