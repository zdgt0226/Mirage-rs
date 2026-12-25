//! Panic-safe (`catch_unwind`) C ABI exports for Swift / Apple hosts.
//!
//! Memory ownership contract:
//! - Every `char *` returned by `mirage_apple_*` is heap-allocated via `CString::into_raw`
//!   and MUST be freed by calling `mirage_apple_string_free(ptr)`.
//! - Passing `NULL` to `mirage_apple_string_free` is a safe no-op.

use std::ffi::{c_char, CStr, CString};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::{LazyLock, Mutex};

use crate::backup_v3::OutboundMode;
use crate::MirageAppleEngine;

static ENGINE: LazyLock<MirageAppleEngine> = LazyLock::new(MirageAppleEngine::new);
static LAST_ERROR: LazyLock<Mutex<Option<String>>> = LazyLock::new(|| Mutex::new(None));

fn set_last_error(msg: impl Into<String>) {
    let mut guard = LAST_ERROR.lock().unwrap_or_else(|e| e.into_inner());
    *guard = Some(msg.into());
}

fn clear_last_error() {
    let mut guard = LAST_ERROR.lock().unwrap_or_else(|e| e.into_inner());
    *guard = None;
}

fn into_c_string(s: String) -> *mut c_char {
    // Replace interior NUL bytes defensively so CString::new never fails.
    let sanitized = if s.contains('\0') {
        s.replace('\0', "")
    } else {
        s
    };
    CString::new(sanitized)
        .map(CString::into_raw)
        .unwrap_or(std::ptr::null_mut())
}

unsafe fn read_required_c_str<'a>(ptr: *const c_char, name: &str) -> Result<&'a str, i32> {
    if ptr.is_null() {
        set_last_error(format!("{name} is null"));
        return Err(-1);
    }
    CStr::from_ptr(ptr).to_str().map_err(|_| {
        set_last_error(format!("{name} is not valid UTF-8"));
        -2
    })
}

unsafe fn read_optional_c_str<'a>(ptr: *const c_char) -> Result<Option<&'a str>, i32> {
    if ptr.is_null() {
        return Ok(None);
    }
    CStr::from_ptr(ptr).to_str().map(Some).map_err(|_| {
        set_last_error("optional string argument is not valid UTF-8");
        -2
    })
}

#[no_mangle]
pub extern "C" fn mirage_apple_version() -> *mut c_char {
    catch_unwind(AssertUnwindSafe(|| {
        into_c_string(MirageAppleEngine::version_string())
    }))
    .unwrap_or(std::ptr::null_mut())
}

#[no_mangle]
pub extern "C" fn mirage_apple_last_error() -> *mut c_char {
    catch_unwind(AssertUnwindSafe(|| {
        let msg = LAST_ERROR
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
            .unwrap_or_default();
        into_c_string(msg)
    }))
    .unwrap_or(std::ptr::null_mut())
}

/// # Safety
/// `config_json` must be a valid NUL-terminated UTF-8 C string (or NULL, which returns `-1`).
#[no_mangle]
pub unsafe extern "C" fn mirage_apple_start(config_json: *const c_char) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        let json = match unsafe { read_required_c_str(config_json, "config_json") } {
            Ok(s) => s,
            Err(rc) => return rc,
        };
        match ENGINE.start(json) {
            Ok(()) => {
                clear_last_error();
                0
            }
            Err(e) => {
                set_last_error(crate::diagnostics::redact_log_line(&e.to_string()));
                -3
            }
        }
    }))
    .unwrap_or(-99)
}

#[no_mangle]
pub extern "C" fn mirage_apple_stop() -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        ENGINE.stop();
        clear_last_error();
        0
    }))
    .unwrap_or(-99)
}

#[no_mangle]
pub extern "C" fn mirage_apple_is_running() -> i32 {
    catch_unwind(AssertUnwindSafe(|| if ENGINE.is_running() { 1 } else { 0 })).unwrap_or(0)
}

/// # Safety
/// `rules_json` must be a valid NUL-terminated UTF-8 C string; `default_action` may be NULL or a valid C string.
#[no_mangle]
pub unsafe extern "C" fn mirage_apple_reload_rules(
    rules_json: *const c_char,
    default_action: *const c_char,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        let rules = match unsafe { read_required_c_str(rules_json, "rules_json") } {
            Ok(s) => s,
            Err(rc) => return rc,
        };
        let default_act = match unsafe { read_optional_c_str(default_action) } {
            Ok(s) => s,
            Err(rc) => return rc,
        };
        match ENGINE.reload_rules(rules, default_act) {
            Ok(()) => {
                clear_last_error();
                0
            }
            Err(e) => {
                set_last_error(e.to_string());
                -3
            }
        }
    }))
    .unwrap_or(-99)
}

/// # Safety
/// `mode` must be a valid NUL-terminated UTF-8 C string (`"rule"`, `"global"`, or `"direct"`).
#[no_mangle]
pub unsafe extern "C" fn mirage_apple_set_outbound_mode(mode: *const c_char) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        let raw = match unsafe { read_required_c_str(mode, "mode") } {
            Ok(s) => s,
            Err(rc) => return rc,
        };
        let Some(parsed) = OutboundMode::from_str_or_int(raw) else {
            set_last_error(format!("invalid outbound mode: {raw}"));
            return -2;
        };
        match ENGINE.set_outbound_mode(parsed) {
            Ok(()) => {
                clear_last_error();
                0
            }
            Err(e) => {
                set_last_error(e.to_string());
                -3
            }
        }
    }))
    .unwrap_or(-99)
}

#[no_mangle]
pub extern "C" fn mirage_apple_connections_json() -> *mut c_char {
    catch_unwind(AssertUnwindSafe(|| {
        into_c_string(ENGINE.connections_json())
    }))
    .unwrap_or_else(|_| into_c_string("{}".to_string()))
}

#[no_mangle]
pub extern "C" fn mirage_apple_cancel_connection(conn_id: u64) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        if crate::connections::cancel_connection(conn_id) {
            1
        } else {
            0
        }
    }))
    .unwrap_or(-99)
}

/// # Safety
/// `host` must be a valid NUL-terminated UTF-8 C string.
#[no_mangle]
pub unsafe extern "C" fn mirage_apple_cancel_target(host: *const c_char) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        let h = match unsafe { read_required_c_str(host, "host") } {
            Ok(s) => s,
            Err(rc) => return rc,
        };
        crate::connections::cancel_target(h).min(i32::MAX as usize) as i32
    }))
    .unwrap_or(-99)
}

#[no_mangle]
pub extern "C" fn mirage_apple_cancel_all_connections() -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        crate::connections::cancel_all().min(i32::MAX as usize) as i32
    }))
    .unwrap_or(-99)
}

/// # Safety
/// `uri` must be a valid NUL-terminated UTF-8 C string.
#[no_mangle]
pub unsafe extern "C" fn mirage_apple_test_node(
    uri: *const c_char,
    timeout_ms: u32,
) -> *mut c_char {
    catch_unwind(AssertUnwindSafe(|| {
        let raw_uri = match unsafe { read_required_c_str(uri, "uri") } {
            Ok(s) => s,
            Err(_) => {
                let err = crate::diagnostics::NodeTestResult {
                    ok: false,
                    tcp_ms: None,
                    handshake_ms: None,
                    unconfirmed: false,
                    error: Some("invalid uri argument".to_string()),
                };
                return into_c_string(
                    serde_json::to_string(&err).unwrap_or_else(|_| r#"{"ok":false}"#.to_string()),
                );
            }
        };
        let res = ENGINE.test_node(raw_uri, u64::from(timeout_ms));
        into_c_string(serde_json::to_string(&res).unwrap_or_else(|_| r#"{"ok":false}"#.to_string()))
    }))
    .unwrap_or_else(|_| into_c_string(r#"{"ok":false,"error":"internal panic"}"#.to_string()))
}

/// # Safety
/// Any non-NULL pointer argument must be a valid NUL-terminated UTF-8 C string.
#[no_mangle]
pub unsafe extern "C" fn mirage_apple_connectivity_check(
    direct_dns: *const c_char,
    node_uri: *const c_char,
    node_name: *const c_char,
) -> *mut c_char {
    catch_unwind(AssertUnwindSafe(|| {
        let dns = unsafe { read_optional_c_str(direct_dns) }.ok().flatten();
        let uri = unsafe { read_optional_c_str(node_uri) }.ok().flatten();
        let name = unsafe { read_optional_c_str(node_name) }.ok().flatten();
        let report = ENGINE.connectivity_check(dns, uri, name);
        into_c_string(serde_json::to_string(&report).unwrap_or_else(|_| "{}".to_string()))
    }))
    .unwrap_or_else(|_| into_c_string("{}".to_string()))
}

#[no_mangle]
pub extern "C" fn mirage_apple_recent_logs_json(limit: u32) -> *mut c_char {
    catch_unwind(AssertUnwindSafe(|| {
        into_c_string(crate::diagnostics::recent_logs_json(limit as usize))
    }))
    .unwrap_or_else(|_| into_c_string("[]".to_string()))
}

#[no_mangle]
pub extern "C" fn mirage_apple_tun_status_json() -> *mut c_char {
    catch_unwind(AssertUnwindSafe(|| into_c_string(ENGINE.tun_status_json())))
        .unwrap_or_else(|_| into_c_string("{}".to_string()))
}

/// # Safety
/// `ptr` must be NULL or a pointer previously returned by a `mirage_apple_*` function.
#[no_mangle]
pub unsafe extern "C" fn mirage_apple_string_free(ptr: *mut c_char) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if !ptr.is_null() {
            unsafe {
                let _ = CString::from_raw(ptr);
            }
        }
    }));
}
