//! Hides secrets before anything is written to disk.
use serde_json::Value;
use std::ffi::CString;

extern "C" {
    fn redact(s: *mut std::os::raw::c_char);
}

/// Masks "password=abc" style secrets inside plain text (done in C).
pub fn text(s: &str) -> String {
    let raw = CString::new(s.replace('\0', "")).unwrap_or_default().into_raw();
    // SAFETY: redact only overwrites bytes before the NUL with '*'.
    unsafe {
        redact(raw);
        CString::from_raw(raw).to_string_lossy().into_owned()
    }
}

/// Masks secret fields and text in a record, keeping it valid JSON.
pub fn value(v: &mut Value, key: &str) {
    let k = key.to_lowercase();
    let secret = k == "key"
        || ["password", "passwd", "secret", "token", "api_key", "apikey", "private_key"]
            .iter().any(|w| k.ends_with(w));
    match v {
        Value::Object(m) => m.iter_mut().for_each(|(k, v)| value(v, k)),
        Value::Array(a) => a.iter_mut().for_each(|v| value(v, key)),
        Value::String(s) if secret => *s = "****".into(),
        Value::String(s) => *s = text(s),
        _ => {}
    }
}
