//! Anisette from this Mac itself, through Apple's private AOSKit / AuthKit frameworks.
//!
//! `+[AOSUtilities retrieveOTPHeadersForDSID:]` returns the one-time password and machine
//! id that Apple's own `adid` computes for this machine, and `+[AKDevice currentDevice]`
//! the identity that belongs to it. Neither needs entitlements, a Mail plug-in or Rosetta,
//! and Apple accepts the result like any sign-in from this Mac.

use std::collections::HashMap;
use std::ffi::CString;

use objc::runtime::{Class, Object};
use objc::{msg_send, sel, sel_impl};
use objc_foundation::{INSString, NSString};

use crate::anisette_headers_provider::AnisetteHeadersProvider;
use crate::AnisetteError;

const AOS_KIT: &str = "/System/Library/PrivateFrameworks/AOSKit.framework/AOSKit";
const AUTH_KIT: &str = "/System/Library/PrivateFrameworks/AuthKit.framework/AuthKit";

/// What Apple's own clients send as routing info before a machine is MID-provisioned.
const ROUTING_INFO: &str = "17106176";

pub struct AOSKitAnisetteProvider;

impl AOSKitAnisetteProvider {
    /// Loads the frameworks; fails when this macOS does not offer the needed classes.
    pub fn new() -> Result<AOSKitAnisetteProvider, AnisetteError> {
        for framework in [AOS_KIT, AUTH_KIT] {
            let path = CString::new(framework).unwrap();
            if unsafe { libc::dlopen(path.as_ptr(), libc::RTLD_NOW) }.is_null() {
                return Err(unavailable(format!("cannot load {framework}")));
            }
        }
        for class in ["AOSUtilities", "AKDevice"] {
            if Class::get(class).is_none() {
                return Err(unavailable(format!("{class} is missing")));
            }
        }
        Ok(AOSKitAnisetteProvider)
    }
}

fn unavailable(reason: String) -> AnisetteError {
    AnisetteError::LocalAnisetteUnavailable(reason)
}

/// Reads an NSString-valued object as a Rust string (None for nil or non-strings).
unsafe fn string_of(object: *mut Object) -> Option<String> {
    if object.is_null() {
        return None;
    }
    let ns_string = Class::get("NSString")?;
    let is_string: bool = msg_send![object, isKindOfClass: ns_string];
    if !is_string {
        return None;
    }
    Some((*(object as *const NSString)).as_str().to_owned())
}

unsafe fn property(object: *mut Object, name: &str) -> Option<String> {
    let key = NSString::from_str(name);
    let value: *mut Object = msg_send![object, valueForKey: &*key];
    string_of(value)
}

fn fetch_headers() -> Result<HashMap<String, String>, AnisetteError> {
    objc::rc::autoreleasepool(|| unsafe {
        let utilities = Class::get("AOSUtilities").ok_or_else(|| unavailable("AOSUtilities is missing".into()))?;
        let dsid = NSString::from_str("-2");
        let otp_headers: *mut Object = msg_send![utilities, retrieveOTPHeadersForDSID: &*dsid];
        if otp_headers.is_null() {
            return Err(unavailable("AOSKit returned no anisette data".into()));
        }
        let get = |name: &str| -> Option<String> {
            let key = NSString::from_str(name);
            let value: *mut Object = msg_send![otp_headers, objectForKey: &*key];
            string_of(value)
        };
        let otp = get("X-Apple-MD").ok_or_else(|| unavailable("no X-Apple-MD from AOSKit".into()))?;
        let machine_id = get("X-Apple-MD-M").ok_or_else(|| unavailable("no X-Apple-MD-M from AOSKit".into()))?;

        let device_class = Class::get("AKDevice").ok_or_else(|| unavailable("AKDevice is missing".into()))?;
        let device: *mut Object = msg_send![device_class, currentDevice];
        if device.is_null() {
            return Err(unavailable("AKDevice has no current device".into()));
        }
        let required = |name: &str| {
            property(device, name).ok_or_else(|| unavailable(format!("AKDevice has no {name}")))
        };

        let mut headers = HashMap::new();
        headers.insert("X-Apple-I-MD".to_string(), otp);
        headers.insert("X-Apple-I-MD-M".to_string(), machine_id);
        headers.insert("X-Apple-I-MD-RINFO".to_string(), ROUTING_INFO.to_string());
        headers.insert("X-Apple-I-MD-LU".to_string(), required("localUserUUID")?);
        headers.insert("X-Mme-Device-Id".to_string(), required("uniqueDeviceIdentifier")?);
        headers.insert("X-Apple-I-SRL-NO".to_string(), required("serialNumber")?);
        headers.insert("X-Mme-Client-Info".to_string(), required("serverFriendlyDescription")?);
        headers.insert("X-Apple-I-Client-Time".to_string(), client_time_now());
        headers.insert("X-Apple-I-TimeZone".to_string(), "UTC".to_string());
        headers.insert("X-Apple-Locale".to_string(), "en_US".to_string());
        Ok(headers)
    })
}

#[cfg_attr(feature = "async", async_trait::async_trait)]
impl AnisetteHeadersProvider for AOSKitAnisetteProvider {
    #[cfg_attr(not(feature = "async"), remove_async_await::remove_async_await)]
    async fn get_anisette_headers(
        &mut self,
        _skip_provisioning: bool,
    ) -> Result<HashMap<String, String>, AnisetteError> {
        fetch_headers()
    }
}

/// Current UTC time as `YYYY-MM-DDTHH:MM:SSZ`, the format of `X-Apple-I-Client-Time`.
fn client_time_now() -> String {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    format_client_time(secs)
}

fn format_client_time(unix_secs: i64) -> String {
    let days = unix_secs.div_euclid(86_400);
    let rem = unix_secs.rem_euclid(86_400);
    // civil-from-days (Howard Hinnant)
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + if month <= 2 { 1 } else { 0 };
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        rem / 3_600,
        rem % 3_600 / 60,
        rem % 60
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_utc_time() {
        assert_eq!(format_client_time(0), "1970-01-01T00:00:00Z");
        assert_eq!(format_client_time(1_798_000_000), "2026-12-23T04:26:40Z");
        assert_eq!(format_client_time(951_782_400), "2000-02-29T00:00:00Z");
    }

    /// Talks to this Mac's own anisette service; prints header names only.
    #[test]
    fn this_mac_provides_anisette() {
        let mut provider = AOSKitAnisetteProvider::new().expect("AOSKit available");
        #[cfg(feature = "async")]
        let headers = futures_lite_block_on(provider.get_anisette_headers(false)).unwrap();
        #[cfg(not(feature = "async"))]
        let headers = provider.get_anisette_headers(false).unwrap();
        for key in [
            "X-Apple-I-MD",
            "X-Apple-I-MD-M",
            "X-Apple-I-MD-LU",
            "X-Mme-Device-Id",
            "X-Apple-I-SRL-NO",
            "X-Mme-Client-Info",
        ] {
            assert!(headers.get(key).is_some_and(|v| !v.is_empty()), "missing {key}");
        }
    }

    #[cfg(feature = "async")]
    fn futures_lite_block_on<F: std::future::Future>(future: F) -> F::Output {
        tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap()
            .block_on(future)
    }
}
