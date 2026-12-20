pub mod auth;
pub mod developer;
mod utils;

pub use apple_codesign::{
    AppleCodesignError, SettingsScope, SigningSettings, UnifiedSigner, verify_macho_data,
};

pub use omnisette::AnisetteConfiguration;

pub use utils::{
    CertificateIdentity, MachO, MachOExt, MobileProvision, is_valid_device_udid,
};

use thiserror::Error as ThisError;
#[derive(Debug, ThisError)]
pub enum Error {
    #[error("Executable not found")]
    BundleExecutableMissing,
    #[error("Entitlements not found")]
    ProvisioningEntitlementsUnknown,
    #[error("Missing certificate PEM data")]
    CertificatePemMissing,
    #[error("Certificate error: {0}")]
    Certificate(String),
    #[error("Developer API error {result_code} (HTTP {http_code:?}): {message} [URL: {url}]")]
    DeveloperApi {
        url: String,
        result_code: i64,
        http_code: Option<u16>,
        message: String,
    },
    #[error("HTTP request error {status} attempting to connect to {url}{}", detail_suffix(.detail))]
    GeneralHttpError {
        url: String,
        status: u16,
        /// Short, tag-free excerpt of the response body: Apple sometimes says why it refused.
        detail: String,
    },
    #[error("Request to developer session failed")]
    DeveloperSessionRequestFailed,
    #[error("Authentication SRP error {0}: {1}")]
    AuthSrpWithMessage(i64, String),
    #[error("Authentication extra step required: {0}")]
    ExtraStep(String),
    #[error("Bad 2FA code")]
    Bad2faCode,
    #[error("Failed to parse")]
    Parse, // TODO: better parsing errors
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("Plist error: {0}")]
    Plist(#[from] plist::Error),
    #[error("Codesign error: {0}")]
    Codesign(#[from] apple_codesign::AppleCodesignError),
    #[error("CodeSignBuilder error: {0}")]
    CodeSignBuilder(#[from] apple_codesign::UniversalMachOError),
    #[error("Certificate PEM error: {0}")]
    Pem(#[from] pem::PemError),
    #[error("X509 certificate error: {0}")]
    X509(#[from] x509_certificate::X509CertificateError),
    #[error("Reqwest error: {}", describe_reqwest_error(.0))]
    Reqwest(#[from] reqwest::Error),
    #[error("Anisette error: {0}")]
    Anisette(#[from] omnisette::AnisetteError),
    #[error("Serde JSON error: {0}")]
    SerdeJson(#[from] serde_json::Error),
    #[error("RSA error: {0}")]
    Rsa(#[from] rsa::Error),
    #[error("PKCS1 RSA error: {0}")]
    PKCS1(#[from] rsa::pkcs1::Error),
    #[error("PKCS8 RSA error: {0}")]
    PKCS8(#[from] rsa::pkcs8::Error),
    #[error("RCGen error: {0}")]
    RcGen(#[from] rcgen::Error),
    #[error("AES-GCM error: {0}")]
    AesGcm(#[from] aes_gcm::Error),
    #[error("AES-GCM slice error: {0}")]
    Slice(#[from] std::array::TryFromSliceError),
    #[error("Invalid key length for AES-GCM: {0}")]
    SHA2(#[from] sha2::digest::InvalidLength),
    #[error("Provisioning profile invalid: {0}")]
    ProvisioningProfileInvalid(String),
}

fn describe_reqwest_error(error: &reqwest::Error) -> String {
    if error.is_timeout() {
        let url = error.url().map(|u| u.as_str()).unwrap_or("Apple");
        format!("{url} stopped responding (timed out). Check your network connection and try again.")
    } else {
        error.to_string()
    }
}

pub fn client() -> Result<reqwest::Client, Error> {
    const APPLE_ROOT: &[u8] = include_bytes!("./apple_root.der");
    let client = reqwest::ClientBuilder::new()
        .add_root_certificate(reqwest::Certificate::from_der(APPLE_ROOT)?)
        // uncomment when debugging w/ charles proxy
        // .danger_accept_invalid_certs(true)
        .http1_title_case_headers()
        .connection_verbose(true)
        // Without these a stalled connection to Apple hangs for minutes and then
        // fails with a vague "error decoding response body". read_timeout is an
        // idle timeout (reset on every chunk), so large responses are unaffected.
        .connect_timeout(std::time::Duration::from_secs(15))
        .read_timeout(std::time::Duration::from_secs(30))
        .build()?;

    Ok(client)
}

fn detail_suffix(detail: &str) -> String {
    if detail.is_empty() {
        String::new()
    } else {
        format!(" ({detail})")
    }
}

/// The readable text of an HTTP error body: markup removed, whitespace collapsed, at most 200 chars.
pub(crate) fn response_excerpt(body: &str) -> String {
    let mut text = String::new();
    let mut in_tag = false;
    for c in body.chars() {
        match c {
            '<' => in_tag = true,
            '>' => {
                in_tag = false;
                text.push(' ');
            }
            _ if !in_tag => text.push(c),
            _ => {}
        }
    }
    let collapsed = text.split_whitespace().collect::<Vec<_>>().join(" ");
    collapsed.chars().take(200).collect()
}

#[cfg(test)]
mod response_excerpt_tests {
    use super::response_excerpt;

    #[test]
    fn strips_markup_and_collapses_whitespace() {
        let body = "<html>\n<head><title>503 Service Unavailable</title></head>\n<body>  busy </body></html>";
        assert_eq!(response_excerpt(body), "503 Service Unavailable busy");
    }
}
