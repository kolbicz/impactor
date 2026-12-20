use std::collections::HashMap;
use std::time::SystemTime;

use omnisette::{AnisetteConfiguration, AnisetteHeaders};

use crate::Error;

#[derive(Debug, Clone)]
pub struct AnisetteData {
    pub base_headers: HashMap<String, String>,
    pub generated_at: SystemTime,
    pub config: AnisetteConfiguration,
}

/// The app Impactor's Apple requests identify as.
const CLIENT_INFO_APP: &str = "com.apple.AuthKit/1 (com.apple.akd/1.0)";

/// Turns an anisette source's `<model> <os;version;build> <app>` into what Apple's sign-in
/// server accepts: the app field becomes [`CLIENT_INFO_APP`], and the OS name `macOS`
/// becomes `Mac OS X`. Apple answers a sign-in from `macOS` with a bare HTTP 503, and both
/// this Mac's AuthKit and the anisette servers report `macOS`.
/// A string of another shape is passed through unchanged.
fn normalize_client_info(client_info: &str) -> String {
    let fields: Vec<&str> = client_info
        .split('<')
        .skip(1)
        .filter_map(|part| part.split_once('>').map(|(field, _)| field))
        .collect();
    let [model, os, _app] = fields.as_slice() else {
        return client_info.to_owned();
    };
    let os = match os.split_once(';') {
        Some((name, rest)) if name.eq_ignore_ascii_case("macOS") => format!("Mac OS X;{rest}"),
        _ => (*os).to_owned(),
    };
    format!("<{model}> <{os}> <{CLIENT_INFO_APP}>")
}

impl AnisetteData {
    pub async fn new(config: AnisetteConfiguration) -> Result<Self, Error> {
        let mut b = AnisetteHeaders::get_anisette_headers_provider(config.clone())?;
        let base_headers = b.provider.get_authentication_headers().await?;

        Ok(AnisetteData {
            base_headers,
            generated_at: SystemTime::now(),
            config,
        })
    }

    pub fn needs_refresh(&self) -> bool {
        let elapsed = self.generated_at.elapsed().unwrap();
        elapsed.as_secs() > 60
    }

    pub fn is_valid(&self) -> bool {
        let elapsed = self.generated_at.elapsed().unwrap();
        elapsed.as_secs() < 90
    }

    pub async fn refresh(&self) -> Result<Self, crate::Error> {
        Self::new(self.config.clone()).await
    }

    pub fn generate_headers(
        &self,
        cpd: bool,
        client_info: bool,
        app_info: bool,
    ) -> HashMap<String, String> {
        if !self.is_valid() {
            panic!("Invalid data!")
        }

        let mut headers = self.base_headers.clone();
        let old_client_info = headers.remove("X-Mme-Client-Info");

        if client_info {
            let client_info = match old_client_info {
                Some(v) => normalize_client_info(&v),
                None => {
                    return headers;
                }
            };
            headers.insert("X-Mme-Client-Info".to_owned(), client_info.to_owned());
        }

        if app_info {
            headers.insert(
                "X-Apple-App-Info".to_owned(),
                "com.apple.gs.xcode.auth".to_owned(),
            );
            headers.insert("X-Xcode-Version".to_owned(), "11.2 (11B41)".to_owned());
        }

        if cpd {
            headers.insert("bootstrap".to_owned(), "true".to_owned());
            headers.insert("icscrec".to_owned(), "true".to_owned());
            headers.insert("loc".to_owned(), "en_GB".to_owned());
            headers.insert("pbe".to_owned(), "false".to_owned());
            headers.insert("prkgen".to_owned(), "true".to_owned());
            headers.insert("svct".to_owned(), "iCloud".to_owned());
        }

        headers
    }

    pub fn to_plist(&self, cpd: bool, client_info: bool, app_info: bool) -> plist::Dictionary {
        let mut plist = plist::Dictionary::new();
        for (key, value) in self.generate_headers(cpd, client_info, app_info).iter() {
            plist.insert(key.to_owned(), plist::Value::String(value.to_owned()));
        }

        plist
    }

    pub fn get_header(&self, header: &str) -> Result<String, Error> {
        self.generate_headers(true, true, true)
            .into_iter()
            .find(|(name, _)| name.eq_ignore_ascii_case(header))
            .map(|(_, value)| value)
            .ok_or(Error::DeveloperSessionRequestFailed)
    }
}

#[cfg(test)]
mod tests {
    use super::normalize_client_info;

    #[test]
    fn renames_macos_from_this_macs_authkit() {
        assert_eq!(
            normalize_client_info("<Mac15,4> <macOS;15.8.3;24H241> <com.apple.AuthKit/1 ((null)/1.0)>"),
            "<Mac15,4> <Mac OS X;15.8.3;24H241> <com.apple.AuthKit/1 (com.apple.akd/1.0)>"
        );
    }

    #[test]
    fn renames_macos_from_anisette_servers() {
        assert_eq!(
            normalize_client_info(
                "<MacBookPro13,2> <macOS;13.1;22C65> <com.apple.AuthKit/1 (com.apple.dt.Xcode/3594.4.19)>"
            ),
            "<MacBookPro13,2> <Mac OS X;13.1;22C65> <com.apple.AuthKit/1 (com.apple.akd/1.0)>"
        );
    }

    #[test]
    fn keeps_other_os_names() {
        assert_eq!(
            normalize_client_info("<MacBookPro15,1> <Mac OS X;10.15.2;19C57> <com.apple.AuthKit/1 (x/1)>"),
            "<MacBookPro15,1> <Mac OS X;10.15.2;19C57> <com.apple.AuthKit/1 (com.apple.akd/1.0)>"
        );
        assert_eq!(
            normalize_client_info("<PC> <Windows;6.2(0,0);9200> <com.apple.AuthKitWin/1 (com.apple.iCloud/7.21)>"),
            "<PC> <Windows;6.2(0,0);9200> <com.apple.AuthKit/1 (com.apple.akd/1.0)>"
        );
    }

    #[test]
    fn passes_unexpected_shapes_through() {
        assert_eq!(normalize_client_info("garbage"), "garbage");
        assert_eq!(normalize_client_info("<a> <b>"), "<a> <b>");
    }
}
