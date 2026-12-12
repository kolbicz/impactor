// TODO: move to plist macro
use futures::future::try_join_all;
use plist::Value;
use std::sync::Arc;
use tokio::fs;

use plume_core::{
    CertificateIdentity, MobileProvision, SettingsScope, SigningSettings, UnifiedSigner,
    developer::{DeveloperPlatform, DeveloperSession},
};

use crate::{Bundle, BundleType, Error, PlistInfoTrait, SignerApp, SignerMode, SignerOptions};

pub struct Signer {
    certificate: Option<CertificateIdentity>,
    pub options: SignerOptions,
    pub provisioning_files: Vec<MobileProvision>,
    /// Bundle ID (as in Info.plist) -> App ID registered with Apple. The two differ
    /// when the original ID belongs to another developer: like Sideloadly, the app
    /// keeps its bundle ID (so iOS updates the installed app instead of adding a
    /// second copy) and only the App ID / signature use `<id>.<TEAM_ID>`.
    app_identifiers: std::collections::HashMap<String, String>,
}

impl Signer {
    pub fn new(certificate: Option<CertificateIdentity>, options: SignerOptions) -> Self {
        Self {
            certificate,
            options,
            provisioning_files: Vec::new(),
            app_identifiers: std::collections::HashMap::new(),
        }
    }

    pub async fn modify_bundle(
        &mut self,
        bundle: &Bundle,
        team_id: &Option<String>,
    ) -> Result<(), Error> {
        if self.options.mode == SignerMode::None {
            return Ok(());
        }

        let bundles = bundle
            .collect_bundles_sorted()?
            .into_iter()
            .filter(|b| b.bundle_type().should_have_entitlements())
            .collect::<Vec<_>>();

        if let Some(new_name) = self.options.custom_name.as_ref() {
            bundle.set_name(new_name)?;
        }

        if let Some(new_version) = self.options.custom_version.as_ref() {
            bundle.set_version(new_version)?;
        }

        if self.options.features.support_minimum_os_version {
            bundle.set_info_plist_key("MinimumOSVersion", "7.0")?;
        }

        if self.options.features.support_file_sharing {
            bundle.set_info_plist_key("UIFileSharingEnabled", true)?;
            bundle.set_info_plist_key("UISupportsDocumentBrowser", true)?;
        }

        if self.options.features.support_ipad_fullscreen {
            bundle.set_info_plist_key("UIRequiresFullScreen", true)?;
        }

        if self.options.features.support_game_mode {
            bundle.set_info_plist_key("GCSupportsGameMode", true)?;
        }

        if self.options.features.support_pro_motion {
            bundle.set_info_plist_key("CADisableMinimumFrameDurationOnPhone", true)?;
        }

        let identifier = bundle.get_bundle_identifier();
        // The bundle ID is only changed when the user typed another one or asked for
        // the team ID to be appended; the App ID registered with Apple is chosen
        // separately, see `resolve_app_identifiers`.
        if self.options.append_team_id && self.options.mode != SignerMode::Adhoc {
            if let (Some(original), Some(team_id)) = (identifier.as_ref(), team_id.as_ref()) {
                let base = self
                    .options
                    .custom_identifier
                    .clone()
                    .unwrap_or_else(|| original.clone());
                self.options.custom_identifier = Some(with_team_suffix(&base, team_id));
            }
        }

        if let Some(new_identifier) = self.options.custom_identifier.as_ref() {
            if let Some(orig_identifier) = identifier {
                for embedded_bundle in &bundles {
                    embedded_bundle.set_matching_identifier(&orig_identifier, new_identifier)?;
                }
            }
        }

        if self.options.app == SignerApp::SideStore
            || self.options.app == SignerApp::AltStore
            || self.options.app == SignerApp::LiveContainerAndSideStore
        {
            if let Some(cert_identity) = &self.certificate {
                if let (Some(p12_data), Some(serial_number)) =
                    (&cert_identity.p12_data, &cert_identity.serial_number)
                {
                    let bundles = bundle
                        .collect_bundles_sorted()?
                        .into_iter()
                        .collect::<Vec<_>>();

                    let id_key = match self.options.app {
                        SignerApp::StikStore => "MachineID",
                        _ => "ALTCertificateID",
                    };
                    let cert_file_name = match self.options.app {
                        SignerApp::StikStore => "Certificate.p12",
                        _ => "ALTCertificate.p12",
                    };

                    match self.options.app {
                        SignerApp::LiveContainerAndSideStore => {
                            if let Some(embedded_bundle) = bundles
                                .iter()
                                .find(|b| b.bundle_dir().ends_with("SideStoreApp.framework"))
                            {
                                embedded_bundle.set_info_plist_key(id_key, &**serial_number)?;
                                fs::write(
                                    embedded_bundle.bundle_dir().join(cert_file_name),
                                    p12_data,
                                )
                                .await?;
                            }
                        }
                        SignerApp::SideStore | SignerApp::AltStore => {
                            bundle.set_info_plist_key(id_key, &**serial_number)?;
                            fs::write(bundle.bundle_dir().join(cert_file_name), p12_data).await?;
                        }
                        _ => {}
                    }
                }
            }
        }

        if let Some(custom_icon) = &self.options.custom_icon {
            let image_sizes: &[(&str, u32)] = &[
                ("FRIcon60x60@2x.png", 120),
                ("FRIcon76x76@2x~ipad.png", 152),
            ];

            let img = image::open(custom_icon)?;

            for &(file_name, size) in image_sizes {
                let filled = img.resize_to_fill(size, size, image::imageops::FilterType::Lanczos3);

                let out_path = bundle.bundle_dir().join(file_name);
                filled.save_with_format(&out_path, image::ImageFormat::Png)?;
            }

            let cf_bundle_icons = Value::Dictionary({
                let mut primary = plist::Dictionary::new();
                primary.insert(
                    "CFBundleIconFiles".to_string(),
                    Value::Array(vec![Value::String("FRIcon60x60".to_string())]),
                );
                primary.insert(
                    "CFBundleIconName".to_string(),
                    Value::String("FRIcon".to_string()),
                );
                let mut d = plist::Dictionary::new();
                d.insert(
                    "CFBundlePrimaryIcon".to_string(),
                    Value::Dictionary(primary),
                );
                d
            });

            let cf_bundle_icons_ipad = Value::Dictionary({
                let mut primary = plist::Dictionary::new();
                primary.insert(
                    "CFBundleIconFiles".to_string(),
                    Value::Array(vec![
                        Value::String("FRIcon60x60".to_string()),
                        Value::String("FRIcon76x76".to_string()),
                    ]),
                );
                primary.insert(
                    "CFBundleIconName".to_string(),
                    Value::String("FRIcon".to_string()),
                );
                let mut d = plist::Dictionary::new();
                d.insert(
                    "CFBundlePrimaryIcon".to_string(),
                    Value::Dictionary(primary),
                );
                d
            });

            bundle.set_info_plist_key("CFBundleIcons", cf_bundle_icons)?;
            bundle.set_info_plist_key("CFBundleIcons~ipad", cf_bundle_icons_ipad)?;
        }

        let has_tweaks = self.options.tweaks.as_ref().is_some_and(|t| !t.is_empty());

        if self.options.features.support_ellekit || has_tweaks {
            crate::Tweak::install_ellekit(&bundle).await?;
        }

        if let Some(tweak_files) = self.options.tweaks.as_ref() {
            for tweak_file in tweak_files {
                let tweak = crate::Tweak::new(tweak_file, bundle).await?;
                tweak.apply().await?;
            }
        }

        if self.options.features.support_liquid_glass {
            bundle.set_info_plist_key("UIDesignRequiresCompatibility", false)?;

            let executable_name = bundle
                .get_executable()
                .ok_or(Error::BundleInfoPlistMissing)?;

            let executable_path = bundle.bundle_dir().join(&executable_name);
            if !executable_path.exists() {
                return Err(Error::BundleInfoPlistMissing);
            }

            let mut macho = plume_core::MachO::new(&executable_path)?;
            macho.replace_sdk_version("26.0.0")?;
        }

        Ok(())
    }

    pub async fn register_bundle(
        &mut self,
        bundle: &Bundle,
        session: &DeveloperSession,
        team_id: &String,
        is_refresh: bool,
        platform: DeveloperPlatform,
    ) -> Result<(), Error> {
        self.register_bundle_for_device(bundle, session, team_id, is_refresh, platform, None)
            .await
    }

    pub async fn register_bundle_for_device(
        &mut self,
        bundle: &Bundle,
        session: &DeveloperSession,
        team_id: &String,
        is_refresh: bool,
        platform: DeveloperPlatform,
        device_udid: Option<&str>,
    ) -> Result<(), Error> {
        if self.options.mode != SignerMode::Pem {
            return Ok(());
        }

        let bundles = bundle
            .collect_bundles_sorted()?
            .into_iter()
            .filter(|b| b.bundle_type().should_have_entitlements())
            .collect::<Vec<_>>();
        self.app_identifiers = resolve_app_identifiers(&bundles, session, team_id, platform).await?;
        let app_identifiers = Arc::new(self.app_identifiers.clone());
        let signer_settings = &self.options;

        let bundle_arc = Arc::new(bundle.clone());
        let session_arc = Arc::new(session);
        let team_id_arc = Arc::new(team_id.clone());
        let device_udid = device_udid.map(str::to_owned);
        let certificate_der = self
            .certificate
            .as_ref()
            .and_then(CertificateIdentity::certificate_der)
            .map(ToOwned::to_owned);

        let futures = bundles.iter().filter_map(|sub_bundle| {
            let sub_bundle = sub_bundle.clone();
            let bundle = bundle_arc.clone();
            let session = session_arc.clone();
            let team_id = team_id_arc.clone();
            let signer_settings = signer_settings.clone();
            let device_udid = device_udid.clone();
            let certificate_der = certificate_der.clone();
            let app_identifiers = app_identifiers.clone();

            if signer_settings.embedding.single_profile
                && platform != DeveloperPlatform::Tvos
                && sub_bundle.bundle_dir() != bundle.bundle_dir()
            {
                return None;
            }
            if *sub_bundle.bundle_type() != BundleType::AppExtension
                && *sub_bundle.bundle_type() != BundleType::App
            {
                return None;
            }

            Some(async move {
                let bundle_executable_name = sub_bundle
                    .get_executable()
                    .ok_or_else(|| Error::Other("Failed to get bundle executable name.".into()))?;
                let bundle_executable_path = sub_bundle.bundle_dir().join(&bundle_executable_name);

                let macho = plume_core::MachO::new(&bundle_executable_path)?;

                let bundle_id = sub_bundle
                    .get_bundle_identifier()
                    .ok_or_else(|| Error::Other("Failed to get bundle identifier.".into()))?;
                // the App ID registered with Apple (may differ from the bundle ID)
                let id = app_identifiers
                    .get(&bundle_id)
                    .cloned()
                    .unwrap_or_else(|| bundle_id.clone());

                let name = sub_bundle.get_bundle_name().unwrap_or_else(|| bundle_id.clone());

                session
                    .qh_ensure_app_id(&team_id, &name, &id, platform)
                    .await?;

                let app_id_id = session
                    .qh_get_app_id(&team_id, &id, platform)
                    .await?
                    .ok_or_else(|| Error::Other("Failed to get ensured app ID.".into()))?;

                if let Some(e) = macho.entitlements().as_ref() {
                    session
                        .v1_request_capabilities_for_entitlements_on_platform(
                            &team_id,
                            &id,
                            e,
                            platform,
                        )
                        .await?;
                }

                if let Some(app_groups) = macho.app_groups_for_entitlements() {
                    let mut app_group_ids: Vec<String> = Vec::new();

                    for group in &app_groups {
                        if !group.starts_with("group.") {
                            continue;
                        }
                        let mut group_name = with_team_suffix(group, &team_id);

                        if is_refresh {
                            group_name = group.clone();
                        }
                        let group_id = session
                            .qh_ensure_app_group(&team_id, &group_name, &group_name)
                            .await?;
                        app_group_ids.push(group_id.application_group);
                    }

                    // `id` may already end in the team ID, so don't add it twice
                    let default_group = with_team_suffix(&format!("group.{id}"), &team_id);
                    if !app_group_ids.contains(&default_group) {
                        let default_group_id = session
                            .qh_ensure_app_group(&team_id, &default_group, &default_group)
                            .await?;
                        app_group_ids.push(default_group_id.application_group);
                    }

                    if !is_refresh {
                        if signer_settings.app == SignerApp::SideStore
                            || signer_settings.app == SignerApp::AltStore
                        {
                            bundle.set_info_plist_key(
                                "ALTAppGroups",
                                Value::Array(
                                    app_groups
                                        .iter()
                                        .map(|s| Value::String(with_team_suffix(s, &team_id)))
                                        .collect(),
                                ),
                            )?;
                        }
                    }

                    session
                        .qh_assign_app_group(&team_id, &app_id_id.app_id_id, &app_group_ids)
                        .await?;
                }

                let profiles = session
                    .qh_get_profile(&team_id, &app_id_id.app_id_id, platform)
                    .await?;
                let mut mobile_provision = MobileProvision::load_with_bytes(
                    profiles.provisioning_profile.encoded_profile.as_ref().to_vec(),
                )?;
                if let Err(error) = mobile_provision.validate_for(
                    platform,
                    &id,
                    device_udid.as_deref(),
                    certificate_der.as_deref(),
                ) {
                    log::warn!(
                        "Cached or newly returned profile for {id} failed validation: {error}; requesting a replacement"
                    );
                    let refreshed = session
                        .qh_get_profile(&team_id, &app_id_id.app_id_id, platform)
                        .await?;
                    mobile_provision = MobileProvision::load_with_bytes(
                        refreshed.provisioning_profile.encoded_profile.as_ref().to_vec(),
                    )?;
                    mobile_provision.validate_for(
                        platform,
                        &id,
                        device_udid.as_deref(),
                        certificate_der.as_deref(),
                    )
                    .map_err(|replacement_error| {
                        Error::Core(replacement_error)
                    })?;
                }

                tokio::fs::write(
                    sub_bundle.bundle_dir().join("embedded.mobileprovision"),
                    &mobile_provision.data,
                )
                .await?;
                Ok::<_, Error>(mobile_provision)
            })
        });

        let provisionings: Vec<MobileProvision> = try_join_all(futures).await?;
        self.provisioning_files = provisionings;

        Ok(())
    }

    pub fn validate_signed_bundle(
        &self,
        bundle: &Bundle,
        platform: DeveloperPlatform,
        device_udid: Option<&str>,
    ) -> Result<(), Error> {
        if self.options.mode == SignerMode::None {
            return Ok(());
        }

        let certificate_der = self
            .certificate
            .as_ref()
            .and_then(CertificateIdentity::certificate_der);

        for signed_bundle in bundle.collect_bundles_sorted()? {
            if *signed_bundle.bundle_type() == BundleType::Unknown {
                continue;
            }

            let executable = if *signed_bundle.bundle_type() == BundleType::Dylib {
                signed_bundle.bundle_dir().clone()
            } else {
                let executable_name = signed_bundle
                    .get_executable()
                    .ok_or_else(|| Error::Other("Signed bundle has no executable".to_string()))?;
                signed_bundle.bundle_dir().join(executable_name)
            };
            let macho = plume_core::MachO::new(&executable)?;
            let has_code_signature = macho
                .macho_file()
                .nth_macho(0)?
                .code_signature()?
                .is_some();
            if !has_code_signature {
                return Err(Error::Other(format!(
                    "Signed bundle {} has no code signature",
                    signed_bundle.bundle_dir().display()
                )));
            }

            if self.options.mode != SignerMode::Adhoc {
                let verification_problems =
                    plume_core::verify_macho_data(std::fs::read(&executable)?);
                if let Some(problem) = verification_problems.first() {
                    return Err(Error::Other(format!(
                        "Signature verification failed for {}: {problem}",
                        signed_bundle.bundle_dir().display()
                    )));
                }
            }

            if !signed_bundle.bundle_type().should_have_entitlements() {
                continue;
            }

            let bundle_id = signed_bundle
                .get_bundle_identifier()
                .ok_or_else(|| Error::Other("Signed bundle has no bundle identifier".to_string()))?;
            // the profile is for the registered App ID, which may differ from the bundle ID
            let bundle_id = self.app_identifier_for(&bundle_id);
            let profile_path = signed_bundle.bundle_dir().join("embedded.mobileprovision");
            let profile = MobileProvision::load_with_path(profile_path)?;
            let final_entitlements = macho.entitlements().clone().ok_or_else(|| {
                Error::Core(plume_core::Error::ProvisioningProfileInvalid(
                    "signed executable has no entitlements".to_string(),
                ))
            })?;
            profile.validate_final_entitlements(
                platform,
                &bundle_id,
                device_udid,
                certificate_der,
                &final_entitlements,
            )?;
        }

        Ok(())
    }

    pub async fn sign_bundle(&self, bundle: &Bundle) -> Result<(), Error> {
        self.sign_bundle_for_device(bundle, DeveloperPlatform::Ios, None)
            .await
    }

    pub async fn sign_bundle_for_device(
        &self,
        bundle: &Bundle,
        platform: DeveloperPlatform,
        device_udid: Option<&str>,
    ) -> Result<(), Error> {
        self.validate_provisioning_files(bundle, platform, device_udid)?;
        self.sign_bundle_unchecked(bundle, platform, device_udid).await
    }

    pub fn validate_provisioning_files(
        &self,
        bundle: &Bundle,
        platform: DeveloperPlatform,
        device_udid: Option<&str>,
    ) -> Result<(), Error> {
        if self.options.mode != SignerMode::Pem {
            return Ok(());
        }

        let certificate_der = self
            .certificate
            .as_ref()
            .and_then(CertificateIdentity::certificate_der);
        let bundles = bundle
            .collect_bundles_sorted()?
            .into_iter()
            .filter(|candidate| candidate.bundle_type().should_have_entitlements())
            .collect::<Vec<_>>();

        if bundles.is_empty() {
            return Err(Error::Core(
                plume_core::Error::ProvisioningProfileInvalid(
                    "no signable app or extension bundles were found".to_string(),
                ),
            ));
        }
        if self.provisioning_files.is_empty() {
            return Err(Error::Core(
                plume_core::Error::ProvisioningProfileInvalid(
                    "no provisioning profiles are available".to_string(),
                ),
            ));
        }

        for signed_bundle in bundles {
            let bundle_id = signed_bundle
                .get_bundle_identifier()
                .ok_or_else(|| Error::Other("Signable bundle has no bundle identifier".into()))?;
            // the profile is for the registered App ID, which may differ from the bundle ID
            let bundle_id = self.app_identifier_for(&bundle_id);
            let executable_name = signed_bundle
                .get_executable()
                .ok_or_else(|| Error::Other("Signable bundle has no executable".into()))?;
            let binary_path = signed_bundle.bundle_dir().join(executable_name);
            let mut last_error = None;

            let matching_profile = self.provisioning_files.iter().find(|profile| {
                match profile.validate_for(
                    platform,
                    &bundle_id,
                    device_udid,
                    certificate_der,
                ) {
                    Ok(()) => true,
                    Err(error) => {
                        last_error = Some(error);
                        false
                    }
                }
            });

            let Some(matching_profile) = matching_profile else {
                let error = last_error.unwrap_or_else(|| {
                    plume_core::Error::ProvisioningProfileInvalid(format!(
                        "no profile grants {bundle_id}"
                    ))
                });
                return Err(Error::Core(error));
            };

            let mut effective_profile = matching_profile.clone();
            effective_profile.merge_entitlements(binary_path.clone(), &bundle_id)?;
            let is_main = signed_bundle.bundle_dir() == bundle.bundle_dir();
            let final_entitlements = if let Some(path) = self.custom_entitlements_for(is_main) {
                Value::from_file(path)?
                    .as_dictionary()
                    .cloned()
                    .ok_or_else(|| {
                        Error::Other("Custom entitlements file is not a dictionary".to_string())
                    })?
            } else {
                effective_profile.entitlements().clone()
            };
            effective_profile.validate_final_entitlements(
                platform,
                &bundle_id,
                device_udid,
                certificate_der,
                &final_entitlements,
            )?;
            log::info!("ProfileValidated: true for {bundle_id} on {platform}");
        }

        Ok(())
    }

    async fn sign_bundle_unchecked(
        &self,
        bundle: &Bundle,
        platform: DeveloperPlatform,
        device_udid: Option<&str>,
    ) -> Result<(), Error> {
        if self.options.mode == SignerMode::None {
            return Ok(());
        }

        let main_bundle_dir = bundle.bundle_dir().to_path_buf();
        let bundles = bundle.collect_bundles_sorted()?;

        let settings = Self::build_base_settings(self.certificate.as_ref())?;
        let entitlements_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict/>
</plist>
"#.to_string();

        for bundle in &bundles {
            log::info!("Signing bundle: {}", bundle.bundle_dir().display());
            Self::sign_single_bundle(
                self,
                bundle,
                bundle.bundle_dir() == main_bundle_dir.as_path(),
                &self.provisioning_files,
                settings.clone(),
                &entitlements_xml,
                platform,
                device_udid,
            )?;
        }

        if let Some(cert) = &self.certificate {
            if let Some(key) = &cert.key {
                key.finish()?;
            }
        }

        Ok(())
    }

    fn sign_single_bundle(
        &self,
        bundle: &Bundle,
        is_main: bool,
        provisioning_files: &[MobileProvision],
        mut settings: SigningSettings<'_>,
        entitlements_xml: &String,
        platform: DeveloperPlatform,
        device_udid: Option<&str>,
    ) -> Result<(), Error> {
        if *bundle.bundle_type() == BundleType::Unknown {
            return Ok(());
        }

        let mut entitlements_xml = entitlements_xml.clone();
        // the profile is for the registered App ID, which may differ from the bundle ID
        let bundle_id = bundle
            .get_bundle_identifier()
            .map(|bundle_id| self.app_identifier_for(&bundle_id));
        let binary_path = bundle
            .get_executable()
            .map(|executable| bundle.bundle_dir().join(executable));
        // Only Apps and AppExtensions should have entitlements from provisioning profiles
        // Dylibs, frameworks, and other components should be signed without entitlements
        // Skip provisioning profile handling for adhoc signing
        if self.options.mode != SignerMode::Adhoc
            && bundle.bundle_type().should_have_entitlements()
            && !provisioning_files.is_empty()
        {
            let matched_prov = bundle_id.as_deref().and_then(|bundle_id| {
                provisioning_files.iter().find(|prov| {
                    prov.validate_for(
                        platform,
                        bundle_id,
                        device_udid,
                        self.certificate
                            .as_ref()
                            .and_then(CertificateIdentity::certificate_der),
                    )
                    .is_ok()
                })
            });

            if let Some(prov) = matched_prov.or_else(|| provisioning_files.first()) {
                let mut prov = prov.clone();

                if let (Some(binary_path), Some(bundle_id)) = (&binary_path, &bundle_id) {
                    prov.merge_entitlements(binary_path.clone(), bundle_id)?;
                }

                std::fs::write(
                    bundle.bundle_dir().join("embedded.mobileprovision"),
                    &prov.data,
                )?;

                let ent_xml = prov.entitlements_as_bytes()?;
                entitlements_xml = String::from_utf8_lossy(&ent_xml).to_string();
            }
        }

        if self.options.mode != SignerMode::Adhoc {
            // a custom entitlements file only replaces the main app's entitlements;
            // extensions and frameworks keep the ones from their own profiles
            if let Some(ent_path) = self.custom_entitlements_for(is_main) {
                let ent_bytes = std::fs::read(ent_path)?;
                entitlements_xml = String::from_utf8_lossy(&ent_bytes).to_string();
            }
            settings.set_entitlements_xml(SettingsScope::Main, entitlements_xml)?;
        }

        UnifiedSigner::new(settings).sign_path_in_place(bundle.bundle_dir())?;

        Ok(())
    }

    fn custom_entitlements_for(&self, is_main: bool) -> Option<&std::path::Path> {
        if is_main {
            self.options.custom_entitlements.as_deref()
        } else {
            None
        }
    }

    fn build_base_settings(
        certificate: Option<&CertificateIdentity>,
    ) -> Result<SigningSettings<'_>, Error> {
        let mut settings = SigningSettings::default();

        if let Some(cert) = certificate {
            cert.load_into_signing_settings(&mut settings)?;
        }

        settings.set_for_notarization(false);
        settings.set_shallow(true);

        Ok(settings)
    }
}

impl Signer {
    /// The App ID a bundle is signed for: its registered App ID if it differs from
    /// the bundle ID, otherwise the bundle ID itself.
    fn app_identifier_for(&self, bundle_id: &str) -> String {
        self.app_identifiers
            .get(bundle_id)
            .cloned()
            .unwrap_or_else(|| bundle_id.to_string())
    }
}

/// Picks the App ID to register for each bundle, without touching the bundle ID:
/// the bundle ID itself if this team already has that App ID, otherwise
/// `<bundle ID>.<TEAM_ID>` (registered later if missing). Bundle IDs are unique
/// across all developers, so another developer's ID can't be registered; Sideloadly
/// uses the same `<id>.<TEAM_ID>` scheme, so App IDs it created are reused.
async fn resolve_app_identifiers(
    bundles: &[Bundle],
    session: &DeveloperSession,
    team_id: &String,
    platform: DeveloperPlatform,
) -> Result<std::collections::HashMap<String, String>, Error> {
    let registered: std::collections::HashSet<String> = session
        .qh_list_app_ids(team_id, platform)
        .await?
        .app_ids
        .into_iter()
        .map(|app_id| app_id.identifier)
        .collect();

    Ok(bundles
        .iter()
        .filter_map(|bundle| bundle.get_bundle_identifier())
        .map(|bundle_id| {
            let app_id = pick_app_identifier(&bundle_id, team_id, &registered);
            (bundle_id, app_id)
        })
        .collect())
}

fn pick_app_identifier(
    bundle_id: &str,
    team_id: &str,
    registered: &std::collections::HashSet<String>,
) -> String {
    if registered.contains(bundle_id) {
        bundle_id.to_string()
    } else {
        with_team_suffix(bundle_id, team_id)
    }
}

/// Appends `.{team_id}` unless the identifier already ends with it
/// (e.g. a bundle ID that was already rewritten, or an IPA signed before).
fn with_team_suffix(identifier: &str, team_id: &str) -> String {
    if identifier.ends_with(&format!(".{team_id}")) {
        identifier.to_string()
    } else {
        format!("{identifier}.{team_id}")
    }
}

#[cfg(test)]
mod team_suffix_tests {
    use super::with_team_suffix;

    #[test]
    fn adds_suffix_once() {
        assert_eq!(
            with_team_suffix("group.cz.kolbi.wqfiles", "LPYXN7JAC8"),
            "group.cz.kolbi.wqfiles.LPYXN7JAC8"
        );
        assert_eq!(
            with_team_suffix("group.cz.kolbi.wqfiles.LPYXN7JAC8", "LPYXN7JAC8"),
            "group.cz.kolbi.wqfiles.LPYXN7JAC8"
        );
        // a different team's suffix is not ours: still append
        assert_eq!(
            with_team_suffix("group.app.AAAAAAAAAA", "LPYXN7JAC8"),
            "group.app.AAAAAAAAAA.LPYXN7JAC8"
        );
    }
}

#[cfg(test)]
mod app_identifier_tests {
    use super::pick_app_identifier;
    use std::collections::HashSet;

    #[test]
    fn keeps_registered_ids_and_suffixes_others() {
        let registered: HashSet<String> =
            ["cz.kolbi.wanotify".to_string(), "com.google.ios.youtube.LPYXN7JAC8".to_string()]
                .into_iter()
                .collect();
        // already ours: used as is
        assert_eq!(pick_app_identifier("cz.kolbi.wanotify", "LPYXN7JAC8", &registered), "cz.kolbi.wanotify");
        // someone else's / not registered: team suffix, reusing Sideloadly's App ID
        assert_eq!(
            pick_app_identifier("com.google.ios.youtube", "LPYXN7JAC8", &registered),
            "com.google.ios.youtube.LPYXN7JAC8"
        );
        // bundle ID that already carries the suffix (older Impactor installs)
        assert_eq!(
            pick_app_identifier("com.spotify.client.LPYXN7JAC8", "LPYXN7JAC8", &registered),
            "com.spotify.client.LPYXN7JAC8"
        );
    }
}
