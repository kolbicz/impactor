use std::collections::HashMap;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use plume_core::Error;

use crate::{GsaAccount, RefreshDevice};

#[derive(Debug, Serialize, Deserialize, Default, Clone)]
pub struct AccountStore {
    selected_account: Option<String>,      // Email
    accounts: HashMap<String, GsaAccount>, // Email -> GsaAccount
    #[serde(default)]
    refreshes: HashMap<String, RefreshDevice>, // UDID -> RefreshDevice (apps?)
    #[serde(default)]
    locale: Option<String>, // None = system locale
    #[serde(default)]
    disable_wifi_devices: bool,
    #[serde(default)]
    disable_local_device: bool,
    #[serde(default)]
    remember_last_ipa: bool,
    #[serde(default)]
    auto_return_after_success: bool,
    /// Keep the added tweaks when another IPA is loaded (default: clear them).
    #[serde(default)]
    keep_tweaks_on_new_ipa: bool,
    /// Last state of the installer's "Append Team ID to Bundle ID" checkbox.
    #[serde(default)]
    append_team_id: bool,
    #[serde(skip)]
    path: Option<PathBuf>,
}

impl AccountStore {
    pub async fn load(path: &Option<PathBuf>) -> Result<Self, Error> {
        if let Some(path) = path {
            let mut settings = if !path.exists() {
                Self::default()
            } else {
                let contents = tokio::fs::read_to_string(path).await?;
                serde_json::from_str(&contents)?
            };
            settings.path = Some(path.clone());
            Ok(settings)
        } else {
            Ok(Self::default())
        }
    }

    pub fn load_sync(path: &Option<PathBuf>) -> Result<Self, Error> {
        if let Some(path) = path {
            let mut settings = if !path.exists() {
                Self::default()
            } else {
                let contents = std::fs::read_to_string(path)?;
                serde_json::from_str(&contents)?
            };
            settings.path = Some(path.clone());
            Ok(settings)
        } else {
            Ok(Self::default())
        }
    }

    pub async fn save(&self) -> Result<(), Error> {
        if let Some(path) = &self.path {
            if let Some(parent) = path.parent() {
                tokio::fs::create_dir_all(parent).await?;
            }

            tokio::fs::write(path, serde_json::to_string_pretty(self)?).await?;
        }
        Ok(())
    }

    pub fn save_sync(&self) -> Result<(), Error> {
        if let Some(path) = &self.path {
            if let Some(parent) = path.parent() {
                std::fs::create_dir_all(parent)?;
            }

            std::fs::write(path, serde_json::to_string_pretty(self)?)?;
        }
        Ok(())
    }

    pub fn accounts(&self) -> &HashMap<String, GsaAccount> {
        &self.accounts
    }

    pub fn path(&self) -> Option<PathBuf> {
        self.path.clone()
    }

    pub fn get_account(&self, email: &str) -> Option<&GsaAccount> {
        self.accounts.get(email)
    }

    pub async fn accounts_add(&mut self, account: GsaAccount) -> Result<(), Error> {
        let email = account.email().clone();
        self.accounts.insert(email.clone(), account);
        self.selected_account = Some(email);
        self.save().await
    }

    pub fn accounts_add_sync(&mut self, account: GsaAccount) -> Result<(), Error> {
        let email = account.email().clone();
        self.accounts.insert(email.clone(), account);
        self.selected_account = Some(email);
        self.save_sync()
    }

    pub async fn accounts_remove(&mut self, email: &str) -> Result<(), Error> {
        self.accounts.remove(email);
        if self.selected_account.as_ref() == Some(&email.to_string()) {
            self.selected_account = None;
        }
        self.save().await
    }

    pub fn accounts_remove_sync(&mut self, email: &str) -> Result<(), Error> {
        self.accounts.remove(email);
        if self.selected_account.as_ref() == Some(&email.to_string()) {
            self.selected_account = None;
        }
        self.save_sync()
    }

    pub async fn account_select(&mut self, email: &str) -> Result<(), Error> {
        if self.accounts.contains_key(email) {
            self.selected_account = Some(email.to_string());
            self.save().await
        } else {
            Err(Error::Parse) // we need better errors
        }
    }

    pub fn account_select_sync(&mut self, email: &str) -> Result<(), Error> {
        if self.accounts.contains_key(email) {
            self.selected_account = Some(email.to_string());
            self.save_sync()
        } else {
            Err(Error::Parse) // we need better errors
        }
    }

    pub fn selected_account(&self) -> Option<&GsaAccount> {
        if let Some(email) = &self.selected_account {
            self.accounts.get(email)
        } else {
            None
        }
    }

    pub fn locale(&self) -> Option<&str> {
        self.locale.as_deref()
    }

    pub fn set_locale_sync(&mut self, locale: Option<String>) -> Result<(), Error> {
        self.locale = locale;
        self.save_sync()
    }

    pub fn wifi_devices_disabled(&self) -> bool {
        self.disable_wifi_devices
    }

    pub fn local_device_disabled(&self) -> bool {
        self.disable_local_device
    }

    pub fn set_wifi_devices_disabled_sync(&mut self, disabled: bool) -> Result<(), Error> {
        self.disable_wifi_devices = disabled;
        self.save_sync()
    }

    pub fn set_local_device_disabled_sync(&mut self, disabled: bool) -> Result<(), Error> {
        self.disable_local_device = disabled;
        self.save_sync()
    }

    pub fn remember_last_ipa(&self) -> bool {
        self.remember_last_ipa
    }

    pub fn auto_return_after_success(&self) -> bool {
        self.auto_return_after_success
    }

    pub fn set_remember_last_ipa_sync(&mut self, remember: bool) -> Result<(), Error> {
        self.remember_last_ipa = remember;
        self.save_sync()
    }

    pub fn append_team_id(&self) -> bool {
        self.append_team_id
    }

    pub fn set_append_team_id_sync(&mut self, append: bool) -> Result<(), Error> {
        self.append_team_id = append;
        self.save_sync()
    }

    pub fn reset_tweaks_on_new_ipa(&self) -> bool {
        !self.keep_tweaks_on_new_ipa
    }

    pub fn set_reset_tweaks_on_new_ipa_sync(&mut self, reset: bool) -> Result<(), Error> {
        self.keep_tweaks_on_new_ipa = !reset;
        self.save_sync()
    }

    pub fn set_auto_return_after_success_sync(&mut self, enabled: bool) -> Result<(), Error> {
        self.auto_return_after_success = enabled;
        self.save_sync()
    }

    pub async fn accounts_add_from_session(
        &mut self,
        email: String,
        account: plume_core::auth::Account,
    ) -> Result<(), Error> {
        let first_name = account.get_name().0;
        let s = plume_core::developer::DeveloperSession::using_account(account).await?;
        let teams_response = s.qh_list_teams().await?;
        let adsid = s.adsid().clone();
        let xcode_gs_token = s.xcode_gs_token().clone();

        let team_id = if teams_response.teams.is_empty() {
            "".to_string()
        } else {
            teams_response.teams[0].team_id.clone()
        };

        let account = GsaAccount::new(email, first_name, adsid, xcode_gs_token, team_id);

        self.accounts_add(account).await?;

        Ok(())
    }

    pub async fn update_account_team(&mut self, email: &str, team_id: String) -> Result<(), Error> {
        if let Some(account) = self.accounts.get_mut(email) {
            account.set_team_id(team_id);
            self.save().await
        } else {
            Err(Error::Parse)
        }
    }

    pub fn update_account_team_sync(&mut self, email: &str, team_id: String) -> Result<(), Error> {
        if let Some(account) = self.accounts.get_mut(email) {
            account.set_team_id(team_id);
            self.save_sync()
        } else {
            Err(Error::Parse)
        }
    }

    pub fn refreshes(&self) -> &HashMap<String, RefreshDevice> {
        &self.refreshes
    }

    pub fn get_refresh_device(&self, udid: &str) -> Option<&RefreshDevice> {
        self.refreshes.get(udid)
    }

    pub async fn add_or_update_refresh_device(
        &mut self,
        device: RefreshDevice,
    ) -> Result<(), Error> {
        self.refreshes.insert(device.udid.clone(), device);
        self.save().await
    }

    pub fn add_or_update_refresh_device_sync(
        &mut self,
        device: RefreshDevice,
    ) -> Result<(), Error> {
        self.refreshes.insert(device.udid.clone(), device);
        self.save_sync()
    }

    pub async fn remove_refresh_device(&mut self, udid: &str) -> Result<(), Error> {
        self.refreshes.remove(udid);
        self.save().await
    }

    pub fn remove_refresh_device_sync(&mut self, udid: &str) -> Result<(), Error> {
        self.refreshes.remove(udid);
        self.save_sync()
    }
}

#[cfg(test)]
mod reset_tweaks_tests {
    use super::AccountStore;

    #[test]
    fn existing_settings_reset_tweaks_by_default() {
        let store: AccountStore =
            serde_json::from_str(r#"{"selected_account":null,"accounts":{}}"#).unwrap();
        assert!(store.reset_tweaks_on_new_ipa());
    }

    #[test]
    fn append_team_id_is_off_by_default_and_round_trips() {
        let store: AccountStore =
            serde_json::from_str(r#"{"selected_account":null,"accounts":{}}"#).unwrap();
        assert!(!store.append_team_id());
        let mut store = store;
        store.set_append_team_id_sync(true).ok(); // no path: nothing written
        let loaded: AccountStore =
            serde_json::from_str(&serde_json::to_string(&store).unwrap()).unwrap();
        assert!(loaded.append_team_id());
    }

    #[test]
    fn setting_round_trips() {
        let mut store = AccountStore::default();
        store.set_reset_tweaks_on_new_ipa_sync(false).ok(); // no path: nothing written
        let json = serde_json::to_string(&store).unwrap();
        let loaded: AccountStore = serde_json::from_str(&json).unwrap();
        assert!(!loaded.reset_tweaks_on_new_ipa());
    }
}
