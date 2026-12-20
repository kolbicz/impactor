pub(crate) mod general;
pub(crate) mod package;
pub(crate) mod progress;
pub(crate) mod settings;
mod tvos_pairing;
mod utilties;
mod windows;

use std::collections::VecDeque;

use iced::Length::Fill;
use iced::widget::{button, column, container, operation, pick_list, row, stack, text};
use iced::window;
use iced::{Element, Subscription, Task};

use plume_store::AccountStore;
use plume_utils::{Device, SignerOptions};
use rust_i18n::t;

use crate::subscriptions;
use crate::tray::ImpactorTray;
use crate::{appearance, defaults};
use windows::login_window;

static REFRESH_DAEMON_DEVICES: std::sync::OnceLock<crate::refresh::ConnectedDevices> =
    std::sync::OnceLock::new();

pub fn set_refresh_daemon_devices(devices: crate::refresh::ConnectedDevices) {
    let _ = REFRESH_DAEMON_DEVICES.set(devices);
}

#[derive(Debug, Clone)]
#[allow(dead_code)]
pub enum Message {
    // Navigation
    NavigateToScreen(ImpactorScreenType),
    NextScreen,
    PreviousScreen,

    // Device management
    ComboBoxSelected(String),
    DeviceConnected(Device),
    DeviceDisconnected(u32),
    DeviceForgotten(Device),

    // Tray
    TrayMenuClicked(tray_icon::menu::MenuId),
    TrayIconClicked,
    #[cfg(target_os = "linux")]
    GtkTick,
    #[cfg(target_os = "macos")]
    MacOsActivationTick,

    // Refresh operations
    RefreshAppNow {
        udid: String,
        app_path: String,
    },
    ForgetApp {
        udid: String,
        app_path: String,
    },
    UpdateTrayMenu,

    // Window management
    RelaunchRequested,
    ShowWindow,
    HideWindow,
    Quit,

    // Login window
    LoginWindowMessage(window::Id, login_window::Message),
    MoveKeyboardFocus {
        window_id: window::Id,
        backwards: bool,
    },

    // Screen-specific messages
    MainScreen(general::Message),
    UtilitiesScreen(utilties::Message),
    SettingsScreen(settings::Message),
    InstallerScreen(package::Message),
    ProgressScreen(progress::Message),
    TvOsPairingScreen(tvos_pairing::Message),
    CertificateResetRequested(crate::certificate_reset::ConfirmationRequest),
    ConfirmCertificateReset,
    CancelCertificateReset,

    // Installation
    StartInstallation,
}

pub struct Impactor {
    current_screen: ImpactorScreen,
    previous_screen: Option<Box<ImpactorScreen>>,
    devices: Vec<Device>,
    /// Every live usbmuxd connection by its id. `devices` merges a phone's USB and
    /// Wi-Fi connections into one entry, so this is what lets the phone stay listed
    /// over the remaining link when one of them goes away.
    usbmuxd_connections: std::collections::HashMap<u32, Device>,
    selected_device: Option<Device>,
    tray: Option<ImpactorTray>,
    main_window: Option<window::Id>,
    account_store: Option<AccountStore>,
    login_windows: std::collections::HashMap<window::Id, login_window::LoginWindow>,
    pending_installation: bool,
    certificate_reset_queue: VecDeque<crate::certificate_reset::ConfirmationRequest>,
    selected_locale: Option<String>,
    last_installer: Option<package::PackageScreen>,
}

/// Apple answers requests made with an expired session token with result code 1100
/// ("Your session has expired. Please log in."); plume_core formats that as
/// "Developer API error 1100 (...)".
fn is_session_expired(error: &str) -> bool {
    error.contains("Developer API error 1100 ")
}

fn same_device_identity(first: &Device, second: &Device) -> bool {
    if first.device_id != 0 && second.device_id != 0 && first.device_id == second.device_id {
        return true;
    }

    if plume_utils::is_valid_device_udid(&first.udid)
        && plume_utils::is_valid_device_udid(&second.udid)
        && first.udid.eq_ignore_ascii_case(&second.udid)
    {
        return true;
    }

    first
        .pairing_identity
        .as_ref()
        .zip(second.pairing_identity.as_ref())
        .is_some_and(|(first, second)| first.eq_ignore_ascii_case(second))
}

#[derive(Debug, Clone, PartialEq)]
#[allow(dead_code)]
pub enum ImpactorScreenType {
    Main,
    Utilities,
    Settings,
    Installer,
    Progress,
    TvOsPairing,
}

enum ImpactorScreen {
    Main(general::GeneralScreen),
    Utilities(utilties::UtilitiesScreen),
    Settings(settings::SettingsScreen),
    Installer(package::PackageScreen),
    Progress(progress::ProgressScreen),
    TvOsPairing(tvos_pairing::TvOsPairingScreen),
}

impl Impactor {
    pub fn new() -> (Self, Task<Message>) {
        let mut tray = ImpactorTray::new();
        let store = Self::init_account_store_sync();
        tray.update_refresh_apps(&store);
        let selected_locale = store.locale().map(str::to_string);
        if let Some(code) = &selected_locale {
            rust_i18n::set_locale(code);
        }
        let start_in_tray = crate::startup::start_in_tray_from_args();
        let (main_window, open_task) = if start_in_tray {
            (None, Task::none())
        } else {
            let (id, open_task) = window::open(defaults::default_window_settings());
            (Some(id), open_task.discard())
        };
        crate::macos_app::set_main_window_visible(true);
        crate::macos_app::reset_activation_state();

        (
            Self {
                current_screen: ImpactorScreen::Main(general::GeneralScreen::new()),
                previous_screen: None,
                devices: Vec::new(),
                usbmuxd_connections: std::collections::HashMap::new(),
                selected_device: None,
                tray: Some(tray),
                main_window,
                account_store: Some(store),
                login_windows: std::collections::HashMap::new(),
                pending_installation: false,
                certificate_reset_queue: VecDeque::new(),
                selected_locale,
                last_installer: None,
            },
            open_task,
        )
    }

    fn init_account_store_sync() -> AccountStore {
        let path = defaults::get_data_path().join("accounts.json");
        AccountStore::load_sync(&Some(path)).unwrap_or_default()
    }

    fn respond_to_next_certificate_reset(&mut self, accepted: bool) {
        if let Some(request) = self.certificate_reset_queue.pop_front() {
            request.respond(accepted);
        }
    }

    fn cancel_pending_certificate_resets(&mut self) {
        while let Some(request) = self.certificate_reset_queue.pop_front() {
            request.respond(false);
        }
    }

    pub fn update(&mut self, message: Message) -> Task<Message> {
        match message {
            Message::ComboBoxSelected(value) => {
                self.selected_device = self
                    .devices
                    .iter()
                    .find(|device| self.device_display_name(device) == value)
                    .cloned();

                if let ImpactorScreen::Utilities(_) = self.current_screen {
                    let rppairing_enabled = match &self.current_screen {
                        ImpactorScreen::Utilities(screen) => screen.rppairing_enabled,
                        _ => false,
                    };
                    self.current_screen = ImpactorScreen::Utilities(
                        utilties::UtilitiesScreen::new(self.selected_device.clone()),
                    );
                    return Task::done(Message::UtilitiesScreen(utilties::Message::RefreshApps(
                        rppairing_enabled,
                    )));
                }

                Task::none()
            }
            Message::DeviceConnected(device) => {
                if device.usbmuxd_device.is_some() && device.device_id != u32::MAX {
                    self.usbmuxd_connections
                        .insert(device.device_id, device.clone());
                }
                let selected_before = self.selected_device.clone();
                let mut devices = std::mem::take(&mut self.devices);
                devices.push(device.clone());
                self.devices = plume_utils::deduplicate_devices(devices);

                if let Some(selected_before) = selected_before {
                    self.selected_device = self
                        .devices
                        .iter()
                        .find(|candidate| {
                            same_device_identity(candidate, &selected_before)
                                && self.device_is_enabled(candidate)
                        })
                        .cloned();
                } else if device.device_id != u32::MAX && self.device_is_enabled(&device) {
                    self.selected_device = self
                        .devices
                        .iter()
                        .find(|candidate| same_device_identity(candidate, &device))
                        .cloned();
                }

                if !device.udid.is_empty() {
                    if let Some(daemon_devices) = REFRESH_DAEMON_DEVICES.get() {
                        if let Ok(mut devices) = daemon_devices.lock() {
                            devices.insert(device.udid.clone(), device.clone());
                        }
                    }
                }

                if let ImpactorScreen::Utilities(_) = self.current_screen {
                    let rppairing_enabled = match &self.current_screen {
                        ImpactorScreen::Utilities(screen) => screen.rppairing_enabled,
                        _ => false,
                    };
                    self.current_screen = ImpactorScreen::Utilities(
                        utilties::UtilitiesScreen::new(self.selected_device.clone()),
                    );
                    return Task::done(Message::UtilitiesScreen(utilties::Message::RefreshApps(
                        rppairing_enabled,
                    )));
                }

                Task::none()
            }
            Message::DeviceDisconnected(id) => {
                let lost_connection = self.usbmuxd_connections.remove(&id);
                // Same phone still reachable over its other link (USB or Wi-Fi)?
                let still_connected = lost_connection.as_ref().and_then(|lost| {
                    self.usbmuxd_connections
                        .values()
                        .find(|other| !lost.udid.is_empty() && other.udid == lost.udid)
                        .cloned()
                });

                if let Some(remaining) = still_connected {
                    // Swap the lost link for the remaining one in place, so the phone
                    // stays listed and stays selected.
                    let was_selected =
                        self.selected_device.as_ref().map(|d| d.device_id) == Some(id);
                    let mut devices = std::mem::take(&mut self.devices);
                    for device in devices.iter_mut().filter(|d| d.device_id == id) {
                        // keep everything else learned about the phone (pairing etc.)
                        device.device_id = remaining.device_id;
                        device.usbmuxd_device = remaining.usbmuxd_device.clone();
                    }
                    self.devices = plume_utils::deduplicate_devices(devices);
                    if was_selected {
                        self.selected_device = self
                            .devices
                            .iter()
                            .find(|d| {
                                same_device_identity(d, &remaining) && self.device_is_enabled(d)
                            })
                            .cloned();
                        if self.selected_device.is_none() {
                            // e.g. only the Wi-Fi link is left and Wi-Fi devices are off
                            self.selected_device = self
                                .devices
                                .iter()
                                .find(|d| self.device_is_enabled(d))
                                .cloned();
                        }
                    }
                    return Task::none();
                }

                let udid = self
                    .devices
                    .iter()
                    .find(|d| d.device_id == id)
                    .map(|d| d.udid.clone());

                self.devices.retain(|d| d.device_id != id);

                if self.selected_device.as_ref().map(|d| d.device_id) == Some(id) {
                    self.selected_device = self
                        .devices
                        .iter()
                        .find(|device| self.device_is_enabled(device))
                        .cloned();
                }

                if let (Some(udid), Some(daemon_devices)) = (udid, REFRESH_DAEMON_DEVICES.get()) {
                    if let Ok(mut devices) = daemon_devices.lock() {
                        devices.remove(&udid);
                    }
                }

                if let ImpactorScreen::Utilities(_) = self.current_screen {
                    let rppairing_enabled = match &self.current_screen {
                        ImpactorScreen::Utilities(screen) => screen.rppairing_enabled,
                        _ => false,
                    };
                    self.current_screen = ImpactorScreen::Utilities(
                        utilties::UtilitiesScreen::new(self.selected_device.clone()),
                    );
                    return Task::done(Message::UtilitiesScreen(utilties::Message::RefreshApps(
                        rppairing_enabled,
                    )));
                }

                Task::none()
            }
            Message::DeviceForgotten(device) => {
                self.devices
                    .retain(|candidate| !same_device_identity(candidate, &device));

                if self
                    .selected_device
                    .as_ref()
                    .is_some_and(|selected| same_device_identity(selected, &device))
                {
                    self.selected_device = self.devices.first().cloned();
                }

                if plume_utils::is_valid_device_udid(&device.udid) {
                    if let Some(daemon_devices) = REFRESH_DAEMON_DEVICES.get() {
                        if let Ok(mut devices) = daemon_devices.lock() {
                            devices.remove(&device.udid);
                        }
                    }
                }

                Task::none()
            }
            Message::NavigateToScreen(screen_type) => {
                if screen_type == ImpactorScreenType::Settings {
                    if !matches!(self.current_screen, ImpactorScreen::Progress(_)) {
                        self.previous_screen = Some(Box::new(std::mem::replace(
                            &mut self.current_screen,
                            ImpactorScreen::Main(general::GeneralScreen::new()),
                        )));
                    }
                }

                self.navigate_to_screen(screen_type.clone());

                if screen_type == ImpactorScreenType::Utilities {
                    let rppairing_enabled = match &self.current_screen {
                        ImpactorScreen::Utilities(screen) => screen.rppairing_enabled,
                        _ => false,
                    };
                    return Task::done(Message::UtilitiesScreen(utilties::Message::RefreshApps(
                        rppairing_enabled,
                    )));
                }

                Task::none()
            }
            Message::NextScreen => {
                let next_screen = match self.current_screen {
                    ImpactorScreen::Main(_) => ImpactorScreenType::Installer,
                    ImpactorScreen::Utilities(_) => return Task::none(),
                    ImpactorScreen::Installer(_) => ImpactorScreenType::Progress,
                    ImpactorScreen::Settings(_) => return Task::none(),
                    ImpactorScreen::Progress(_) => return Task::none(),
                    ImpactorScreen::TvOsPairing(_) => return Task::none(),
                };

                self.navigate_to_screen(next_screen);
                Task::none()
            }
            Message::PreviousScreen => match &self.current_screen {
                ImpactorScreen::Main(_) => Task::none(),
                ImpactorScreen::Utilities(_) => {
                    self.navigate_to_screen(ImpactorScreenType::Main);
                    Task::none()
                }
                ImpactorScreen::Installer(_) => {
                    self.navigate_to_screen(ImpactorScreenType::Main);
                    Task::none()
                }
                ImpactorScreen::Progress(_) => {
                    if let Some(installer) = self.last_installer.clone() {
                        self.current_screen = ImpactorScreen::Installer(installer);
                    } else {
                        self.navigate_to_screen(ImpactorScreenType::Main);
                    }
                    Task::none()
                }
                ImpactorScreen::TvOsPairing(_) => {
                    self.navigate_to_screen(ImpactorScreenType::Main);
                    Task::none()
                }
                ImpactorScreen::Settings(_) => {
                    if let Some(prev_screen) = self.previous_screen.take() {
                        self.current_screen = *prev_screen;
                    } else {
                        self.navigate_to_screen(ImpactorScreenType::Main);
                    }
                    Task::none()
                }
            },
            Message::TrayIconClicked => Task::done(Message::ShowWindow),
            Message::TrayMenuClicked(id) => {
                if let Some(tray) = &self.tray {
                    if let Some(action) = tray.get_action(&id) {
                        match action {
                            crate::tray::TrayAction::Show => Task::done(Message::ShowWindow),
                            crate::tray::TrayAction::Quit => Task::done(Message::Quit),
                            crate::tray::TrayAction::RefreshApp { udid, app_path } => {
                                Task::done(Message::RefreshAppNow {
                                    udid: udid.clone(),
                                    app_path: app_path.clone(),
                                })
                            }
                            crate::tray::TrayAction::ForgetApp { udid, app_path } => {
                                Task::done(Message::ForgetApp {
                                    udid: udid.clone(),
                                    app_path: app_path.clone(),
                                })
                            }
                        }
                    } else {
                        Task::none()
                    }
                } else {
                    Task::none()
                }
            }
            #[cfg(target_os = "linux")]
            Message::GtkTick => {
                while gtk::glib::MainContext::default().iteration(false) {}
                Task::none()
            }
            #[cfg(target_os = "macos")]
            Message::MacOsActivationTick => {
                if self.main_window.is_none() && crate::macos_app::activation_reopen_requested() {
                    Task::done(Message::RelaunchRequested)
                } else {
                    Task::none()
                }
            }
            Message::RelaunchRequested => {
                if self.main_window.is_none() {
                    Task::done(Message::ShowWindow)
                } else {
                    Task::none()
                }
            }
            Message::CertificateResetRequested(request) => {
                self.certificate_reset_queue.push_back(request);
                if self.main_window.is_none() {
                    Task::done(Message::ShowWindow)
                } else {
                    Task::none()
                }
            }
            Message::ConfirmCertificateReset => {
                self.respond_to_next_certificate_reset(true);
                Task::none()
            }
            Message::CancelCertificateReset => {
                self.respond_to_next_certificate_reset(false);
                Task::none()
            }
            Message::ShowWindow => {
                crate::macos_app::set_main_window_visible(true);
                if let Some(id) = self.main_window {
                    window::gain_focus(id)
                } else {
                    let (id, open_task) = window::open(defaults::default_window_settings());
                    self.main_window = Some(id);
                    open_task.discard()
                }
            }
            Message::HideWindow => {
                if let Some(id) = self.main_window {
                    self.cancel_pending_certificate_resets();
                    self.main_window = None;
                    crate::macos_app::set_main_window_visible(false);
                    window::close(id)
                } else {
                    Task::none()
                }
            }
            Message::Quit => {
                self.tray.take();
                std::process::exit(0);
            }
            Message::LoginWindowMessage(id, msg) => {
                if let Some(login_window) = self.login_windows.get_mut(&id) {
                    let task = login_window.update(msg.clone());

                    if matches!(
                        msg,
                        login_window::Message::LoginSuccess(_)
                            | login_window::Message::LoginCancel
                            | login_window::Message::TwoFactorCancel
                    ) {
                        self.login_windows.remove(&id);
                        self.account_store = Some(Self::init_account_store_sync());
                        if !matches!(msg, login_window::Message::LoginSuccess(_)) {
                            // a cancelled login must not start the install on a later login
                            self.pending_installation = false;
                        }

                        if let ImpactorScreen::Settings(_) = self.current_screen {
                            self.current_screen =
                                ImpactorScreen::Settings(settings::SettingsScreen::new());
                        }

                        if self.pending_installation {
                            if matches!(msg, login_window::Message::LoginSuccess(_)) {
                                self.pending_installation = false;
                                return Task::batch(vec![
                                    window::close(id),
                                    Task::done(Message::InstallerScreen(
                                        package::Message::RequestInstallation,
                                    )),
                                ]);
                            }
                        }

                        return window::close(id);
                    }

                    task.map(move |msg| Message::LoginWindowMessage(id, msg))
                } else {
                    Task::none()
                }
            }
            Message::MoveKeyboardFocus {
                window_id,
                backwards,
            } => {
                if let Some(login_window) = self.login_windows.get(&window_id) {
                    login_window
                        .move_keyboard_focus(backwards)
                        .map(move |message| Message::LoginWindowMessage(window_id, message))
                } else if self.main_window == Some(window_id) {
                    if backwards {
                        operation::focus_previous()
                    } else {
                        operation::focus_next()
                    }
                } else {
                    Task::none()
                }
            }
            Message::MainScreen(msg) => {
                if let ImpactorScreen::Main(ref mut screen) = self.current_screen {
                    let task = screen.update(msg.clone()).map(Message::MainScreen);

                    if let general::Message::NavigateToInstaller(package) = msg {
                        let previous = self.last_installer.take();
                        let previous_tweaks =
                            previous.as_ref().and_then(|p| p.options.tweaks.clone());
                        if let Some(previous_package) =
                            previous.and_then(|previous| previous.selected_package)
                        {
                            previous_package.remove_package_stage();
                        }
                        let mut options = SignerOptions::default();
                        package.load_into_signer_options(&mut options);
                        let reset_tweaks = self
                            .account_store
                            .as_ref()
                            .is_none_or(|store| store.reset_tweaks_on_new_ipa());
                        options.append_team_id = self
                            .account_store
                            .as_ref()
                            .is_some_and(|store| store.append_team_id());
                        if !reset_tweaks {
                            options.tweaks = previous_tweaks;
                        }
                        let installer = package::PackageScreen::new(Some(package), options);
                        self.last_installer = Some(installer.clone());
                        self.current_screen = ImpactorScreen::Installer(installer);
                    } else if let general::Message::NavigateToUtilities = msg {
                        let rppairing_enabled = match &self.current_screen {
                            ImpactorScreen::Utilities(screen) => screen.rppairing_enabled,
                            _ => false,
                        };
                        self.current_screen = ImpactorScreen::Utilities(
                            utilties::UtilitiesScreen::new(self.selected_device.clone()),
                        );
                        return Task::done(Message::UtilitiesScreen(
                            utilties::Message::RefreshApps(rppairing_enabled),
                        ));
                    } else if let general::Message::NavigateTvOsPairing = msg {
                        self.current_screen =
                            ImpactorScreen::TvOsPairing(tvos_pairing::TvOsPairingScreen::new());
                        return Task::none();
                    }

                    task
                } else {
                    Task::none()
                }
            }
            Message::UtilitiesScreen(msg) => {
                if let ImpactorScreen::Utilities(ref mut screen) = self.current_screen {
                    screen.update(msg).map(Message::UtilitiesScreen)
                } else {
                    Task::none()
                }
            }
            Message::SettingsScreen(msg) => {
                if let ImpactorScreen::Settings(ref mut screen) = self.current_screen {
                    match msg {
                        settings::Message::ShowLogin => {
                            let (login_window, task) = login_window::LoginWindow::new();
                            let id = login_window.window_id().unwrap();
                            self.login_windows.insert(id, login_window);
                            task.map(move |msg| Message::LoginWindowMessage(id, msg))
                        }
                        settings::Message::SelectAccount(index) => {
                            if let Some(store) = &mut self.account_store {
                                let mut emails: Vec<_> = store.accounts().keys().cloned().collect();
                                emails.sort();
                                if let Some(email) = emails.get(index) {
                                    let _ = store.account_select_sync(email);
                                }
                            }
                            Task::none()
                        }
                        settings::Message::RemoveAccount(index) => {
                            if let Some(store) = &mut self.account_store {
                                let mut emails: Vec<_> = store.accounts().keys().cloned().collect();
                                emails.sort();
                                if let Some(email) = emails.get(index) {
                                    let _ = store.accounts_remove_sync(email);
                                }
                            }
                            Task::none()
                        }
                        settings::Message::ExportP12 => {
                            if let Some(account) = self
                                .account_store
                                .as_ref()
                                .and_then(|s| s.selected_account().cloned())
                            {
                                std::thread::spawn(move || {
                                    let rt = tokio::runtime::Builder::new_current_thread()
                                        .enable_all()
                                        .build()
                                        .unwrap();

                                    let _ = rt.block_on(async move {
                                        crate::subscriptions::export_certificate(account).await
                                    });
                                });
                            }
                            Task::none()
                        }
                        settings::Message::ToggleAutoStart(enabled) => {
                            if let Err(err) = crate::startup::set_auto_start_enabled(enabled) {
                                log::error!("Failed to update auto-start: {err}");
                            }
                            Task::none()
                        }
                        settings::Message::ToggleDisableWifi(disabled) => {
                            if let Some(store) = &mut self.account_store {
                                if let Err(err) = store.set_wifi_devices_disabled_sync(disabled) {
                                    log::error!("Failed to persist Wi-Fi device preference: {err}");
                                }
                            }
                            self.ensure_selected_device_is_enabled();
                            Task::none()
                        }
                        settings::Message::ToggleDisableLocal(disabled) => {
                            if let Some(store) = &mut self.account_store {
                                if let Err(err) = store.set_local_device_disabled_sync(disabled) {
                                    log::error!("Failed to persist local-device preference: {err}");
                                }
                            }
                            self.ensure_selected_device_is_enabled();
                            Task::none()
                        }
                        settings::Message::ToggleRememberLastIpa(remember) => {
                            if let Some(store) = &mut self.account_store {
                                if let Err(err) = store.set_remember_last_ipa_sync(remember) {
                                    log::error!(
                                        "Failed to persist IPA retention preference: {err}"
                                    );
                                }
                            }
                            Task::none()
                        }
                        settings::Message::ToggleResetTweaks(reset) => {
                            if let Some(store) = &mut self.account_store {
                                if let Err(err) = store.set_reset_tweaks_on_new_ipa_sync(reset) {
                                    log::error!("Failed to persist tweak reset preference: {err}");
                                }
                            }
                            Task::none()
                        }
                        settings::Message::ToggleAutoReturn(enabled) => {
                            if let Some(store) = &mut self.account_store {
                                if let Err(err) = store.set_auto_return_after_success_sync(enabled)
                                {
                                    log::error!(
                                        "Failed to persist automatic return preference: {err}"
                                    );
                                }
                            }
                            Task::none()
                        }
                        settings::Message::FetchTeams(ref email) => {
                            if let Some(account_store) = &self.account_store {
                                if let Some(account) = account_store.accounts().get(email) {
                                    let account_clone = account.clone();
                                    let email_clone = email.clone();

                                    return Task::perform(
                                        async move {
                                            let (tx, rx) = std::sync::mpsc::channel();

                                            std::thread::spawn(move || {
                                                let rt = tokio::runtime::Runtime::new().unwrap();
                                                let result = rt.block_on(async move {
                                                    crate::subscriptions::fetch_teams(
                                                        &account_clone,
                                                    )
                                                    .await
                                                    .unwrap_or_else(|e| {
                                                        log::error!("Failed to fetch teams: {}", e);
                                                        Vec::new()
                                                    })
                                                });
                                                let _ = tx.send(result);
                                            });

                                            rx.recv().unwrap_or_default()
                                        },
                                        move |teams| {
                                            Message::SettingsScreen(settings::Message::TeamsLoaded(
                                                email_clone,
                                                teams,
                                            ))
                                        },
                                    );
                                }
                            }
                            screen.update(msg).map(Message::SettingsScreen)
                        }
                        settings::Message::SelectTeam(ref email, ref team_id) => {
                            if let Some(store) = &mut self.account_store {
                                if let Err(e) =
                                    store.update_account_team_sync(email, team_id.clone())
                                {
                                    log::error!("Failed to update team: {:?}", e);
                                } else {
                                    self.account_store = Some(Self::init_account_store_sync());
                                }
                            }
                            screen.update(msg).map(Message::SettingsScreen)
                        }
                        settings::Message::SelectLocale(choice) => {
                            self.selected_locale = choice.clone();
                            let effective = choice
                                .clone()
                                .or_else(|| current_locale::current_locale().ok())
                                .unwrap_or_else(|| "en".to_string());
                            rust_i18n::set_locale(&effective);
                            if let Some(store) = &mut self.account_store {
                                if let Err(err) = store.set_locale_sync(choice) {
                                    log::error!("Failed to persist locale: {err}");
                                }
                            }
                            Task::none()
                        }
                        _ => screen.update(msg).map(Message::SettingsScreen),
                    }
                } else {
                    Task::none()
                }
            }
            Message::InstallerScreen(msg) => {
                if let ImpactorScreen::Installer(ref mut screen) = self.current_screen {
                    match msg {
                        package::Message::Back => Task::done(Message::PreviousScreen),
                        package::Message::RequestInstallation => {
                            if screen.selected_package.is_none() {
                                return Task::none();
                            }

                            use plume_utils::SignerMode;
                            if matches!(screen.options.mode, SignerMode::Pem) {
                                if self
                                    .account_store
                                    .as_ref()
                                    .and_then(|s| s.selected_account())
                                    .is_none()
                                {
                                    self.pending_installation = true;

                                    let (login_window, task) = login_window::LoginWindow::new();
                                    let id = login_window.window_id().unwrap();
                                    self.login_windows.insert(id, login_window);
                                    return task
                                        .map(move |msg| Message::LoginWindowMessage(id, msg));
                                }
                            }

                            self.start_installation_task()
                        }
                        _ => {
                            if let package::Message::ToggleAppendTeamId(append) = msg {
                                if let Some(store) = &mut self.account_store {
                                    if let Err(err) = store.set_append_team_id_sync(append) {
                                        log::error!(
                                            "Failed to persist append team ID preference: {err}"
                                        );
                                    }
                                }
                            }
                            screen.reset_tweaks_on_new_ipa = self
                                .account_store
                                .as_ref()
                                .is_none_or(|store| store.reset_tweaks_on_new_ipa());
                            let task = screen.update(msg).map(Message::InstallerScreen);
                            self.last_installer = Some(screen.clone());
                            task
                        }
                    }
                } else {
                    Task::none()
                }
            }
            Message::ProgressScreen(msg) => {
                if let ImpactorScreen::Progress(ref mut screen) = self.current_screen {
                    match msg {
                        progress::Message::Back => Task::done(Message::PreviousScreen),
                        progress::Message::InstallationProgress(update)
                            if update.progress == -1 && is_session_expired(&update.status) =>
                        {
                            self.prompt_sign_in_after_expired_session()
                        }
                        progress::Message::InstallationProgress(update)
                            if update.progress == -1 =>
                        {
                            let task = screen
                                .update(progress::Message::InstallationProgress(update))
                                .map(Message::ProgressScreen);
                            if !self
                                .account_store
                                .as_ref()
                                .is_some_and(AccountStore::remember_last_ipa)
                            {
                                self.last_installer = None;
                            }
                            task
                        }
                        progress::Message::InstallationError(error) => {
                            let task = screen
                                .update(progress::Message::InstallationError(error))
                                .map(Message::ProgressScreen);
                            if !self
                                .account_store
                                .as_ref()
                                .is_some_and(AccountStore::remember_last_ipa)
                            {
                                self.last_installer = None;
                            }
                            task
                        }
                        progress::Message::InstallationFinished => {
                            let remember_last_ipa = self
                                .account_store
                                .as_ref()
                                .is_some_and(AccountStore::remember_last_ipa);
                            let auto_return = self
                                .account_store
                                .as_ref()
                                .is_some_and(AccountStore::auto_return_after_success);

                            if !remember_last_ipa {
                                self.last_installer = None;
                            }

                            if auto_return {
                                if let Some(installer) = self.last_installer.clone() {
                                    self.current_screen = ImpactorScreen::Installer(installer);
                                } else {
                                    self.navigate_to_screen(ImpactorScreenType::Main);
                                }
                            }

                            Task::done(Message::UpdateTrayMenu)
                        }
                        _ => screen.update(msg).map(Message::ProgressScreen),
                    }
                } else {
                    Task::none()
                }
            }
            Message::TvOsPairingScreen(msg) => {
                if let ImpactorScreen::TvOsPairing(ref mut screen) = self.current_screen {
                    let paired_device = match &msg {
                        tvos_pairing::Message::PairComplete(Ok(device))
                        | tvos_pairing::Message::ReconnectComplete(Ok(device)) => {
                            Some(device.clone())
                        }
                        _ => None,
                    };
                    let forgotten_device = match &msg {
                        tvos_pairing::Message::ForgetComplete(Ok(device)) => Some(device.clone()),
                        _ => None,
                    };
                    let update = screen.update(msg).map(Message::TvOsPairingScreen);
                    if let Some(device) = paired_device {
                        Task::batch([update, Task::done(Message::DeviceConnected(device))])
                    } else if let Some(device) = forgotten_device {
                        Task::batch([update, Task::done(Message::DeviceForgotten(device))])
                    } else {
                        update
                    }
                } else {
                    Task::none()
                }
            }
            Message::RefreshAppNow { udid, app_path } => {
                if let Some(daemon_devices) = REFRESH_DAEMON_DEVICES.get() {
                    let daemon_devices = daemon_devices.clone();
                    let store_opt = self.account_store.clone();

                    std::thread::spawn(move || {
                        let rt = tokio::runtime::Builder::new_current_thread()
                            .enable_all()
                            .build()
                            .unwrap();

                        rt.block_on(async move {
                            if let Some(store) = store_opt {
                                if let Some(refresh_device) = store.get_refresh_device(&udid) {
                                    if let Some(app) = refresh_device
                                        .apps
                                        .iter()
                                        .find(|a| a.path.to_string_lossy() == app_path)
                                    {
                                        let start = std::time::Instant::now();
                                        let timeout = std::time::Duration::from_secs(60);

                                        log::info!(
                                            "Attempting to refresh app at {:?} on device {}, waiting...",
                                            app.path, udid
                                        );

                                        let device_opt = loop {
                                            if start.elapsed() > timeout {
                                                log::error!("Timeout waiting for device {}", udid);
                                                break None;
                                            }

                                            if let Ok(devices) = daemon_devices.lock() {
                                                if let Some(dev) = devices.get(&udid) {
                                                    break Some(dev.clone());
                                                }
                                            }
                                            tokio::time::sleep(std::time::Duration::from_secs(1))
                                                .await;
                                        };

                                        if let Some(device) = device_opt {
                                            let daemon = crate::refresh::RefreshDaemon::new();
                                            if let Err(e) = daemon
                                                .refresh_app(&store, refresh_device, app, &device)
                                                .await
                                            {
                                                log::error!(
                                                    "Failed to refresh app at {:?} on device {}: {}",
                                                    app.path,
                                                    udid,
                                                    e
                                                );
                                                notify_rust::Notification::new()
                                                    .summary("Impactor")
                                                    .body(&format!(
                                                        "Failed to refresh {} for {}: {}",
                                                        app.name.as_deref().unwrap_or("???"),
                                                        &refresh_device.name,
                                                        e
                                                    ))
                                                    .show()
                                                    .ok();
                                            }
                                        }
                                    }
                                }
                            }
                        });
                    });
                }
                Task::done(Message::UpdateTrayMenu)
            }
            Message::ForgetApp { udid, app_path } => {
                if let Some(store) = &mut self.account_store {
                    if let Some(mut refresh_device) = store.get_refresh_device(&udid).cloned() {
                        if let Some(app) = refresh_device
                            .apps
                            .iter()
                            .find(|a| a.path.to_string_lossy() == app_path)
                        {
                            let app_path_buf = app.path.clone();
                            std::thread::spawn(move || {
                                if app_path_buf.exists() {
                                    if let Err(e) = std::fs::remove_dir_all(&app_path_buf) {
                                        log::error!(
                                            "Failed to delete app at {:?}: {}",
                                            app_path_buf,
                                            e
                                        );
                                    } else {
                                        log::info!("Deleted app at {:?}", app_path_buf);
                                    }
                                }
                            });
                        }

                        refresh_device
                            .apps
                            .retain(|a| a.path.to_string_lossy() != app_path);

                        if refresh_device.apps.is_empty() {
                            let _ = store.remove_refresh_device_sync(&udid);
                        } else {
                            let _ = store.add_or_update_refresh_device_sync(refresh_device);
                        }

                        self.account_store = Some(Self::init_account_store_sync());
                    }
                }
                Task::done(Message::UpdateTrayMenu)
            }
            Message::UpdateTrayMenu => {
                self.account_store = Some(Self::init_account_store_sync());

                if let Some(store) = &self.account_store {
                    match &mut self.tray {
                        Some(existing_tray) => {
                            existing_tray.update_refresh_apps(&store);
                        }
                        None => {
                            let mut new_tray = ImpactorTray::new();
                            new_tray.update_refresh_apps(&store);
                            self.tray = Some(new_tray);
                        }
                    }
                }
                Task::none()
            }
            Message::StartInstallation => Task::none(),
        }
    }

    pub fn subscription(&self) -> Subscription<Message> {
        let device_subscription = subscriptions::device_listener();
        let network_device_subscription = subscriptions::network_device_listener();

        let tray_subscription = subscriptions::tray_subscription();

        let hover_subscription = match self.current_screen {
            ImpactorScreen::Main(_) => subscriptions::file_hover_subscription(false),
            ImpactorScreen::Installer(_) => subscriptions::file_hover_subscription(true),
            _ => Subscription::none(),
        };

        let progress_subscription = if let ImpactorScreen::Progress(ref progress) =
            self.current_screen
        {
            subscriptions::installation_progress_listener(progress.progress_rx.clone()).map(
                |update| Message::ProgressScreen(progress::Message::InstallationProgress(update)),
            )
        } else {
            Subscription::none()
        };

        let tray_menu_refresh_subscription = subscriptions::tray_menu_refresh_subscription();
        let certificate_reset_subscription = subscriptions::certificate_reset_subscription();
        let relaunch_subscription = subscriptions::relaunch_subscription();

        let close_subscription = iced::event::listen_with(|event, _status, _id| {
            if let iced::Event::Window(window::Event::CloseRequested) = event {
                return Some(Message::HideWindow);
            }
            None
        });

        let keyboard_focus_subscription =
            iced::event::listen_with(|event, status, window_id| match (event, status) {
                (
                    iced::Event::Keyboard(iced::keyboard::Event::KeyPressed {
                        key: iced::keyboard::Key::Named(iced::keyboard::key::Named::Tab),
                        modifiers,
                        repeat: false,
                        ..
                    }),
                    iced::event::Status::Ignored,
                ) if !modifiers.intersects(
                    iced::keyboard::Modifiers::CTRL
                        | iced::keyboard::Modifiers::ALT
                        | iced::keyboard::Modifiers::LOGO,
                ) =>
                {
                    Some(Message::MoveKeyboardFocus {
                        window_id,
                        backwards: modifiers.shift(),
                    })
                }
                _ => None,
            });

        Subscription::batch(vec![
            device_subscription,
            network_device_subscription,
            tray_subscription,
            hover_subscription,
            progress_subscription,
            tray_menu_refresh_subscription,
            certificate_reset_subscription,
            relaunch_subscription,
            close_subscription,
            keyboard_focus_subscription,
        ])
    }

    pub fn view(&self, window_id: window::Id) -> Element<'_, Message> {
        if let Some(login_window) = self.login_windows.get(&window_id) {
            return login_window
                .view()
                .map(move |msg| Message::LoginWindowMessage(window_id, msg));
        }

        let has_device = self.selected_device.is_some();
        let screen_content = self.view_current_screen(has_device);
        let top_bar = self.view_top_bar();
        let base: Element<'_, Message> =
            container(column(vec![top_bar, screen_content]).spacing(appearance::THEME_PADDING))
                .padding(appearance::THEME_PADDING)
                .into();

        if self.certificate_reset_queue.front().is_some() {
            stack![base, self.view_certificate_reset_prompt()].into()
        } else {
            base
        }
    }

    fn view_current_screen(&self, has_device: bool) -> Element<'_, Message> {
        match &self.current_screen {
            ImpactorScreen::Main(screen) => screen.view().map(Message::MainScreen),
            ImpactorScreen::Utilities(screen) => screen.view().map(Message::UtilitiesScreen),
            ImpactorScreen::Settings(screen) => screen
                .view(&self.account_store, &self.selected_locale)
                .map(Message::SettingsScreen),
            ImpactorScreen::Installer(screen) => {
                screen.view(has_device).map(Message::InstallerScreen)
            }
            ImpactorScreen::Progress(screen) => screen.view().map(Message::ProgressScreen),
            ImpactorScreen::TvOsPairing(screen) => screen.view().map(Message::TvOsPairingScreen),
        }
    }

    fn view_top_bar(&self) -> Element<'_, Message> {
        let device_names: Vec<String> = self
            .devices
            .iter()
            .filter(|device| self.device_is_enabled(device))
            .map(|device| self.device_display_name(device))
            .collect();
        let selected_device_name = self
            .selected_device
            .as_ref()
            .map(|device| self.device_display_name(device));
        let placeholder_str = selected_device_name
            .clone()
            .unwrap_or_else(|| t!("no_device").to_string());

        let right_button = if matches!(
            self.current_screen,
            ImpactorScreen::Settings(_)
                | ImpactorScreen::Utilities(_)
                | ImpactorScreen::TvOsPairing(_)
        ) {
            button(appearance::icon(appearance::CHEVRON_BACK))
                .on_press(Message::PreviousScreen)
                .style(appearance::s_button)
        } else {
            button(appearance::icon(appearance::GEAR))
                .style(appearance::s_button)
                .on_press(Message::NavigateToScreen(ImpactorScreenType::Settings))
        };

        container(
            row![
                container(text("")).width(Fill),
                pick_list(
                    device_names,
                    selected_device_name.clone(),
                    Message::ComboBoxSelected
                )
                .style(appearance::s_pick_list)
                .placeholder(placeholder_str)
                .width(250),
                right_button
            ]
            .spacing(appearance::THEME_PADDING),
        )
        .width(Fill)
        .into()
    }

    fn view_certificate_reset_prompt(&self) -> Element<'_, Message> {
        let Some(request) = self.certificate_reset_queue.front() else {
            return container(text("")).into();
        };

        let actions = row![
            button(text("Cancel"))
                .on_press(Message::CancelCertificateReset)
                .style(appearance::s_button),
            button(text("Continue"))
                .on_press(Message::ConfirmCertificateReset)
                .style(appearance::p_button),
        ]
        .spacing(appearance::THEME_PADDING);

        let dialog = container(
            column![
                text("Certificate reset required").size(appearance::THEME_FONT_SIZE + 2.0),
                text(&request.message),
                actions,
            ]
            .spacing(appearance::THEME_PADDING),
        )
        .padding(appearance::THEME_PADDING * 2.0)
        .max_width(420.0)
        .style(|theme: &iced::Theme| container::Style {
            background: Some(iced::Background::Color(theme.palette().background)),
            border: iced::Border {
                width: 1.0,
                color: theme.palette().warning,
                radius: appearance::THEME_CORNER_RADIUS.into(),
            },
            ..Default::default()
        });

        container(dialog)
            .width(Fill)
            .height(Fill)
            .center(Fill)
            .style(|_theme: &iced::Theme| container::Style {
                background: Some(iced::Background::Color(iced::Color {
                    r: 0.0,
                    g: 0.0,
                    b: 0.0,
                    a: 0.45,
                })),
                ..Default::default()
            })
            .into()
    }

    fn navigate_to_screen(&mut self, screen_type: ImpactorScreenType) {
        match screen_type {
            ImpactorScreenType::Main => {
                self.current_screen = ImpactorScreen::Main(general::GeneralScreen::new());
            }
            ImpactorScreenType::Utilities => {
                self.current_screen = ImpactorScreen::Utilities(utilties::UtilitiesScreen::new(
                    self.selected_device.clone(),
                ));
            }
            ImpactorScreenType::Settings => {
                self.current_screen = ImpactorScreen::Settings(settings::SettingsScreen::new());
            }
            ImpactorScreenType::Progress => {
                self.current_screen = ImpactorScreen::Progress(progress::ProgressScreen::new());
            }
            ImpactorScreenType::TvOsPairing => {
                self.current_screen =
                    ImpactorScreen::TvOsPairing(tvos_pairing::TvOsPairingScreen::new());
            }
            ImpactorScreenType::Installer => {}
        }
    }

    /// Apple ended the saved session: go back to the installer and ask the user to sign
    /// in again; the installation restarts by itself after a successful sign-in.
    fn prompt_sign_in_after_expired_session(&mut self) -> Task<Message> {
        let email = self
            .account_store
            .as_ref()
            .and_then(|store| store.selected_account())
            .map(|account| account.email().clone())
            .unwrap_or_default();

        if let Some(installer) = self.last_installer.clone() {
            self.current_screen = ImpactorScreen::Installer(installer);
            self.pending_installation = true;
        } else {
            self.navigate_to_screen(ImpactorScreenType::Main);
        }

        // one sign-in window is enough; bring the open one forward instead of adding another
        if let Some(id) = self.login_windows.keys().next().copied() {
            return window::gain_focus(id);
        }

        let (login_window, task) = login_window::LoginWindow::new_for_expired_session(email);
        let id = login_window.window_id().unwrap();
        self.login_windows.insert(id, login_window);
        task.map(move |msg| Message::LoginWindowMessage(id, msg))
    }

    fn start_installation_task(&mut self) -> Task<Message> {
        if let ImpactorScreen::Installer(installer) = &mut self.current_screen {
            let package = match installer.reload_selected_package() {
                Ok(Some(package)) => package,
                Ok(None) => return Task::none(),
                Err(error) => {
                    let mut progress_screen = progress::ProgressScreen::new();
                    let task = progress_screen
                        .update(progress::Message::InstallationError(format!(
                            "{}: {}",
                            t!("progress_error"),
                            error
                        )))
                        .map(Message::ProgressScreen);
                    self.current_screen = ImpactorScreen::Progress(progress_screen);
                    return task;
                }
            };

            let device = self.selected_device.clone();
            let options = installer.options.clone();
            self.last_installer = Some(installer.clone());
            let account = self
                .account_store
                .as_ref()
                .and_then(|s| s.selected_account().cloned());
            let mut store = self.account_store.clone();
            let remember_last_ipa = self
                .account_store
                .as_ref()
                .is_some_and(AccountStore::remember_last_ipa);

            let (tx, rx) = std::sync::mpsc::channel();
            let progress_rx = std::sync::Arc::new(std::sync::Mutex::new(rx));

            let mut progress_screen = progress::ProgressScreen::new();
            progress_screen.start_installation(progress_rx.clone());
            self.current_screen = ImpactorScreen::Progress(progress_screen);

            std::thread::spawn(move || {
                let rt = tokio::runtime::Runtime::new().unwrap();
                let tx_error = tx.clone();
                rt.block_on(async move {
                    let result = subscriptions::run_installation(
                        &package,
                        device.as_ref(),
                        &options,
                        account.as_ref(),
                        store.as_mut(),
                        &tx,
                    )
                    .await;

                    match result {
                        Ok(_) => {
                            let _ = tx.send(progress::ProgressUpdate::new(
                                t!("progress_finished").to_string(),
                                100,
                            ));
                        }
                        Err(e) => {
                            let _ = tx_error.send(progress::ProgressUpdate::new(
                                format!("{}: {}", t!("progress_error"), e),
                                -1,
                            ));
                        }
                    }

                    if !remember_last_ipa {
                        package.remove_package_stage();
                    }
                });
            });

            Task::none()
        } else {
            Task::none()
        }
    }

    fn device_is_enabled(&self, device: &Device) -> bool {
        self.account_store.as_ref().is_none_or(|store| {
            !(store.local_device_disabled() && device.is_mac)
                && !(store.wifi_devices_disabled() && device.is_wifi())
        })
    }

    fn device_display_name(&self, device: &Device) -> String {
        if device.is_mac {
            format!("[LOCAL] {}", t!("this_mac"))
        } else {
            device.to_string()
        }
    }

    fn ensure_selected_device_is_enabled(&mut self) {
        if self
            .selected_device
            .as_ref()
            .is_some_and(|device| !self.device_is_enabled(device))
        {
            self.selected_device = self
                .devices
                .iter()
                .find(|device| self.device_is_enabled(device))
                .cloned();
        }
    }
}

#[cfg(test)]
mod session_expired_tests {
    use super::is_session_expired;

    #[test]
    fn recognizes_the_expired_session_error() {
        assert!(is_session_expired(
            "Error: Developer API error 1100 (HTTP Some(200)): Your session has expired. Please log in. [URL: https://developerservices2.apple.com/services/QH65B2/listTeams.action]"
        ));
        assert!(!is_session_expired("Error: Developer API error 11000 (HTTP Some(200)): other"));
        assert!(!is_session_expired("Error: Developer API error 7460 (HTTP Some(200)): other"));
    }
}
