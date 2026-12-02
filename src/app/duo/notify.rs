//! Passive desktop alerts for new Duo Push requests, shared by
//! `pm duo watch --notify` and the desktop app's Duo watch.
//!
//! An alert says only that a request is waiting and where to review it. No
//! request metadata, verification code, or passcode reaches the notification
//! service, and an alert never offers an action that could approve a request.
use password_manager::types::DuoPushRequest;
use std::collections::HashSet;

/// The alert title on every surface.
pub(crate) const TITLE: &str = "Duo login request";

/// Where the person reviews the request, which selects the alert body.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ReviewIn {
    /// `pm duo watch --interactive` prompts in the watching terminal.
    WatchingTerminal,
    /// `pm duo watch` without `--interactive`.
    RequestsCommand,
    /// The desktop app.
    #[cfg_attr(not(feature = "desktop"), allow(dead_code))]
    App,
}

impl ReviewIn {
    /// The fixed alert body. Bodies are constants: platform senders embed them
    /// in a command line, AppleScript string, or toast XML without escaping.
    pub(crate) fn body(self) -> &'static str {
        match self {
            Self::WatchingTerminal => "Review this request in your watching terminal.",
            Self::RequestsCommand => "Open pm duo requests to review the request.",
            Self::App => "Open Password Manager to review pending requests.",
        }
    }
}

/// Remembers which requests were already announced, so each request alerts
/// once while it stays pending and current.
#[derive(Default)]
pub(crate) struct Announced {
    fingerprints: HashSet<String>,
}

impl Announced {
    /// The requests in `requests` that are current at `now` (Unix seconds) and
    /// not announced yet, in their listed order. Requests that left the list or
    /// expired are forgotten, so a request that reappears alerts again.
    /// A changed fingerprint (changed review details) counts as a new request.
    pub(crate) fn fresh<'a>(
        &mut self,
        requests: &'a [DuoPushRequest],
        now: u64,
    ) -> Vec<&'a DuoPushRequest> {
        let current: Vec<_> = requests.iter().filter(|r| r.is_current(now)).collect();
        self.fingerprints
            .retain(|fingerprint| current.iter().any(|r| &r.fingerprint == fingerprint));
        current
            .into_iter()
            .filter(|r| self.fingerprints.insert(r.fingerprint.clone()))
            .collect()
    }

    #[cfg_attr(not(feature = "desktop"), allow(dead_code))]
    pub(crate) fn clear(&mut self) {
        self.fingerprints.clear();
    }
}

/// What happened to one alert.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Delivery {
    Sent,
    /// No notification service could be reached, or it is disabled.
    Unavailable(&'static str),
    /// The service was reached but did not show the alert.
    Failed(&'static str),
}

impl Delivery {
    /// Why the alert was not shown, for the surface to report; `None` if sent.
    pub(crate) fn problem(self) -> Option<&'static str> {
        match self {
            Self::Sent => None,
            Self::Unavailable(reason) | Self::Failed(reason) => Some(reason),
        }
    }
}

const NOT_DELIVERED: &str = "Desktop notification could not be delivered.";

/// Shows one passive alert and waits for the platform sender. Blocking; the
/// desktop app runs it off the UI thread.
pub(crate) fn send(review: ReviewIn) -> Delivery {
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    {
        let status = match command(review)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
        {
            Ok(status) => status,
            Err(_) => return Delivery::Unavailable("Desktop notification command is unavailable."),
        };
        if status.success() {
            return Delivery::Sent;
        }
        #[cfg(target_os = "windows")]
        return match status.code() {
            Some(2) => Delivery::Unavailable(
                "Windows notifications need a registered Windows PowerShell Start-menu sender, \
                 which is unavailable.",
            ),
            Some(4) => Delivery::Unavailable(
                "Windows notifications are disabled for the Windows PowerShell sender.",
            ),
            _ => Delivery::Failed(
                "Windows could not send an alert through its registered Windows PowerShell sender.",
            ),
        };
        #[cfg(not(target_os = "windows"))]
        Delivery::Failed(NOT_DELIVERED)
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        let _ = review;
        Delivery::Unavailable("Desktop notifications are unavailable on this platform.")
    }
}

/// The desktop app's fallback when the sending task itself is lost.
#[cfg_attr(not(feature = "desktop"), allow(dead_code))]
pub(crate) const fn lost() -> Delivery {
    Delivery::Failed(NOT_DELIVERED)
}

#[cfg(target_os = "linux")]
fn command(review: ReviewIn) -> std::process::Command {
    let mut command = std::process::Command::new("notify-send");
    command.args(["--app-name=Password Manager", "--", TITLE, review.body()]);
    command
}

#[cfg(target_os = "macos")]
fn command(review: ReviewIn) -> std::process::Command {
    let script = format!(
        r#"display notification "{}" with title "{TITLE}""#,
        review.body()
    );
    let mut command = std::process::Command::new("osascript");
    command.args(["-e", script.as_str()]);
    command
}

#[cfg(target_os = "windows")]
fn command(review: ReviewIn) -> std::process::Command {
    use std::os::windows::process::CommandExt;
    // Fixed script and constant text only; no vault or request data enters
    // PowerShell or the toast XML.
    let script = format!(
        r#"$ErrorActionPreference = 'Stop'; try {{
    # Get-StartApps returns installed Start-menu AUMIDs. Never invent one for
    # this unpackaged executable or create/modify a user's shortcut/registry.
    $sender = Get-StartApps | Where-Object {{ $_.AppID -eq 'Microsoft.Windows.PowerShell' -or $_.Name -eq 'Windows PowerShell' -or $_.AppID -like '*WindowsPowerShell*v1.0*powershell.exe' }} | Select-Object -First 1;
    if ($null -eq $sender) {{ exit 2 }};
    [Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime] | Out-Null;
    [Windows.Data.Xml.Dom.XmlDocument, Windows.Data.Xml.Dom.XmlDocument, ContentType = WindowsRuntime] | Out-Null;
    $notifier = [Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier($sender.AppID);
    if ($notifier.Setting.ToString() -ne 'Enabled') {{ exit 4 }};
    $xml = New-Object Windows.Data.Xml.Dom.XmlDocument;
    $xml.LoadXml('<toast><visual><binding template="ToastGeneric"><text>Password Manager: {TITLE}</text><text>{} Sent via Windows PowerShell.</text></binding></visual></toast>');
    $toast = [Windows.UI.Notifications.ToastNotification]::new($xml);
    $notifier.Show($toast);
}} catch {{ exit 3 }}"#,
        review.body()
    );
    let mut command = std::process::Command::new("powershell.exe");
    command.creation_flags(0x08000000).args([
        "-NoProfile",
        "-NonInteractive",
        "-WindowStyle",
        "Hidden",
        "-Command",
        script.as_str(),
    ]);
    command
}

#[cfg(test)]
mod tests {
    use super::*;

    const ALL: [ReviewIn; 3] = [
        ReviewIn::WatchingTerminal,
        ReviewIn::RequestsCommand,
        ReviewIn::App,
    ];

    fn request(fingerprint: &str, expires_at: u64) -> DuoPushRequest {
        DuoPushRequest {
            id: format!("id-{fingerprint}"),
            application: "Example VPN".into(),
            username: "alice".into(),
            location: "Example City".into(),
            summary: "Login".into(),
            expires_at,
            code_digits: Some(3),
            unsupported: None,
            fingerprint: fingerprint.into(),
        }
    }

    fn fingerprints(
        announced: &mut Announced,
        requests: &[DuoPushRequest],
        now: u64,
    ) -> Vec<String> {
        announced
            .fresh(requests, now)
            .into_iter()
            .map(|r| r.fingerprint.clone())
            .collect()
    }

    #[test]
    fn each_current_request_is_announced_once_while_pending() {
        let mut announced = Announced::default();
        let one = request("one", 100);
        let two = request("two", 100);
        assert_eq!(
            fingerprints(&mut announced, std::slice::from_ref(&one), 10),
            ["one"]
        );
        assert!(fingerprints(&mut announced, std::slice::from_ref(&one), 11).is_empty());
        assert_eq!(
            fingerprints(&mut announced, &[one.clone(), two.clone()], 12),
            ["two"],
            "only the new request is announced, in listed order"
        );
        let mut changed = one.clone();
        changed.fingerprint = "one-changed".into();
        assert_eq!(
            fingerprints(&mut announced, &[changed, two.clone()], 13),
            ["one-changed"],
            "changed review details are a new request"
        );
        assert!(fingerprints(&mut announced, &[], 14).is_empty());
        assert_eq!(
            fingerprints(&mut announced, std::slice::from_ref(&one), 15),
            ["one"],
            "a request that left the list alerts again when it returns"
        );
        announced.clear();
        assert_eq!(fingerprints(&mut announced, &[one], 16), ["one"]);
    }

    #[test]
    fn expired_requests_are_never_announced_and_are_forgotten() {
        let mut announced = Announced::default();
        let soon = request("soon", 20);
        assert!(fingerprints(&mut announced, &[request("old", 10)], 10).is_empty());
        assert_eq!(
            fingerprints(&mut announced, std::slice::from_ref(&soon), 19),
            ["soon"]
        );
        assert!(fingerprints(&mut announced, std::slice::from_ref(&soon), 20).is_empty());
        // Expiry forgot it; a renewed request with the same fingerprint alerts.
        assert_eq!(
            fingerprints(&mut announced, &[request("soon", 40)], 21),
            ["soon"]
        );
    }

    #[test]
    fn alert_text_is_fixed_generic_and_safe_to_embed() {
        let secrets = request("fingerprint-secret", 100);
        for review in ALL {
            let text = format!("{TITLE} {}", review.body());
            for private in [
                &secrets.id,
                &secrets.application,
                &secrets.username,
                &secrets.location,
                &secrets.fingerprint,
            ] {
                assert!(!text.contains(private.as_str()), "{review:?}");
            }
            assert!(!text.chars().any(|c| c.is_ascii_digit()), "{review:?}");
            // Embedded unescaped in AppleScript strings, PowerShell single
            // quotes, and toast XML.
            assert!(
                !text.contains(['"', '\'', '\\', '<', '>', '&', '`', '$']),
                "{review:?}"
            );
        }
        assert_eq!(
            ReviewIn::WatchingTerminal.body(),
            "Review this request in your watching terminal."
        );
        assert_eq!(
            ReviewIn::RequestsCommand.body(),
            "Open pm duo requests to review the request."
        );
        assert_eq!(
            ReviewIn::App.body(),
            "Open Password Manager to review pending requests."
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_alert_passes_only_the_fixed_title_and_body() {
        for review in ALL {
            let command = command(review);
            assert_eq!(command.get_program(), "notify-send");
            let args: Vec<_> = command.get_args().collect();
            assert_eq!(
                args,
                ["--app-name=Password Manager", "--", TITLE, review.body()]
            );
        }
    }

    #[test]
    fn delivery_reports_a_problem_only_when_not_sent() {
        assert_eq!(Delivery::Sent.problem(), None);
        assert_eq!(
            Delivery::Unavailable("no sender").problem(),
            Some("no sender")
        );
        assert_eq!(lost().problem(), Some(NOT_DELIVERED));
    }
}
