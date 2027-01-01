//! Guest readiness detection.
//!
//! A running QEMU process only proves the hypervisor is up. This module watches the guest's serial
//! console for a login or shell prompt to tell "still booting" from "ready to configure". Guests
//! that never print such a prompt (for example desktop images without a serial console) end up
//! `Unverified` after a timeout rather than being reported as ready or stuck.

use std::time::{Duration, Instant};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GuestReadiness {
    /// QEMU is running but no prompt has been seen yet.
    Booting,
    /// A login or shell prompt was seen on the serial console.
    Ready,
    /// The timeout passed without a recognizable prompt; readiness cannot be confirmed.
    Unverified,
}

#[derive(Debug, Clone)]
pub struct GuestStatus {
    pub state: GuestReadiness,
    pub uptime: Duration,
    /// What was recognized, e.g. "login prompt".
    pub signal: Option<&'static str>,
    pub ready_after: Option<Duration>,
}

pub const DEFAULT_TIMEOUT_SECS: u64 = 120;
const SCAN_LINES: usize = 40;
const FIRST_NUDGE: Duration = Duration::from_secs(20);
const NUDGE_EVERY: Duration = Duration::from_secs(30);
const MAX_NUDGES: u8 = 3;

/// Whether a dependent VM may start, given its dependency's state. With `wait_for_ready` off the
/// dependency only has to be running (the historical behaviour). `Unverified` counts as satisfied so a
/// guest without a detectable prompt delays its dependents by at most the timeout.
pub fn dependency_satisfied(dep_running: bool, wait_for_ready: bool, dep: Option<GuestReadiness>) -> bool {
    dep_running && (!wait_for_ready || dep.is_none_or(|s| s != GuestReadiness::Booting))
}

fn is_shell_prompt(line: &str) -> bool {
    if line.len() > 120 || !matches!(line.chars().last(), Some('#' | '$' | '>')) {
        return false;
    }
    // RouterOS: [admin@MikroTik] >
    if line.starts_with('[') && line.contains('@') && line.contains(']') {
        return true;
    }
    // Unix shells and Junos: user@host:~# / root@router>
    if let Some((user, rest)) = line.split_once('@') {
        let user_ok = !user.is_empty() && user.chars().all(|c| c.is_ascii_alphanumeric() || "._-".contains(c));
        if user_ok && rest.chars().next().is_some_and(|c| c.is_ascii_alphanumeric()) {
            return true;
        }
    }
    // Cisco-style single-token prompts: Router>  Switch(config)#
    let token_ok = line.len() >= 2
        && line.len() <= 48
        && line.chars().next().is_some_and(|c| c.is_ascii_alphabetic())
        && !line.chars().any(char::is_whitespace)
        && line.chars().all(|c| c.is_ascii_alphanumeric() || "-_().:/#>".contains(c));
    token_ok
}

fn classify_line(line: &str) -> Option<&'static str> {
    let lower = line.to_ascii_lowercase();
    if lower.ends_with("login:") {
        Some("login prompt")
    } else if lower.contains("press enter to activate this console") {
        Some("OpenWrt console")
    } else if lower.contains("press return to get started") {
        Some("IOS console")
    } else if lower.starts_with("enter an option:") {
        Some("console menu")
    } else if is_shell_prompt(line) {
        Some("shell prompt")
    } else {
        None
    }
}

/// Looks for a ready signal in the most recent serial lines.
pub fn detect_ready_signal(tail: &[String]) -> Option<&'static str> {
    tail.iter()
        .rev()
        .take(SCAN_LINES)
        .map(|l| l.trim())
        .filter(|l| !l.is_empty())
        .find_map(classify_line)
}

#[derive(Debug)]
pub(super) struct ReadinessTracker {
    since: Instant,
    state: GuestReadiness,
    signal: Option<&'static str>,
    ready_after: Option<Duration>,
    nudges: u8,
}

impl ReadinessTracker {
    pub fn new() -> Self {
        Self { since: Instant::now(), state: GuestReadiness::Booting, signal: None, ready_after: None, nudges: 0 }
    }

    /// Starts over, e.g. after a guest reset.
    pub fn restart(&mut self) {
        *self = Self::new();
    }

    pub fn uptime(&self) -> Duration {
        self.since.elapsed()
    }

    pub fn state(&self) -> GuestReadiness {
        self.state
    }

    pub fn status(&self) -> GuestStatus {
        GuestStatus { state: self.state, uptime: self.uptime(), signal: self.signal, ready_after: self.ready_after }
    }

    /// Advances the detector and returns a log line when the state changes.
    ///
    /// `tail` is only called while the guest is not yet ready, so a ready guest costs nothing.
    /// QEMU's serial socket drops output printed before the console attached, so while booting a
    /// bare Enter is sent a few times (via `nudge`) to make the guest print its prompt again.
    pub fn update(
        &mut self,
        uptime: Duration,
        timeout: Duration,
        serial_connected: bool,
        tail: impl FnOnce() -> Vec<String>,
        nudge: impl FnOnce(),
    ) -> Option<String> {
        if self.state == GuestReadiness::Ready {
            return None;
        }
        if let Some(sig) = detect_ready_signal(&tail()) {
            self.state = GuestReadiness::Ready;
            self.signal = Some(sig);
            self.ready_after = Some(uptime);
            return Some(format!("Guest ready ({sig}) after {}s", uptime.as_secs()));
        }
        if self.state == GuestReadiness::Booting {
            if uptime >= timeout {
                self.state = GuestReadiness::Unverified;
                return Some(format!(
                    "Guest readiness unverified after {}s: no recognizable prompt on the serial console",
                    timeout.as_secs()
                ));
            }
            if serial_connected && self.nudges < MAX_NUDGES && uptime >= FIRST_NUDGE + NUDGE_EVERY * u32::from(self.nudges) {
                nudge();
                self.nudges += 1;
            }
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lines(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn recognizes_common_guest_prompts() {
        let cases: &[(&[&str], Option<&str>)] = &[
            (&["MikroTik 7.15 (stable)", "MikroTik Login: "], Some("login prompt")),
            (&["[admin@MikroTik] > "], Some("shell prompt")),
            (&["[    4.2] Started Login Service.", "Ubuntu 22.04 LTS ubuntu ttyS0", "ubuntu login: "], Some("login prompt")),
            (&["Please press Enter to activate this console."], Some("OpenWrt console")),
            (&["root@OpenWrt:/# "], Some("shell prompt")),
            (&["Press RETURN to get started!"], Some("IOS console")),
            (&["Router>"], Some("shell prompt")),
            (&["Switch(config)#"], Some("shell prompt")),
            (&["vyos@vyos:~$ "], Some("shell prompt")),
            (&["Enter an option: "], Some("console menu")),
        ];
        for (input, want) in cases {
            assert_eq!(detect_ready_signal(&lines(input)), *want, "{input:?}");
        }
    }

    #[test]
    fn boot_noise_and_failures_are_not_ready() {
        let noise = lines(&[
            "[    0.000000] Linux version 5.15.0 (buildd@lcy02) #1 SMP",
            "[    1.234567] Booting paravirtualized kernel on KVM",
            "Login incorrect",
            "Login timed out after 60 seconds.",
            "<html>",
            "SeaBIOS (version 1.16.0)",
            "Booting from Hard Disk...",
            "",
        ]);
        assert_eq!(detect_ready_signal(&noise), None);
    }

    #[test]
    fn only_the_recent_tail_is_scanned() {
        let mut v = lines(&["old login: "]);
        v.extend((0..60).map(|i| format!("[ {i}.0] kernel message")));
        assert_eq!(detect_ready_signal(&v), None);
    }

    #[test]
    fn tracker_becomes_ready_and_stays_ready_without_rescanning() {
        let mut t = ReadinessTracker::new();
        let timeout = Duration::from_secs(120);
        assert_eq!(t.update(Duration::from_secs(5), timeout, true, || lines(&["booting"]), || {}), None);
        assert_eq!(t.state(), GuestReadiness::Booting);
        let msg = t.update(Duration::from_secs(34), timeout, true, || lines(&["ubuntu login: "]), || {});
        assert_eq!(msg.as_deref(), Some("Guest ready (login prompt) after 34s"));
        let s = t.status();
        assert_eq!((s.state, s.ready_after), (GuestReadiness::Ready, Some(Duration::from_secs(34))));
        // Ready is sticky and never reads the console again.
        assert_eq!(t.update(Duration::from_secs(300), timeout, true, || panic!("must not rescan"), || panic!("no nudge")), None);
    }

    #[test]
    fn tracker_times_out_then_can_still_recover() {
        let mut t = ReadinessTracker::new();
        let timeout = Duration::from_secs(60);
        let msg = t.update(Duration::from_secs(60), timeout, false, Vec::new, || {});
        assert!(msg.unwrap().contains("unverified"));
        assert_eq!(t.state(), GuestReadiness::Unverified);
        // A slow guest that finally prints a prompt is upgraded.
        assert!(t.update(Duration::from_secs(90), timeout, false, || lines(&["router login:"]), || {}).is_some());
        assert_eq!(t.state(), GuestReadiness::Ready);
    }

    #[test]
    fn nudges_are_limited_and_need_a_connected_console() {
        let timeout = Duration::from_secs(600);
        let mut t = ReadinessTracker::new();
        let mut sent = 0;
        for secs in [5, 19, 20, 25, 49, 50, 79, 80, 200, 400] {
            t.update(Duration::from_secs(secs), timeout, true, Vec::new, || sent += 1);
        }
        assert_eq!(sent, 3, "nudges at 20s, 50s and 80s, then never again");

        let mut t = ReadinessTracker::new();
        let mut sent = 0;
        t.update(Duration::from_secs(30), timeout, false, Vec::new, || sent += 1);
        assert_eq!(sent, 0, "nothing is sent while the serial console is disconnected");
    }

    #[test]
    fn dependents_wait_only_when_asked_to_and_never_forever() {
        use GuestReadiness::*;
        assert!(dependency_satisfied(true, false, Some(Booting)), "default keeps the old behaviour");
        assert!(!dependency_satisfied(true, true, Some(Booting)));
        assert!(dependency_satisfied(true, true, Some(Ready)));
        assert!(dependency_satisfied(true, true, Some(Unverified)), "timeout must not block dependents forever");
        assert!(!dependency_satisfied(false, true, Some(Ready)));
        assert!(!dependency_satisfied(false, false, None));
    }
}
