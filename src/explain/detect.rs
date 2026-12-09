use super::Explainer;

pub(super) fn get(id: &str) -> Option<Explainer> {
    Some(match id {
        "accounts.daily_admin" => Explainer {
            what: "This checks whether the account you use every day is an administrator account.",
            risk: "If a harmful program runs under an administrator account, it can change anything on your computer.",
            change: "Make a normal account for daily use and keep this one for installing things. You'll type a password to install apps.",
        },
        "accounts.hello_configured" => Explainer {
            what: "This checks whether you have a PIN or Windows Hello (face or fingerprint) set up to sign in.",
            risk: "Without one you sign in with your long password, which can be seen as you type it or leak from a website.",
            change: "Add a PIN in Sign-in options. It only works on this computer, and signing in gets faster. Your password still works.",
        },
        "accounts.find_my_device" => Explainer {
            what: "Find my device lets you see where a lost laptop is and lock it.",
            risk: "If your laptop is lost or stolen, you can't find it or lock it, so someone who finds it could try to get at your files.",
            change: "Turn it on in Settings. It shares your laptop's location with your Microsoft account. Only checked on laptops.",
        },
        "vbs.kernel_stack_protection" => Explainer {
            what: "This is an extra shield that keeps harmful code from misusing programs that run in the core of Windows.",
            risk: "Without it, a bug in a driver is more likely to cause serious trouble in Windows.",
            change: "If your computer supports it, Secblitz can turn it on after Core system protection runs. You restart once, and some older drivers may not load. You can undo it.",
        },
        "net.dns_encryption" => Explainer {
            what: "When you open a website, your computer first asks a server where it is. This checks whether that question is private.",
            risk: "Someone on the same café Wi-Fi could see, or change, which sites you are looking up.",
            change: "Choose encrypted lookups in your network settings. Nothing else changes. This app never changes those servers for you.",
        },
        "net.wifi_security" => Explainer {
            what: "This checks how well the Wi-Fi network you're connected to is protected.",
            risk: "On a network with no or weak protection, others nearby can watch what you do or join in.",
            change: "Switch your router to the newest security option, with a strong password. Very old devices may need to reconnect.",
        },
        "persistence.run_and_tasks" => Explainer {
            what: "This finds programs that start by themselves with Windows from risky places and aren't signed by a known maker.",
            risk: "Malware often hides in a folder like Temp or Downloads and starts again every time you turn your computer on.",
            change: "They stop starting with Windows. Nothing is deleted, and you can turn them back on by undoing this.",
        },
        "clickfix.run_history" => Explainer {
            what: "This looks at the commands recently typed into the Run box and counts the ones that match a known trick.",
            risk: "Fake check pages tell you to paste a command into the Run box. It can install a program that steals your passwords.",
            change: "Nothing changes. If something matches, scan your computer and change your passwords from another device. Your Run history is not deleted.",
        },
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::get;
    use crate::explain::for_check;

    const IDS: &[&str] = &[
        "os.feature_release_support",
        "boot.secure_boot_certs",
        "defender.tamper_protection",
        "defender.threats",
        "defender.exclusions_risky",
        "defender.scan_age",
        "smartscreen.apps",
        "smartscreen.browser_policy",
        "smart_app_control.state",
        "update.paused",
        "update.drivers_excluded",
        "update.reboot_overdue",
        "ps.v2_engine",
        "net.hosts_file",
        "persistence.wmi_subscriptions",
        "services.unquoted_paths",
        "accounts.stale_enabled",
        "smb.shares_exposed",
        "smb.server_encryption",
        "firewall.user_dir_inbound_allow",
        "accounts.daily_admin",
        "accounts.hello_configured",
        "accounts.find_my_device",
        "vbs.kernel_stack_protection",
        "net.dns_encryption",
        "net.wifi_security",
        "persistence.run_and_tasks",
        "clickfix.run_history",
    ];

    #[test]
    fn every_read_only_check_is_explained_in_plain_words() {
        for id in IDS {
            let e = for_check(id).unwrap_or_else(|| panic!("{id}"));
            for line in [e.what, e.risk, e.change] {
                assert!(line.len() <= 160, "{id}: {line}");
                assert!(!line.contains('!'), "{id}");
                for jargon in [
                    "NTLM", "SMB", "DNS", "WMI", "RID", "HVCI", "TKIP", "WEP", "WPA",
                ] {
                    assert!(!line.contains(jargon), "{id}: {jargon}");
                }
            }
        }
        assert!(get("not.a.check").is_none());
    }
}
