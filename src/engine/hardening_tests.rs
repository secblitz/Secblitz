// Included into engine::tests: exercises every extended hardening control through the real engine.
use crate::hardening::{self, Rule, Source, Spec};

const ADDON_A: &str = "chromium:chrome:abcdefghijklmnopabcdefghijklmnop";
const ADDON_B: &str = "chromium:edge:ponmlkjihgfedcbaponmlkjihgfedcba";
const ADDON_OLD: &str = "chromium:chrome:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

fn pick(e: &mut Engine, id: &str, names: &[&str]) {
    let names = names.iter().map(|n| (*n).to_owned()).collect();
    e.choose_items(ItemChoice::from([(id.to_owned(), names)])).unwrap();
}

fn pick_all(e: &mut Engine, spec: &Spec, state: &Value) {
    if spec.needs_choice() {
        let names: Vec<&str> = state["items"].as_object().unwrap().keys().map(String::as_str).collect();
        pick(e, spec.id, &names);
    }
}

fn hardening_unsafe_state(spec: &Spec) -> Value {
    if spec.source == Source::FirewallExposure {
        return json!({"items": {"FPS-A": 15, "FPS-B": 12, "FPS-C": 3, "NETDIS-D": 7}});
    }
    if spec.source == Source::WifiProfiles {
        return json!({"items": {"Cafe Guest": 1, "John's Home": 0}});
    }
    if spec.source == Source::NetbiosAdapters {
        return json!({"items": {
            "{11111111-1111-1111-1111-111111111111}": 0,
            "{22222222-2222-2222-2222-222222222222}": 1,
            "{33333333-3333-3333-3333-333333333333}": 2,
        }});
    }
    if spec.source == Source::WifiRandomAddress {
        return json!({"items": {
            "{11111111-1111-1111-1111-111111111111}": 0,
            "{22222222-2222-2222-2222-222222222222}": 1,
        }});
    }
    if spec.source == Source::LegacyServices {
        return json!({"items": {"RemoteRegistry": 10, "sshd": 4, "WinRM": 12}});
    }
    if spec.source == Source::DefenderExclusions {
        return json!({"items": {
            "path:C:\\Users\\Bob\\Downloads": 1,
            "ext:exe": 1,
            "proc:powershell.exe": 1,
        }});
    }
    if spec.source == Source::UnquotedServices {
        return json!({"items": {"Acme Updater": 1, "VendorSvc": 1, "OldFixed": 0}});
    }
    if spec.source == Source::UserDirFirewall {
        return json!({"items": {"{11111111-2222-3333-4444-555555555555}": 1, "torrent-in": 1}});
    }
    if spec.source == Source::HostsFile {
        return json!({"items": {"hosts": 1}});
    }
    if spec.source == Source::StartupItems {
        return json!({"items": {
            "run-user:Updater": 1,
            "folder-user:Helper.lnk": 1,
            "task:\\Vendor\\Sync": 1,
        }});
    }
    if spec.source == Source::BrowserExtensions {
        return json!({"items": {
            ADDON_A: 1,
            ADDON_B: 1,
            ADDON_OLD: 0,
        }});
    }
    if spec.source == Source::CfaAllowedApps {
        return json!({"items": {
            "app:C:\\Tools\\PhotoTool.exe": 0,
            "app:D:\\Games\\Save Helper\\helper.exe": 0,
            "app:C:\\Program Files\\Sync\\sync.exe": 1,
        }});
    }
    if spec.source == Source::StaleAccounts {
        return json!({"items": {
            "S-1-5-21-1111111111-2222222222-3333333333-1001": 1,
            "S-1-5-21-1111111111-2222222222-3333333333-1002": 1,
            "S-1-5-21-1111111111-2222222222-3333333333-1003": 0,
        }});
    }
    if spec.source == Source::ShareGrants {
        return json!({"items": {
            "Photos|S-1-1-0|Change": 1,
            "Work files|S-1-5-32-546|Full": 1,
        }});
    }
    let mut items = serde_json::Map::new();
    for (i, k) in spec.keys.iter().enumerate() {
        let value = match k.rule {
            Rule::Set {
                safe, absent_safe, ..
            } => {
                if i == 0 {
                    (0..=k.max)
                        .find(|n| {
                            (k.allowed.is_empty() || k.allowed.contains(n)) && !safe.contains(n)
                        })
                        .map(Value::from)
                        .unwrap_or_else(|| {
                            assert!(!absent_safe);
                            Value::Null
                        })
                } else {
                    Value::from(safe[0])
                }
            }
            Rule::Text {
                safe, absent_safe, ..
            } => {
                if i == 0 {
                    assert!(!absent_safe);
                    Value::Null
                } else {
                    Value::from(safe[0])
                }
            }
            Rule::Exposure => unreachable!(),
        };
        items.insert(k.name.into(), value);
    }
    json!({ "items": items })
}

fn write_watch_record(dir: &TempDir, started: u64) {
    let app = dir.path().join("App");
    let _ = fs::create_dir(&app);
    fs::write(app.join("cfa-watch.json"), json!({"started": started}).to_string()).unwrap();
}

fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

/// Full protection is only offered after a week of watching.
fn watched_for_a_week(dir: &TempDir, id: &str) {
    if id == cfa::BLOCK {
        write_watch_record(dir, now_secs() - cfa::WATCH_SECONDS - 60);
    }
}

fn hardening_safe_state(spec: &Spec) -> Value {
    let unsafe_state = hardening_unsafe_state(spec);
    let mut safe = spec.derive_target(&unsafe_state).unwrap();
    if let Some(items) = safe["items"].as_object_mut() {
        for k in spec.keys {
            let removes = match k.rule {
                Rule::Set {
                    absent_safe, fix, ..
                } => absent_safe && fix.is_none(),
                Rule::Text {
                    absent_safe, fix, ..
                } => absent_safe && fix.is_none(),
                Rule::Exposure => false,
            };
            if removes {
                items.insert(k.name.into(), Value::Null);
            }
        }
    }
    safe
}

#[test]
fn every_hardening_control_audits_applies_and_undoes_exactly() {
    for spec in hardening::all() {
        let id = spec.id;
        let mut before = hardening_unsafe_state(spec);
        if id == cfa::BLOCK {
            before["items"]["EnableControlledFolderAccess"] = json!(2);
        }
        let (dir, state, mut e) = fixture(id, before.clone());
        pick_all(&mut e, spec, &before);
        watched_for_a_week(&dir, id);
        assert_eq!(e.audit().unwrap().results[0].status, CheckStatus::Attention, "{id}");
        assert_eq!(e.audit().unwrap().results[0].detail, "Eligible", "{id}");

        let report = e.apply_selected(&[id.into()], |_| {}).unwrap();
        assert_eq!(report.results[0].status, CheckStatus::Applied, "{id}");
        let target = spec.derive_target(&before).unwrap();
        assert_eq!(state.borrow().values[id], target, "{id}");
        assert_eq!(
            state.borrow().writes,
            vec![(id.to_string(), target)],
            "{id}"
        );
        let tx = e.load().unwrap().pop().unwrap();
        assert_eq!(tx.entries[0].before, before, "{id}");
        assert!(!tx.entries[0].before.to_string().contains("effective"));
        drop(tx);
        assert_eq!(e.audit().unwrap().results[0].status, CheckStatus::Compliant, "{id}");
        let again = e.apply_selected(&[id.into()], |_| {}).unwrap();
        assert_eq!(again.results[0].status, CheckStatus::Unchanged, "{id}");
        assert_eq!(state.borrow().writes.len(), 1);

        drop(e);
        let mut e = reopen(&dir, &state, &[id]);
        let undone = e.revert(|_| {}).unwrap();
        assert_eq!(undone.results[0].status, CheckStatus::Restored, "{id}");
        assert_eq!(state.borrow().values[id], before, "{id}");
        assert_eq!(state.borrow().writes.len(), 2);
        assert!(e.history().unwrap()[0].ends_with("reverted"));
    }
}

#[test]
fn hardening_safe_and_default_states_are_protected_and_never_written() {
    for spec in hardening::all() {
        let id = spec.id;
        let safe = hardening_safe_state(spec);
        let (_dir, state, mut e) = fixture(id, safe.clone());
        pick_all(&mut e, spec, &safe);
        assert_eq!(e.audit().unwrap().results[0].status, CheckStatus::Compliant, "{id}");
        let report = e.apply_selected(&[id.into()], |_| {}).unwrap();
        assert!(
            matches!(report.results[0].status.as_str(), "unchanged" | "skipped"),
            "{id}: {}",
            report.results[0].status
        );
        assert!(state.borrow().writes.is_empty(), "{id}");
        assert!(e.history().unwrap().is_empty(), "{id}");
    }
}

#[test]
fn a_pc_without_wi_fi_is_not_offered_a_random_wi_fi_address() {
    let id = "privacy.wifi_random_address";
    let (_dir, state, mut e) = fixture(id, json!({"items": {}}));
    let result = e.audit().unwrap().results.remove(0);
    assert_eq!(result.status, CheckStatus::Skipped);
    let report = e.apply_selected(&[id.into()], |_| {}).unwrap();
    assert_ne!(report.results[0].status, CheckStatus::Applied);
    assert!(state.borrow().writes.is_empty());
}

#[test]
fn managed_hardening_controls_are_left_alone_but_safe_ones_stay_protected() {
    for spec in hardening::all() {
        let id = spec.id;
        let (_dir, state, mut e) = fixture(id, hardening_unsafe_state(spec));
        pick_all(&mut e, spec, &hardening_unsafe_state(spec));
        state.borrow_mut().blocked = true;
        assert_eq!(e.audit().unwrap().results[0].status, CheckStatus::Skipped, "{id}");
        let report = e.apply_selected(&[id.into()], |_| {}).unwrap();
        assert_eq!(report.results[0].status, CheckStatus::Skipped, "{id}");
        assert_eq!(report.results[0].detail, "Managed device");
        assert!(state.borrow().writes.is_empty() && e.history().unwrap().is_empty());

        let (_dir, state, mut e) = fixture(id, hardening_safe_state(spec));
        state.borrow_mut().blocked = true;
        assert_eq!(e.audit().unwrap().results[0].status, CheckStatus::Compliant, "{id}");
        assert!(state.borrow().writes.is_empty());
    }
}

#[test]
fn partially_unsafe_hardening_state_only_moves_unsafe_keys() {
    let spec = hardening::spec("printer.point_and_print").unwrap();
    let before = json!({"items": {
        "RestrictDriverInstallationToAdministrators": 1,
        "NoWarningNoElevationOnInstall": 1,
        "UpdatePromptSettings": 1,
    }});
    let (_dir, state, mut e) = fixture(spec.id, before.clone());
    e.apply_selected(&[spec.id.into()], |_| {}).unwrap();
    assert_eq!(
        state.borrow().values[spec.id],
        json!({"items": {
            "RestrictDriverInstallationToAdministrators": 1,
            "NoWarningNoElevationOnInstall": null,
            "UpdatePromptSettings": 1,
        }})
    );
    e.revert(|_| {}).unwrap();
    assert_eq!(state.borrow().values[spec.id], before);
}

#[test]
fn hardening_undo_never_overwrites_a_setting_changed_after_the_fix() {
    let id = "lsa.run_as_ppl";
    let (_dir, state, mut e) = fixture(id, json!({"items": {"RunAsPPL": null}}));
    e.apply_selected(&[id.into()], |_| {}).unwrap();
    assert_eq!(state.borrow().values[id], json!({"items": {"RunAsPPL": 2}}));
    state
        .borrow_mut()
        .values
        .insert(id.into(), json!({"items": {"RunAsPPL": 1}}));
    assert_eq!(e.revert(|_| {}).unwrap().results[0].status, CheckStatus::Conflict);
    assert_eq!(state.borrow().writes.len(), 1);
    state
        .borrow_mut()
        .values
        .insert(id.into(), json!({"items": {"RunAsPPL": 2}}));
    assert_eq!(e.revert(|_| {}).unwrap().results[0].status, CheckStatus::Restored);
    assert_eq!(
        state.borrow().values[id],
        json!({"items": {"RunAsPPL": null}})
    );
}

#[test]
fn dynamic_hardening_undo_ignores_items_that_appeared_or_vanished() {
    let id = "net.public_sharing_exposure";
    let before = json!({"items": {"FPS-A": 15, "FPS-B": 12, "FPS-C": 3}});
    let (_dir, state, mut e) = fixture(id, before.clone());
    e.apply_selected(&[id.into()], |_| {}).unwrap();
    assert_eq!(
        state.borrow().values[id],
        json!({"items": {"FPS-A": 11, "FPS-B": 4, "FPS-C": 3}})
    );
    state.borrow_mut().values.insert(
        id.into(),
        json!({"items": {"FPS-A": 11, "FPS-C": 3, "NETDIS-NEW": 15}}),
    );
    let undone = e.revert(|_| {}).unwrap();
    assert_eq!(undone.results[0].status, CheckStatus::Restored);
    assert_eq!(
        state.borrow().writes.last().unwrap().1,
        json!({"items": {"FPS-A": 15, "FPS-C": 3}})
    );
    assert!(e.history().unwrap()[0].ends_with("reverted"));
}

#[test]
fn hardening_journal_images_are_strict() {
    let id = "net.llmnr";
    let (_dir, _state, mut e) = fixture(id, json!({"items": {"EnableMulticast": null}}));
    for ok in [
        json!({"items": {"EnableMulticast": null}}),
        json!({"items": {"EnableMulticast": 1}}),
    ] {
        let tx = prepare(&mut e, 1, id, ok);
        let name = tx.name.clone();
        drop(tx);
        assert!(e.load().unwrap().iter().any(|t| t.name == name));
        let path = e.dir.join(format!("{name}.jsonl"));
        std::fs::remove_file(path).unwrap();
    }
    // Duplicate keys, extra fields, wrong control domain and redundant images fail closed.
    let header = |n: u64, name: &str| {
        String::from_utf8(
            record_bytes(&Record::Header {
                schema: SCHEMA,
                machine: "machine-a".into(),
                transaction: name.into(),
                sequence: n,
            })
            .unwrap(),
        )
        .unwrap()
    };
    for (i, line) in [
        r#"{"kind":"prepare","id":"net.llmnr","before":{"items":{"EnableMulticast":1,"EnableMulticast":0}}}"#,
        r#"{"kind":"prepare","id":"net.llmnr","before":{"items":{"EnableMulticast":1},"extra":1}}"#,
        r#"{"kind":"prepare","id":"net.llmnr","before":{"items":{"Other":1}}}"#,
        r#"{"kind":"prepare","id":"net.llmnr","before":{"items":{"EnableMulticast":2}}}"#,
        r#"{"kind":"prepare","id":"net.llmnr","before":{"items":{"EnableMulticast":0}}}"#,
        r#"{"kind":"prepare","id":"net.llmnr","before":{"present":true,"value":1}}"#,
    ]
    .into_iter()
    .enumerate()
    {
        let dir = tempfile::tempdir().unwrap();
        let state = Rc::new(RefCell::new(FakeState::default()));
        state
            .borrow_mut()
            .values
            .insert(id.into(), json!({"items": {"EnableMulticast": null}}));
        let name = format!("{:020}-00000000-0000-4000-8000-00000000000{i}", 1);
        std::fs::write(
            dir.path().join(format!("{name}.jsonl")),
            format!("{}{line}\n", header(1, &name)),
        )
        .unwrap();
        assert!(
            Engine::open(dir.path().into(), backend(&state, &[id], "machine-a")).is_err(),
            "accepted journal line {line}"
        );
    }
}


#[test]
fn legacy_services_stop_and_disable_only_what_is_unsafe_and_undo_restores_each() {
    let id = "services.legacy_remote";
    let before = json!({"items": {"RemoteRegistry": 10, "WinRM": 3, "sshd": 13, "SNMP": 4}});
    let (_dir, state, mut e) = fixture(id, before.clone());
    assert_eq!(e.audit().unwrap().results[0].status, CheckStatus::Attention);
    e.apply_selected(&[id.into()], |_| {}).unwrap();
    assert_eq!(
        state.borrow().values[id],
        json!({"items": {"RemoteRegistry": 4, "WinRM": 3, "sshd": 4, "SNMP": 4}})
    );
    assert_eq!(e.audit().unwrap().results[0].status, CheckStatus::Compliant);
    e.revert(|_| {}).unwrap();
    assert_eq!(state.borrow().values[id], before);
}

#[test]
fn risky_exclusion_removal_is_recorded_and_undo_re_adds_it() {
    let id = "defender.exclusions_risky";
    let before = json!({"items": {"path:C:\\": 1, "ext:dll": 1}});
    let (_dir, state, mut e) = fixture(id, before.clone());
    e.apply_selected(&[id.into()], |_| {}).unwrap();
    assert_eq!(
        state.borrow().values[id],
        json!({"items": {"path:C:\\": 0, "ext:dll": 0}})
    );
    // After removal the real backend no longer lists the entries at all: that
    // still counts as the recorded safe state, so undo is not seen as drift.
    state.borrow_mut().values.insert(id.into(), json!({"items": {}}));
    assert_eq!(e.audit().unwrap().results[0].status, CheckStatus::Compliant);
    assert_eq!(e.revert(|_| {}).unwrap().results[0].status, CheckStatus::Restored);
    assert_eq!(state.borrow().values[id], before);
}

#[test]
fn old_accounts_are_switched_off_never_deleted_and_undo_switches_them_back_on() {
    let id = "accounts.stale_enabled";
    let a = "S-1-5-21-1111111111-2222222222-3333333333-1001";
    let b = "S-1-5-21-1111111111-2222222222-3333333333-1002";
    let before = json!({"items": {a: 1, b: 1}});
    let (_dir, state, mut e) = fixture(id, before.clone());
    assert_eq!(e.audit().unwrap().results[0].status, CheckStatus::Attention);
    e.apply_selected(&[id.into()], |_| {}).unwrap();
    assert_eq!(state.borrow().values[id], json!({"items": {a: 0, b: 0}}));
    state.borrow_mut().values.insert(id.into(), json!({"items": {}}));
    assert_eq!(e.audit().unwrap().results[0].status, CheckStatus::Compliant);
    assert_eq!(e.revert(|_| {}).unwrap().results[0].status, CheckStatus::Restored);
    assert_eq!(state.borrow().values[id], before);
}

#[test]
fn an_old_account_switched_on_again_by_hand_is_not_written_by_undo() {
    let id = "accounts.stale_enabled";
    let a = "S-1-5-21-1111111111-2222222222-3333333333-1001";
    let (_dir, state, mut e) = fixture(id, json!({"items": {a: 1}}));
    e.apply_selected(&[id.into()], |_| {}).unwrap();
    state.borrow_mut().values.insert(id.into(), json!({"items": {a: 1}}));
    let writes = state.borrow().writes.len();
    assert_eq!(e.revert(|_| {}).unwrap().results[0].status, CheckStatus::Unchanged);
    assert_eq!(state.borrow().writes.len(), writes);
}

#[test]
fn broad_share_entries_are_removed_one_by_one_and_undo_adds_back_exactly_those() {
    let id = "smb.shares_exposed";
    let a = "Photos|S-1-1-0|Change";
    let b = "Work files|S-1-5-32-546|Full";
    let before = json!({"items": {a: 1, b: 1}});
    let (_dir, state, mut e) = fixture(id, before.clone());
    e.apply_selected(&[id.into()], |_| {}).unwrap();
    assert_eq!(state.borrow().values[id], json!({"items": {a: 0, b: 0}}));
    state.borrow_mut().values.insert(
        id.into(),
        json!({"items": {"Games|S-1-1-0|Full": 1}}),
    );
    let undone = e.revert(|_| {}).unwrap();
    assert_eq!(undone.results[0].status, CheckStatus::Restored);
    assert_eq!(state.borrow().writes.last().unwrap().1, before);
}

#[test]
fn update_pause_undo_restores_every_saved_time() {
    let id = "update.paused";
    let before = json!({"items": {
        "PauseUpdatesExpiryTime": 29_800_000,
        "PauseFeatureUpdatesEndTime": 29_800_000,
        "PauseQualityUpdatesEndTime": 29_800_000,
        "PauseFeatureUpdatesStartTime": 29_700_000,
        "PauseQualityUpdatesStartTime": 0,
    }});
    let (_dir, state, mut e) = fixture(id, before.clone());
    e.apply_selected(&[id.into()], |_| {}).unwrap();
    for k in ["PauseUpdatesExpiryTime", "PauseFeatureUpdatesStartTime", "PauseQualityUpdatesStartTime"] {
        assert_eq!(state.borrow().values[id]["items"][k], 0, "{k}");
    }
    e.revert(|_| {}).unwrap();
    assert_eq!(state.borrow().values[id], before);
}

#[test]
fn exploit_mitigations_only_move_switched_off_protections() {
    let id = "system.exploit_mitigations";
    let before = json!({"items": {"DEP": 2, "SEHOP": 0, "BottomUp": 1, "HighEntropy": 0, "CFG": 2}});
    let (_dir, state, mut e) = fixture(id, before.clone());
    e.apply_selected(&[id.into()], |_| {}).unwrap();
    assert_eq!(
        state.borrow().values[id],
        json!({"items": {"DEP": 2, "SEHOP": 1, "BottomUp": 1, "HighEntropy": 1, "CFG": 2}})
    );
    e.revert(|_| {}).unwrap();
    assert_eq!(state.borrow().values[id], before);
    let stock = json!({"items": {"DEP": 1, "SEHOP": 1, "BottomUp": 2, "HighEntropy": 1, "CFG": 1}});
    let (_dir, state, mut e) = fixture(id, stock);
    assert_eq!(e.audit().unwrap().results[0].status, CheckStatus::Compliant);
    assert!(state.borrow().writes.is_empty());
}

#[test]
fn absent_windows_defaults_are_protected_for_the_system_controls() {
    for (id, items) in [
        ("driver.vulnerable_blocklist", json!({"VulnerableDriverBlocklistEnable": null})),
        ("ntlm.extras", json!({"NoLMHash": null, "allownullsessionfallback": null})),
        ("update.store_autoupdate_policy", json!({"AutoDownload": null})),
        ("smartscreen.apps", json!({"SmartScreenEnabled": null, "EnableSmartScreen": null})),
    ] {
        let (_dir, state, mut e) = fixture(id, json!({ "items": items }));
        assert_eq!(e.audit().unwrap().results[0].status, CheckStatus::Compliant, "{id}");
        assert!(state.borrow().writes.is_empty(), "{id}");
    }
    // Absent is NOT protected where Windows' default leaves the exposure.
    for (id, items) in [
        ("privacy.recall", json!({"DisableAIDataAnalysis": null})),
        ("privacy.diagnostic_data_level", json!({"AllowTelemetry": null})),
        ("privacy.delivery_optimization", json!({"DODownloadMode": null})),
        ("privacy.clipboard_sync", json!({"AllowCrossDeviceClipboard": null})),
        ("privacy.online_speech", json!({"AllowInputPersonalization": null})),
        ("privacy.typing_inking", json!({"AllowLinguisticDataCollection": null})),
        ("privacy.lock_screen_notifications", json!({"DisableLockScreenAppNotifications": null})),
        ("privacy.signin_email", json!({"BlockUserFromShowingAccountDetailsOnSignin": null})),
        ("ai.click_to_do", json!({"DisableClickToDo": null})),
        ("ai.paint", json!({"DisableCocreator": null, "DisableGenerativeFill": null, "DisableImageCreator": null})),
        ("ai.notepad", json!({"DisableAIFeatures": null})),
        ("clickfix.run_box", json!({"NoRun": null})),
        ("debloat.widgets_policy", json!({"AllowNewsAndInterests": null})),
        ("debloat.device_companion_apps", json!({"PreventDeviceMetadataFromNetwork": null})),
        ("printer.spooler_remote", json!({"RegisterSpoolerRemoteRpcEndPoint": null})),
        ("browser.shopping_ai", json!({"EdgeShoppingAssistantEnabled": null, "HubsSidebarEnabled": null, "ShoppingListEnabled": null, "GeminiSettings": null})),
        ("browser.dns_bypass", json!({"EdgeDnsOverHttpsMode": null, "ChromeDnsOverHttpsMode": null, "BraveDnsOverHttpsMode": null, "FirefoxDnsOverHttpsEnabled": null, "FirefoxDnsOverHttpsLocked": null})),
    ] {
        let (_dir, _state, mut e) = fixture(id, json!({ "items": items }));
        assert_eq!(e.audit().unwrap().results[0].status, CheckStatus::Attention, "{id}");
    }
}

#[test]
fn optional_switches_change_only_the_chosen_setting_and_undo_restores_the_exact_earlier_value() {
    let id = "ai.paint";
    let before = json!({"items": {"DisableCocreator": null, "DisableGenerativeFill": 0, "DisableImageCreator": null}});
    let (_dir, state, mut e) = fixture(id, before.clone());
    e.apply_selected(&[id.into()], |_| {}).unwrap();
    assert_eq!(
        state.borrow().values[id],
        json!({"items": {"DisableCocreator": 1, "DisableGenerativeFill": 1, "DisableImageCreator": 1}})
    );
    e.revert(|_| {}).unwrap();
    assert_eq!(state.borrow().values[id], before);
    let done = json!({"items": {"AllowNewsAndInterests": 0}});
    let (_dir, state, mut e) = fixture("debloat.widgets_policy", done);
    assert_eq!(e.audit().unwrap().results[0].status, CheckStatus::Compliant);
    assert!(state.borrow().writes.is_empty());
}

#[test]
fn the_run_box_is_turned_off_with_one_value_and_undo_restores_the_earlier_one() {
    let id = "clickfix.run_box";
    for before in [json!({"items": {"NoRun": null}}), json!({"items": {"NoRun": 0}})] {
        let (_dir, state, mut e) = fixture(id, before.clone());
        e.apply_selected(&[id.into()], |_| {}).unwrap();
        assert_eq!(state.borrow().values[id], json!({"items": {"NoRun": 1}}));
        e.revert(|_| {}).unwrap();
        assert_eq!(state.borrow().values[id], before);
    }
    let (_dir, state, mut e) = fixture(id, json!({"items": {"NoRun": 1}}));
    assert_eq!(e.audit().unwrap().results[0].status, CheckStatus::Compliant);
    assert!(state.borrow().writes.is_empty());
}

#[test]
fn diagnostic_data_is_never_lowered_to_zero_and_zero_is_left_alone() {
    let id = "privacy.diagnostic_data_level";
    for full in [2, 3] {
        let (_dir, state, mut e) = fixture(id, json!({"items": {"AllowTelemetry": full}}));
        e.apply_selected(&[id.into()], |_| {}).unwrap();
        assert_eq!(state.borrow().values[id], json!({"items": {"AllowTelemetry": 1}}));
    }
    let (_dir, state, mut e) = fixture(id, json!({"items": {"AllowTelemetry": 0}}));
    assert_eq!(e.audit().unwrap().results[0].status, CheckStatus::Compliant);
    assert!(state.borrow().writes.is_empty());
}

#[test]
fn handled_item_controls_switch_off_only_flagged_items_and_never_touch_changed_ones() {
    for (id, before, a) in [
        (
            "services.unquoted_paths",
            json!({"items": {"Acme Updater": 1, "VendorSvc": 1, "OldHandled": 0}}),
            "Acme Updater",
        ),
        (
            "firewall.user_dir_inbound_allow",
            json!({"items": {"torrent-in": 1, "game-in": 1, "OldHandled": 0}}),
            "torrent-in",
        ),
        (
            "persistence.run_and_tasks",
            json!({"items": {"run-user:Updater": 1, "task:\\Vendor\\Sync": 1, "run-user:Old": 0}}),
            "run-user:Updater",
        ),
        ("net.hosts_file", json!({"items": {"hosts": 1}}), "hosts"),
    ] {
        let (_dir, state, mut e) = fixture(id, before.clone());
        e.apply_selected(&[id.into()], |_| {}).unwrap();
        let after = state.borrow().values[id].clone();
        for (k, v) in after["items"].as_object().unwrap() {
            assert_eq!(v, 0, "{id} {k} is switched off");
        }
        assert_eq!(e.audit().unwrap().results[0].status, CheckStatus::Compliant, "{id}");
        let mut changed = after.clone();
        changed["items"][a] = json!(2);
        state.borrow_mut().values.insert(id.into(), changed);
        let writes = state.borrow().writes.len();
        assert_eq!(e.revert(|_| {}).unwrap().results[0].status, CheckStatus::Conflict, "{id}");
        assert_eq!(state.borrow().writes.len(), writes, "{id} nothing was written");
        state.borrow_mut().values.insert(id.into(), after);
        assert_eq!(e.revert(|_| {}).unwrap().results[0].status, CheckStatus::Restored, "{id}");
        assert_eq!(state.borrow().values[id], before, "{id}");
    }
}

#[test]
fn handled_item_controls_do_not_offer_a_fix_for_items_already_changed_or_handled() {
    for (id, key) in [
        ("services.unquoted_paths", "Acme Updater"),
        ("firewall.user_dir_inbound_allow", "torrent-in"),
        ("persistence.run_and_tasks", "run-user:Updater"),
        ("net.hosts_file", "hosts"),
    ] {
        for value in [0, 2] {
            let (_dir, state, mut e) = fixture(id, json!({"items": {key: value}}));
            assert_eq!(e.audit().unwrap().results[0].status, CheckStatus::Compliant, "{id} {value}");
            let report = e.apply_selected(&[id.into()], |_| {}).unwrap();
            assert_ne!(report.results[0].status, CheckStatus::Applied, "{id} {value}");
            assert!(state.borrow().writes.is_empty(), "{id} {value}");
        }
    }
}

#[test]
fn browser_lookup_settings_keep_the_exact_original_text_and_undo_only_what_they_set() {
    let id = "browser.dns_bypass";
    let before = json!({"items": {
        "EdgeDnsOverHttpsMode": "secure",
        "ChromeDnsOverHttpsMode": null, "BraveDnsOverHttpsMode": null,
        "FirefoxDnsOverHttpsEnabled": 1,
        "FirefoxDnsOverHttpsLocked": null,
    }});
    let (_dir, state, mut e) = fixture(id, before.clone());
    assert_eq!(e.audit().unwrap().results[0].status, CheckStatus::Attention);
    e.apply_selected(&[id.into()], |_| {}).unwrap();
    assert_eq!(
        state.borrow().values[id],
        json!({"items": {
            "EdgeDnsOverHttpsMode": "off",
            "ChromeDnsOverHttpsMode": "off",
            "BraveDnsOverHttpsMode": "off",
            "FirefoxDnsOverHttpsEnabled": 0,
            "FirefoxDnsOverHttpsLocked": 1,
        }})
    );
    assert_eq!(e.audit().unwrap().results[0].status, CheckStatus::Compliant);
    // Somebody changes a text after the fix: undo must not overwrite it.
    let mut drifted = state.borrow().values[id].clone();
    drifted["items"]["EdgeDnsOverHttpsMode"] = json!("automatic");
    state.borrow_mut().values.insert(id.into(), drifted);
    let writes = state.borrow().writes.len();
    assert_eq!(e.revert(|_| {}).unwrap().results[0].status, CheckStatus::Conflict);
    assert_eq!(state.borrow().writes.len(), writes);
    let mut back = state.borrow().values[id].clone();
    back["items"]["EdgeDnsOverHttpsMode"] = json!("off");
    state.borrow_mut().values.insert(id.into(), back);
    assert_eq!(e.revert(|_| {}).unwrap().results[0].status, CheckStatus::Restored);
    assert_eq!(state.borrow().values[id], before);
}

#[test]
fn a_browser_setting_of_the_wrong_kind_is_never_offered_or_replaced() {
    let id = "browser.dns_bypass";
    for items in [
        json!({"EdgeDnsOverHttpsMode": 0, "ChromeDnsOverHttpsMode": null, "BraveDnsOverHttpsMode": null, "FirefoxDnsOverHttpsEnabled": 1, "FirefoxDnsOverHttpsLocked": null}),
        json!({"EdgeDnsOverHttpsMode": "secure", "ChromeDnsOverHttpsMode": null, "BraveDnsOverHttpsMode": null, "FirefoxDnsOverHttpsEnabled": "1", "FirefoxDnsOverHttpsLocked": null}),
        json!({"EdgeDnsOverHttpsMode": "line\nbreak", "ChromeDnsOverHttpsMode": null, "BraveDnsOverHttpsMode": null, "FirefoxDnsOverHttpsEnabled": 1, "FirefoxDnsOverHttpsLocked": null}),
    ] {
        let (_dir, state, mut e) = fixture(id, json!({ "items": items }));
        let audited = e.audit().unwrap();
        assert_ne!(audited.results[0].status, CheckStatus::Attention, "{items}");
        let applied = e.apply_selected(&[id.into()], |_| {});
        assert!(
            applied.is_err() || applied.unwrap().results[0].status != CheckStatus::Applied,
            "{items}"
        );
        assert!(state.borrow().writes.is_empty(), "{items}");
        assert!(e.history().unwrap().is_empty(), "{items}");
    }
}

#[test]
fn journal_images_of_text_settings_keep_the_exact_text_and_refuse_the_wrong_kind() {
    let id = "browser.dns_bypass";
    let items = |edge: Value| {
        json!({"items": {
            "EdgeDnsOverHttpsMode": edge,
            "ChromeDnsOverHttpsMode": null, "BraveDnsOverHttpsMode": null,
            "FirefoxDnsOverHttpsEnabled": 1,
            "FirefoxDnsOverHttpsLocked": null,
        }})
    };
    let (_dir, _state, mut e) = fixture(id, items(Value::Null));
    for ok in ["automatic", "Gr\u{fc}\u{df}e", "https://dns.example/q{?dns}", ""] {
        let tx = prepare(&mut e, 1, id, items(json!(ok)));
        let name = tx.name.clone();
        drop(tx);
        let loaded = e.load().unwrap();
        let found = loaded.iter().find(|t| t.name == name).unwrap();
        assert_eq!(found.entries[0].before, items(json!(ok)), "{ok:?}");
        drop(loaded);
        std::fs::remove_file(e.dir.join(format!("{name}.jsonl"))).unwrap();
    }
    let header = |name: &str| {
        String::from_utf8(
            record_bytes(&Record::Header {
                schema: SCHEMA,
                machine: "machine-a".into(),
                transaction: name.into(),
                sequence: 1,
            })
            .unwrap(),
        )
        .unwrap()
    };
    let rest = r#""ChromeDnsOverHttpsMode":null,"BraveDnsOverHttpsMode":null,"FirefoxDnsOverHttpsEnabled":1,"FirefoxDnsOverHttpsLocked":null"#;
    for (i, edge) in [
        r#"0"#,
        r#"1"#,
        r#"true"#,
        r#"["off"]"#,
        r#""one\ntwo""#,
        r#""off","EdgeDnsOverHttpsMode":"off""#,
    ]
    .into_iter()
    .enumerate()
    {
        let line = format!(
            r#"{{"kind":"prepare","id":"{id}","before":{{"items":{{"EdgeDnsOverHttpsMode":{edge},{rest}}}}}}}"#
        );
        let dir = tempfile::tempdir().unwrap();
        let state = Rc::new(RefCell::new(FakeState::default()));
        state.borrow_mut().values.insert(id.into(), items(Value::Null));
        let name = format!("{:020}-00000000-0000-4000-8000-00000000000{i}", 1);
        std::fs::write(
            dir.path().join(format!("{name}.jsonl")),
            format!("{}{line}\n", header(&name)),
        )
        .unwrap();
        assert!(
            Engine::open(dir.path().into(), backend(&state, &[id], "machine-a")).is_err(),
            "accepted journal line {line}"
        );
    }
}

#[test]
fn a_chosen_fix_that_was_switched_back_is_written_again_and_undo_keeps_the_original() {
    let id = "net.llmnr";
    let before = json!({"items": {"EnableMulticast": null}});
    let switched_back = json!({"items": {"EnableMulticast": 1}});
    let (_dir, state, mut e) = fixture(id, before.clone());
    e.apply_selected(&[id.into()], |_| {}).unwrap();
    let fixed = state.borrow().values[id].clone();
    state.borrow_mut().values.insert(id.into(), switched_back.clone());
    let seen = e.audit().unwrap();
    assert_eq!(seen.results[0].status, CheckStatus::Attention);
    assert!(seen.results[0].switched_back);

    // Applying everything never rewrites what someone else changed.
    let writes = state.borrow().writes.len();
    assert_eq!(e.apply(|_| {}).unwrap().results[0].status, CheckStatus::Conflict);
    assert_eq!(state.borrow().writes.len(), writes);

    let again = e.apply_selected(&[id.into()], |_| {}).unwrap();
    assert_eq!(again.results[0].status, CheckStatus::Applied);
    assert_eq!(state.borrow().values[id], fixed);
    let journal = e.load().unwrap();
    assert_eq!(journal.len(), 1, "no second record of the same change");
    assert_eq!(journal[0].entries[0].before, before);
    drop(journal);
    assert_eq!(e.audit().unwrap().results[0].status, CheckStatus::Compliant);

    assert_eq!(e.revert(|_| {}).unwrap().results[0].status, CheckStatus::Restored);
    assert_eq!(state.borrow().values[id], before);
}

#[test]
fn a_chosen_fix_that_drifted_to_a_value_of_another_kind_is_left_alone() {
    let id = "net.llmnr";
    let (_dir, state, mut e) = fixture(id, json!({"items": {"EnableMulticast": 1}}));
    e.apply_selected(&[id.into()], |_| {}).unwrap();
    state
        .borrow_mut()
        .values
        .insert(id.into(), json!({"items": {"EnableMulticast": "1"}}));
    let writes = state.borrow().writes.len();
    let report = e.apply_selected(&[id.into()], |_| {}).unwrap();
    assert_ne!(report.results[0].status, CheckStatus::Applied);
    assert_eq!(state.borrow().writes.len(), writes);
}

fn add_on_fixture(before: Value) -> (TempDir, Rc<RefCell<FakeState>>, Engine) {
    let (dir, state, e) = fixture("browser.extensions_off", before);
    state.borrow_mut().merge_items = true;
    (dir, state, e)
}

#[test]
fn only_the_picked_add_ons_are_turned_off_and_undo_turns_exactly_those_back_on() {
    let id = "browser.extensions_off";
    let before = json!({"items": {ADDON_A: 1, ADDON_B: 1, ADDON_OLD: 0}});
    let (_dir, state, mut e) = add_on_fixture(before);
    assert_eq!(e.audit().unwrap().results[0].status, CheckStatus::Attention);
    pick(&mut e, id, &[ADDON_A]);
    assert_eq!(
        e.apply_selected(&[id.into()], |_| {}).unwrap().results[0].status,
        CheckStatus::Applied
    );
    assert_eq!(
        state.borrow().values[id],
        json!({"items": {ADDON_A: 0, ADDON_B: 1, ADDON_OLD: 0}})
    );
    assert_eq!(
        state.borrow().writes,
        vec![(id.to_string(), json!({"items": {ADDON_A: 0}}))]
    );
    let recorded = e.load().unwrap().pop().unwrap();
    assert_eq!(recorded.entries[0].before, json!({"items": {ADDON_A: 1}}));
    drop(recorded);
    let seen = e.audit().unwrap();
    assert_eq!(seen.results[0].status, CheckStatus::Attention);
    assert!(seen.results[0].undoable);
    assert!(
        !seen.results[0].switched_back,
        "an add-on that was not picked is not switched back"
    );
    let turned_on = json!({"items": {ADDON_A: 1, ADDON_B: 1, ADDON_OLD: 0}});
    state.borrow_mut().values.insert(id.into(), turned_on);
    assert!(e.audit().unwrap().results[0].switched_back);
    state
        .borrow_mut()
        .values
        .insert(id.into(), json!({"items": {ADDON_A: 0, ADDON_B: 1, ADDON_OLD: 0}}));
    e.choose_items(ItemChoice::new()).unwrap();
    assert_eq!(e.audit().unwrap().results[0].status, CheckStatus::Attention);
    assert_eq!(e.revert(|_| {}).unwrap().results[0].status, CheckStatus::Restored);
    assert_eq!(
        state.borrow().values[id],
        json!({"items": {ADDON_A: 1, ADDON_B: 1, ADDON_OLD: 0}})
    );
}

#[test]
fn nothing_is_turned_off_unless_the_person_picked_an_add_on() {
    let id = "browser.extensions_off";
    let (_dir, state, mut e) = add_on_fixture(json!({"items": {ADDON_A: 1, ADDON_B: 1}}));
    let report = e.apply_selected(&[id.into()], |_| {}).unwrap();
    assert_eq!(report.results[0].status, CheckStatus::Skipped);
    pick(&mut e, id, &[]);
    assert_eq!(
        e.apply_selected(&[id.into()], |_| {}).unwrap().results[0].status,
        CheckStatus::Skipped
    );
    assert_eq!(e.apply(|_| {}).unwrap().results[0].status, CheckStatus::Skipped);
    assert!(state.borrow().writes.is_empty() && e.history().unwrap().is_empty());
}

#[test]
fn an_add_on_picked_later_gets_its_own_record_and_each_one_undoes_separately() {
    let id = "browser.extensions_off";
    let (_dir, state, mut e) = add_on_fixture(json!({"items": {ADDON_A: 1, ADDON_B: 1}}));
    pick(&mut e, id, &[ADDON_A]);
    e.apply_selected(&[id.into()], |_| {}).unwrap();
    pick(&mut e, id, &[ADDON_B]);
    assert_eq!(
        e.apply_selected(&[id.into()], |_| {}).unwrap().results[0].status,
        CheckStatus::Applied
    );
    assert_eq!(state.borrow().values[id], json!({"items": {ADDON_A: 0, ADDON_B: 0}}));
    assert_eq!(e.load().unwrap().len(), 2);
    pick(&mut e, id, &[ADDON_A, ADDON_B]);
    assert_eq!(
        e.apply_selected(&[id.into()], |_| {}).unwrap().results[0].status,
        CheckStatus::Unchanged
    );
    e.choose_items(ItemChoice::new()).unwrap();
    assert_eq!(e.revert(|_| {}).unwrap().results[0].status, CheckStatus::Restored);
    assert_eq!(state.borrow().values[id], json!({"items": {ADDON_A: 0, ADDON_B: 1}}));
    assert_eq!(e.revert(|_| {}).unwrap().results[0].status, CheckStatus::Restored);
    assert_eq!(state.borrow().values[id], json!({"items": {ADDON_A: 1, ADDON_B: 1}}));
}

#[test]
fn an_add_on_rule_changed_since_is_never_undone() {
    let id = "browser.extensions_off";
    let (_dir, state, mut e) = add_on_fixture(json!({"items": {ADDON_A: 1}}));
    pick(&mut e, id, &[ADDON_A]);
    e.apply_selected(&[id.into()], |_| {}).unwrap();
    state.borrow_mut().values.insert(id.into(), json!({"items": {ADDON_A: 2}}));
    e.choose_items(ItemChoice::new()).unwrap();
    assert_eq!(e.audit().unwrap().results[0].status, CheckStatus::Compliant);
    let writes = state.borrow().writes.len();
    assert_eq!(e.revert(|_| {}).unwrap().results[0].status, CheckStatus::Conflict);
    assert_eq!(state.borrow().writes.len(), writes);
}

#[test]
fn only_legal_items_of_a_control_that_asks_can_be_picked() {
    let (_dir, _state, mut e) = add_on_fixture(json!({"items": {ADDON_A: 1}}));
    let id = "browser.extensions_off".to_string();
    for bad in [
        "chromium:chrome:short",
        "chromium:firefox:abcdefghijklmnopabcdefghijklmnop",
        "chromium:chrome:abcdefghijklmnopabcdefghijklmnoz",
        "abcdefghijklmnopabcdefghijklmnop",
        "",
    ] {
        assert!(e
            .choose_items(ItemChoice::from([(id.clone(), vec![bad.to_string()])]))
            .is_err());
    }
    assert!(e
        .choose_items(ItemChoice::from([("net.hosts_file".to_string(), vec!["hosts".to_string()])]))
        .is_err());
    assert!(e
        .choose_items(ItemChoice::from([(id, vec![ADDON_A.to_string(); 65])]))
        .is_err());
}

#[test]
fn full_folder_protection_waits_for_a_week_of_watching() {
    let id = cfa::BLOCK;
    let watching = json!({"items": {"EnableControlledFolderAccess": 2}});

    let (dir, state, mut e) = fixture(id, json!({"items": {"EnableControlledFolderAccess": 0}}));
    let r = e.audit().unwrap().results.remove(0);
    assert_eq!((r.status, r.detail.as_str()), (CheckStatus::Skipped, cfa::NOT_WATCHED));
    assert!(!dir.path().join("App").exists());
    let applied = e.apply_selected(&[id.into()], |_| {}).unwrap();
    assert_eq!(applied.results[0].status, CheckStatus::Skipped);
    assert!(state.borrow().writes.is_empty());

    let (dir, state, mut e) = fixture(id, watching.clone());
    assert_eq!(e.audit().unwrap().results[0].status, CheckStatus::Attention);
    assert!(!dir.path().join("App").exists());
    write_watch_record(&dir, now_secs() - 60);
    let r = e.audit().unwrap().results.remove(0);
    assert_eq!((r.status, r.detail.as_str()), (CheckStatus::Skipped, cfa::STILL_WATCHING));
    write_watch_record(&dir, now_secs() - cfa::WATCH_SECONDS + 3600);
    assert_eq!(e.audit().unwrap().results[0].status, CheckStatus::Skipped);
    write_watch_record(&dir, now_secs() + 3600);
    assert_eq!(e.audit().unwrap().results[0].status, CheckStatus::Skipped);
    assert!(state.borrow().writes.is_empty());

    write_watch_record(&dir, now_secs() - cfa::WATCH_SECONDS - 5);
    assert_eq!(e.audit().unwrap().results[0].status, CheckStatus::Attention);
    let applied = e.apply_selected(&[id.into()], |_| {}).unwrap();
    assert_eq!(applied.results[0].status, CheckStatus::Applied);
    assert_eq!(
        state.borrow().values[id],
        json!({"items": {"EnableControlledFolderAccess": 1}})
    );
    assert_eq!(e.revert(|_| {}).unwrap().results[0].status, CheckStatus::Restored);
    assert_eq!(state.borrow().values[id], watching);
}

#[test]
fn full_folder_protection_switched_off_by_someone_else_can_be_put_back() {
    let id = cfa::BLOCK;
    let watching = json!({"items": {"EnableControlledFolderAccess": 2}});
    let off = json!({"items": {"EnableControlledFolderAccess": 0}});
    let (dir, state, mut e) = fixture(id, watching.clone());
    write_watch_record(&dir, now_secs() - cfa::WATCH_SECONDS - 5);
    e.apply_selected(&[id.into()], |_| {}).unwrap();
    let full = state.borrow().values[id].clone();

    state.borrow_mut().values.insert(id.into(), off.clone());
    let seen = e.audit().unwrap().results.remove(0);
    assert_eq!(seen.status, CheckStatus::Attention);
    assert!(seen.switched_back);
    let again = e.apply_selected(&[id.into()], |_| {}).unwrap();
    assert_eq!(again.results[0].status, CheckStatus::Applied);
    assert_eq!(state.borrow().values[id], full);

    assert_eq!(e.revert(|_| {}).unwrap().results[0].status, CheckStatus::Restored);
    assert_eq!(state.borrow().values[id], watching);
    state.borrow_mut().values.insert(id.into(), off);
    let r = e.audit().unwrap().results.remove(0);
    assert_eq!((r.status, r.detail.as_str()), (CheckStatus::Skipped, cfa::NOT_WATCHED));
}

#[test]
fn switched_off_full_folder_protection_is_put_back_alone_not_with_the_watch() {
    let mode = |m: u64| json!({"items": {"EnableControlledFolderAccess": m}});
    let set = |state: &Rc<RefCell<FakeState>>, m: u64| {
        for id in [cfa::WATCH, cfa::BLOCK] {
            state.borrow_mut().values.insert(id.into(), mode(m));
        }
    };
    let (dir, state, _) = fixture(cfa::WATCH, mode(0));
    set(&state, 0);
    let mut e = reopen(&dir, &state, &[cfa::WATCH, cfa::BLOCK]);
    e.apply_selected(&[cfa::WATCH.into()], |_| {}).unwrap();
    set(&state, 2);
    write_watch_record(&dir, now_secs() - cfa::WATCH_SECONDS - 5);
    e.apply_selected(&[cfa::BLOCK.into()], |_| {}).unwrap();

    set(&state, 0);
    let report = e.audit().unwrap();
    let of = |id: &str| report.results.iter().find(|r| r.id == id).unwrap();
    assert_eq!(of(cfa::WATCH).status, CheckStatus::Skipped);
    assert_eq!(of(cfa::WATCH).detail, cfa::COVERED);
    assert_eq!(of(cfa::BLOCK).status, CheckStatus::Attention);
    assert!(of(cfa::BLOCK).switched_back);

    e.apply_selected(&[cfa::BLOCK.into()], |_| {}).unwrap();
    assert_eq!(state.borrow().values[cfa::BLOCK], mode(1));
}

#[test]
fn the_watch_week_starts_when_watching_is_applied_and_ends_when_it_is_undone() {
    let id = cfa::WATCH;
    let before = json!({"items": {"EnableControlledFolderAccess": 0}});
    let (dir, state, mut e) = fixture(id, before.clone());
    let record = dir.path().join("App/cfa-watch.json");
    assert_eq!(e.audit().unwrap().results[0].status, CheckStatus::Attention);
    assert!(!record.exists());
    e.apply_selected(&[id.into()], |_| {}).unwrap();
    assert_eq!(
        state.borrow().values[id],
        json!({"items": {"EnableControlledFolderAccess": 2}})
    );
    let started: Value = serde_json::from_slice(&fs::read(&record).unwrap()).unwrap();
    assert!(now_secs().abs_diff(started["started"].as_u64().unwrap()) < 60);
    e.revert(|_| {}).unwrap();
    assert!(!record.exists());
    assert_eq!(state.borrow().values[id], before);
}

#[test]
fn undo_forgets_the_watch_week_when_watching_was_already_turned_off() {
    let id = cfa::WATCH;
    let before = json!({"items": {"EnableControlledFolderAccess": 0}});
    let (dir, state, mut e) = fixture(id, before.clone());
    let record = dir.path().join("App/cfa-watch.json");
    e.apply_selected(&[id.into()], |_| {}).unwrap();
    assert!(record.exists());
    state.borrow_mut().values.insert(id.into(), before);
    assert_eq!(e.revert(|_| {}).unwrap().results[0].status, CheckStatus::Unchanged);
    assert!(!record.exists());
}

#[test]
fn the_watch_week_counts_from_a_recorded_start_with_injected_time() {
    use cfa::{verdict, Verdict::*, NOT_WATCHED, STILL_WATCHING, WATCH_SECONDS};
    let t = 10_000_000;
    assert_eq!(verdict(Some(t), Some(2), t + WATCH_SECONDS), Offer);
    assert_eq!(verdict(Some(t), Some(4), t + WATCH_SECONDS + 1), Wait(NOT_WATCHED));
    assert_eq!(verdict(Some(t), Some(0), t + WATCH_SECONDS + 1), Wait(NOT_WATCHED));
    assert_eq!(verdict(Some(t), Some(2), t + WATCH_SECONDS - 1), Wait(STILL_WATCHING));
    assert_eq!(verdict(Some(t), Some(2), t), Wait(STILL_WATCHING));
    assert_eq!(verdict(Some(t + 5), Some(2), t), Wait(STILL_WATCHING));
    assert_eq!(verdict(None, Some(2), t), Offer);
    assert_eq!(verdict(None, Some(4), t), Wait(NOT_WATCHED));
    assert_eq!(verdict(None, Some(0), t), Wait(NOT_WATCHED));
    assert_eq!(verdict(None, None, t), Wait(NOT_WATCHED));
}

#[test]
fn allowed_apps_are_added_one_by_one_and_undo_removes_exactly_those() {
    let id = "defender.cfa_allowed_apps";
    let a = "app:C:\\Tools\\PhotoTool.exe";
    let b = "app:D:\\Games\\helper.exe";
    let mine = "app:C:\\Program Files\\Sync\\sync.exe";
    let before = json!({"items": {a: 0, b: 0, mine: 1}});
    let (_dir, state, mut e) = fixture(id, before.clone());
    assert_eq!(e.audit().unwrap().results[0].status, CheckStatus::Attention);
    e.apply_selected(&[id.into()], |_| {}).unwrap();
    assert_eq!(state.borrow().values[id], json!({"items": {a: 1, b: 1, mine: 1}}));
    assert_eq!(e.audit().unwrap().results[0].status, CheckStatus::Compliant);
    // An allowed app the person removed by hand is not written back by undo.
    state.borrow_mut().values.insert(
        id.into(),
        json!({"items": {a: 1, b: 0, mine: 1, "app:C:\\New\\other.exe": 0}}),
    );
    assert_eq!(e.revert(|_| {}).unwrap().results[0].status, CheckStatus::Conflict);
    state
        .borrow_mut()
        .values
        .insert(id.into(), json!({"items": {a: 1, b: 1, mine: 1}}));
    assert_eq!(e.revert(|_| {}).unwrap().results[0].status, CheckStatus::Restored);
    assert_eq!(state.borrow().writes.last().unwrap().1, json!({"items": {a: 0, b: 0, mine: 1}}));
}
