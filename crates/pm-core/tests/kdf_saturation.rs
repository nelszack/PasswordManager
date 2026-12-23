//! The mobile (JNI) envelope under a saturated key-derivation budget. The
//! budget is process-wide, so this binary holds a single test: nothing else
//! here derives keys while it is saturated.
#![cfg(debug_assertions)]

use pm_core::mobile::{Binary, MobileVault, envelope};
use serde_json::{Value, json};
use zeroize::Zeroizing;

const PASSWORD: &str = "Synthetic-Saturation-Password-9274!";

/// One request as the JNI binary route sends it: a password travels as key
/// bytes, and the reply is wrapped in the envelope the app reads.
fn send(api: &MobileVault, mut request: Value, password: Option<&str>) -> Value {
    if password.is_some() && request["op"] != "create" {
        request["credential"] = json!("password");
    }
    let bytes = Binary {
        data: None,
        key: password.map(|password| Zeroizing::new(password.as_bytes().to_vec())),
    };
    let result = api
        .call_binary(&request.to_string(), bytes)
        .map(|(value, _)| value);
    envelope(Some(api), result)
}

fn busy(reply: &Value, what: &str) {
    assert_eq!(reply["ok"], false, "{what}: {reply}");
    assert_eq!(reply["code"], "busy", "{what}: {reply}");
    assert!(
        reply["error"]
            .as_str()
            .unwrap()
            .contains("try again shortly"),
        "{what}: {reply}"
    );
}

#[test]
fn a_saturated_budget_is_reported_as_busy_and_keeps_the_session() {
    let directory = tempfile::tempdir().unwrap();
    let api = MobileVault::new(directory.path().to_owned()).unwrap();
    let created = send(&api, json!({"op": "create"}), Some(PASSWORD));
    assert_eq!(created["ok"], true, "{created}");
    let name = created["data"]["vault"].as_str().unwrap().to_owned();
    let session = created["session"].clone();
    assert!(session.is_string(), "the new vault is unlocked");

    let saturated = pm_core::fixtures::saturate_for_tests();
    busy(
        &send(
            &api,
            json!({"op": "rekey"}),
            Some("Replacement-Saturation-Password-6158!"),
        ),
        "rekey",
    );
    let copies = send(&api, json!({"op": "rekey_recovery"}), None);
    assert_eq!(copies["data"]["copies"], 0, "nothing changed: {copies}");
    busy(
        &send(&api, json!({"op": "backup_create"}), Some(PASSWORD)),
        "backup",
    );
    let status = send(&api, json!({"op": "status"}), None);
    assert_eq!(status["session"], session, "busy replies keep the session");
    send(&api, json!({"op": "lock"}), None);
    busy(
        &send(&api, json!({"op": "unlock", "vault": name}), Some(PASSWORD)),
        "unlock",
    );
    drop(saturated);

    let unlocked = send(&api, json!({"op": "unlock", "vault": name}), Some(PASSWORD));
    assert_eq!(unlocked["ok"], true, "{unlocked}");
    let backup = send(&api, json!({"op": "backup_create"}), Some(PASSWORD));
    assert_eq!(backup["ok"], true, "the same requests work once it frees");
}
