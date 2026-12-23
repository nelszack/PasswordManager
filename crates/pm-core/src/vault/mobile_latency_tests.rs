//! Android hot paths: each fast path against the reference path it replaces,
//! plus opt-in benchmarks (`mobile_latency_benchmarks`). Synthetic data only.
use super::test_support::*;
use super::*;
use crate::benchmarks::Config;
use std::hint::black_box;

/// Runs `work` on the pre-optimization route (see `REFERENCE_PATH`).
pub(super) fn reference<T>(work: impl FnOnce() -> T) -> T {
    REFERENCE_PATH.with(|flag| flag.set(true));
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(work));
    REFERENCE_PATH.with(|flag| flag.set(false));
    result.unwrap_or_else(|panic| std::panic::resume_unwind(panic))
}

/// The JNI reply text as the adapter built it before `call_json`.
fn reference_text(api: &MobileVault, input: &str) -> Zeroizing<String> {
    reference(|| {
        let mut envelope = envelope(Some(api), api.call(input));
        let text = Zeroizing::new(envelope.to_string());
        wipe_response(&mut envelope);
        text
    })
}

/// A reply without its generation, which differs between any two replies.
fn comparable(text: &str) -> Value {
    let mut value: Value = serde_json::from_str(text).unwrap();
    assert!(
        value
            .as_object_mut()
            .unwrap()
            .remove("generation")
            .is_some()
    );
    value
}

fn session(api: &MobileVault) -> String {
    api.session().unwrap()
}

/// Logins for one site and app, with codes on some, in a file-backed vault.
fn autofill_fixture() -> (tempfile::TempDir, MobileVault) {
    let (temp, mut api) = created_vault();
    let site = "https://accounts.example.com/login";
    for i in 1..=7 {
        let user = format!("user-{i}");
        save(
            &mut api,
            &format!("Main {i}"),
            &user,
            "synthetic-secret",
            site,
        )
        .unwrap();
    }
    for (name, password, url) in [
        (
            "Port",
            "synthetic-secret",
            "https://accounts.example.com:8443",
        ),
        ("Code only", "", site),
        ("Other host", "synthetic-secret", "https://example.com"),
        ("App 1", "synthetic-secret", "https://placeholder.example"),
        ("App 2", "synthetic-secret", "https://placeholder.example"),
        ("App 3", "", "https://placeholder.example"),
    ] {
        save(&mut api, name, "synthetic-user", password, url).unwrap();
    }
    api.state()
        .with_unlocked(|vault, _| {
            for id in 11..=13 {
                vault.item_mut(id).unwrap().entry.url = Some("androidapp://com.example.app".into());
            }
            for id in [1, 3, 8, 9, 11, 13] {
                vault.set_test_totp(
                    id,
                    "otpauth://totp/Example?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ",
                );
            }
            Ok(())
        })
        .unwrap();
    (temp, api)
}

#[test]
fn login_suggestions_are_a_prefix_of_the_full_autofill_lists() {
    let (_temp, api) = autofill_fixture();
    let mut compared = 0;
    for origin in [
        "https://accounts.example.com",
        "https://accounts.example.com:8443",
        "https://example.com",
        "http://accounts.example.com",
        "androidapp://com.example.app",
        "androidapp://com.example.other",
    ] {
        for (hostname_only, otp_only) in
            [(false, false), (true, false), (false, true), (true, true)]
        {
            // Exactly what AutofillSuggestions.entries sends for this form.
            let full = if otp_only {
                json!({"op": "otp_logins", "origin": origin, "hostname_only": hostname_only})
            } else if hostname_only {
                json!({"op": "hostname_logins", "origin": origin})
            } else {
                json!({"op": "logins", "origin": origin})
            };
            let full = api.call(&full.to_string()).unwrap();
            let full = full.as_array().unwrap();
            for limit in [1, 2, 3, 5, 20] {
                let chips = api
                    .call(
                        &json!({"op": "login_suggestions", "origin": origin,
                            "hostname_only": hostname_only, "otp_only": otp_only,
                            "limit": limit, "expected_session": session(&api)})
                        .to_string(),
                    )
                    .unwrap();
                let items = chips["items"].as_array().unwrap();
                let context = format!("{origin} {hostname_only} {otp_only} {limit}");
                assert_eq!(items.len(), full.len().min(limit), "{context}");
                assert_eq!(chips["has_more"], full.len() > limit, "{context}");
                for (chip, entry) in items.iter().zip(full) {
                    for field in ["id", "name", "username", "origin"] {
                        assert_eq!(chip.get(field), entry.get(field), "{context} {field}");
                    }
                    assert!(chip.get("password").is_none() && chip.get("urls").is_none());
                }
                compared += usize::from(!full.is_empty());
            }
        }
    }
    assert!(compared > 40, "only {compared} non-empty comparisons");
}

#[test]
fn login_suggestions_are_bound_to_the_session_and_a_sane_limit() {
    let (_temp, api) = autofill_fixture();
    let request = |limit: usize, session: &str| {
        json!({"op": "login_suggestions", "origin": "https://accounts.example.com",
            "limit": limit, "expected_session": session})
        .to_string()
    };
    let current = session(&api);
    assert!(api.call(&request(0, &current)).is_err());
    assert!(api.call(&request(21, &current)).is_err());
    let stale = comparable(&api.call_json(&request(5, "another-session")));
    assert_eq!(stale["code"], "changed");
    api.lock();
    let locked = comparable(&api.call_json(&request(5, &current)));
    assert_eq!(locked["code"], "locked");
}

/// Logins with several saved origins each (ports, duplicates, wildcards,
/// other schemes), codes on some and a trashed match, for comparing the
/// bounded chip path with the full list it replaced.
fn multi_origin_vault() -> (tempfile::TempDir, MobileVault) {
    let (temp, api) = created_vault();
    let key = api.state().session.credentials().unwrap().clone();
    let entries = (1..=120)
        .map(|id| VaultEntry {
            id,
            name: format!("Synthetic {id:03}"),
            username: (id % 5 != 0).then(|| format!("person-{id}@example.invalid")),
            password: if id % 7 == 0 {
                String::new().into()
            } else {
                format!("synthetic-password-{id}").into()
            },
            url: Some(match id % 4 {
                0 => "https://shop.example.invalid/login".into(),
                1 => "https://shop.example.invalid:8443/".into(),
                2 => format!("https://other-{id}.example.invalid/"),
                _ => "http://shop.example.invalid/".into(),
            }),
            notes: None,
            created: "2026-01-01T00:00:00Z".into(),
            modified: "2026-01-01T00:00:00Z".into(),
        })
        .collect();
    let mut vault = Vault::from_entries(entries, None);
    for id in 1..=120 {
        if id % 3 == 0 {
            vault.set_test_metadata(
                id,
                ItemKind::Login,
                vec![
                    "https://shop.example.invalid:9443/a".into(),
                    "https://shop.example.invalid/again".into(),
                    "https://*.example.invalid".into(),
                    "https://SHOP.example.invalid:8443".into(),
                ],
                vec![],
            );
        }
        if id % 2 == 0 {
            vault.set_test_totp(
                id,
                "otpauth://totp/Example?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ",
            );
        }
    }
    vault.set_test_trashed(4, "2026-01-02T00:00:00Z");
    api.state().adopt(vault, key, true).unwrap();
    (temp, api)
}

#[test]
fn bounded_chip_matching_equals_the_full_choice_list_prefix() {
    let (_temp, api) = multi_origin_vault();
    let session = session(&api);
    let mut compared = 0;
    for origin in [
        "https://shop.example.invalid",
        "https://shop.example.invalid:8443",
        "https://shop.example.invalid:9443",
        "https://SHOP.example.invalid.",
        "http://shop.example.invalid",
        "https://other-2.example.invalid",
        "https://missing.example.invalid",
        "androidapp://com.example.app",
    ] {
        for (hostname_only, otp_only) in [(true, false), (false, true), (true, true)] {
            for limit in [1, 2, 7, 20] {
                let run = || {
                    let state = api.state();
                    serde_json::to_value(
                        state
                            .login_suggestions(origin, hostname_only, otp_only, limit, &session)
                            .unwrap(),
                    )
                    .unwrap()
                };
                let fast = run();
                let before = reference(run);
                let context = format!("{origin} {hostname_only} {otp_only} {limit}");
                assert_eq!(fast, before, "{context}");
                compared += usize::from(!fast["items"].as_array().unwrap().is_empty());
            }
        }
    }
    assert!(compared > 30, "only {compared} non-empty comparisons");
}

/// What a request parsed into, for comparing the two parsers.
fn fingerprint(request: &Request) -> String {
    match request {
        Request::Logins { origin } => format!("logins {origin}"),
        Request::HostnameLogins { origin } => format!("hostname {origin}"),
        Request::OtpLogins {
            origin,
            hostname_only,
            ..
        } => format!("otp {origin} {hostname_only}"),
        Request::LoginSuggestions {
            origin,
            hostname_only,
            otp_only,
            limit,
            expected_session,
        } => format!("chips {origin} {hostname_only} {otp_only} {limit} {expected_session}"),
        Request::Vault {
            command,
            expected_revision,
            expected_session,
            confirmed,
            selected,
        } => format!(
            "vault {} {expected_revision:?} {expected_session:?} {confirmed} {selected:?}",
            serde_json::to_string(command).unwrap()
        ),
        Request::Passkeys { request } => format!("passkeys {request:?}"),
        Request::PasskeyValidate { id, request } => format!("validate {id} {request}"),
        other => format!("{:?}", std::mem::discriminant(other)),
    }
}

#[test]
fn typed_request_parsing_matches_the_generic_parser() {
    let list =
        |filter: SearchFilter| json!({"op": "vault", "command": ServerCommand::List(filter)});
    let mut inputs: Vec<String> = [
        r#"{"op":"status"}"#,
        r#"{"op":"touch"}"#,
        r#"{"op":"status","extra":1}"#,
        r#"{"op":"status","data":"AAAA"}"#,
        r#"{"op":"status","data":null}"#,
        r#"{"op":"logins","origin":"https://a.example","data":"AAAA"}"#,
        r#"{"op":"status"}"#,
        r#"{"op":"logins","origin":"https://a.example"}"#,
        r#"{"op":"logins","origin":"https://a.example","origin":"https://b.example"}"#,
        r#"{"op":"logins"}"#,
        r#"{"op":"logins","origin":7}"#,
        r#"{"op":"hostname_logins","origin":"https://a.example"}"#,
        r#"{"op":"otp_logins","origin":"https://a.example","hostname_only":true}"#,
        r#"{"op":"login_suggestions","origin":"https://a.example","limit":3,"expected_session":"s"}"#,
        r#"{"op":"login_suggestions","origin":"x","hostname_only":true,"otp_only":true,"limit":20,"expected_session":"s"}"#,
        r#"{"op":"login_suggestions","origin":"x","limit":-1,"expected_session":"s"}"#,
        r#"{"op":"passkeys"}"#,
        r#"{"op":"passkeys","request":null}"#,
        r#"{"op":"passkeys","request":{"rpId":"a.example","allowCredentials":[]}}"#,
        r#"{"op":"passkey_validate","id":3,"request":{"rpId":"a.example"}}"#,
        r#"{"op":"passkey_validate","id":-3,"request":{}}"#,
        r#"{"op":"vault","command":{"operation":"list"}}"#,
        r#"{"op":"vault","command":{"operation":"list","arguments":{"query":1}}}"#,
        r#"{"op":"vault","command":"list"}"#,
        r#"{"op":"unlock","vault":"a.enc","credential":"password"}"#,
        r#"{"op":"unlock","vault":"a.enc","password":"synthetic"}"#,
        r#"{"op":"lock"}"#,
        r#"{"op":null}"#,
        r#"{"command":{"operation":"list"}}"#,
        r#"[]"#,
        r#"{"#,
        "",
    ]
    .map(str::to_owned)
    .into();
    inputs.push(list(SearchFilter::default()).to_string());
    let mut filtered = list(SearchFilter {
        query: Some("mail \"quoted\" é".into()),
        ..Default::default()
    });
    filtered["expected_session"] = json!("s");
    filtered["expected_revision"] = json!(4);
    filtered["selected"] = json!([1, 2]);
    inputs.push(filtered.to_string());
    let mut parsed = 0;
    for input in &inputs {
        for binary in [false, true] {
            let bytes = || binary.then(Binary::default);
            let fast = parse_request(input, bytes());
            let generic = parse_payload_request(input, bytes());
            match (&fast, &generic) {
                (Ok(fast), Ok(generic)) => {
                    assert_eq!(fingerprint(fast), fingerprint(generic), "{input}");
                    parsed += 1;
                }
                (Err(fast), Err(generic)) => assert_eq!(fast, generic, "{input}"),
                _ => panic!("parsers disagree on {input}"),
            }
        }
    }
    assert!(parsed > 20, "only {parsed} requests parsed");
}

#[test]
fn json_replies_match_the_generic_envelope() {
    let (_temp, api) = autofill_fixture();
    let current = session(&api);
    let requests = [
        json!({"op": "status"}),
        json!({"op": "touch"}),
        json!({"op": "vault", "command": ServerCommand::List(SearchFilter::default())}),
        json!({"op": "vault", "command": ServerCommand::List(SearchFilter::default()),
            "expected_session": "another-session"}),
        json!({"op": "vault", "command": ServerCommand::ManagementItem { id: 1, reveal: true }}),
        json!({"op": "logins", "origin": "https://accounts.example.com"}),
        json!({"op": "hostname_logins", "origin": "https://accounts.example.com"}),
        json!({"op": "otp_logins", "origin": "androidapp://com.example.app"}),
        json!({"op": "login_suggestions", "origin": "https://accounts.example.com",
            "hostname_only": true, "limit": 2, "expected_session": current}),
        json!({"op": "login", "origin": "https://accounts.example.com", "id": 1}),
        json!({"op": "passkeys"}),
        json!({"op": "passkey_validate", "id": 1, "request": {"rpId": "example.com"}}),
        json!({"op": "unknown"}),
        json!({"op": "status", "data": "%%"}),
    ];
    for request in &requests {
        let input = request.to_string();
        assert_eq!(
            comparable(&api.call_json(&input)),
            comparable(&reference_text(&api, &input)),
            "{input}"
        );
    }
    assert_eq!(
        comparable(&api.call_json("{")),
        comparable(&reference_text(&api, "{"))
    );
    api.lock();
    let input = requests[2].to_string();
    assert_eq!(
        comparable(&api.call_json(&input)),
        comparable(&reference_text(&api, &input))
    );
}

fn registration(rp: &str, user: &str) -> String {
    json!({"op": "passkey_create", "origin": format!("https://{rp}"), "request": {
        "rp": {"id": rp, "name": rp},
        "user": {"id": passkey::encode(user), "name": user, "displayName": user},
        "challenge": passkey::encode([4; 32]),
        "pubKeyCredParams": [{"type": "public-key", "alg": -7}]}})
    .to_string()
}

fn listed(api: &MobileVault, request: Option<Value>) -> Vec<u64> {
    let reply = api
        .call(&json!({"op": "passkeys", "request": request}).to_string())
        .unwrap();
    reply
        .as_array()
        .unwrap()
        .iter()
        .map(|p| p["id"].as_u64().unwrap())
        .collect()
}

/// The reference listing: every stored identity, scanned and filtered anew.
fn scanned(api: &MobileVault, rp: Option<&str>) -> Vec<u64> {
    let (identities, _) = api.state().vault().unwrap().passkey_identities();
    identities
        .into_iter()
        .filter(|(_, p)| rp.is_none_or(|rp| p.rp_id == rp))
        .map(|(id, _)| id as u64)
        .collect()
}

#[test]
fn passkey_index_matches_a_full_scan_and_follows_every_change() {
    let (_temp, mut api) = created_vault();
    save(
        &mut api,
        "Plain login",
        "user",
        "synthetic-secret",
        "https://a.example",
    )
    .unwrap();
    for (rp, user) in [
        ("a.example", "alice"),
        ("b.example", "bob"),
        ("a.example", "carol"),
    ] {
        api.call(&registration(rp, user)).unwrap();
    }
    let check = |api: &MobileVault| {
        assert_eq!(listed(api, None), scanned(api, None));
        for rp in ["a.example", "b.example", "c.example"] {
            assert_eq!(
                listed(api, Some(json!({"rpId": rp}))),
                scanned(api, Some(rp)),
                "{rp}"
            );
        }
    };
    check(&api);
    assert_eq!(scanned(&api, Some("a.example")), [2, 4]);
    assert!(listed(&api, Some(json!({}))).is_empty());
    // A new passkey and a deletion are local commits.
    api.call(&registration("b.example", "dave")).unwrap();
    check(&api);
    delete(&mut api, 3).unwrap();
    check(&api);
    // Sync applies remote state through the host, without a local commit step.
    let session = api.session();
    let host = api.host(&Ticket::new(None), None);
    block_on(
        &Ticket::new(None),
        host.with_session(session, |vault, _| {
            vault.data.items.retain(|id, _| id.0 != 2);
            Ok(())
        }),
    )
    .unwrap()
    .unwrap()
    .unwrap();
    assert!(!listed(&api, None).contains(&2));
    check(&api);
    // Excluded credentials are found through the index on registration.
    let (_, identity) = api
        .state()
        .vault()
        .unwrap()
        .passkey_identities()
        .0
        .remove(0);
    let mut excluded: Value = serde_json::from_str(&registration("a.example", "erin")).unwrap();
    excluded["request"]["excludeCredentials"] =
        json!([{"type": "public-key", "id": identity.credential_id}]);
    assert_eq!(
        api.call(&excluded.to_string()).unwrap_err(),
        "CredentialExcluded"
    );
    // The index belongs to the unlock session.
    assert!(api.state().opened.as_ref().unwrap().passkeys.is_some());
    api.lock();
    assert!(api.state().opened.is_none());
    assert!(api.call(r#"{"op":"passkeys"}"#).is_err());
}

#[test]
fn passkey_validation_checks_only_the_selected_credential_as_the_listing_did() {
    let (_temp, mut api) = created_vault();
    save(
        &mut api,
        "Plain login",
        "user",
        "synthetic-secret",
        "https://a.example",
    )
    .unwrap();
    api.call(&registration("a.example", "alice")).unwrap();
    api.call(&registration("b.example", "bob")).unwrap();
    let (_, alice) = api
        .state()
        .vault()
        .unwrap()
        .passkey_identities()
        .0
        .remove(0);
    let validate = |api: &MobileVault, id: usize, request: Value| {
        api.call(&json!({"op": "passkey_validate", "id": id, "request": request}).to_string())
    };
    let allow = |credential: &str| {
        json!({"rpId": "a.example",
        "allowCredentials": [{"type": "public-key", "id": credential}]})
    };
    for (id, request) in [
        (2, json!({"rpId": "a.example"})),
        (2, json!({"rpId": "a.example", "allowCredentials": []})),
        (2, allow(&alice.credential_id)),
        (2, json!({"rpId": "b.example"})),
        (2, allow("another-credential")),
        (3, json!({"rpId": "a.example"})),
        (1, json!({"rpId": "a.example"})),
        (99, json!({"rpId": "a.example"})),
        (2, json!({})),
    ] {
        // The old pre-consent check: the selected ID is in the filtered listing.
        let listed = listed(&api, Some(request.clone())).contains(&(id as u64));
        assert_eq!(
            validate(&api, id, request.clone()).is_ok(),
            listed,
            "{id} {request}"
        );
    }
    delete(&mut api, 2).unwrap();
    assert!(validate(&api, 2, json!({"rpId": "a.example"})).is_err());
}

#[test]
fn commands_without_deferred_work_reply_alike_with_and_without_the_runtime() {
    let (_temp, mut api) = created_vault();
    save(
        &mut api,
        "Login",
        "user",
        "synthetic-secret",
        "https://a.example",
    )
    .unwrap();
    let request =
        json!({"op": "vault", "command": ServerCommand::List(SearchFilter::default())}).to_string();
    let fast = api.call(&request).unwrap();
    assert_eq!(fast, reference(|| api.call(&request).unwrap()));
    assert_eq!(fast["items"].as_array().unwrap().len(), 1);
}

/// `matches` logins for one site among `others`, in a memory vault opened in
/// a real session (one KDF for the whole benchmark).
fn synthetic(matches: usize, others: usize) -> (tempfile::TempDir, MobileVault) {
    let (temp, api) = created_vault();
    let key = api.state().session.credentials().unwrap().clone();
    let entries = (1..=matches + others)
        .map(|id| VaultEntry {
            id,
            name: format!("Synthetic account {id:06}"),
            username: Some(format!("person-{id}@example.invalid")),
            password: format!("synthetic-password-{id:06}").into(),
            url: Some(if id <= matches {
                "https://shop.example.invalid/login".into()
            } else {
                format!("https://service-{id}.example.invalid/")
            }),
            notes: None,
            created: "2026-01-01T00:00:00Z".into(),
            modified: "2026-01-01T00:00:00Z".into(),
        })
        .collect();
    let vault = Vault::from_entries(entries, None);
    api.state().adopt(vault, key, true).unwrap();
    (temp, api)
}

/// Run with `PM_BENCH_SIZES=10,100,1000`; sizes are matching logins (autofill)
/// or stored passkeys. "before" cases take the reference path.
#[test]
#[ignore = "opt-in Android latency workload; see docs/development.md#performance-benchmarks"]
fn mobile_latency_benchmarks() {
    let config = Config::read();
    let measure = |name: &str, size: usize, operation: &mut dyn FnMut() -> usize| {
        config.measure("mobile", name, size, || (), |_| operation());
    };
    for &size in &config.sizes {
        let (_temp, api) = synthetic(size, 1000);
        let site = "https://shop.example.invalid";
        let full = json!({"op": "logins", "origin": site}).to_string();
        let hostname = json!({"op": "hostname_logins", "origin": site}).to_string();
        let chips = |hostname_only: bool| {
            json!({"op": "login_suggestions", "origin": site, "hostname_only": hostname_only,
                "limit": 20, "expected_session": session(&api)})
            .to_string()
        };
        let (exact_chips, hostname_chips) = (chips(false), chips(true));
        println!(
            "MOBILE_BENCH reply_bytes size={size} logins={} chips={}",
            api.call_json(&full).len(),
            api.call_json(&exact_chips).len()
        );
        measure("fill_logins_full_before", size, &mut || {
            reference_text(&api, &full).len()
        });
        measure("fill_logins_chips_after", size, &mut || {
            api.call_json(&exact_chips).len()
        });
        measure("fill_hostname_full_before", size, &mut || {
            reference_text(&api, &hostname).len()
        });
        measure("fill_hostname_chips_after", size, &mut || {
            api.call_json(&hostname_chips).len()
        });
        // The matcher alone, without request parsing: the full choice list
        // cut to a prefix (before) against the lazy match iterator (after).
        let current = session(&api);
        let matched = || {
            let state = api.state();
            let chips = state
                .login_suggestions(site, true, false, 20, &current)
                .unwrap();
            chips.items.len() + usize::from(chips.has_more)
        };
        measure("hostname_chip_match_before", size, &mut || {
            reference(matched)
        });
        measure("hostname_chip_match_after", size, &mut || matched());
        let list = json!({"op": "vault", "command": ServerCommand::List(SearchFilter::default())})
            .to_string();
        measure("list_page_before", size, &mut || {
            reference_text(&api, &list).len()
        });
        measure("list_page_after", size, &mut || api.call_json(&list).len());
        let status = r#"{"op":"status"}"#;
        measure("status_before", size, &mut || {
            reference_text(&api, status).len()
        });
        measure("status_after", size, &mut || api.call_json(status).len());
        measure("request_parse_before", size, &mut || {
            usize::from(parse_payload_request(black_box(&list), None).is_ok())
        });
        measure("request_parse_after", size, &mut || {
            usize::from(parse_request(black_box(&list), None).is_ok())
        });
    }
    // The first command that enters the runtime pays for building it.
    config.measure(
        "mobile",
        "runtime_cold_start",
        1,
        || (),
        |_| {
            tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .enable_all()
                .build()
                .unwrap()
        },
    );
    for &size in &config.sizes {
        let (_temp, api) = synthetic(0, 1000);
        for i in 0..size {
            api.call(&registration(
                &format!("rp-{}.example", i % 10),
                &format!("user-{i}"),
            ))
            .unwrap();
        }
        let request = json!({"rpId": "rp-3.example"});
        let passkeys = json!({"op": "passkeys", "request": request}).to_string();
        let selected = listed(&api, Some(request.clone()))[0];
        measure("passkeys_list_before", size, &mut || {
            api.state().forget_derived();
            api.call_json(&passkeys).len()
        });
        measure("passkeys_list_after", size, &mut || {
            api.call_json(&passkeys).len()
        });
        // Pre-consent check of the chosen credential (excluding network and unlock).
        measure("passkey_preconsent_before", size, &mut || {
            api.state().forget_derived();
            usize::from(listed(&api, Some(request.clone())).contains(&selected))
        });
        let validate =
            json!({"op": "passkey_validate", "id": selected, "request": request}).to_string();
        measure("passkey_preconsent_after", size, &mut || {
            api.call_json(&validate).len()
        });
    }
}
