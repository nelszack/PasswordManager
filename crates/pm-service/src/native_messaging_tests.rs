use super::*;

#[test]
fn validates_chrome_extension_ids() {
    let chrome = NativeBrowser::Chrome;
    assert!(validate_extension_id("abcdefghijklmnopabcdefghijklmnop", chrome).is_ok());
    assert!(validate_extension_id("too-short", chrome).is_err());
    assert!(validate_extension_id("zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz", chrome).is_err());
    assert!(validate_extension_id(FIREFOX_EXTENSION_ID, chrome).is_err());
}

#[test]
fn validates_firefox_add_on_ids_and_uses_firefox_allow_lists() {
    let firefox = NativeBrowser::Firefox;
    for valid in [
        FIREFOX_EXTENSION_ID,
        "my-addon@example.org",
        "{12345678-90ab-cdef-1234-567890abcdef}",
    ] {
        assert!(validate_extension_id(valid, firefox).is_ok(), "{valid}");
    }
    for invalid in [
        "abcdefghijklmnopabcdefghijklmnop",
        "@example.org",
        "name@",
        "bad name@example.org",
        "{12345678-90ab-cdef-1234-567890abcdeg}",
        "{12345678090ab-cdef-1234-567890abcdef}",
    ] {
        assert!(
            validate_extension_id(invalid, firefox).is_err(),
            "{invalid}"
        );
    }
    assert_eq!(
        manifest_allow_list(FIREFOX_EXTENSION_ID, firefox),
        ("allowed_extensions", json!([FIREFOX_EXTENSION_ID]))
    );
    assert_eq!(
        manifest_allow_list("abcdefghijklmnopabcdefghijklmnop", NativeBrowser::Helium),
        (
            "allowed_origins",
            json!(["chrome-extension://abcdefghijklmnopabcdefghijklmnop/"])
        )
    );
    assert_eq!(
        manifest_file_name(firefox),
        format!("{HOST_NAME}.firefox.json")
    );
    assert_eq!(
        manifest_file_name(NativeBrowser::Chrome),
        format!("{HOST_NAME}.json")
    );
    // Chrome-family installs default to the ID pinned by the manifest key.
    validate_extension_id(CHROME_EXTENSION_ID, NativeBrowser::Chrome).unwrap();
}

#[test]
fn native_manifest_directories_cover_all_platforms_and_current_platform_dispatch() {
    let base_dirs = BaseDirs::new().unwrap();
    let host_dir = Path::new("host");
    for (browser, linux, macos) in [
        (NativeBrowser::Chrome, "google-chrome", "Google/Chrome"),
        (NativeBrowser::Chromium, "chromium", "Chromium"),
        (
            NativeBrowser::Helium,
            "net.imput.helium",
            "net.imput.helium",
        ),
    ] {
        for (platform, vendor, current) in [
            (
                NativePlatform::Linux,
                Some(linux),
                cfg!(target_os = "linux"),
            ),
            (
                NativePlatform::Macos,
                Some(macos),
                cfg!(target_os = "macos"),
            ),
            (NativePlatform::Windows, None, cfg!(target_os = "windows")),
        ] {
            let expected = vendor.map_or_else(
                || host_dir.to_path_buf(),
                |vendor| {
                    base_dirs
                        .config_dir()
                        .join(vendor)
                        .join("NativeMessagingHosts")
                },
            );
            assert_eq!(
                native_manifest_dir_for(
                    base_dirs.config_dir(),
                    base_dirs.home_dir(),
                    browser,
                    host_dir,
                    platform
                ),
                expected
            );
            if current {
                assert_eq!(native_manifest_dir(&base_dirs, browser, host_dir), expected);
            }
        }
    }
}

#[test]
fn windows_registry_locations_cover_supported_browsers() {
    assert_eq!(
        windows_registry_vendor(NativeBrowser::Chrome),
        "Google\\Chrome"
    );
    assert_eq!(windows_registry_vendor(NativeBrowser::Chromium), "Chromium");
    assert_eq!(windows_registry_vendor(NativeBrowser::Helium), "Chromium");
    assert_eq!(windows_registry_vendor(NativeBrowser::Firefox), "Mozilla");
}

#[test]
fn firefox_manifests_use_mozilla_locations() {
    let (config, home, host) = (Path::new("config"), Path::new("home"), Path::new("host"));
    let dir =
        |platform| native_manifest_dir_for(config, home, NativeBrowser::Firefox, host, platform);
    assert_eq!(
        dir(NativePlatform::Linux),
        home.join(".mozilla").join("native-messaging-hosts")
    );
    assert_eq!(
        dir(NativePlatform::Macos),
        config.join("Mozilla").join("NativeMessagingHosts")
    );
    assert_eq!(dir(NativePlatform::Windows), host);
}

#[test]
fn a_copied_bridge_records_the_pm_it_opens() {
    // pm-bridge's desktop.rs reads this file to open the desktop app.
    let root = tempfile::tempdir().unwrap();
    let pm = root.path().join("pm");
    record_desktop_executable(&root.path().join(BRIDGE_BINARY), &pm).unwrap();
    let recorded: PathBuf =
        serde_json::from_slice(&fs::read(root.path().join(DESKTOP_EXECUTABLE_FILE)).unwrap())
            .unwrap();
    assert_eq!(recorded, pm);
}

#[test]
fn updating_needs_a_registered_bridge() {
    let root = tempfile::tempdir().unwrap();
    // A registration from before the bridge is not one to update.
    fs::write(root.path().join(LEGACY_HOST_BINARY), "old host").unwrap();
    let error = update_host_in(root.path()).unwrap_err();
    assert!(
        error.contains("run pm native-host install first"),
        "{error}"
    );
}
