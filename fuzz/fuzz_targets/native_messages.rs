#![no_main]
libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    pm_bridge::fuzz_message(data);
    password_manager::fuzz_support::local_protocol(data);
});
