//! `pm-bridge`, the browser's native-messaging host. It links only
//! crates/pm-bridge and its client dependencies, never the vault or service.
fn main() {
    pm_bridge::main();
}
