//! Driver for scripts/benchmark_ipc.cjs; only synthetic profiles are supported.
use password_manager::{client::AuthenticatedClient, types::*};
use std::{
    sync::{Arc, Barrier, Mutex},
    time::Instant,
};
use zeroize::Zeroizing;

fn row(name: &str, samples: Vec<u128>) -> serde_json::Value {
    let mut sorted = samples.clone();
    sorted.sort_unstable();
    let q = |percent: usize| sorted[(sorted.len() * percent).div_ceil(100) - 1];
    serde_json::json!({"name": name, "unit": "ns/op", "median_ns": q(50), "p95_ns": q(95), "p99_ns": q(99), "samples_ns": samples})
}

fn main() {
    assert!(
        std::env::var("PM_DATA_DIR")
            .unwrap()
            .contains("pm-ipc-bench-")
    );
    let args: Vec<_> = std::env::args().collect();
    let port: u16 = args[1].parse().unwrap();
    let count: usize = args[2].parse().unwrap();
    let encrypted = std::fs::read(&args[3]).unwrap();
    // Encrypted format 3 (docs/storage-log.md): magic, format, kind, then the
    // key block: KDF profile, credential generation (8 bytes), salt (16 bytes)…
    // Profile 1 is Argon2id with 64 MiB, 3 passes and 4 lanes.
    assert_eq!(&encrypted[..8], b"PMVAULT\0");
    assert_eq!(encrypted[8], 3, "vault format 3 required");
    assert_eq!(encrypted[10], 1, "password KDF required");
    let salt = &encrypted[19..35];
    let params = argon2::Params::new(64 * 1024, 3, 4, Some(32)).unwrap();
    let kdf = argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params);
    let password = Zeroizing::new(args[4].clone());
    let mut key = Zeroizing::new([0u8; 32]);
    let mut kdf_times = Vec::new();
    for _ in 0..5 {
        let start = Instant::now();
        kdf.hash_password_into(password.as_bytes(), salt, &mut *key)
            .unwrap();
        kdf_times.push(start.elapsed().as_nanos());
    }
    let mut rows = vec![row("argon2id_production", kdf_times)];
    // One-shot connections (the CLI), then one persistent channel per client
    // thread (the desktop app and native host).
    for (concurrency, persistent) in [(1, false), (4, false), (1, true), (4, true)] {
        let times = Arc::new(Mutex::new(Vec::new()));
        let barrier = Arc::new(Barrier::new(concurrency));
        std::thread::scope(|scope| {
            for lane in 0..concurrency {
                let times = times.clone();
                let barrier = barrier.clone();
                scope.spawn(move || {
                    let client = AuthenticatedClient::new(port);
                    let client = if persistent {
                        client.persistent()
                    } else {
                        client
                    };
                    client.request_response(ServerCommand::Status).unwrap();
                    barrier.wait();
                    let mut measured = Vec::new();
                    for i in 0..count / concurrency {
                        let command = match (i + lane) % 3 {
                            0 => ServerCommand::Status,
                            1 => ServerCommand::List(SearchFilter::default()),
                            _ => ServerCommand::Get {
                                target: Target::Id(1),
                                copy_timeout: 0,
                                reveal_secrets: false,
                            },
                        };
                        let start = Instant::now();
                        assert_eq!(client.request_response(command).unwrap().code, 0);
                        measured.push(start.elapsed().as_nanos());
                    }
                    times.lock().unwrap().extend(measured);
                });
            }
        });
        rows.push(row(
            &format!(
                "rpc_mixed_{concurrency}_lanes{}",
                if persistent { "_persistent" } else { "" }
            ),
            Arc::try_unwrap(times).unwrap().into_inner().unwrap(),
        ));
    }
    println!("{}", serde_json::to_string(&rows).unwrap());
}
