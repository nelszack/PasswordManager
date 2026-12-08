//! Opt-in desktop frame benchmarks; run them with `npm run bench -- --suite desktop`.
//!
//! Frames follow the Iced runtime loop with one retained renderer and widget cache:
//! an input event reaches the interface built for the previous frame; only when it
//! (or a synthetic control such as a keystroke in a text input) produces messages
//! does the app update, recompute its subscriptions, rebuild its view and lay it out.
//! Then the frame is drawn and rasterized by the software renderer. Fixture
//! construction and three warmup frames are excluded.
use super::*;
use iced::{
    Rectangle, Size,
    advanced::{
        mouse,
        renderer::{self, Headless},
    },
    widget::text_editor,
};
use iced_runtime::user_interface::{Cache, UserInterface};
use std::{hint::black_box, io::Write};

const PHASES: [&str; 7] = [
    "input",
    "update",
    "view",
    "layout",
    "draw",
    "rasterize",
    "response",
];
const EVENTS: [&str; 5] = ["search", "editor", "scroll", "selection", "heartbeat"];
const WIDTHS: [u32; 2] = [480, 1440];
const HEIGHT: u32 = 800;
const WARMUP: usize = 3;
const QUERIES: [&str; 10] = [
    "a",
    "ac",
    "acc",
    "acco",
    "accou",
    "account",
    "account ",
    "account 0",
    "account 00",
    "account 000",
];

fn samples() -> usize {
    std::env::var("PM_BENCH_SAMPLES").map_or(9, |value| value.parse().expect("invalid samples"))
}

/// One JSON record per case, in the format of `crate::benchmarks::Config::measure`.
fn report(name: &str, size: usize, samples: &[f64]) {
    let mut sorted = samples.to_vec();
    sorted.sort_by(f64::total_cmp);
    let record = serde_json::json!({
        "schema_version": 1, "suite": "desktop", "name": name, "size": size,
        "unit": "ns/op", "samples": samples.len(), "iterations_per_sample": 1,
        "median_ns": (sorted[(sorted.len() - 1) / 2] + sorted[sorted.len() / 2]) / 2.0,
        "p95_ns": sorted[(sorted.len() * 95).div_ceil(100) - 1], "min_ns": sorted[0],
        "sample_means_ns": samples, "optimized": !cfg!(debug_assertions),
    });
    println!("BENCH {record}");
    if let Ok(path) = std::env::var("PM_BENCH_OUTPUT") {
        let mut file = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
            .expect("benchmark output");
        writeln!(file, "{record}").expect("write benchmark output");
    }
}

fn synthetic_items(range: std::ops::RangeInclusive<usize>) -> Vec<ItemSummary> {
    range
        .map(|id| ItemSummary {
            name: format!("Account {id:05}"),
            username: Some(format!("user{id}@example.test")),
            urls: vec![format!("https://site{id}.example.test")],
            tags: vec![format!("team{}", id % 8)],
            favorite: id % 17 == 0,
            ..tests::summary(id)
        })
        .collect()
}

/// An unlocked, idle app showing `count` synthetic items, prepared for `event`.
fn fixture(count: usize, width: u32, event: &str) -> (App, Reply) {
    let mut app = tests::app();
    app.connection.running = true;
    app.connection.session = Some("synthetic-session".into());
    app.request_state = RequestState::Idle;
    app.notice.clear();
    app.ui.width = width as f32;
    app.ui.height = HEIGHT as f32;
    app.replace_items(synthetic_items(1..=count));
    match event {
        "editor" => {
            app.vault.editor = Editor::new(Draft {
                name: "Synthetic draft".into(),
                notes: text_editor::Content::new(),
                ..Default::default()
            });
        }
        "selection" => app.vault.selection = Some(Selection::default()),
        _ => {}
    }
    let heartbeat = tests::reply(
        ResponsePayload::Status(password_manager::protocol::ServerStatus::new(false, None)),
        Some("synthetic-session"),
    );
    app.connection.status_record = connection::StatusRecord::of(&heartbeat);
    (app, heartbeat)
}

/// The message a control would produce for frame `frame` of `event`, if any.
fn synthetic(
    event: &str,
    frame: usize,
    count: usize,
    app: &App,
    heartbeat: &Reply,
) -> Vec<Message> {
    match event {
        "search" => vec![Message::Search(QUERIES[frame % QUERIES.len()].into())],
        "editor" => vec![Message::Name(format!("Synthetic draft {frame}"))],
        "selection" => vec![Message::SelectItem(frame % count + 1)],
        "heartbeat" => vec![Message::StatusEvent(
            app.connection.endpoint,
            backend::StatusEvent::Record(Box::new(heartbeat.clone())),
        )],
        _ => Vec::new(),
    }
}

#[test]
#[ignore = "opt-in retained GUI performance measurements; run npm run bench"]
fn performance_benchmarks() {
    use renderer::Renderer as _;
    super::render_tests::load_icon_font();
    let config = crate::benchmarks::Config::read();
    let samples = samples();
    for &count in &config.sizes {
        for width in WIDTHS {
            for event in EVENTS {
                let (mut app, heartbeat) = fixture(count, width, event);
                let size = Size::new(width as f32, HEIGHT as f32);
                let viewport = Rectangle::with_size(size);
                let theme = app.theme();
                let style = renderer::Style {
                    text_color: theme.palette().text,
                };
                // The pointer rests over the item list in both layouts.
                let cursor = mouse::Cursor::Available(iced::Point::new(150.0, 550.0));
                let mut renderer = iced::Renderer::new(iced::Font::DEFAULT, iced::Pixels(16.0));
                let mut ui = UserInterface::build(app.view(), size, Cache::new(), &mut renderer);
                let mut values: [Vec<f64>; 7] = Default::default();
                for frame in 0..samples + WARMUP {
                    let mut messages = synthetic(event, frame, count, &app, &heartbeat);
                    let start = Instant::now();
                    if event == "scroll" {
                        let wheel = iced::Event::Mouse(mouse::Event::WheelScrolled {
                            delta: mouse::ScrollDelta::Lines { x: 0.0, y: -3.0 },
                        });
                        ui.update(
                            &[wheel],
                            cursor,
                            &mut renderer,
                            &mut iced::advanced::clipboard::Null,
                            &mut messages,
                        );
                    }
                    let input = Instant::now();
                    let (mut updated, mut viewed, mut laid_out) = (input, input, input);
                    if !messages.is_empty() {
                        let cache = ui.into_cache();
                        for message in messages {
                            drop(black_box(app.update(message)));
                        }
                        drop(black_box(app.subscription()));
                        updated = Instant::now();
                        let element = black_box(app.view());
                        viewed = Instant::now();
                        ui = UserInterface::build(element, size, cache, &mut renderer);
                        laid_out = Instant::now();
                    }
                    renderer.reset(viewport);
                    let mut redraw = Vec::new();
                    ui.update(
                        &[iced::Event::Window(iced::window::Event::RedrawRequested(
                            Instant::now(),
                        ))],
                        cursor,
                        &mut renderer,
                        &mut iced::advanced::clipboard::Null,
                        &mut redraw,
                    );
                    ui.draw(&mut renderer, &theme, &style, cursor);
                    let drawn = Instant::now();
                    black_box(Headless::screenshot(
                        &mut renderer,
                        Size::new(width, HEIGHT),
                        1.0,
                        theme.palette().background,
                    ));
                    let rasterized = Instant::now();
                    if frame >= WARMUP {
                        for (target, duration) in values.iter_mut().zip([
                            input - start,
                            updated - input,
                            viewed - updated,
                            laid_out - viewed,
                            drawn - laid_out,
                            rasterized - drawn,
                            laid_out - start,
                        ]) {
                            target.push(duration.as_nanos().max(1) as f64);
                        }
                    }
                }
                for (phase, values) in PHASES.into_iter().zip(values) {
                    report(&format!("gui_{event}_{width}_{phase}"), count, &values);
                }
            }
        }
    }
}

/// The list request a vault makes after unlocking, against a real in-process server
/// in a sandboxed child: `gui_first_list` ends when the first items are laid out,
/// `gui_full_list` when every item is loaded. The unlock's key derivation is excluded.
#[test]
#[ignore = "opt-in GUI list loading measurements; run npm run bench"]
fn list_loading_performance_benchmarks() {
    use super::flow_tests::{Flow, create_vault, import_logins, sandboxed_test};
    use renderer::Renderer as _;
    sandboxed_test(
        "gui::benchmarks::list_loading_performance_benchmarks",
        || {
            super::render_tests::load_icon_font();
            let config = crate::benchmarks::Config::read();
            let samples = samples();
            let mut sizes = config.sizes.clone();
            sizes.sort_unstable();
            let mut flow = Flow::start();
            create_vault(&mut flow);
            let mut stored = 0;
            for count in sizes {
                import_logins(&flow, stored + 1..=count);
                stored = count;
                let size = Size::new(1440.0, HEIGHT as f32);
                let mut renderer = iced::Renderer::new(iced::Font::DEFAULT, iced::Pixels(16.0));
                let (mut first, mut full) = (Vec::new(), Vec::new());
                for sample in 0..samples + 2 {
                    flow.app.replace_items(Vec::new());
                    flow.app.ui.width = size.width;
                    flow.app.ui.height = size.height;
                    let start = Instant::now();
                    let task = flow.app.load_items();
                    flow.queue(task);
                    flow.settle_until(|app| !app.vault.items.is_empty());
                    renderer.reset(Rectangle::with_size(size));
                    drop(black_box(UserInterface::build(
                        flow.app.view(),
                        size,
                        Cache::new(),
                        &mut renderer,
                    )));
                    let shown = Instant::now();
                    flow.settle();
                    let loaded = Instant::now();
                    assert_eq!(flow.app.vault.items.len(), count, "{}", flow.app.notice);
                    if sample >= 2 {
                        first.push((shown - start).as_nanos() as f64);
                        full.push((loaded - start).as_nanos() as f64);
                    }
                }
                report("gui_first_list", count, &first);
                report("gui_full_list", count, &full);
            }
        },
    );
}

/// Unlocking a key-file vault until its first items are laid out, against a real
/// in-process server in a sandboxed child. The window rebuilds and lays out its
/// view after every message, as the Iced loop does. A key file keeps Argon2 key
/// derivation out of the time. `gui_unlock_first_list` is the whole span and
/// `gui_unlock_first_reply` the wait for the first reply to reach the app.
#[test]
#[ignore = "opt-in GUI unlock measurements; run npm run bench"]
fn unlock_loading_performance_benchmarks() {
    use super::flow_tests::{Flow, import_logins_as, sandboxed_test};
    use renderer::Renderer as _;
    sandboxed_test(
        "gui::benchmarks::unlock_loading_performance_benchmarks",
        || {
            super::render_tests::load_icon_font();
            let config = crate::benchmarks::Config::read();
            let samples = samples();
            let mut sizes = config.sizes.clone();
            sizes.sort_unstable();
            let home = std::env::var_os(if cfg!(windows) { "USERPROFILE" } else { "HOME" })
                .expect("sandboxed home");
            let key = std::path::Path::new(&home)
                .join("bench.key")
                .to_string_lossy()
                .into_owned();
            let mut flow = Flow::start();
            let client = flow.app.connection.client.clone();
            let created = client
                .request_response(ServerCommand::New(PasswordType::Key(key.clone())))
                .expect("create vault");
            let ResponsePayload::Vault(reference) = created.payload else {
                panic!("no vault created: {}", created.error_message());
            };
            let file = reference.vault_file;
            let size = Size::new(1440.0, HEIGHT as f32);
            let mut renderer = iced::Renderer::new(iced::Font::DEFAULT, iced::Pixels(16.0));
            let mut lay_out = |app: &App| {
                renderer.reset(Rectangle::with_size(size));
                drop(black_box(UserInterface::build(
                    app.view(),
                    size,
                    Cache::new(),
                    &mut renderer,
                )));
            };
            let mut stored = 0;
            for count in sizes {
                client.request(ServerCommand::Lock(true)).expect("lock");
                let unlocked = client
                    .request_response(ServerCommand::Unlock(UnlockInfo {
                        key: PasswordType::Key(key.clone()),
                        timeout: 0,
                        vault_file: Some(file.clone()),
                    }))
                    .expect("unlock");
                assert_eq!(unlocked.code, 0, "{}", unlocked.error_message());
                import_logins_as(&client, unlocked.session_id, stored + 1..=count);
                stored = count;
                let (mut first, mut reply) = (Vec::new(), Vec::new());
                for sample in 0..samples + 2 {
                    client.request(ServerCommand::Lock(true)).expect("lock");
                    let task = flow.app.status();
                    flow.queue(task);
                    flow.settle();
                    assert!(flow.app.connection.session.is_none());
                    flow.app.replace_items(Vec::new());
                    flow.app.ui.width = size.width;
                    flow.app.ui.height = size.height;
                    flow.app.connection.key_path = key.clone().into();
                    flow.app.connection.vault = Some(file.clone());
                    let start = Instant::now();
                    let task = flow.app.update(Message::Unlock);
                    flow.queue(task);
                    lay_out(&flow.app);
                    let mut replied = None;
                    while flow.app.vault.items.is_empty() {
                        let message = flow.next_message();
                        replied.get_or_insert_with(Instant::now);
                        let task = flow.app.update(message);
                        flow.queue(task);
                        lay_out(&flow.app);
                    }
                    let shown = Instant::now();
                    flow.settle();
                    assert_eq!(flow.app.vault.items.len(), count, "{}", flow.app.notice);
                    if sample >= 2 {
                        first.push((shown - start).as_nanos() as f64);
                        reply.push((replied.unwrap_or(shown) - start).as_nanos() as f64);
                    }
                }
                report("gui_unlock_first_list", count, &first);
                report("gui_unlock_first_reply", count, &reply);
            }
        },
    );
}
