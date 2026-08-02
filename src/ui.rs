//! Live progress display. Hand-rolled ANSI rather than a TUI crate: one render
//! thread redrawing a fixed frame while the workers push results, which is all the
//! screen this tool needs and keeps the dependency list at one.
//!
//! Falls back to plain lines whenever stdout is not a console, so redirected runs
//! and pipes stay machine-readable.

use std::collections::VecDeque;
use std::io::Write;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::Relaxed};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

#[derive(Clone, Copy, PartialEq)]
pub enum Kind {
    Cracked,
    Keyed,
    Unsure,
    Fail,
}

impl Kind {
    fn glyph(self) -> (&'static str, &'static str) {
        match self {
            Kind::Cracked => ("✓", GREEN),
            Kind::Keyed => ("=", CYAN),
            Kind::Unsure => ("?", AMBER),
            Kind::Fail => ("✗", RED),
        }
    }
}

const GREEN: &str = "38;5;47";
const CYAN: &str = "38;5;44";
const AMBER: &str = "38;5;214";
const RED: &str = "38;5;203";
const DIM: &str = "38;5;238";
const GREY: &str = "38;5;245";

fn paint(code: &str, text: &str) -> String {
    format!("\x1b[{code}m{text}\x1b[0m")
}

fn clock(secs: u64) -> String {
    format!("{:02}:{:02}", secs / 60, secs % 60)
}

/// Console width and height, or a sane guess when we cannot ask.
#[cfg(windows)]
fn console_size() -> (usize, usize) {
    #[repr(C)]
    struct Coord {
        x: i16,
        y: i16,
    }
    #[repr(C)]
    struct Rect {
        left: i16,
        top: i16,
        right: i16,
        bottom: i16,
    }
    #[repr(C)]
    struct Info {
        size: Coord,
        cursor: Coord,
        attrs: u16,
        window: Rect,
        max: Coord,
    }
    extern "system" {
        fn GetStdHandle(which: u32) -> *mut core::ffi::c_void;
        fn GetConsoleScreenBufferInfo(h: *mut core::ffi::c_void, i: *mut Info) -> i32;
    }
    unsafe {
        let mut i = Info {
            size: Coord { x: 0, y: 0 },
            cursor: Coord { x: 0, y: 0 },
            attrs: 0,
            window: Rect { left: 0, top: 0, right: 0, bottom: 0 },
            max: Coord { x: 0, y: 0 },
        };
        if GetConsoleScreenBufferInfo(GetStdHandle(-11i32 as u32), &mut i) == 0 {
            return (100, 30);
        }
        let w = (i.window.right - i.window.left + 1).max(60) as usize;
        let h = (i.window.bottom - i.window.top + 1).max(16) as usize;
        (w, h)
    }
}

#[cfg(not(windows))]
fn console_size() -> (usize, usize) {
    (100, 30)
}

/// Enable VT sequences and UTF-8 output; false means stdout is redirected.
#[cfg(windows)]
fn console_setup() -> bool {
    extern "system" {
        fn GetStdHandle(which: u32) -> *mut core::ffi::c_void;
        fn GetConsoleMode(h: *mut core::ffi::c_void, mode: *mut u32) -> i32;
        fn SetConsoleMode(h: *mut core::ffi::c_void, mode: u32) -> i32;
        fn SetConsoleOutputCP(cp: u32) -> i32;
    }
    unsafe {
        let out = GetStdHandle(-11i32 as u32);
        let mut mode = 0;
        if GetConsoleMode(out, &mut mode) == 0 {
            return false;
        }
        SetConsoleOutputCP(65001);
        SetConsoleMode(out, mode | 0x0004) != 0
    }
}

#[cfg(not(windows))]
fn console_setup() -> bool {
    std::env::var_os("TERM").is_some() && std::env::var_os("NO_COLOR").is_none()
}

pub struct State {
    total: usize,
    threads: usize,
    started: Instant,
    counts: [AtomicUsize; 4],
    log: Mutex<VecDeque<(Kind, String, String)>>,
    stop: AtomicBool,
}

impl State {
    fn done(&self) -> usize {
        self.counts.iter().map(|c| c.load(Relaxed)).sum()
    }

    fn frame(&self, width: usize, rows: usize) -> String {
        let (w, done) = (width.min(110), self.done());
        let elapsed = self.started.elapsed().as_secs_f64();
        let rate = done as f64 / elapsed.max(0.001);
        let eta = (self.total.saturating_sub(done) as f64 / rate.max(0.001)) as u64;
        let frac = done as f64 / self.total.max(1) as f64;

        let bar_w = w.saturating_sub(34);
        let filled = (frac * bar_w as f64) as usize;
        let bar = format!(
            "{}{}",
            paint(GREEN, &"█".repeat(filled)),
            paint(DIM, &"─".repeat(bar_w.saturating_sub(filled)))
        );

        let mut f = String::from("\x1b[H");
        let rule = |c: char| paint(DIM, &c.to_string().repeat(w));
        f += &format!("\x1b[K {}\n", paint(GREEN, "crikey ── CRI USM key recovery"));
        f += &format!("\x1b[K {}\n", rule('─'));
        f += &format!(
            "\x1b[K {bar} {}\n",
            paint(GREY, &format!("{done}/{}", self.total))
        );
        f += &format!(
            "\x1b[K {}\n",
            paint(
                GREY,
                &format!(
                    "{:.0} files/s · elapsed {} · eta {} · {} threads",
                    rate,
                    clock(elapsed as u64),
                    clock(eta),
                    self.threads
                )
            )
        );
        let tally = |k: Kind, label: &str| {
            let n = self.counts[k as usize].load(Relaxed);
            format!("{} {}", paint(k.glyph().1, &n.to_string()), paint(GREY, label))
        };
        f += &format!(
            "\x1b[K {}   {}   {}   {}\n",
            tally(Kind::Cracked, "cracked"),
            tally(Kind::Keyed, "from Key.json"),
            tally(Kind::Unsure, "unverified"),
            tally(Kind::Fail, "unreadable"),
        );
        f += &format!("\x1b[K {}\n", rule('─'));

        let log = self.log.lock().unwrap();
        let name_w = w.saturating_sub(30).min(52);
        for (kind, name, detail) in log.iter().take(rows.saturating_sub(8)) {
            let (glyph, colour) = kind.glyph();
            let short: String = name.chars().take(name_w).collect();
            let pad = name_w.saturating_sub(short.chars().count());
            f += &format!(
                "\x1b[K  {} {short} {} {}\n",
                paint(colour, glyph),
                paint(DIM, &"·".repeat(pad + 1)),
                paint(GREY, detail)
            );
        }
        f += "\x1b[J"; // wipe whatever the previous frame left below
        f
    }
}

pub enum Ui {
    Plain,
    Live { state: Arc<State>, painter: Option<std::thread::JoinHandle<()>> },
}

impl Ui {
    pub fn start(total: usize, threads: usize) -> Ui {
        if !console_setup() {
            return Ui::Plain;
        }
        let state = Arc::new(State {
            total,
            threads,
            started: Instant::now(),
            counts: Default::default(),
            log: Mutex::new(VecDeque::new()),
            stop: AtomicBool::new(false),
        });
        print!("\x1b[?1049h\x1b[?25l\x1b[2J"); // alternate screen, no cursor
        let _ = std::io::stdout().flush();
        let s = state.clone();
        let painter = std::thread::spawn(move || {
            let (w, h) = console_size();
            while !s.stop.load(Relaxed) {
                let mut out = std::io::stdout().lock();
                let _ = out.write_all(s.frame(w, h).as_bytes());
                let _ = out.flush();
                std::thread::sleep(Duration::from_millis(33));
            }
        });
        Ui::Live { state, painter: Some(painter) }
    }

    pub fn line(&self, kind: Kind, name: &str, detail: &str) {
        match self {
            Ui::Plain => {
                let tag = match kind {
                    Kind::Cracked => "[ok]    ",
                    Kind::Keyed => "[key]   ",
                    Kind::Unsure => "[unsure]",
                    Kind::Fail => "[fail]  ",
                };
                println!("{tag} {name}: {detail}");
            }
            Ui::Live { state, .. } => {
                state.counts[kind as usize].fetch_add(1, Relaxed);
                let mut log = state.log.lock().unwrap();
                log.push_front((kind, name.to_string(), detail.to_string()));
                log.truncate(40);
            }
        }
    }

    /// Leave the alternate screen so the caller's summary lands on the real one.
    pub fn finish(&mut self) {
        if let Ui::Live { state, painter } = self {
            state.stop.store(true, Relaxed);
            if let Some(p) = painter.take() {
                let _ = p.join();
            }
            print!("\x1b[?25h\x1b[?1049l");
            let _ = std::io::stdout().flush();
        }
    }

    pub fn colour(&self, code: &str, text: &str) -> String {
        match self {
            Ui::Plain => text.to_string(),
            Ui::Live { .. } => paint(code, text),
        }
    }
}

pub const OK: &str = GREEN;
pub const WARN: &str = AMBER;
pub const SOFT: &str = GREY;
