//! niello-greeter — a method-aware greetd greeter for Niello.
//!
//! Shipped alongside the niello-settings CLI (same crate, same
//! release). greetd runs this as its [default_session] command. It
//! reads the login method exactly as the CLI maintains it:
//!
//!   - an [initial_session] section in /etc/greetd/config.toml means
//!     `none` (autologin). greetd runs that session itself at boot,
//!     so reaching this greeter with `none` set means a logout —
//!     hand over to the full greeter.
//!   - the managed pam_duo line active in /etc/pam.d/greetd means
//!     `duo`: start the greetd auth session immediately, let
//!     pam_duo fire its push, and start the desktop session on
//!     success. No keyboard interaction at the machine at all.
//!   - anything else (`password`, mixed, unreadable) means the full
//!     greeter should run: hand over to it untouched.
//!
//! Hand-over is an exec of the fallback greeter launch script, so
//! this process *becomes* the stock greeter with the same PID and
//! environment greetd gave it. Every failure in the Duo path —
//! a denied or timed-out push, a PAM prompt this greeter cannot
//! answer (a passcode request, a password prompt), any IPC error —
//! also lands in the fallback greeter. The Duo path can therefore
//! never lock anyone out: worst case it behaves like the stock
//! greeter, just a few seconds later.
//!
//! The greetd IPC protocol (greetd-ipc(7)): a Unix socket named by
//! $GREETD_SOCK; each message is a u32 length in native byte order
//! followed by that many bytes of UTF-8 JSON.

use std::env;
use std::fs;
use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

/// The pam_duo line the CLI manages in /etc/pam.d/greetd. Must match
/// MANAGED_LINE in main.rs; the commented form the CLI writes is
/// "# niello-settings: " + this line, which never compares equal
/// after trimming, so an exact trimmed comparison separates the
/// active (duo) state from the commented (password) state.
const MANAGED_LINE: &str = "auth sufficient pam_duo.so conf=/etc/duo/pam_duo.conf";

const GREETD_CONF: &str = "etc/greetd/config.toml";
const GREETD_PAM: &str = "etc/pam.d/greetd";
const PASSWD: &str = "etc/passwd";

const DEFAULT_FALLBACK: &str = "/etc/greetd/noctalia-greeter-launch.sh";
const DEFAULT_SESSION: &str = "niri-session";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LoginMethod {
    /// [initial_session] present: autologin, greetd handles boot.
    None,
    /// Managed pam_duo line active in the greetd PAM file.
    Duo,
    /// Anything else readable: the password stack decides.
    Password,
    /// The greetd PAM file could not be read at all.
    Unknown,
}

/// True when the greetd config carries an [initial_session] section
/// (the CLI's `none` state). Comment lines never count.
fn has_initial_session(greetd_cfg: &str) -> bool {
    greetd_cfg.lines().any(|line| {
        let t = line.trim();
        !t.starts_with('#') && t.starts_with("[initial_session]")
    })
}

/// True when the managed pam_duo line is active (not commented) in
/// the given PAM file contents.
fn pam_duo_active(pam_contents: &str) -> bool {
    pam_contents
        .lines()
        .any(|line| line.trim() == MANAGED_LINE)
}

/// Decide the login method from file contents, mirroring the CLI's
/// login_status decision for the states the CLI can produce. The
/// greeter keys its Duo decision on /etc/pam.d/greetd alone: that
/// file *is* the stack greetd will run, so it is the ground truth
/// for whether a push will fire.
fn detect_method(greetd_cfg: Option<&str>, greetd_pam: Option<&str>) -> LoginMethod {
    if let Some(cfg) = greetd_cfg {
        if has_initial_session(cfg) {
            return LoginMethod::None;
        }
    }
    match greetd_pam {
        Some(pam) if pam_duo_active(pam) => LoginMethod::Duo,
        Some(_) => LoginMethod::Password,
        None => LoginMethod::Unknown,
    }
}

/// The first regular user (uid 1000) named in a passwd file's
/// contents — the machine's primary account on a Niello install.
fn primary_user(passwd_contents: &str) -> Option<String> {
    passwd_contents.lines().find_map(|line| {
        let mut fields = line.split(':');
        let name = fields.next()?;
        let _pw = fields.next()?;
        let uid: u32 = fields.next()?.parse().ok()?;
        if uid == 1000 && !name.is_empty() {
            Some(name.to_string())
        } else {
            None
        }
    })
}

fn log(msg: &str) {
    eprintln!("niello-greeter: {msg}");
}

/// Replace this process with the fallback greeter. Returns only on
/// failure, in which case there is nothing sensible left but to
/// exit and let greetd report the dead greeter.
fn exec_fallback(fallback: &str) -> ! {
    let err = Command::new("/bin/bash").arg(fallback).exec();
    log(&format!("cannot exec fallback greeter {fallback}: {err}"));
    std::process::exit(1);
}

// ----------------------------------------------------------------
// Minimal JSON for the greetd IPC messages. Requests are built from
// fixed templates with escaped string values; responses are read
// with a small field scanner — greetd's serializer emits flat
// objects with string values, which is all we need to read.

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

/// Extract a string field from a flat JSON object. Returns None when
/// the field is absent or not a string.
fn json_string_field(json: &str, key: &str) -> Option<String> {
    let needle = format!("\"{key}\"");
    let at = json.find(&needle)? + needle.len();
    let rest = json[at..].trim_start();
    let rest = rest.strip_prefix(':')?.trim_start();
    let mut chars = rest.char_indices();
    if chars.next()?.1 != '"' {
        return None;
    }
    let mut out = String::new();
    let mut escaped = false;
    for (_, c) in chars {
        if escaped {
            match c {
                'n' => out.push('\n'),
                'r' => out.push('\r'),
                't' => out.push('\t'),
                'u' => {
                    // Fixed-width unicode escapes do not occur in the
                    // fields we read (type tags); keep the raw text.
                    out.push('u');
                }
                other => out.push(other),
            }
            escaped = false;
        } else if c == '\\' {
            escaped = true;
        } else if c == '"' {
            return Some(out);
        } else {
            out.push(c);
        }
    }
    None
}

// ----------------------------------------------------------------
// greetd IPC client.

struct Ipc {
    stream: UnixStream,
}

impl Ipc {
    fn connect() -> Result<Ipc, String> {
        let sock = env::var("GREETD_SOCK")
            .map_err(|_| "GREETD_SOCK is not set (not running under greetd?)".to_string())?;
        let stream = UnixStream::connect(&sock)
            .map_err(|e| format!("cannot connect to greetd socket {sock}: {e}"))?;
        // pam_duo blocks inside greetd's worker until the push is
        // approved, denied or times out (Duo allows roughly a
        // minute); allow generous headroom before giving up.
        stream
            .set_read_timeout(Some(Duration::from_secs(300)))
            .map_err(|e| format!("cannot set read timeout: {e}"))?;
        stream
            .set_write_timeout(Some(Duration::from_secs(30)))
            .map_err(|e| format!("cannot set write timeout: {e}"))?;
        Ok(Ipc { stream })
    }

    fn send(&mut self, json: &str) -> Result<(), String> {
        let len = (json.len() as u32).to_ne_bytes();
        self.stream
            .write_all(&len)
            .and_then(|_| self.stream.write_all(json.as_bytes()))
            .and_then(|_| self.stream.flush())
            .map_err(|e| format!("cannot send to greetd: {e}"))
    }

    fn recv(&mut self) -> Result<String, String> {
        let mut len_buf = [0u8; 4];
        self.stream
            .read_exact(&mut len_buf)
            .map_err(|e| format!("cannot read from greetd: {e}"))?;
        let len = u32::from_ne_bytes(len_buf) as usize;
        if len > 1_048_576 {
            return Err(format!("implausible greetd message length {len}"));
        }
        let mut buf = vec![0u8; len];
        self.stream
            .read_exact(&mut buf)
            .map_err(|e| format!("cannot read from greetd: {e}"))?;
        String::from_utf8(buf).map_err(|_| "greetd sent non-UTF-8 JSON".to_string())
    }

    fn cancel(&mut self) {
        let _ = self.send("{\"type\":\"cancel_session\"}");
    }
}

/// Run the Duo auth conversation. Ok means the session start was
/// accepted and this process should simply exit; greetd starts the
/// session once the greeter terminates. Err describes why the Duo
/// path was abandoned — the caller falls back to the full greeter.
fn run_duo(user: &str, session_cmd: &[String]) -> Result<(), String> {
    let mut ipc = Ipc::connect()?;
    ipc.send(&format!(
        "{{\"type\":\"create_session\",\"username\":\"{}\"}}",
        json_escape(user)
    ))?;

    // The auth conversation: pam_duo with autopush emits info
    // messages while it waits for the push and never asks a
    // question. Answer informational messages with an empty
    // response; anything that actually asks for input (visible or
    // secret) is beyond this greeter — cancel and hand over.
    loop {
        let msg = ipc.recv()?;
        match json_string_field(&msg, "type").as_deref() {
            Some("auth_message") => {
                match json_string_field(&msg, "auth_message_type").as_deref() {
                    Some("info") | Some("error") => {
                        ipc.send("{\"type\":\"post_auth_message_response\",\"response\":null}")?;
                    }
                    other => {
                        ipc.cancel();
                        return Err(format!(
                            "unanswerable auth prompt (type {other:?}); handing over"
                        ));
                    }
                }
            }
            Some("success") => break,
            Some("error") => {
                let desc = json_string_field(&msg, "description")
                    .unwrap_or_else(|| "unknown error".to_string());
                return Err(format!("greetd refused the session: {desc}"));
            }
            other => {
                ipc.cancel();
                return Err(format!("unexpected greetd response type {other:?}"));
            }
        }
    }

    let cmd_json = session_cmd
        .iter()
        .map(|arg| format!("\"{}\"", json_escape(arg)))
        .collect::<Vec<_>>()
        .join(",");
    ipc.send(&format!(
        "{{\"type\":\"start_session\",\"cmd\":[{cmd_json}],\"env\":[]}}"
    ))?;
    let msg = ipc.recv()?;
    match json_string_field(&msg, "type").as_deref() {
        Some("success") => Ok(()),
        other => Err(format!("start_session not accepted (response {other:?})")),
    }
}

// ----------------------------------------------------------------

struct Args {
    user: Option<String>,
    fallback: String,
    session_cmd: Vec<String>,
    root: PathBuf,
}

fn parse_args() -> Args {
    let mut args = Args {
        user: None,
        fallback: DEFAULT_FALLBACK.to_string(),
        session_cmd: vec![DEFAULT_SESSION.to_string()],
        root: env::var_os("NIELLO_SETTINGS_ROOT")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("/")),
    };
    let mut it = env::args().skip(1);
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--user" => args.user = it.next(),
            "--fallback" => {
                if let Some(v) = it.next() {
                    args.fallback = v;
                }
            }
            "--session" => {
                if let Some(v) = it.next() {
                    args.session_cmd = v.split_whitespace().map(str::to_string).collect();
                }
            }
            "--root" => {
                if let Some(v) = it.next() {
                    args.root = PathBuf::from(v);
                }
            }
            "--version" => {
                println!("niello-greeter {}", env!("CARGO_PKG_VERSION"));
                std::process::exit(0);
            }
            other => log(&format!("ignoring unknown argument {other}")),
        }
    }
    if args.session_cmd.is_empty() {
        args.session_cmd = vec![DEFAULT_SESSION.to_string()];
    }
    args
}

fn read_opt(path: &Path) -> Option<String> {
    fs::read_to_string(path).ok()
}

fn main() {
    let args = parse_args();
    let root = args.root.as_path();

    let user = args
        .user
        .or_else(|| env::var("NIELLO_GREETER_USER").ok())
        .or_else(|| read_opt(&root.join(PASSWD)).and_then(|pw| primary_user(&pw)));
    let user = match user {
        Some(u) => u,
        None => {
            log("cannot determine the primary user; handing over");
            exec_fallback(&args.fallback);
        }
    };

    let cfg = read_opt(&root.join(GREETD_CONF));
    let pam = read_opt(&root.join(GREETD_PAM));
    match detect_method(cfg.as_deref(), pam.as_deref()) {
        LoginMethod::Duo => {
            log(&format!(
                "login method is duo; starting push auth for {user}"
            ));
            match run_duo(&user, &args.session_cmd) {
                Ok(()) => {
                    log("auth succeeded; session starting");
                    std::process::exit(0);
                }
                Err(why) => {
                    log(&format!("duo path abandoned: {why}"));
                    exec_fallback(&args.fallback);
                }
            }
        }
        method => {
            log(&format!(
                "login method is {method:?}; handing over to the full greeter"
            ));
            exec_fallback(&args.fallback);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const CFG_STOCK: &str = "[terminal]\nvt = 1\n\n[default_session]\ncommand = \"/usr/local/bin/niello-greeter\"\nuser = \"greeter\"\n";
    const CFG_AUTO: &str = "[terminal]\nvt = 1\n\n[default_session]\ncommand = \"x\"\nuser = \"greeter\"\n\n[initial_session]\ncommand = \"niri-session\"\nuser = \"gabriel\"\n";
    const PAM_DUO: &str = "#%PAM-1.0\nauth sufficient pam_duo.so conf=/etc/duo/pam_duo.conf\nauth       substack    system-auth\n";
    const PAM_PASSWORD: &str = "#%PAM-1.0\n# niello-settings: auth sufficient pam_duo.so conf=/etc/duo/pam_duo.conf\nauth       substack    system-auth\n";

    #[test]
    fn method_duo_when_line_active() {
        assert_eq!(
            detect_method(Some(CFG_STOCK), Some(PAM_DUO)),
            LoginMethod::Duo
        );
    }

    #[test]
    fn method_password_when_line_commented() {
        assert_eq!(
            detect_method(Some(CFG_STOCK), Some(PAM_PASSWORD)),
            LoginMethod::Password
        );
    }

    #[test]
    fn method_none_when_initial_session_present() {
        assert_eq!(
            detect_method(Some(CFG_AUTO), Some(PAM_DUO)),
            LoginMethod::None
        );
    }

    #[test]
    fn method_unknown_without_pam_file() {
        assert_eq!(detect_method(Some(CFG_STOCK), None), LoginMethod::Unknown);
        assert_eq!(detect_method(None, None), LoginMethod::Unknown);
    }

    #[test]
    fn commented_initial_session_does_not_count() {
        let cfg = "#[initial_session]\n[default_session]\n";
        assert!(!has_initial_session(cfg));
    }

    #[test]
    fn primary_user_picks_uid_1000() {
        let pw = "root:x:0:0::/root:/bin/bash\ngreeter:x:1001:1001::/var/lib/greeter:/bin/bash\ngabriel:x:1000:1000::/var/home/gabriel:/bin/zsh\n";
        assert_eq!(primary_user(pw).as_deref(), Some("gabriel"));
    }

    #[test]
    fn json_round_trip_fields() {
        let msg = "{\"type\":\"auth_message\",\"auth_message_type\":\"info\",\"auth_message\":\"Pushed a login request\"}";
        assert_eq!(json_string_field(msg, "type").as_deref(), Some("auth_message"));
        assert_eq!(
            json_string_field(msg, "auth_message_type").as_deref(),
            Some("info")
        );
        assert_eq!(json_string_field(msg, "missing"), None);
    }

    #[test]
    fn json_escapes() {
        assert_eq!(json_escape("a\"b\\c\nd"), "a\\\"b\\\\c\\nd");
    }

    #[test]
    fn framing_round_trip() {
        let (a, mut b) = UnixStream::pair().unwrap();
        let mut ipc = Ipc { stream: a };
        ipc.send("{\"type\":\"cancel_session\"}").unwrap();
        let mut len_buf = [0u8; 4];
        b.read_exact(&mut len_buf).unwrap();
        let len = u32::from_ne_bytes(len_buf) as usize;
        let mut buf = vec![0u8; len];
        b.read_exact(&mut buf).unwrap();
        assert_eq!(String::from_utf8(buf).unwrap(), "{\"type\":\"cancel_session\"}");
    }
}
