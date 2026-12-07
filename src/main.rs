//! niello-settings — change Niello-specific settings from the command line.
//!
//! v1 scope: the authentication method. Niello wires Duo Security's
//! pam_duo as a `sufficient` first auth step in /etc/pam.d/sudo,
//! /etc/pam.d/sudo-i and /etc/pam.d/polkit-1. This tool switches that
//! wiring on (Duo Push first, password fallback) or off (stock
//! password stack) by commenting/uncommenting the managed line, and
//! reports the live state.
//!
//! The managed line is:
//!     auth sufficient pam_duo.so conf=/etc/duo/pam_duo.conf
//! Password mode prefixes it with the marker `# niello-settings: `;
//! duo mode removes that marker. Edits are all-or-nothing across the
//! three PAM files: if the line is absent from any of them the tool
//! fails (exit 3) and modifies nothing.
//!
//! Mutating subcommands need root; when not running as root they
//! re-exec themselves through /usr/bin/pkexec. Read-only subcommands
//! never elevate.
//!
//! NIELLO_SETTINGS_ROOT prefixes every /etc path (test fixtures and
//! dry runs); when it is set, no elevation happens — the caller owns
//! the fixture tree.

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

const MANAGED_LINE: &str = "auth sufficient pam_duo.so conf=/etc/duo/pam_duo.conf";
const COMMENT_MARKER: &str = "# niello-settings: ";
const PAM_FILES: [&str; 3] = ["sudo", "sudo-i", "polkit-1"];
const DUO_CONF: &str = "etc/duo/pam_duo.conf";
const PLACEHOLDER: &str = "PROVISION_ME";

const EXIT_OK: u8 = 0;
const EXIT_ERROR: u8 = 1;
const EXIT_USAGE: u8 = 2;
const EXIT_ABSENT: u8 = 3;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LineState {
    Active,
    Commented,
    Absent,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AuthStatus {
    Duo,
    Password,
    NotInstalled,
    Mixed,
}

impl AuthStatus {
    fn token(self) -> &'static str {
        match self {
            AuthStatus::Duo => "duo",
            AuthStatus::Password => "password",
            AuthStatus::NotInstalled => "not-installed",
            AuthStatus::Mixed => "mixed",
        }
    }
}

/// Root prefix for all managed paths ("" = the real system root).
fn root_prefix() -> PathBuf {
    match env::var("NIELLO_SETTINGS_ROOT") {
        Ok(v) if !v.is_empty() => PathBuf::from(v),
        _ => PathBuf::new(),
    }
}

fn pam_path(root: &Path, name: &str) -> PathBuf {
    root.join("etc/pam.d").join(name)
}

fn duo_conf_path(root: &Path) -> PathBuf {
    root.join(DUO_CONF)
}

/// Classify one file's contents by the state of the managed line.
fn line_state(contents: &str) -> LineState {
    let commented = format!("{COMMENT_MARKER}{MANAGED_LINE}");
    let mut saw_commented = false;
    for line in contents.lines() {
        let line = line.trim_end();
        if line == MANAGED_LINE {
            return LineState::Active;
        }
        if line == commented {
            saw_commented = true;
        }
    }
    if saw_commented {
        LineState::Commented
    } else {
        LineState::Absent
    }
}

fn combine(states: &[LineState]) -> AuthStatus {
    if states.iter().all(|s| *s == LineState::Active) {
        AuthStatus::Duo
    } else if states.iter().all(|s| *s == LineState::Commented) {
        AuthStatus::Password
    } else if states.iter().all(|s| *s == LineState::Absent) {
        AuthStatus::NotInstalled
    } else {
        AuthStatus::Mixed
    }
}

/// Read the three PAM files under `root` and report the combined state.
/// A missing file counts as Absent (its line is, by definition, not in it).
fn auth_status(root: &Path) -> AuthStatus {
    let states: Vec<LineState> = PAM_FILES
        .iter()
        .map(|name| match fs::read_to_string(pam_path(root, name)) {
            Ok(contents) => line_state(&contents),
            Err(_) => LineState::Absent,
        })
        .collect();
    combine(&states)
}

/// True when a real Duo config is provisioned: the config exists and
/// no longer carries the template placeholder keys.
fn is_provisioned(root: &Path) -> bool {
    match fs::read_to_string(duo_conf_path(root)) {
        Ok(contents) => !contents.contains(PLACEHOLDER),
        Err(_) => false,
    }
}

/// Rewrite `contents` so the managed line is active (duo) or commented
/// (password). Returns None when the line is absent in a form we do
/// not manage, so the caller can fail without modifying anything.
/// Already-in-target-state contents are returned unchanged.
fn set_line_state(contents: &str, want_active: bool) -> Option<String> {
    let state = line_state(contents);
    match state {
        LineState::Absent => None,
        LineState::Active if want_active => Some(contents.to_string()),
        LineState::Commented if !want_active => Some(contents.to_string()),
        LineState::Active => {
            // Comment every active occurrence (there should be one).
            let mut out = String::with_capacity(contents.len() + COMMENT_MARKER.len());
            for chunk in contents.split_inclusive('\n') {
                let body = chunk.strip_suffix('\n').unwrap_or(chunk);
                let nl = if chunk.ends_with('\n') { "\n" } else { "" };
                let body = body.strip_suffix('\r').unwrap_or(body);
                if body.trim_end() == MANAGED_LINE {
                    out.push_str(COMMENT_MARKER);
                    out.push_str(MANAGED_LINE);
                } else {
                    out.push_str(body);
                }
                out.push_str(nl);
            }
            Some(out)
        }
        LineState::Commented => {
            let commented = format!("{COMMENT_MARKER}{MANAGED_LINE}");
            let mut out = String::with_capacity(contents.len());
            for chunk in contents.split_inclusive('\n') {
                let body = chunk.strip_suffix('\n').unwrap_or(chunk);
                let nl = if chunk.ends_with('\n') { "\n" } else { "" };
                let body = body.strip_suffix('\r').unwrap_or(body);
                if body.trim_end() == commented {
                    out.push_str(MANAGED_LINE);
                } else {
                    out.push_str(body);
                }
                out.push_str(nl);
            }
            Some(out)
        }
    }
}

/// Apply duo (want_active = true) or password (false) across all three
/// PAM files. All-or-nothing: every file is read and transformed
/// before any file is written. Returns the resulting status.
fn apply_auth(root: &Path, want_active: bool) -> Result<AuthStatus, u8> {
    let mut planned: Vec<(PathBuf, String, String)> = Vec::new();
    for name in PAM_FILES {
        let path = pam_path(root, name);
        let contents = fs::read_to_string(&path).map_err(|e| {
            eprintln!("niello-settings: cannot read {}: {e}", path.display());
            EXIT_ERROR
        })?;
        match set_line_state(&contents, want_active) {
            Some(new_contents) => planned.push((path, contents, new_contents)),
            None => {
                eprintln!(
                    "niello-settings: managed pam_duo line not found in {}; \
                     Duo is not wired on this system — changing nothing",
                    path.display()
                );
                return Err(EXIT_ABSENT);
            }
        }
    }
    for (path, old, new) in &planned {
        if old != new {
            fs::write(path, new).map_err(|e| {
                eprintln!("niello-settings: cannot write {}: {e}", path.display());
                EXIT_ERROR
            })?;
        }
    }
    let status = auth_status(root);
    let expected = if want_active {
        AuthStatus::Duo
    } else {
        AuthStatus::Password
    };
    if status != expected {
        eprintln!(
            "niello-settings: verification failed: expected {}, found {}",
            expected.token(),
            status.token()
        );
        return Err(EXIT_ERROR);
    }
    Ok(status)
}

fn effective_uid() -> Option<u32> {
    let status = fs::read_to_string("/proc/self/status").ok()?;
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("Uid:") {
            return rest.split_whitespace().next()?.parse().ok();
        }
    }
    None
}

/// Re-exec this binary through pkexec so the mutation runs as root.
/// Returns the child's exit code, or EXIT_ERROR when the launch fails
/// or we already elevated once and are still not root.
fn elevate() -> u8 {
    if env::var_os("NIELLO_SETTINGS_ELEVATED").is_some() {
        eprintln!("niello-settings: still not root after pkexec; refusing to loop");
        return EXIT_ERROR;
    }
    let exe = match env::current_exe() {
        Ok(p) => p,
        Err(e) => {
            eprintln!("niello-settings: cannot locate own executable: {e}");
            return EXIT_ERROR;
        }
    };
    let args: Vec<String> = env::args().skip(1).collect();
    let status = std::process::Command::new("/usr/bin/pkexec")
        .arg("NIELLO_SETTINGS_ELEVATED=1")
        .arg(exe)
        .args(&args)
        .status();
    match status {
        Ok(s) => s.code().map(|c| c as u8).unwrap_or(EXIT_ERROR),
        Err(e) => {
            eprintln!("niello-settings: failed to launch /usr/bin/pkexec: {e}");
            EXIT_ERROR
        }
    }
}

fn usage() -> &'static str {
    "usage: niello-settings <command>\n\
     \n\
     Commands:\n\
     \x20 auth status       print the current authentication method:\n\
     \x20                   duo | password | not-installed | mixed\n\
     \x20 auth provisioned  print yes/no: are real Duo keys provisioned?\n\
     \x20 auth duo          Duo Push is the primary sudo/polkit factor\n\
     \x20 auth password     stock password stack only (Duo line commented)\n\
     \x20 --version         print the version\n"
}

fn run() -> u8 {
    let args: Vec<String> = env::args().skip(1).collect();
    let root = root_prefix();
    match args.first().map(String::as_str) {
        Some("--version") | Some("-V") => {
            println!("niello-settings {}", env!("CARGO_PKG_VERSION"));
            EXIT_OK
        }
        Some("auth") => match args.get(1).map(String::as_str) {
            Some("status") => {
                println!("{}", auth_status(&root).token());
                EXIT_OK
            }
            Some("provisioned") => {
                println!("{}", if is_provisioned(&root) { "yes" } else { "no" });
                EXIT_OK
            }
            Some(mode @ ("duo" | "password")) => {
                let want_active = mode == "duo";
                // Mutations need root — unless pointed at a fixture
                // tree via NIELLO_SETTINGS_ROOT, which the caller owns.
                let fixture = env::var("NIELLO_SETTINGS_ROOT")
                    .map(|v| !v.is_empty())
                    .unwrap_or(false);
                if !fixture && effective_uid() != Some(0) {
                    return elevate();
                }
                match apply_auth(&root, want_active) {
                    Ok(status) => {
                        println!("{}", status.token());
                        EXIT_OK
                    }
                    Err(code) => code,
                }
            }
            _ => {
                eprint!("{usage}", usage = usage());
                EXIT_USAGE
            }
        },
        _ => {
            eprint!("{usage}", usage = usage());
            EXIT_USAGE
        }
    }
}

fn main() -> ExitCode {
    ExitCode::from(run())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU32, Ordering};

    static COUNTER: AtomicU32 = AtomicU32::new(0);

    /// Minimal tempdir (no external crates): unique dir under the
    /// system temp dir, removed on drop.
    struct Fixture(PathBuf);

    impl Fixture {
        fn new() -> Fixture {
            let n = COUNTER.fetch_add(1, Ordering::SeqCst);
            let dir = env::temp_dir().join(format!(
                "niello-settings-test-{}-{n}",
                std::process::id()
            ));
            fs::create_dir_all(dir.join("etc/pam.d")).unwrap();
            fs::create_dir_all(dir.join("etc/duo")).unwrap();
            Fixture(dir)
        }

        fn write_pam(&self, name: &str, contents: &str) {
            fs::write(self.0.join("etc/pam.d").join(name), contents).unwrap();
        }

        fn read_pam(&self, name: &str) -> String {
            fs::read_to_string(self.0.join("etc/pam.d").join(name)).unwrap()
        }

        fn write_all(&self, contents: &str) {
            for name in PAM_FILES {
                self.write_pam(name, contents);
            }
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    const STOCK: &str = "#%PAM-1.0\nauth include system-auth\naccount include system-auth\n";
    const ACTIVE: &str = "#%PAM-1.0\nauth sufficient pam_duo.so conf=/etc/duo/pam_duo.conf\nauth include system-auth\naccount include system-auth\n";
    const COMMENTED: &str = "#%PAM-1.0\n# niello-settings: auth sufficient pam_duo.so conf=/etc/duo/pam_duo.conf\nauth include system-auth\naccount include system-auth\n";

    #[test]
    fn line_state_detection() {
        assert_eq!(line_state(ACTIVE), LineState::Active);
        assert_eq!(line_state(COMMENTED), LineState::Commented);
        assert_eq!(line_state(STOCK), LineState::Absent);
        // A hand-commented line without our marker is not ours to manage.
        assert_eq!(
            line_state("# auth sufficient pam_duo.so conf=/etc/duo/pam_duo.conf\n"),
            LineState::Absent
        );
        // Trailing whitespace does not hide the managed line.
        assert_eq!(
            line_state("auth sufficient pam_duo.so conf=/etc/duo/pam_duo.conf \n"),
            LineState::Active
        );
    }

    #[test]
    fn status_tokens_from_fixtures() {
        let fx = Fixture::new();
        fx.write_all(ACTIVE);
        assert_eq!(auth_status(&fx.0), AuthStatus::Duo);

        fx.write_all(COMMENTED);
        assert_eq!(auth_status(&fx.0), AuthStatus::Password);

        fx.write_all(STOCK);
        assert_eq!(auth_status(&fx.0), AuthStatus::NotInstalled);

        fx.write_pam("sudo", ACTIVE);
        assert_eq!(auth_status(&fx.0), AuthStatus::Mixed);

        // Missing files count as absent.
        let fx2 = Fixture::new();
        assert_eq!(auth_status(&fx2.0), AuthStatus::NotInstalled);
    }

    #[test]
    fn comment_transform() {
        let out = set_line_state(ACTIVE, false).unwrap();
        assert_eq!(out, COMMENTED);
        // Commenting an already-commented file is a no-op.
        assert_eq!(set_line_state(COMMENTED, false).unwrap(), COMMENTED);
    }

    #[test]
    fn uncomment_transform() {
        let out = set_line_state(COMMENTED, true).unwrap();
        assert_eq!(out, ACTIVE);
        // Uncommenting an already-active file is a no-op.
        assert_eq!(set_line_state(ACTIVE, true).unwrap(), ACTIVE);
    }

    #[test]
    fn transform_refuses_absent_line() {
        assert_eq!(set_line_state(STOCK, true), None);
        assert_eq!(set_line_state(STOCK, false), None);
    }

    #[test]
    fn apply_round_trip_and_idempotency() {
        let fx = Fixture::new();
        fx.write_all(ACTIVE);

        assert_eq!(apply_auth(&fx.0, false), Ok(AuthStatus::Password));
        for name in PAM_FILES {
            assert_eq!(fx.read_pam(name), COMMENTED);
        }
        // Second run: no change, still success.
        assert_eq!(apply_auth(&fx.0, false), Ok(AuthStatus::Password));
        for name in PAM_FILES {
            assert_eq!(fx.read_pam(name), COMMENTED);
        }

        assert_eq!(apply_auth(&fx.0, true), Ok(AuthStatus::Duo));
        for name in PAM_FILES {
            assert_eq!(fx.read_pam(name), ACTIVE);
        }
        assert_eq!(apply_auth(&fx.0, true), Ok(AuthStatus::Duo));
    }

    #[test]
    fn apply_is_all_or_nothing() {
        let fx = Fixture::new();
        fx.write_all(ACTIVE);
        fx.write_pam("polkit-1", STOCK); // line absent here
        assert_eq!(apply_auth(&fx.0, false), Err(EXIT_ABSENT));
        // Nothing was modified, including the files that were fine.
        assert_eq!(fx.read_pam("sudo"), ACTIVE);
        assert_eq!(fx.read_pam("sudo-i"), ACTIVE);
        assert_eq!(fx.read_pam("polkit-1"), STOCK);
    }

    #[test]
    fn provisioned_detection() {
        let fx = Fixture::new();
        // Missing config -> no.
        assert!(!is_provisioned(&fx.0));
        // Template placeholder -> no.
        fs::write(
            fx.0.join(DUO_CONF),
            "[duo]\nikey = PROVISION_ME\nskey = PROVISION_ME\nhost = PROVISION_ME\nfailmode = secure\nautopush = yes\nprompts = 1\n",
        )
        .unwrap();
        assert!(!is_provisioned(&fx.0));
        // Real keys -> yes.
        fs::write(
            fx.0.join(DUO_CONF),
            "[duo]\nikey = DIXXXXXXXXXXXXXXXXXX\nskey = real-secret\nhost = api-duo.example.com\nfailmode = secure\nautopush = yes\nprompts = 1\n",
        )
        .unwrap();
        assert!(is_provisioned(&fx.0));
    }
}
