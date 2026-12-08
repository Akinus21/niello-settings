//! niello-settings — change Niello-specific settings from the command line.
//!
//! Two three-state settings, each `none | password | duo`:
//!
//! * `sudo` — privilege escalation (sudo + polkit):
//!   - duo: pam_duo is a `sufficient` first auth step in
//!     /etc/pam.d/sudo, /etc/pam.d/sudo-i and /etc/pam.d/polkit-1 (Duo
//!     Push, password fallback). The managed line is
//!     `auth sufficient pam_duo.so conf=/etc/duo/pam_duo.conf`.
//!   - password: that line is commented out with the marker
//!     `# niello-settings: ` — the stock password stack only.
//!   - none: passwordless. A sudoers drop-in
//!     (/etc/sudoers.d/niello-settings, NOPASSWD for the target user)
//!     plus a polkit rule (/etc/polkit-1/rules.d/49-niello-settings.rules
//!     returning polkit.Result.YES for the target user) are installed,
//!     and the pam_duo line is commented for a deterministic state.
//! * `login` — greeter login AND screen unlock (the unlock observes
//!   the login schema: Noctalia's lock screen authenticates against
//!   the `login` PAM service, so the greetd and login PAM files are
//!   switched together and must agree):
//!   - duo / password: the same managed pam_duo line, in
//!     /etc/pam.d/greetd and /etc/pam.d/login.
//!   - none: autologin — greetd's config gains an [initial_session]
//!     for the target user, so the machine boots straight to the
//!     desktop. The PAM files are deliberately NOT touched by `none`:
//!     autologin only skips the boot-time greeter; a later screen lock
//!     still authenticates against the login stack as wired. (With
//!     autologin the login keyring is not unlocked by the greeter —
//!     niello-init offers a one-per-session unlock prompt instead.)
//!
//! PAM edits are all-or-nothing across each setting's file set: if
//! the managed line is absent from any file the tool fails (exit 3)
//! and modifies nothing. Switching away from `none` removes the
//! passwordless artifacts; every mutation re-reads and verifies the
//! resulting state before reporting success.
//!
//! The target user is the invoking user; under pkexec it is resolved
//! from PKEXEC_UID. Mutating subcommands need root; when not running
//! as root they re-exec themselves through /usr/bin/pkexec. Read-only
//! subcommands never elevate.
//!
//! NIELLO_SETTINGS_ROOT prefixes every /etc path (test fixtures and
//! dry runs); when it is set, no elevation happens — the caller owns
//! the fixture tree. NIELLO_SETTINGS_USER overrides the target
//! username (fixtures).

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

const MANAGED_LINE: &str = "auth sufficient pam_duo.so conf=/etc/duo/pam_duo.conf";
const COMMENT_MARKER: &str = "# niello-settings: ";
const SUDO_PAM_FILES: [&str; 3] = ["sudo", "sudo-i", "polkit-1"];
const LOGIN_PAM_FILES: [&str; 2] = ["greetd", "login"];
const DUO_CONF: &str = "etc/duo/pam_duo.conf";
const GREETD_CONF: &str = "etc/greetd/config.toml";
const SUDOERS_DROPIN: &str = "etc/sudoers.d/niello-settings";
const POLKIT_RULE: &str = "etc/polkit-1/rules.d/49-niello-settings.rules";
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

/// Combined pam_duo line state across a set of PAM files.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PamState {
    Duo,
    Password,
    NotInstalled,
    Mixed,
}

/// A three-state setting's target or reported state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Setting {
    None,
    Password,
    Duo,
    NotInstalled,
    Mixed,
}

impl Setting {
    fn token(self) -> &'static str {
        match self {
            Setting::None => "none",
            Setting::Password => "password",
            Setting::Duo => "duo",
            Setting::NotInstalled => "not-installed",
            Setting::Mixed => "mixed",
        }
    }
}

impl From<PamState> for Setting {
    fn from(state: PamState) -> Setting {
        match state {
            PamState::Duo => Setting::Duo,
            PamState::Password => Setting::Password,
            PamState::NotInstalled => Setting::NotInstalled,
            PamState::Mixed => Setting::Mixed,
        }
    }
}

// ---------------------------------------------------------------------
// Paths and small helpers
// ---------------------------------------------------------------------

/// Root prefix for all managed paths ("/" = the real system root).
/// This must be an absolute path: an empty prefix would make every
/// managed path relative to the caller's working directory, so the
/// same command would see different files depending on where it was
/// invoked from (the v0.1.0 bug: status read "not-installed" from any
/// directory other than /).
fn root_prefix() -> PathBuf {
    match env::var("NIELLO_SETTINGS_ROOT") {
        Ok(v) if !v.is_empty() => PathBuf::from(v),
        _ => PathBuf::from("/"),
    }
}

fn fixture_mode(root: &Path) -> bool {
    root != Path::new("/")
}

fn pam_path(root: &Path, name: &str) -> PathBuf {
    root.join("etc/pam.d").join(name)
}

fn vendor_pam_path(root: &Path, name: &str) -> PathBuf {
    root.join("usr/lib/pam.d").join(name)
}

fn duo_conf_path(root: &Path) -> PathBuf {
    root.join(DUO_CONF)
}

fn greetd_conf_path(root: &Path) -> PathBuf {
    root.join(GREETD_CONF)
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

fn username_for_uid(root: &Path, uid: u32) -> Option<String> {
    let passwd = fs::read_to_string(root.join("etc/passwd")).ok()?;
    for line in passwd.lines() {
        let mut parts = line.split(':');
        let name = parts.next()?;
        let _password = parts.next()?;
        let puid: u32 = parts.next()?.parse().ok()?;
        if puid == uid {
            return Some(name.to_string());
        }
    }
    None
}

/// The user a setting applies to: NIELLO_SETTINGS_USER when set,
/// else PKEXEC_UID's owner (we may be root via pkexec on their
/// behalf), else the invoking user.
fn target_username(root: &Path) -> Option<String> {
    if let Ok(u) = env::var("NIELLO_SETTINGS_USER") {
        let u = u.trim();
        if !u.is_empty() {
            return Some(u.to_string());
        }
    }
    let uid = env::var("PKEXEC_UID")
        .ok()
        .and_then(|v| v.trim().parse::<u32>().ok())
        .or_else(effective_uid)?;
    username_for_uid(root, uid)
}

/// Conservative login-name check: the name is embedded into a
/// sudoers line and a polkit rule, so it must be a plain account name.
fn valid_username(user: &str) -> bool {
    !user.is_empty()
        && user.len() <= 32
        && user
            .chars()
            .next()
            .map(|c| c.is_ascii_lowercase() || c == '_')
            .unwrap_or(false)
        && user
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' || c == '-')
}

fn require_user(user: Option<&str>) -> Result<String, u8> {
    match user {
        Some(u) if valid_username(u) => Ok(u.to_string()),
        Some(u) => {
            eprintln!("niello-settings: refusing to embed unusual username {u:?} in sudoers/polkit files");
            Err(EXIT_ERROR)
        }
        None => {
            eprintln!("niello-settings: cannot determine the target user");
            Err(EXIT_ERROR)
        }
    }
}

// ---------------------------------------------------------------------
// The managed pam_duo line
// ---------------------------------------------------------------------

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

fn combine(states: &[LineState]) -> PamState {
    if states.iter().all(|s| *s == LineState::Active) {
        PamState::Duo
    } else if states.iter().all(|s| *s == LineState::Commented) {
        PamState::Password
    } else if states.iter().all(|s| *s == LineState::Absent) {
        PamState::NotInstalled
    } else {
        PamState::Mixed
    }
}

/// Effective contents of a PAM service file: the /etc file when it
/// exists, else — for services Fedora ships as vendor defaults
/// (greetd) — the /usr/lib/pam.d file. None when neither exists.
fn read_pam_effective(root: &Path, name: &str, vendor_fallback: bool) -> Option<String> {
    if let Ok(contents) = fs::read_to_string(pam_path(root, name)) {
        return Some(contents);
    }
    if vendor_fallback {
        if let Ok(contents) = fs::read_to_string(vendor_pam_path(root, name)) {
            return Some(contents);
        }
    }
    None
}

/// Whether `name` in the login file set gets the vendor fallback.
fn login_vendor_fallback(name: &str) -> bool {
    name == "greetd"
}

fn pam_state(root: &Path, files: &[&str], vendor_fallback: impl Fn(&str) -> bool) -> PamState {
    let states: Vec<LineState> = files
        .iter()
        .map(|name| match read_pam_effective(root, name, vendor_fallback(name)) {
            Some(contents) => line_state(&contents),
            None => LineState::Absent,
        })
        .collect();
    combine(&states)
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

/// Plan the pam_duo line change across a file set: read and transform
/// every file before anything is written (all-or-nothing). Returns
/// the (path, new contents) pairs that actually need writing — a file
/// whose effective contents came from the vendor tree is written to
/// its /etc path, materializing the override.
fn plan_pam(
    root: &Path,
    files: &[&str],
    want_active: bool,
    vendor_fallback: impl Fn(&str) -> bool,
) -> Result<Vec<(PathBuf, String)>, u8> {
    let mut planned = Vec::new();
    for name in files {
        let contents = match read_pam_effective(root, name, vendor_fallback(name)) {
            Some(c) => c,
            None => {
                eprintln!(
                    "niello-settings: PAM file for {name} not found; \
                     Duo is not wired on this system — changing nothing"
                );
                return Err(EXIT_ABSENT);
            }
        };
        match set_line_state(&contents, want_active) {
            Some(new_contents) => {
                // Only real changes are written; the write lands on
                // the /etc path even when the source was the vendor
                // tree, materializing the override.
                if new_contents != contents {
                    planned.push((pam_path(root, name), new_contents));
                }
            }
            None => {
                eprintln!(
                    "niello-settings: managed pam_duo line not found in {}; \
                     Duo is not wired on this system — changing nothing",
                    pam_path(root, name).display()
                );
                return Err(EXIT_ABSENT);
            }
        }
    }
    Ok(planned)
}

fn write_planned(planned: &[(PathBuf, String)]) -> Result<(), u8> {
    for (path, contents) in planned {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(|e| {
                eprintln!("niello-settings: cannot create {}: {e}", parent.display());
                EXIT_ERROR
            })?;
        }
        fs::write(path, contents).map_err(|e| {
            eprintln!("niello-settings: cannot write {}: {e}", path.display());
            EXIT_ERROR
        })?;
    }
    Ok(())
}

// ---------------------------------------------------------------------
// Duo provisioning
// ---------------------------------------------------------------------

/// True when a real Duo config is provisioned: the config exists and
/// no longer carries the template placeholder keys.
fn is_provisioned(root: &Path) -> bool {
    match fs::read_to_string(duo_conf_path(root)) {
        Ok(contents) => !contents.contains(PLACEHOLDER),
        Err(_) => false,
    }
}

/// The `duo provisioned` answer as a token: "yes", "no", or
/// "unknown". The real config is root-only (0600) because it holds
/// the secret key, so an unprivileged caller cannot read it — that
/// case is "unknown", not "no" (the v0.1.1 bug: it always answered
/// "no" when run as the desktop user, including from the plugin).
/// A missing config is a genuine "no".
fn provisioned_token(root: &Path) -> &'static str {
    match fs::read_to_string(duo_conf_path(root)) {
        Ok(contents) => {
            if contents.contains(PLACEHOLDER) {
                "no"
            } else {
                "yes"
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => "no",
        Err(_) => "unknown",
    }
}

// ---------------------------------------------------------------------
// sudo setting: passwordless artifacts
// ---------------------------------------------------------------------

fn sudoers_content(user: &str) -> String {
    format!(
        "# Managed by niello-settings: passwordless sudo (sudo method \"none\").\n\
         # Remove with: niello-settings sudo password\n\
         {user} ALL=(ALL:ALL) NOPASSWD: ALL\n"
    )
}

fn polkit_content(user: &str) -> String {
    format!(
        "// Managed by niello-settings: passwordless polkit (sudo method \"none\").\n\
         // Remove with: niello-settings sudo password\n\
         polkit.addRule(function(action, subject) {{\n\
         \x20   if (subject.user == \"{user}\") {{\n\
         \x20       return polkit.Result.YES;\n\
         \x20   }}\n\
         }});\n"
    )
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ArtifactState {
    Present,
    Absent,
    /// The file exists but is not recognizably ours for this user.
    Invalid,
}

fn sudoers_state(root: &Path, user: Option<&str>) -> ArtifactState {
    let contents = match fs::read_to_string(root.join(SUDOERS_DROPIN)) {
        Err(_) => return ArtifactState::Absent,
        Ok(c) => c,
    };
    match user {
        Some(u) => {
            let want1 = format!("{u} ALL=(ALL:ALL) NOPASSWD: ALL");
            let want2 = format!("{u} ALL=(ALL) NOPASSWD: ALL");
            if contents
                .lines()
                .any(|l| l.trim() == want1 || l.trim() == want2)
            {
                ArtifactState::Present
            } else {
                ArtifactState::Invalid
            }
        }
        None => ArtifactState::Invalid,
    }
}

fn polkit_state(root: &Path, user: Option<&str>) -> ArtifactState {
    let contents = match fs::read_to_string(root.join(POLKIT_RULE)) {
        Err(_) => return ArtifactState::Absent,
        Ok(c) => c,
    };
    match user {
        Some(u) => {
            if contents.contains(&format!("subject.user == \"{u}\""))
                && contents.contains("polkit.Result.YES")
            {
                ArtifactState::Present
            } else {
                ArtifactState::Invalid
            }
        }
        None => ArtifactState::Invalid,
    }
}

fn sudo_status(root: &Path, user: Option<&str>) -> Setting {
    let pam = pam_state(root, &SUDO_PAM_FILES, |_| false);
    match (sudoers_state(root, user), polkit_state(root, user)) {
        (ArtifactState::Present, ArtifactState::Present) => match pam {
            // Passwordless artifacts installed on top of an active or
            // inconsistent Duo wiring is not a state we produce.
            PamState::Duo | PamState::Mixed => Setting::Mixed,
            _ => Setting::None,
        },
        (ArtifactState::Absent, ArtifactState::Absent) => pam.into(),
        _ => Setting::Mixed,
    }
}

/// Validate a sudoers drop-in's contents with visudo when it is
/// available. Skipped for fixture trees (synthetic by definition) and
/// when visudo is not installed — the content is a fixed template
/// with a charset-validated username either way.
fn validate_sudoers(root: &Path, contents: &str) -> Result<(), u8> {
    if fixture_mode(root) {
        return Ok(());
    }
    let visudo = ["/usr/sbin/visudo", "/usr/bin/visudo"]
        .iter()
        .find(|p| Path::new(p).exists())
        .map(|p| p.to_string())
        .or_else(|| {
            env::var("PATH").ok().and_then(|path| {
                path.split(':')
                    .map(|d| format!("{d}/visudo"))
                    .find(|p| Path::new(p).exists())
            })
        });
    let visudo = match visudo {
        Some(v) => v,
        None => return Ok(()),
    };
    let tmp = env::temp_dir().join(format!(
        "niello-settings-sudoers-check-{}",
        std::process::id()
    ));
    if fs::write(&tmp, contents).is_err() {
        return Ok(()); // cannot stage the check; template is trusted
    }
    let result = std::process::Command::new(&visudo)
        .arg("-cf")
        .arg(&tmp)
        .output();
    let _ = fs::remove_file(&tmp);
    match result {
        Ok(out) if out.status.success() => Ok(()),
        Ok(out) => {
            eprintln!(
                "niello-settings: visudo rejected the sudoers drop-in: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            );
            Err(EXIT_ERROR)
        }
        Err(_) => Ok(()),
    }
}

/// Write a file with an exact permission mode, atomically via a
/// sibling temp file + rename.
fn write_with_mode(path: &Path, contents: &str, mode: u32) -> Result<(), u8> {
    use std::os::unix::fs::PermissionsExt;
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| {
            eprintln!("niello-settings: cannot create {}: {e}", parent.display());
            EXIT_ERROR
        })?;
    }
    let tmp = path.with_extension(format!("tmp-{}", std::process::id()));
    fs::write(&tmp, contents).map_err(|e| {
        eprintln!("niello-settings: cannot write {}: {e}", tmp.display());
        EXIT_ERROR
    })?;
    fs::set_permissions(&tmp, fs::Permissions::from_mode(mode)).map_err(|e| {
        eprintln!("niello-settings: cannot chmod {}: {e}", tmp.display());
        EXIT_ERROR
    })?;
    fs::rename(&tmp, path).map_err(|e| {
        eprintln!("niello-settings: cannot install {}: {e}", path.display());
        EXIT_ERROR
    })?;
    Ok(())
}

fn apply_sudo(root: &Path, target: Setting, user: Option<&str>) -> Result<Setting, u8> {
    match target {
        Setting::Duo | Setting::Password => {
            let want_active = target == Setting::Duo;
            let planned = plan_pam(root, &SUDO_PAM_FILES, want_active, |_| false)?;
            // Leaving `none` (or just keeping the state deterministic):
            // the passwordless artifacts must not survive a switch to
            // a prompting method.
            let mut removals = Vec::new();
            for rel in [SUDOERS_DROPIN, POLKIT_RULE] {
                let path = root.join(rel);
                if path.exists() {
                    removals.push(path);
                }
            }
            write_planned(&planned)?;
            for path in removals {
                fs::remove_file(&path).map_err(|e| {
                    eprintln!("niello-settings: cannot remove {}: {e}", path.display());
                    EXIT_ERROR
                })?;
            }
        }
        Setting::None => {
            let user = require_user(user)?;
            // PAM side: comment the line when it is wired, leave a
            // not-wired system alone, refuse an inconsistent one.
            let pam = pam_state(root, &SUDO_PAM_FILES, |_| false);
            let planned = match pam {
                PamState::Duo | PamState::Password => {
                    plan_pam(root, &SUDO_PAM_FILES, false, |_| false)?
                }
                PamState::NotInstalled => Vec::new(),
                PamState::Mixed => {
                    eprintln!(
                        "niello-settings: the sudo PAM files are in a mixed state; \
                         run `niello-settings sudo duo` or `sudo password` first — changing nothing"
                    );
                    return Err(EXIT_ERROR);
                }
            };
            let sudoers = sudoers_content(&user);
            validate_sudoers(root, &sudoers)?;
            write_with_mode(&root.join(SUDOERS_DROPIN), &sudoers, 0o440)?;
            write_with_mode(&root.join(POLKIT_RULE), &polkit_content(&user), 0o644)?;
            write_planned(&planned)?;
        }
        _ => return Err(EXIT_USAGE),
    }
    let status = sudo_status(root, user);
    if status != target {
        eprintln!(
            "niello-settings: verification failed: expected {}, found {}",
            target.token(),
            status.token()
        );
        return Err(EXIT_ERROR);
    }
    Ok(status)
}

// ---------------------------------------------------------------------
// login setting: greetd config + greetd/login PAM files
// ---------------------------------------------------------------------

/// Byte range [start, end) of a TOML section's lines (header through
/// the line before the next header), over `contents` split by lines
/// with endings preserved.
fn section_bounds(chunks: &[&str], name: &str) -> Option<(usize, usize)> {
    let header = format!("[{name}]");
    let mut start = None;
    for (i, chunk) in chunks.iter().enumerate() {
        let body = chunk.trim_end();
        if body.starts_with('[') && body.ends_with(']') {
            if start.is_some() {
                return start.map(|s| (s, i));
            }
            if body == header {
                start = Some(i);
            }
        }
    }
    start.map(|s| (s, chunks.len()))
}

/// Read `key = value` inside a greetd config section. Values may be
/// TOML basic strings (quotes are stripped, \" and \\ unescaped) or
/// bare values (returned trimmed).
fn greetd_get(contents: &str, section: &str, key: &str) -> Option<String> {
    let chunks: Vec<&str> = contents.split_inclusive('\n').collect();
    let (start, end) = section_bounds(&chunks, section)?;
    for chunk in &chunks[start + 1..end] {
        let body = chunk.trim();
        let Some(rest) = body.strip_prefix(key) else {
            continue;
        };
        let Some(rest) = rest.trim_start().strip_prefix('=') else {
            continue;
        };
        let value = rest.trim();
        if let Some(quoted) = value.strip_prefix('"') {
            let mut out = String::new();
            let mut chars = quoted.chars();
            while let Some(c) = chars.next() {
                match c {
                    '\\' => match chars.next() {
                        Some('"') => out.push('"'),
                        Some('\\') => out.push('\\'),
                        Some(other) => {
                            out.push('\\');
                            out.push(other);
                        }
                        None => out.push('\\'),
                    },
                    '"' => return Some(out),
                    _ => out.push(c),
                }
            }
            return Some(out);
        }
        return Some(value.to_string());
    }
    None
}

fn greetd_escape(value: &str) -> String {
    value.replace('\\', "\\\\").replace('"', "\\\"")
}

/// Remove a whole TOML section, tidying the seam: a blank line left
/// orphaned before a removed trailing section goes with it, and the
/// file keeps exactly one trailing newline.
fn greetd_remove_section(contents: &str, name: &str) -> String {
    let chunks: Vec<&str> = contents.split_inclusive('\n').collect();
    let Some((start, end)) = section_bounds(&chunks, name) else {
        return contents.to_string();
    };
    let mut kept: Vec<&str> = Vec::with_capacity(chunks.len());
    kept.extend_from_slice(&chunks[..start]);
    kept.extend_from_slice(&chunks[end..]);
    // If the section ran to EOF and the line before it is blank, that
    // blank was the section's separator — drop it too.
    if end == chunks.len() && kept.last().map(|l| l.trim().is_empty()).unwrap_or(false) {
        kept.pop();
    }
    // If the seam now has two consecutive blank lines, drop one.
    let mut out = String::new();
    let mut prev_blank = false;
    for chunk in &kept {
        let blank = chunk.trim().is_empty();
        if blank && prev_blank {
            continue;
        }
        prev_blank = blank;
        out.push_str(chunk);
    }
    while out.ends_with("\n\n") {
        out.pop();
    }
    if !out.is_empty() && !out.ends_with('\n') {
        out.push('\n');
    }
    out
}

/// Set [initial_session] to the given command and user: update the
/// section in place when it exists, append it otherwise. Everything
/// outside the section is preserved byte for byte.
fn greetd_set_initial_session(contents: &str, command: &str, user: &str) -> String {
    let command_line = format!("command = \"{}\"", greetd_escape(command));
    let user_line = format!("user = \"{}\"", greetd_escape(user));
    let chunks: Vec<&str> = contents.split_inclusive('\n').collect();
    match section_bounds(&chunks, "initial_session") {
        Some((start, end)) => {
            let mut out = String::new();
            out.extend(chunks[..=start].iter().copied());
            let mut wrote_command = false;
            let mut wrote_user = false;
            for chunk in &chunks[start + 1..end] {
                let body = chunk.trim_start();
                if body.starts_with("command") && body[7..].trim_start().starts_with('=') {
                    if !wrote_command {
                        out.push_str(&command_line);
                        out.push('\n');
                        wrote_command = true;
                    }
                } else if body.starts_with("user") && body[4..].trim_start().starts_with('=') {
                    if !wrote_user {
                        out.push_str(&user_line);
                        out.push('\n');
                        wrote_user = true;
                    }
                } else {
                    out.push_str(chunk);
                }
            }
            if !wrote_command {
                out.push_str(&command_line);
                out.push('\n');
            }
            if !wrote_user {
                out.push_str(&user_line);
                out.push('\n');
            }
            out.extend(chunks[end..].iter().copied());
            out
        }
        None => {
            let mut out = contents.to_string();
            if !out.is_empty() && !out.ends_with('\n') {
                out.push('\n');
            }
            if !out.is_empty() && !out.ends_with("\n\n") {
                out.push('\n');
            }
            out.push_str("[initial_session]\n");
            out.push_str(&command_line);
            out.push('\n');
            out.push_str(&user_line);
            out.push('\n');
            out
        }
    }
}

/// The user named by [initial_session], if the section exists.
fn initial_session_user(contents: &str) -> Option<Option<String>> {
    let chunks: Vec<&str> = contents.split_inclusive('\n').collect();
    section_bounds(&chunks, "initial_session")?;
    Some(greetd_get(contents, "initial_session", "user"))
}

fn login_status(root: &Path, user: Option<&str>) -> Setting {
    if let Ok(cfg) = fs::read_to_string(greetd_conf_path(root)) {
        if let Some(section_user) = initial_session_user(&cfg) {
            return match (section_user.as_deref(), user) {
                (Some(a), Some(b)) if a == b => Setting::None,
                _ => Setting::Mixed,
            };
        }
    }
    pam_state(root, &LOGIN_PAM_FILES, login_vendor_fallback).into()
}

fn apply_login(root: &Path, target: Setting, user: Option<&str>) -> Result<Setting, u8> {
    match target {
        Setting::Duo | Setting::Password => {
            let want_active = target == Setting::Duo;
            let planned = plan_pam(root, &LOGIN_PAM_FILES, want_active, login_vendor_fallback)?;
            // Leaving `none`: the autologin section goes away.
            let cfg = fs::read_to_string(greetd_conf_path(root)).ok();
            let new_cfg = cfg.as_ref().and_then(|c| {
                if initial_session_user(c).is_some() {
                    Some(greetd_remove_section(c, "initial_session"))
                } else {
                    None
                }
            });
            write_planned(&planned)?;
            if let Some(new_cfg) = new_cfg {
                fs::write(greetd_conf_path(root), new_cfg).map_err(|e| {
                    eprintln!(
                        "niello-settings: cannot write {}: {e}",
                        greetd_conf_path(root).display()
                    );
                    EXIT_ERROR
                })?;
            }
        }
        Setting::None => {
            let user = require_user(user)?;
            let cfg = fs::read_to_string(greetd_conf_path(root)).map_err(|e| {
                eprintln!(
                    "niello-settings: cannot read {}: {e} — changing nothing",
                    greetd_conf_path(root).display()
                );
                EXIT_ERROR
            })?;
            let command = match greetd_get(&cfg, "default_session", "command") {
                Some(c) if !c.is_empty() => c,
                _ => {
                    eprintln!(
                        "niello-settings: no [default_session] command in {}; \
                         cannot determine the autologin command — changing nothing",
                        greetd_conf_path(root).display()
                    );
                    return Err(EXIT_ERROR);
                }
            };
            let new_cfg = greetd_set_initial_session(&cfg, &command, &user);
            if new_cfg != cfg {
                fs::write(greetd_conf_path(root), new_cfg).map_err(|e| {
                    eprintln!(
                        "niello-settings: cannot write {}: {e}",
                        greetd_conf_path(root).display()
                    );
                    EXIT_ERROR
                })?;
            }
        }
        _ => return Err(EXIT_USAGE),
    }
    let status = login_status(root, user);
    if status != target {
        eprintln!(
            "niello-settings: verification failed: expected {}, found {}",
            target.token(),
            status.token()
        );
        return Err(EXIT_ERROR);
    }
    Ok(status)
}

// ---------------------------------------------------------------------
// Elevation and CLI
// ---------------------------------------------------------------------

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

/// Run a mutating command, elevating first when needed. Fixture
/// trees are the caller's own — no elevation there.
fn mutate(root: &Path, f: impl FnOnce() -> Result<Setting, u8>) -> u8 {
    if !fixture_mode(root) && effective_uid() != Some(0) {
        return elevate();
    }
    match f() {
        Ok(status) => {
            println!("{}", status.token());
            EXIT_OK
        }
        Err(code) => code,
    }
}

fn usage() -> &'static str {
    "usage: niello-settings <command>\n\
     \n\
     Commands:\n\
     \x20 sudo status        privilege escalation (sudo + polkit):\n\
     \x20                    none | password | duo | not-installed | mixed\n\
     \x20 sudo none          passwordless: NOPASSWD sudoers drop-in + polkit rule\n\
     \x20 sudo password      stock password stack only (Duo line commented)\n\
     \x20 sudo duo           Duo Push primary, password fallback\n\
     \x20 login status       greeter login + screen unlock (same tokens)\n\
     \x20 login none         autologin: boot straight to the desktop\n\
     \x20 login password     stock password stack only (Duo line commented)\n\
     \x20 login duo          Duo Push primary, password fallback\n\
     \x20 duo provisioned    print yes/no/unknown: are real Duo keys provisioned?\n\
     \x20 --version          print the version\n"
}

fn parse_method(args: &[String]) -> Option<Setting> {
    match args.get(1).map(String::as_str) {
        Some("none") => Some(Setting::None),
        Some("password") => Some(Setting::Password),
        Some("duo") => Some(Setting::Duo),
        _ => None,
    }
}

fn run() -> u8 {
    let args: Vec<String> = env::args().skip(1).collect();
    let root = root_prefix();
    let user = target_username(&root);
    match args.first().map(String::as_str) {
        Some("--version") | Some("-V") => {
            println!("niello-settings {}", env!("CARGO_PKG_VERSION"));
            EXIT_OK
        }
        Some("sudo") => match args.get(1).map(String::as_str) {
            Some("status") => {
                println!("{}", sudo_status(&root, user.as_deref()).token());
                EXIT_OK
            }
            _ => match parse_method(&args) {
                Some(target) => mutate(&root, || apply_sudo(&root, target, user.as_deref())),
                None => {
                    eprint!("{usage}", usage = usage());
                    EXIT_USAGE
                }
            },
        },
        Some("login") => match args.get(1).map(String::as_str) {
            Some("status") => {
                println!("{}", login_status(&root, user.as_deref()).token());
                EXIT_OK
            }
            _ => match parse_method(&args) {
                Some(target) => mutate(&root, || apply_login(&root, target, user.as_deref())),
                None => {
                    eprint!("{usage}", usage = usage());
                    EXIT_USAGE
                }
            },
        },
        Some("duo") => match args.get(1).map(String::as_str) {
            Some("provisioned") => {
                println!("{}", provisioned_token(&root));
                EXIT_OK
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
            for sub in [
                "etc/pam.d",
                "etc/duo",
                "etc/greetd",
                "etc/sudoers.d",
                "etc/polkit-1/rules.d",
                "usr/lib/pam.d",
            ] {
                fs::create_dir_all(dir.join(sub)).unwrap();
            }
            Fixture(dir)
        }

        fn write_rel(&self, rel: &str, contents: &str) {
            let path = self.0.join(rel);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, contents).unwrap();
        }

        fn read_rel(&self, rel: &str) -> String {
            fs::read_to_string(self.0.join(rel)).unwrap()
        }

        fn exists_rel(&self, rel: &str) -> bool {
            self.0.join(rel).exists()
        }

        fn write_pam(&self, name: &str, contents: &str) {
            self.write_rel(&format!("etc/pam.d/{name}"), contents);
        }

        fn read_pam(&self, name: &str) -> String {
            self.read_rel(&format!("etc/pam.d/{name}"))
        }

        fn write_sudo_pam(&self, contents: &str) {
            for name in SUDO_PAM_FILES {
                self.write_pam(name, contents);
            }
        }

        fn write_login_pam(&self, contents: &str) {
            for name in LOGIN_PAM_FILES {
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
    /// Exactly what Niello's Containerfile writes to /etc/greetd/config.toml.
    const GREETD_STOCK: &str = "[terminal]\nvt = 1\n\n[default_session]\ncommand = \"/bin/bash /etc/greetd/noctalia-greeter-launch.sh\"\nuser = \"greeter\"\n";
    const ALICE: Option<&str> = Some("alice");

    // --- root prefix (v0.1.1 regression) --------------------------------

    #[test]
    fn default_root_is_absolute_system_root() {
        // v0.1.0 returned an empty prefix, which made every managed
        // path relative to the caller's working directory: status
        // reported "not-installed" from anywhere but /.
        std::env::remove_var("NIELLO_SETTINGS_ROOT");
        assert_eq!(root_prefix(), PathBuf::from("/"));
        assert!(pam_path(&root_prefix(), "sudo").is_absolute());
        assert!(!fixture_mode(Path::new("/")));
        assert!(fixture_mode(Path::new("/tmp/fixture")));
    }

    // --- the managed line (carried over from v0.0.0) -----------------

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
    fn comment_and_uncomment_transforms() {
        assert_eq!(set_line_state(ACTIVE, false).unwrap(), COMMENTED);
        assert_eq!(set_line_state(COMMENTED, false).unwrap(), COMMENTED);
        assert_eq!(set_line_state(COMMENTED, true).unwrap(), ACTIVE);
        assert_eq!(set_line_state(ACTIVE, true).unwrap(), ACTIVE);
        assert_eq!(set_line_state(STOCK, true), None);
        assert_eq!(set_line_state(STOCK, false), None);
    }

    #[test]
    fn provisioned_detection() {
        let fx = Fixture::new();
        assert!(!is_provisioned(&fx.0));
        fx.write_rel(
            DUO_CONF,
            "[duo]\nikey = PROVISION_ME\nskey = PROVISION_ME\nhost = PROVISION_ME\nfailmode = secure\nautopush = yes\nprompts = 1\n",
        );
        assert!(!is_provisioned(&fx.0));
        fx.write_rel(
            DUO_CONF,
            "[duo]\nikey = DIXXXXXXXXXXXXXXXXXX\nskey = real-secret\nhost = api-duo.example.com\nfailmode = secure\nautopush = yes\nprompts = 1\n",
        );
        assert!(is_provisioned(&fx.0));
    }

    #[test]
    fn provisioned_token_states() {
        let fx = Fixture::new();
        // Missing config: a genuine "no".
        assert_eq!(provisioned_token(&fx.0), "no");
        fx.write_rel(
            DUO_CONF,
            "[duo]\nikey = PROVISION_ME\nskey = PROVISION_ME\nhost = PROVISION_ME\nfailmode = secure\n",
        );
        assert_eq!(provisioned_token(&fx.0), "no");
        fx.write_rel(
            DUO_CONF,
            "[duo]\nikey = DIXXXXXXXXXXXXXXXXXX\nskey = real-secret\nhost = api-duo.example.com\nfailmode = secure\n",
        );
        assert_eq!(provisioned_token(&fx.0), "yes");
    }

    // --- user resolution ----------------------------------------------

    #[test]
    fn username_lookup_and_validation() {
        let fx = Fixture::new();
        fx.write_rel(
            "etc/passwd",
            "root:x:0:0:root:/root:/bin/bash\nalice:x:1000:1000:Alice:/home/alice:/bin/zsh\n",
        );
        assert_eq!(username_for_uid(&fx.0, 1000), Some("alice".to_string()));
        assert_eq!(username_for_uid(&fx.0, 0), Some("root".to_string()));
        assert_eq!(username_for_uid(&fx.0, 1234), None);

        assert!(valid_username("alice"));
        assert!(valid_username("alice-2"));
        assert!(valid_username("_svc"));
        assert!(!valid_username("Alice"));
        assert!(!valid_username("al ice"));
        assert!(!valid_username("alice;rm"));
        assert!(!valid_username(""));
        assert!(!valid_username("9alice"));
    }

    // --- sudo setting ---------------------------------------------------

    #[test]
    fn sudo_pam_status_tokens() {
        let fx = Fixture::new();
        fx.write_sudo_pam(ACTIVE);
        assert_eq!(sudo_status(&fx.0, ALICE), Setting::Duo);
        fx.write_sudo_pam(COMMENTED);
        assert_eq!(sudo_status(&fx.0, ALICE), Setting::Password);
        fx.write_sudo_pam(STOCK);
        assert_eq!(sudo_status(&fx.0, ALICE), Setting::NotInstalled);
        fx.write_pam("sudo", ACTIVE);
        assert_eq!(sudo_status(&fx.0, ALICE), Setting::Mixed);
    }

    #[test]
    fn sudo_duo_password_round_trip() {
        let fx = Fixture::new();
        fx.write_sudo_pam(ACTIVE);
        assert_eq!(apply_sudo(&fx.0, Setting::Password, ALICE), Ok(Setting::Password));
        for name in SUDO_PAM_FILES {
            assert_eq!(fx.read_pam(name), COMMENTED);
        }
        // Idempotent.
        assert_eq!(apply_sudo(&fx.0, Setting::Password, ALICE), Ok(Setting::Password));
        assert_eq!(apply_sudo(&fx.0, Setting::Duo, ALICE), Ok(Setting::Duo));
        for name in SUDO_PAM_FILES {
            assert_eq!(fx.read_pam(name), ACTIVE);
        }
    }

    #[test]
    fn sudo_apply_is_all_or_nothing() {
        let fx = Fixture::new();
        fx.write_sudo_pam(ACTIVE);
        fx.write_pam("polkit-1", STOCK); // line absent here
        assert_eq!(apply_sudo(&fx.0, Setting::Password, ALICE), Err(EXIT_ABSENT));
        assert_eq!(fx.read_pam("sudo"), ACTIVE);
        assert_eq!(fx.read_pam("sudo-i"), ACTIVE);
        assert_eq!(fx.read_pam("polkit-1"), STOCK);
        // The failed switch to `none` must not leave artifacts either.
        assert_eq!(apply_sudo(&fx.0, Setting::None, ALICE), Err(EXIT_ERROR));
        assert!(!fx.exists_rel(SUDOERS_DROPIN));
        assert!(!fx.exists_rel(POLKIT_RULE));
    }

    #[test]
    fn artifact_templates_and_detection() {
        assert_eq!(
            sudoers_content("alice"),
            "# Managed by niello-settings: passwordless sudo (sudo method \"none\").\n\
             # Remove with: niello-settings sudo password\n\
             alice ALL=(ALL:ALL) NOPASSWD: ALL\n"
        );
        assert!(polkit_content("alice").contains("subject.user == \"alice\""));
        assert!(polkit_content("alice").contains("polkit.Result.YES"));

        let fx = Fixture::new();
        assert_eq!(sudoers_state(&fx.0, ALICE), ArtifactState::Absent);
        assert_eq!(polkit_state(&fx.0, ALICE), ArtifactState::Absent);

        fx.write_rel(SUDOERS_DROPIN, &sudoers_content("alice"));
        fx.write_rel(POLKIT_RULE, &polkit_content("alice"));
        assert_eq!(sudoers_state(&fx.0, ALICE), ArtifactState::Present);
        assert_eq!(polkit_state(&fx.0, ALICE), ArtifactState::Present);

        // Same files, different user: not ours for them.
        assert_eq!(sudoers_state(&fx.0, Some("bob")), ArtifactState::Invalid);
        assert_eq!(polkit_state(&fx.0, Some("bob")), ArtifactState::Invalid);

        // A hand-written NOPASSWD for someone else is Invalid, not ours.
        fx.write_rel(SUDOERS_DROPIN, "mallory ALL=(ALL) NOPASSWD: ALL\n");
        assert_eq!(sudoers_state(&fx.0, ALICE), ArtifactState::Invalid);
    }

    #[test]
    fn sudo_status_none_precedence() {
        let fx = Fixture::new();
        fx.write_sudo_pam(COMMENTED);
        fx.write_rel(SUDOERS_DROPIN, &sudoers_content("alice"));
        fx.write_rel(POLKIT_RULE, &polkit_content("alice"));
        // Artifacts + commented line: the deterministic `none` state.
        assert_eq!(sudo_status(&fx.0, ALICE), Setting::None);

        // Artifacts on top of an ACTIVE line: not a state we produce.
        fx.write_sudo_pam(ACTIVE);
        assert_eq!(sudo_status(&fx.0, ALICE), Setting::Mixed);

        // Only one artifact: mixed.
        fx.write_sudo_pam(COMMENTED);
        fs::remove_file(fx.0.join(POLKIT_RULE)).unwrap();
        assert_eq!(sudo_status(&fx.0, ALICE), Setting::Mixed);
    }

    #[test]
    fn sudo_none_round_trip() {
        use std::os::unix::fs::PermissionsExt;
        let fx = Fixture::new();
        fx.write_sudo_pam(ACTIVE);

        assert_eq!(apply_sudo(&fx.0, Setting::None, ALICE), Ok(Setting::None));
        // Artifacts installed, line commented everywhere.
        assert_eq!(fx.read_rel(SUDOERS_DROPIN), sudoers_content("alice"));
        assert_eq!(fx.read_rel(POLKIT_RULE), polkit_content("alice"));
        for name in SUDO_PAM_FILES {
            assert_eq!(fx.read_pam(name), COMMENTED);
        }
        let mode = fs::metadata(fx.0.join(SUDOERS_DROPIN))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o440);

        // Idempotent.
        assert_eq!(apply_sudo(&fx.0, Setting::None, ALICE), Ok(Setting::None));

        // Back to password: artifacts removed.
        assert_eq!(apply_sudo(&fx.0, Setting::Password, ALICE), Ok(Setting::Password));
        assert!(!fx.exists_rel(SUDOERS_DROPIN));
        assert!(!fx.exists_rel(POLKIT_RULE));

        // `none` also works on a system where Duo was never wired.
        let fx2 = Fixture::new();
        fx2.write_sudo_pam(STOCK);
        assert_eq!(apply_sudo(&fx2.0, Setting::None, ALICE), Ok(Setting::None));
        assert_eq!(fx2.read_pam("sudo"), STOCK); // PAM files untouched
    }

    // --- login setting --------------------------------------------------

    #[test]
    fn greetd_config_round_trip() {
        let with_auto = greetd_set_initial_session(
            GREETD_STOCK,
            "/bin/bash /etc/greetd/noctalia-greeter-launch.sh",
            "alice",
        );
        assert_eq!(
            greetd_get(&with_auto, "initial_session", "user"),
            Some("alice".to_string())
        );
        assert_eq!(
            greetd_get(&with_auto, "initial_session", "command"),
            Some("/bin/bash /etc/greetd/noctalia-greeter-launch.sh".to_string())
        );
        // The stock sections are untouched.
        assert_eq!(
            greetd_get(&with_auto, "default_session", "command"),
            Some("/bin/bash /etc/greetd/noctalia-greeter-launch.sh".to_string())
        );
        assert_eq!(
            greetd_get(&with_auto, "default_session", "user"),
            Some("greeter".to_string())
        );
        // Removal restores the stock file byte for byte.
        assert_eq!(greetd_remove_section(&with_auto, "initial_session"), GREETD_STOCK);
        // Setting the same values again is a no-op.
        assert_eq!(
            greetd_set_initial_session(
                &with_auto,
                "/bin/bash /etc/greetd/noctalia-greeter-launch.sh",
                "alice"
            ),
            with_auto
        );
    }

    #[test]
    fn login_status_states() {
        let fx = Fixture::new();
        fx.write_rel(GREETD_CONF, GREETD_STOCK);
        fx.write_login_pam(ACTIVE);
        assert_eq!(login_status(&fx.0, ALICE), Setting::Duo);

        fx.write_login_pam(COMMENTED);
        assert_eq!(login_status(&fx.0, ALICE), Setting::Password);

        fx.write_login_pam(STOCK);
        assert_eq!(login_status(&fx.0, ALICE), Setting::NotInstalled);

        // greetd and login disagree: mixed.
        fx.write_pam("greetd", ACTIVE);
        fx.write_pam("login", COMMENTED);
        assert_eq!(login_status(&fx.0, ALICE), Setting::Mixed);

        // Autologin for alice wins over the PAM state...
        fx.write_rel(
            GREETD_CONF,
            &greetd_set_initial_session(
                GREETD_STOCK,
                "/bin/bash /etc/greetd/noctalia-greeter-launch.sh",
                "alice",
            ),
        );
        assert_eq!(login_status(&fx.0, ALICE), Setting::None);
        // ...but autologin for someone else is not her `none`.
        fx.write_rel(
            GREETD_CONF,
            &greetd_set_initial_session(
                GREETD_STOCK,
                "/bin/bash /etc/greetd/noctalia-greeter-launch.sh",
                "bob",
            ),
        );
        assert_eq!(login_status(&fx.0, ALICE), Setting::Mixed);
    }

    #[test]
    fn login_none_adds_autologin_and_leaves_pam_alone() {
        let fx = Fixture::new();
        fx.write_rel(GREETD_CONF, GREETD_STOCK);
        fx.write_login_pam(ACTIVE);

        assert_eq!(apply_login(&fx.0, Setting::None, ALICE), Ok(Setting::None));
        // PAM files byte-identical: autologin does not rewire them.
        assert_eq!(fx.read_pam("greetd"), ACTIVE);
        assert_eq!(fx.read_pam("login"), ACTIVE);
        // Idempotent.
        assert_eq!(apply_login(&fx.0, Setting::None, ALICE), Ok(Setting::None));
    }

    #[test]
    fn login_none_replaces_another_users_autologin() {
        let fx = Fixture::new();
        fx.write_rel(
            GREETD_CONF,
            &greetd_set_initial_session(
                GREETD_STOCK,
                "/bin/bash /etc/greetd/noctalia-greeter-launch.sh",
                "bob",
            ),
        );
        fx.write_login_pam(COMMENTED);
        assert_eq!(apply_login(&fx.0, Setting::None, ALICE), Ok(Setting::None));
        let cfg = fx.read_rel(GREETD_CONF);
        assert_eq!(
            greetd_get(&cfg, "initial_session", "user"),
            Some("alice".to_string())
        );
    }

    #[test]
    fn login_none_requires_a_default_session_command() {
        let fx = Fixture::new();
        fx.write_rel(GREETD_CONF, "[terminal]\nvt = 1\n");
        fx.write_login_pam(COMMENTED);
        assert_eq!(apply_login(&fx.0, Setting::None, ALICE), Err(EXIT_ERROR));
        // Nothing changed.
        assert_eq!(fx.read_rel(GREETD_CONF), "[terminal]\nvt = 1\n");
    }

    #[test]
    fn login_duo_removes_autologin_and_uncomments_both() {
        let fx = Fixture::new();
        fx.write_rel(
            GREETD_CONF,
            &greetd_set_initial_session(
                GREETD_STOCK,
                "/bin/bash /etc/greetd/noctalia-greeter-launch.sh",
                "alice",
            ),
        );
        fx.write_login_pam(COMMENTED);

        assert_eq!(apply_login(&fx.0, Setting::Duo, ALICE), Ok(Setting::Duo));
        assert_eq!(fx.read_rel(GREETD_CONF), GREETD_STOCK); // section gone
        assert_eq!(fx.read_pam("greetd"), ACTIVE);
        assert_eq!(fx.read_pam("login"), ACTIVE);

        assert_eq!(apply_login(&fx.0, Setting::Password, ALICE), Ok(Setting::Password));
        assert_eq!(fx.read_pam("greetd"), COMMENTED);
        assert_eq!(fx.read_pam("login"), COMMENTED);
    }

    #[test]
    fn login_apply_is_all_or_nothing() {
        let fx = Fixture::new();
        fx.write_rel(
            GREETD_CONF,
            &greetd_set_initial_session(
                GREETD_STOCK,
                "/bin/bash /etc/greetd/noctalia-greeter-launch.sh",
                "alice",
            ),
        );
        fx.write_pam("greetd", COMMENTED);
        fx.write_pam("login", STOCK); // line absent here
        let cfg_before = fx.read_rel(GREETD_CONF);
        assert_eq!(apply_login(&fx.0, Setting::Duo, ALICE), Err(EXIT_ABSENT));
        // Neither the PAM file nor the autologin section was touched.
        assert_eq!(fx.read_pam("greetd"), COMMENTED);
        assert_eq!(fx.read_rel(GREETD_CONF), cfg_before);
    }

    #[test]
    fn greetd_pam_materializes_from_vendor_tree() {
        let fx = Fixture::new();
        fx.write_rel(GREETD_CONF, GREETD_STOCK);
        // No /etc/pam.d/greetd — only the vendor default, with the
        // managed line active; /etc/pam.d/login agrees.
        fx.write_rel("usr/lib/pam.d/greetd", ACTIVE);
        fx.write_pam("login", ACTIVE);
        assert_eq!(login_status(&fx.0, ALICE), Setting::Duo);

        assert_eq!(apply_login(&fx.0, Setting::Password, ALICE), Ok(Setting::Password));
        // The /etc override now exists with the line commented; the
        // vendor file is untouched.
        assert_eq!(fx.read_pam("greetd"), COMMENTED);
        assert_eq!(fx.read_rel("usr/lib/pam.d/greetd"), ACTIVE);
        assert_eq!(fx.read_pam("login"), COMMENTED);
    }
}
