# niello-settings

Change Niello-specific settings from the command line. The
**Niello Settings** plugin for Noctalia is a thin front end over this
CLI; everything real happens here.

## Two three-state settings

```sh
niello-settings sudo status     # none | password | duo | not-installed | mixed
niello-settings sudo none       # passwordless sudo + polkit
niello-settings sudo password   # stock password stack only
niello-settings sudo duo        # Duo Push primary, password fallback

niello-settings login status    # same tokens
niello-settings login none      # autologin at boot
niello-settings login password  # stock password stack only
niello-settings login duo       # Duo Push primary, password fallback

niello-settings duo provisioned # yes | no | unknown (unknown: config unreadable without root)
```

The settings apply to the invoking user (under `pkexec`, the user
who asked — resolved via `PKEXEC_UID`).

### sudo — privilege escalation (sudo + polkit)

Niello wires Duo Security's `pam_duo` as a `sufficient` first auth
step in `/etc/pam.d/sudo`, `/etc/pam.d/sudo-i` and
`/etc/pam.d/polkit-1`: a privilege request fires a Duo Push, and
approving it completes authentication with no password; if Duo fails
or is denied, PAM falls through to the stock password stack.

- `duo` / `password` uncomment / comment the managed line
  (`auth sufficient pam_duo.so conf=/etc/duo/pam_duo.conf`) in the
  three PAM files. Password mode uses the marker prefix
  `# niello-settings: ` so the tool can find its own line again.
- `none` is passwordless: it installs
  `/etc/sudoers.d/niello-settings` (`<user> ALL=(ALL:ALL) NOPASSWD: ALL`,
  mode 0440, validated with `visudo -cf` when visudo is available)
  and `/etc/polkit-1/rules.d/49-niello-settings.rules` (returns
  `polkit.Result.YES` for the user), and comments the pam_duo line so
  the state is deterministic. Switching to `duo` or `password`
  removes both artifacts.
- Detection: both artifacts present for the user (with the pam_duo
  line not active) reads as `none`; exactly one artifact, or
  artifacts over an active line, reads as `mixed`.

### login — greeter login and screen unlock

The login setting covers both the greetd greeter and the lock
screen, because the unlock observes the login schema: Noctalia's
lock screen authenticates against the **`login`** PAM service
(Noctalia's build-time `pam_service` option, which Niello leaves at
its default). So `duo` / `password` switch the managed pam_duo line
in `/etc/pam.d/greetd` **and** `/etc/pam.d/login` together — the two
files must agree, else the state reads as `mixed`. (The `login`
service is shared with console VT logins, so the choice governs
those too.) If `/etc/pam.d/greetd` is absent but
`/usr/lib/pam.d/greetd` exists, the /etc file is materialized from
the vendor file on the first edit, like the image build does for
polkit-1.

- `none` is autologin: greetd's `/etc/greetd/config.toml` gains an
  `[initial_session]` with the same command as `[default_session]`
  and the target user, so the machine boots straight to the desktop.
  Switching to `duo` or `password` removes the section. If the
  default session command cannot be determined, the command fails
  and changes nothing.
- `none` deliberately does **not** touch the PAM files: autologin
  only skips the boot-time greeter. A later screen lock still
  authenticates against the login stack as wired, and the login
  keyring is not unlocked by the greeter — niello-init offers a
  once-per-session keyring unlock prompt when autologin is on.

### niello-greeter — the method-aware greeter

The release also ships `niello-greeter`, a tiny greetd greeter the
Niello image installs as greetd's `[default_session]`. Stock
greeter UIs only start PAM when their form is submitted, so a Duo
login still demands a keystroke at the machine. niello-greeter
instead reads the login method the CLI maintains:

- `duo` — it starts the greetd auth session for the primary user
  immediately (greetd-ipc(7)); pam_duo fires its push with no
  interaction at the machine, and on approval the desktop session
  starts.
- `password` — it execs the full greeter (Noctalia's) untouched;
  no push is fired.
- `none` — greetd's `[initial_session]` boots straight to the
  desktop, so this greeter only runs after a logout; it hands over
  to the full greeter.
- Any Duo failure — denied or timed-out push, a PAM prompt that
  needs real input (passcode, password), any IPC error — cancels
  the session and execs the full greeter. The Duo path can never
  lock anyone out.

Options: `--user <name>` (default: `NIELLO_GREETER_USER`, else the
uid-1000 account), `--fallback <script>` (default
`/etc/greetd/noctalia-greeter-launch.sh`), `--session <cmd>`
(default `niri-session`).

### Rules that apply to both settings

- Edits are idempotent and all-or-nothing per setting: everything
  is validated first; if the managed pam_duo line is absent from any
  PAM file in the set, the command exits 3 and modifies nothing.
  Every mutation re-reads the state afterwards and verifies it.
- Mutations need root. Run as a regular user, the tool re-execs
  itself through `/usr/bin/pkexec` (so a polkit prompt appears);
  `status` and `duo provisioned` never elevate.
- `NIELLO_SETTINGS_ROOT` prefixes every `/etc` path, for tests and
  dry runs against a fixture tree. With it set, no elevation happens
  and the visudo check is skipped. `NIELLO_SETTINGS_USER` overrides
  the target username (fixtures).

Exit codes: 0 ok, 1 error, 2 usage, 3 managed line absent (nothing
modified).

## Releases

Pushes to `main` run the release workflow (modeled on Slag's): the
next version is computed from the latest GitHub release,
`Cargo.toml` is synced to it, the binary is built, tested and
released, and the `akinus21/tap` Homebrew formula is updated via a
per-repo deploy key (`TAP_DEPLOY_KEY`). For a deliberate minor/major
bump, set the version in `Cargo.toml` ahead of the latest release —
CI releases that version instead of patch-bumping.
