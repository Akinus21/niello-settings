# niello-settings

Change Niello-specific settings from the command line. The
**Niello Settings** plugin for Noctalia is a thin front end over this
CLI; everything real happens here.

## v1: authentication method

Niello wires Duo Security's `pam_duo` as a `sufficient` first auth
step in `/etc/pam.d/sudo`, `/etc/pam.d/sudo-i` and
`/etc/pam.d/polkit-1`: a privilege request fires a Duo Push, and
approving it completes authentication with no password; if Duo fails
or is denied, PAM falls through to the stock password stack.

```sh
niello-settings auth status       # duo | password | not-installed | mixed
niello-settings auth provisioned  # yes | no (real Duo keys in /etc/duo/pam_duo.conf?)
niello-settings auth duo          # Duo Push primary, password fallback
niello-settings auth password     # stock password stack only
```

- `auth duo` / `auth password` uncomment / comment the managed line
  (`auth sufficient pam_duo.so conf=/etc/duo/pam_duo.conf`) in the
  three PAM files. Password mode uses the marker prefix
  `# niello-settings: ` so the tool can find its own line again.
- Edits are idempotent and all-or-nothing: all three files are
  validated first; if the managed line is absent from any of them,
  the command exits 3 and modifies nothing.
- Mutations need root. Run as a regular user, the tool re-execs
  itself through `/usr/bin/pkexec` (so a polkit prompt appears);
  `status` and `provisioned` never elevate.
- `NIELLO_SETTINGS_ROOT` prefixes every `/etc` path, for tests and
  dry runs against a fixture tree. With it set, no elevation happens.

Exit codes: 0 ok, 1 error, 2 usage, 3 managed line absent (nothing
modified).

## Releases

Pushes to `main` run the release workflow (modeled on Slag's): the
next patch version is computed from the latest GitHub release,
`Cargo.toml` is synced to it, the binary is built, tested and
released, and the `akinus21/tap` Homebrew formula is updated via a
per-repo deploy key (`TAP_DEPLOY_KEY`).
