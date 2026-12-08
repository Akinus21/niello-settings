# niello-settings — repo notes

niello-settings is a Rust CLI that changes Niello-specific settings;
the Noctalia "Niello Settings" plugin (Akinus21/noctalia-plugins) is a
thin front end over it. Rust only — build and test with cargo.

It manages two three-state settings (`none | password | duo`):
`sudo` (privilege escalation: the managed pam_duo line
`auth sufficient pam_duo.so conf=/etc/duo/pam_duo.conf`, marker
`# niello-settings: `, in /etc/pam.d/sudo, sudo-i and polkit-1, plus
the passwordless sudoers/polkit artifacts for `none`) and `login`
(greeter + unlock: the same line in /etc/pam.d/greetd and
/etc/pam.d/login, plus greetd [initial_session] autologin for
`none`). The editing contract (all-or-nothing, exit 3 when the line
is absent, pkexec self-elevation, NIELLO_SETTINGS_ROOT fixture
prefix) is specified in the crate docs in src/main.rs — keep it
intact when extending the tool.

## Release pipeline

GitHub Actions (`.github/workflows/build.yml`) on push to `main`,
modeled on Slag's pipeline:

1. Computes the next version from the latest GitHub release
   (vX.Y.Z, patch-bumped until the tag is free). Exception: when
   `Cargo.toml`'s version is ahead of the latest release, that
   version is released instead — that is how deliberate minor/major
   bumps (e.g. v0.1.0) are made.
2. Syncs the `version` in `Cargo.toml` to that tag and pushes the
   bump commit — `niello-settings --version` prints
   `CARGO_PKG_VERSION`, so the two must never drift.
3. Builds, runs `cargo test --release`, and creates the GitHub
   release with a single tarball asset
   (`niello-settings-vX.Y.Z.tar.gz`) containing both binaries:
   `niello-settings` (the CLI) and `niello-greeter` (the
   method-aware greetd greeter in src/greeter.rs — it reads the
   login method the CLI maintains and, for `duo`, runs the greetd
   auth conversation itself so the Duo push fires without any
   interaction at the machine; every other state, and every Duo
   failure, execs the fallback greeter).
4. Renders `.github/workflows/niello_settings_formula.tpl` into
   `Akinus21/homebrew-tap` (`Formula/niello-settings.rb`, branch
   master) using this repo's `TAP_DEPLOY_KEY` secret (a deploy key
   with write access to that one tap).

Rules:

- Formula `sha256` values are always the real `sha256sum` output of
  the uploaded release tarball — never a placeholder or an ID.
- The release API creates the tag; never push tags separately.
