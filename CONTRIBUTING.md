# Contributing to secure-linux

Thank you for considering contributing to **secure-linux**! Contributions that improve security hardening, cross-distribution compatibility, safety, and documentation are always welcome.

## Getting Started

1. Fork the repository and create a new branch from `master`:
   ```bash
   git checkout -b fix/my-improvement
   ```
2. Make your changes, keeping scripts portable across major Linux distributions (Debian/Ubuntu, RHEL/Fedora/Rocky/Alma, Arch, openSUSE, and Alpine).
3. Test your changes thoroughly (including `--dry-run` mode and a real or containerized Linux environment when possible).

## Code Style & Quality Checks

Before opening a pull request, please verify:

- **Line endings:** Use Unix (`LF`) line endings for all shell scripts and configuration files.
- **Bash syntax:** Pass `bash -n secure.sh`.
- **ShellCheck:** Pass `shellcheck -S warning secure.sh` with zero warnings or errors.
- **Safety first:**
  - Never disable kernel module loading (`kernel.modules_disabled=1`) or apply settings that could silently lock users out of SSH.
  - Back up existing configuration files before modifying them, or prefer drop-in directories (`/etc/sysctl.d/`, `/etc/fail2ban/jail.d/`).
  - Support `--dry-run` for any new system-modifying actions.

## Pull Requests

- Fill out the pull request template completely, including which Linux distributions you tested on.
- Keep pull requests focused on a single feature, fix, or documentation update.
- Update `README.md` if you add or change CLI flags, supported distributions, or hardening defaults.

## Code of Conduct

Please note that this project follows the [Code of Conduct](CODE_OF_CONDUCT.md). By participating, you are expected to uphold this code.
