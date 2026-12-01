# Local-only security hardening (phase 1)

This fork targets physical monitor scaling and mouse mapping on a single Windows PC. It is not a certified security product.

## Implemented

- Disable automatic upstream update checks and downloads at tray startup. Keep updater implementation for now; no installer is automatically fetched by this entry point.
- Disable the Sunshine supervisor, remote panel and LAN-address display; reject stream-only plans both at controller dispatch and at mapping execution, before display/GPU initialization. The disabled option remains visible for compatibility with saved profiles.
- Omit the Sunshine management script from new installer packages. Legacy uninstall cleanup is retained for existing installations; clean-install this fork after removing upstream SBMS and stopping old Sunshine sessions.
- Limit the installer to its default Program Files directory, including checking explicit path overrides before installation. This is not a complete ACL/reparse-point audit.
- Resolve elevated PnPUtil invocations from the Windows system directory instead of PATH.
- Add a regression test for rejection of stream-only mappings.

## Remaining trust boundaries

The installer still needs administrative privileges and may require explicit trust of a self-signed UMDF driver certificate. The elevated logon scheduled task remains. The certificate is not automatically removed: deleting a pre-existing or shared certificate can break other software. Use a dedicated, independently verified signing certificate and inspect its trust scope. Do not disable Secure Boot or driver signature enforcement. No binaries are supplied by this PR.

Screen capture, input hooks, GPU rendering, device creation and display topology changes remain necessary for local operation. The upstream remote/update source and dependencies remain in the tree, although the normal runtime entry points are disabled. User-initiated links can still open a browser. This is not a guarantee of zero network traffic or of malware absence.

## Verification required before merging or installing

- Build from the exact PR commit on a clean Windows x64 environment with the required SDK/WDK, Rust and Inno Setup; run `cargo fmt --check`, `cargo test --locked`, `cargo build --release --bins --locked` and the applicable installer tests. PnPUtil test mocks may require adaptation for the absolute executable path.
- Confirm a stream-only plan is rejected via GUI and CLI and that normal physical-monitor plans start, stop and restore the display topology.
- Test mismatched monitor DPI, window alignment, cursor mapping, logoff/login, sleep/resume, GPU performance and recovery after unexpected termination.
- Verify the new installer contains no Sunshine manager and refuses custom directories; check the installed directory ACL and all elevated task/script paths. Review migration and uninstall on a disposable VM before allowing upgrades.
- Inspect task permissions, effective integrity levels, writable configuration/IPC surfaces, driver signatures and certificate stores. Redesign the elevated runtime to isolate only privileged operations in a small broker in a subsequent PR.
- Monitor network/process activity from startup through normal local usage and verify the released binary corresponds to the reviewed source.

No Windows runtime, installer build, packet capture or signature verification was performed as part of this change. Do not deploy to a production or customer-data workstation until these gates pass.
