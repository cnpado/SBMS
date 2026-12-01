# Local-only security hardening (phases 1–3)

This fork targets physical monitor scaling and mouse mapping on one Windows PC. It is not a certified security product.

## Implemented in phases 1 and 2

- Disable automatic upstream update checks/downloads and the Sunshine supervisor, remote panel and LAN address display. Reject stream-only execution; omit the manager from new installers.
- Restrict installation to the default Program Files directory; use trusted system paths for PnPUtil, Explorer and the explicit capture DLL load.
- Do not register elevated logon tasks; remove recognized legacy tasks on successful install. Rollback may restore previous tasks. Legacy background launches exit and the login mapping preference is disabled.
- Require independently established trust for self-signed driver packages. Setup certificate-store access is read-only and existing trust is not automatically revoked.
- Preserve ordinary-user settings and logs on uninstall; avoid elevated profile backups. Back up/remove them manually as the ordinary user.

## Phase 3: device privilege separation

The ordinary tray no longer elevates itself. MappingSession owns a BrokerLease, not the privileged device or gate handles. The dedicated sbms-device-broker.exe is included in installer packaging and signing inputs.

1. The normal UI/CLI captures topology and builds a bounded request from validated connector IDs, dimensions, rational refresh rates and an optional adapter LUID.
2. The client creates two randomly named Local events (ready and stop) with an explicit user/SYSTEM/administrators ACL and refuses name collisions.
3. On mapping start the client uses ShellExecuteExW with runas to request elevation of the fixed sibling broker executable. The protocol is versioned, numeric and bounded; no arbitrary file paths, commands or script content are accepted.
4. The broker requires elevation, checks the client PID, creation time, account SID and Windows session, and holds an open waitable process handle. It validates all modes and connector uniqueness again.
5. Only the broker creates the protected Global session gate and fixed SBMS virtual device. The ordinary client reads driver identities and GPU receipts through the read-only mapping access. The same-user gate ACE is read-only; the driver service, SYSTEM and administrators retain write access. An OWNER RIGHTS ACE suppresses implicit owner DACL modification rights.
6. The client stops renderers and transfers windows before releasing its lease. The broker releases its device then gate on stop or client death. The client waits up to 15 seconds for broker exit; failure is reported during normal stop. No force-kill or persistent elevated service is used.
7. The ordinary tray no longer needs cross-integrity window-message exceptions. Legacy maintenance recognizes the broker executable and waits for its exit. The maintenance shutdown CLI avoids opening user diagnostic files.

The elevated broker has no profile loader, log writer, network listener or generic command execution interface in its entry point. The event names are correlation identifiers, not authentication secrets against other processes running under the same user account. A different-account UAC credential elevation is rejected by the SID check.

## Important compatibility and residual risks

- UAC is requested at mapping start, not tray launch. UAC can block until the user responds; the 20-second broker readiness timeout starts after ShellExecuteExW returns. A fresh mapping lease or full restart may require another consent prompt.
- Windows UIPI restricts ordinary-process input injection and some window manipulation against elevated apps. No UIPI bypass is attempted. Mapping, capture, window migration, display topology control, shared-memory security and device lifetime at ordinary integrity still require Windows testing.
- Broker readiness failures currently report a generic startup error. Startup cleanup uses a bounded best-effort lease drop; crash, cancellation and timeout behavior must be exercised before release.
- The installer directory ACL, reparse points, legacy installed script cleanup, ordinary-user IPC, all dynamic DLL loads, and other explicitly elevated CLI invocation paths still need review. Do not regard this as a complete security audit.
- Upstream remote/update source and dependencies remain in the tree, although normal runtime entry points are disabled. User-initiated browser links can still open. Prefer a clean install after uninstalling upstream SBMS and stopping its managed Sunshine sessions.
- No trust-store cleanup of a pre-existing certificate is attempted. Use an independently verified certificate whose trust is approved by the administrator; never disable Secure Boot or signature enforcement.
- No release binaries have been produced. The broker is intentionally not a long-running elevated service.

## Final verification gate (deferred)

The owner requested that verification take place after implementation. Regression test code is included/updated; no build, CI test run, installer execution, signature verification or packet capture was performed in this phase.

- Run Windows CI: rustfmt, clippy, locked Rust tests, Pester, release build and installer packaging. Check that broker packaging/signing includes the third executable and the test mocks do not mutate live drivers.
- On a disposable Windows VM, measure UI/CLI and broker integrity levels; verify explicit UAC consent, denial, same-user/session identity checks, rejection of malformed protocol and wrong identities, event ACLs, and denial of ordinary-client gate writes or DACL changes.
- Test physical display mapping, DPI/window alignment, cursor, elevated-window behavior, GPU performance, reconnect/recovery, cancellation, client/broker crash, stop timeout, lock/unlock, sleep/resume and topology restoration.
- Check local-only behavior, no automatic upstream network calls, no Sunshine execution, no new logon tasks, and no certificate enrollment. Inspect installation ACLs, reparse points, legacy cleanup and uninstall/rollback.
- Confirm the signed installer/binaries correspond to the reviewed source. Do not deploy to a customer-data workstation until the gates pass.
