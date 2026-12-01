# Local-only security hardening (phases 1 and 2)

This fork targets physical monitor scaling and mouse mapping on one Windows PC. It is not a certified security product.

## Implemented

- Disable background upstream update checks and downloads; retain upstream implementation but do not start it.
- Disable the Sunshine supervisor, remote panel, LAN address display and stream-only mapping at controller and mapping execution boundaries. Omit the manager script from new installers.
- Restrict installation to the default Program Files directory. This is not a complete ACL/reparse-point audit.
- Resolve PnPUtil and Explorer from Windows system directories; restrict the explicit win32u.dll load to System32.
- Do not register or start an elevated logon task during successful installation. Remove recognized legacy tasks; rollback may restore previous tasks if installation fails. Legacy background launch exits without requesting elevation or starting a tray host.
- A manual launch uses Windows UAC (runas) with the fixed sibling sbms-tray.exe and fixed --open argument. Cancelled consent exits without opening the tray. The tray still runs elevated for the mapping session; this is not process privilege separation.
- Disable the login mapping preference in the UI.
- For self-signed driver packages, require independently established trust before Setup proceeds. Certificate-store access is read-only; Setup does not enroll or revoke certificates. Signature checks remain. Use only a signing certificate whose fingerprint and provenance have been independently verified and whose trust is approved by the administrator. Do not disable driver-signature enforcement or Secure Boot.
- Preserve ordinary-user settings/logs on uninstall and stop writing upgrade backups as an elevated installer. Back up or remove these files manually as an ordinary user.
- Update Rust and PowerShell regression tests for the new security contracts. Native PnP installation is behind a mockable boundary so the changed tests do not intentionally operate on real drivers.

## Remaining trust boundaries

Microsoft documents that SwDeviceCreate requires administrator access. The protected Global session gate also needs a privileged creator. The existing capture, input, rendering, driver and topology code is still in one elevated host. User-writable profile/log paths, legacy migration and uninstall, DLL loading beyond the specific hardened call, and IPC object permissions require further review. The previous certificate is not automatically removed: deleting a shared or pre-existing certificate could break other software. No binaries are supplied by this PR.

The upstream remote/update source and dependencies remain in the tree, although normal runtime entry points are disabled. User-initiated browser links can still open. Prefer a clean installation after removing upstream SBMS and stopping old managed Sunshine sessions; legacy cleanup can still execute the old installed manager. This is not a guarantee of zero network traffic or malware absence.

## Next architecture step: least-privilege broker

Prototype a separate, explicitly authorized privileged process that owns only the software-device handle and protected session gate. The ordinary UI and renderer should own profile files, logs, capture and input wherever Windows permits. Define a small typed local IPC protocol (create fixed SBMS device, release device, query status), authorize the initiating interactive user/session, validate dimensions and refresh limits, reject arbitrary executable paths/commands, and release resources when the client exits. Test input UIPI restrictions, device lifetime, driver shared-memory access, topology changes and crash recovery before replacing the elevated tray. Do not expose a privileged listener to the network or introduce a persistent elevated task as a workaround.

## Verification required before merging or installing

- Run the existing Windows CI (rustfmt, clippy, locked Rust tests, Pester and installer packaging); this PR has not run it. Confirm revised tests isolate all live system mutations.
- Verify manual launch prompts for consent, cancellation creates no host, repeated launch opens the existing tray, legacy background launch exits, and successful install removes old tasks without creating a new one.
- Verify a clean install rejects untrusted self-signed certificates and never changes certificate stores. Verify expected driver trust and signature provenance independently.
- Confirm GUI and CLI stream-only mapping rejection and physical monitor mapping, DPI/window alignment, cursor mapping, start/stop, sleep/resume, lock/unlock, logoff and crash recovery.
- Confirm new installer has no Sunshine manager, rejects custom directories, leaves ordinary-user files untouched, and verify path ACLs/reparse points, installer rollback and legacy cleanup on a disposable VM.
- Monitor process/network activity through normal local usage and verify any distributed binary corresponds to the reviewed source.
- Do not deploy to a customer-data workstation before passing these gates.

No Windows build, live runtime, Pester execution, packet capture or signature verification has been performed in this review.
