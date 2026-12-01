# SBMS Local — offline-first personal build

This supersedes the phase 2/3 manual-UAC/device-broker design at the owner's request. The intended deployment is a personally reviewed, locally built and signed monitor-scaling utility, not a hardened multi-tenant service.

## Current implementation

- Restore the original elevated tray, interactive-user logon scheduled task, and optional saved-profile auto-mapping. The task is installed once with administrator approval. No new elevation prompt is intended at every mapping or login.
- Remove the separate device-broker executable and lease implementation; preserve the original local virtual-display creation, rendering, input mapping and topology recovery architecture.
- Physically delete the Sunshine process supervisor, network discovery, updater, update trust implementation, update UI controller, Sunshine management script and its tests. Remove direct WinHTTP, Winsock, IP Helper and NDIS features from the application manifest. Remove installer update-manifest publication and network-related UI entry points including project-home browser launching.
- Hide stream-only outputs from new UI selections. Keep legacy stream-only configuration decoding and local display-identity metadata for migration/diagnostics; reject stream-only mapping at runtime. Existing streaming profiles must be changed to physical-monitor mappings, not silently substituted.
- Use fixed system executable paths for Explorer, PnPUtil and the scheduled-task launcher; restrict explicit win32u.dll loading to System32. Keep the fixed Program Files installer location and add conservative reparse-point / broadly writable ACL checks before old binaries are run or an elevated task is registered.
- Keep installer certificate access read-only, preserve user settings/logs on uninstall, and avoid elevated upgrade-backup writes. Do not weaken Secure Boot, HVCI or signature enforcement.

## Personal signing (one-time setup)

Use a clean Windows build machine/account, Windows SDK/WDK, Rust and Inno Setup. Review source and locked dependencies before building. Run the build as an ordinary user, not as administrator.

1. Run `./build-local.ps1 -CreateCertificate` once. It creates a dedicated non-exportable code-signing private key in CurrentUser\My and exports only the public certificate into target/local-signing. Save its thumbprint.
2. Independently verify the exported certificate and its fingerprint; approve machine trust only if your administrator policy permits it. For this self-signed driver package the existing installer checks LocalMachine Root and TrustedPublisher. Do not import a third-party or unverified certificate. Setup does not enroll certificates. Do not change OS signature enforcement to make installation succeed.
3. Run `./build-local.ps1 -SigningCertificateThumbprint YOUR_40_HEX_THUMBPRINT` as the same ordinary user. The existing signed build signs the driver DLL, catalog, application executables and installer. Reuse the same certificate for later builds. No signing key or signed binary is provided by this PR.
4. After final validation, install once using administrator approval. Enable the saved-profile auto-mapping preference if desired. If uninstalling, remove the dedicated public trust entries only after confirming no other installed software requires them; certificate revocation/removal is not automatic.

The new helper does not perform automatic trust enrollment or create certificates on this remote review environment. Actual signing and Windows driver acceptance are deferred.

## Optional network defense in depth

Run `./tools/set-offline-firewall.ps1 -Action Enable -WhatIf` to preview rules. Once installed at the default path, run the same command without WhatIf from an elevated PowerShell if desired. This creates inbound/outbound block rules only for sbms.exe and sbms-tray.exe. Use -Action Disable to remove those rules. It does not alter system-wide firewall policy, Windows services, Explorer or WUDFHost. Rules are opt-in and have not been installed.

## Remaining limitations and final validation

- Elevated execution is an explicit usability tradeoff. Offline operation and signing do not prevent local privilege escalation, DLL hijacking, user-writable config/log path races or dependency vulnerabilities. The path preflight checks common broad ACEs and reparse points; it is not a complete effective-permission, owner, hard-link or race analysis. Review all privileged file writes, IPC and task ACLs before deployment.
- Remove/stop any upstream SBMS or managed Sunshine sessions before a clean installation. The removed manager is not invoked for migration or uninstall; old processes, settings and certificate trust may remain on existing installations.
- Some legacy configuration and local GUID metadata remain for compatibility, along with offline UI/diagnostic helpers. Direct networking code was removed; transitive dependencies, Windows OS behavior and actual network traffic have not been fully audited. Build tooling may fetch dependencies; offline runtime is the goal, not an air-gapped build guarantee.
- The user requested validation last. No rustfmt, clippy, Cargo build/test, Pester, installer execution, driver installation, certificate creation, firewall change or packet capture was performed in this phase. The regression test sources have been adapted where related; remaining test/compile failures are possible.
- Final gate: build from locked reviewed source; run Windows CI and installer tests; verify login/task permissions and actual DPI/mouse/capture behavior, driver signature acceptance with Secure Boot/HVCI enabled, migration and recovery, local privileged file and IPC security, and network isolation. Do not deploy on a customer-data workstation until these checks pass.

The original upstream GPL-3.0 license and third-party notices remain in place.
