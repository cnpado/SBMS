use std::error::Error;
use std::ffi::OsString;
use std::fmt::{Display, Formatter};
use std::mem::size_of;
use std::os::windows::ffi::OsStrExt;
use std::thread;
use std::time::{Duration, Instant};

use windows::Win32::Foundation::{CloseHandle, HANDLE, HWND};
use windows::Win32::Security::{GetTokenInformation, TOKEN_ELEVATION, TOKEN_QUERY, TokenElevation};
use windows::Win32::System::Threading::{
    GetCurrentProcess, OpenProcess, OpenProcessToken, PROCESS_QUERY_LIMITED_INFORMATION,
};
use windows::Win32::UI::Shell::{
    SEE_MASK_NOASYNC, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW, ShellExecuteExW,
};
use windows::Win32::UI::WindowsAndMessaging::{
    GetWindowThreadProcessId, MB_ICONERROR, MB_OK, MessageBoxW, SW_SHOWNORMAL,
};
use windows::core::{PCWSTR, w};

use crate::control::TrayInstance;
use crate::diagnostics::{self, Level};
use crate::win32_tray::{find_host_window, request_open};

pub const REGISTERED_TASK_NAME: &str = r"\SBMS\Tray-7EB4D7A8-16A9-4B6F-82E3-31A77BC81B6A";
const START_TIMEOUT: Duration = Duration::from_secs(10);
const POLL_INTERVAL: Duration = Duration::from_millis(100);

// The local-only build has no logon-triggered mapping.
pub fn is_logon_startup(_open_requested: bool) -> Result<bool, LaunchError> {
    Ok(false)
}

pub enum LaunchDisposition {
    RunHere(TrayInstance),
    Exit,
}

enum HostClaim<H, C> {
    Existing(H),
    Claimed(C),
}

#[derive(Debug)]
pub struct LaunchError(String);

impl Display for LaunchError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl Error for LaunchError {}

pub fn route_tray(open_requested: bool) -> Result<LaunchDisposition, LaunchError> {
    // Never prompt for elevation or start a host from a legacy background invocation.
    if !open_requested {
        return Ok(LaunchDisposition::Exit);
    }
    let elevated = current_process_is_elevated()?;
    if let Some(hwnd) = find_host_window() {
        return route_to_existing(hwnd, open_requested);
    }
    if elevated {
        return claim_or_route_elevated(open_requested);
    }
    diagnostics::log(
        Level::Info,
        "launch",
        "explicit-elevation",
        None,
        "requesting UAC consent for a manual SBMS launch",
    );
    request_elevated_tray()?;
    Ok(LaunchDisposition::Exit)
}

pub fn tray_open_requested(
    arguments: impl IntoIterator<Item = OsString>,
) -> Result<bool, LaunchError> {
    let mut arguments = arguments.into_iter();
    let open_requested = match arguments.next() {
        None => true,
        Some(argument) if argument == "--open" => true,
        Some(argument) if argument == "--background" => false,
        Some(argument) => {
            return Err(LaunchError(format!(
                "unsupported SBMS tray argument: {}",
                argument.to_string_lossy()
            )));
        }
    };
    if let Some(argument) = arguments.next() {
        return Err(LaunchError(format!(
            "unsupported SBMS tray argument: {}",
            argument.to_string_lossy()
        )));
    }
    Ok(open_requested)
}

pub fn show_launch_error(error: &dyn Error) {
    let message = wide(&format!("SBMS could not start.\n\n{error}"));
    unsafe {
        let _ = MessageBoxW(
            None,
            PCWSTR(message.as_ptr()),
            w!("SBMS"),
            MB_OK | MB_ICONERROR,
        );
    }
}

fn route_to_existing(hwnd: HWND, open_requested: bool) -> Result<LaunchDisposition, LaunchError> {
    if !window_process_is_elevated(hwnd)? {
        return Err(LaunchError(
            "A non-elevated SBMS tray is already running. Exit it from the tray menu, then open SBMS again."
                .into(),
        ));
    }
    if open_requested {
        request_open(hwnd).map_err(|error| {
            LaunchError(format!("Could not open the running SBMS tray: {error}"))
        })?;
    }
    Ok(LaunchDisposition::Exit)
}

fn claim_or_route_elevated(open_requested: bool) -> Result<LaunchDisposition, LaunchError> {
    let deadline = Instant::now() + START_TIMEOUT;
    let claim = poll_host_or_claim(
        find_host_window,
        || TrayInstance::acquire().map_err(LaunchError),
        || {
            if Instant::now() >= deadline {
                return false;
            }
            thread::sleep(POLL_INTERVAL);
            true
        },
    )?;
    match claim {
        Some(HostClaim::Existing(hwnd)) => route_to_existing(hwnd, open_requested),
        Some(HostClaim::Claimed(instance)) => {
            diagnostics::log(
                Level::Debug,
                "launch",
                "route",
                None,
                "elevated tray process claimed the UI host",
            );
            Ok(LaunchDisposition::RunHere(instance))
        }
        None => Err(LaunchError(
            "Another elevated SBMS tray owns the host lock but did not become ready. Repair or reinstall SBMS, then try again."
                .into(),
        )),
    }
}

fn poll_host_or_claim<H, C, E>(
    mut find_host: impl FnMut() -> Option<H>,
    mut try_claim: impl FnMut() -> Result<Option<C>, E>,
    mut wait_for_retry: impl FnMut() -> bool,
) -> Result<Option<HostClaim<H, C>>, E> {
    loop {
        if let Some(host) = find_host() {
            return Ok(Some(HostClaim::Existing(host)));
        }
        if let Some(claim) = try_claim()? {
            return Ok(Some(HostClaim::Claimed(claim)));
        }
        if !wait_for_retry() {
            return Ok(None);
        }
    }
}

fn request_elevated_tray() -> Result<(), LaunchError> {
    let current = std::env::current_exe()
        .map_err(|error| LaunchError(format!("Could not locate SBMS: {error}")))?;
    let directory = current
        .parent()
        .ok_or_else(|| LaunchError("Could not locate the SBMS directory.".into()))?;
    // The CLI's 'ui' command uses this same path; only the fixed tray executable
    // and fixed --open argument can be passed to the elevation request.
    let executable = directory.join("sbms-tray.exe");
    if !executable.is_file() {
        return Err(LaunchError("The SBMS tray executable is missing.".into()));
    }
    let path: Vec<u16> = executable.as_os_str().encode_wide().chain(Some(0)).collect();
    let working_directory: Vec<u16> =
        directory.as_os_str().encode_wide().chain(Some(0)).collect();
    let mut execute = SHELLEXECUTEINFOW {
        cbSize: size_of::<SHELLEXECUTEINFOW>() as u32,
        fMask: SEE_MASK_NOASYNC | SEE_MASK_NOCLOSEPROCESS,
        lpVerb: w!("runas"),
        lpFile: PCWSTR(path.as_ptr()),
        lpParameters: w!("--open"),
        lpDirectory: PCWSTR(working_directory.as_ptr()),
        nShow: SW_SHOWNORMAL.0,
        ..Default::default()
    };
    if let Err(error) = unsafe { ShellExecuteExW(&mut execute) } {
        if error.code().0 == 0x800704C7_u32 as i32 {
            return Ok(()); // UAC cancellation is not an application failure.
        }
        return Err(LaunchError(format!("Could not request SBMS elevation: {error}")));
    }
    if !execute.hProcess.is_invalid() {
        let _ = unsafe { CloseHandle(execute.hProcess) };
    }
    Ok(())
}

fn current_process_is_elevated() -> Result<bool, LaunchError> {
    token_is_elevated(unsafe { GetCurrentProcess() })
}

fn window_process_is_elevated(hwnd: HWND) -> Result<bool, LaunchError> {
    let mut process_id = 0;
    unsafe {
        GetWindowThreadProcessId(hwnd, Some(&mut process_id));
    }
    if process_id == 0 {
        return Err(LaunchError(
            "Could not identify the running SBMS tray process.".into(),
        ));
    }
    let process = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, process_id) }
        .map_err(|error| {
            LaunchError(format!("Could not inspect the running SBMS tray: {error}"))
        })?;
    let result = token_is_elevated(process);
    unsafe {
        let _ = CloseHandle(process);
    }
    result
}

fn token_is_elevated(process: HANDLE) -> Result<bool, LaunchError> {
    let mut token = HANDLE::default();
    unsafe { OpenProcessToken(process, TOKEN_QUERY, &mut token) }.map_err(|error| {
        LaunchError(format!("Could not inspect the SBMS process token: {error}"))
    })?;
    let mut elevation = TOKEN_ELEVATION::default();
    let mut returned = 0;
    let result = unsafe {
        GetTokenInformation(
            token,
            TokenElevation,
            Some((&mut elevation as *mut TOKEN_ELEVATION).cast()),
            size_of::<TOKEN_ELEVATION>() as u32,
            &mut returned,
        )
    };
    unsafe {
        let _ = CloseHandle(token);
    }
    result
        .map(|()| elevation.TokenIsElevated != 0)
        .map_err(|error| LaunchError(format!("Could not read the SBMS elevation state: {error}")))
}

fn wide(value: &str) -> Vec<u16> {
    let mut encoded: Vec<u16> = value.encode_utf16().collect();
    encoded.push(0);
    encoded
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn background_launch_never_starts_or_elevates_the_tray() {
        assert!(!is_logon_startup(false).unwrap());
        assert!(!is_logon_startup(true).unwrap());
        assert!(matches!(route_tray(false).unwrap(), LaunchDisposition::Exit));
    }

    #[test]
    fn polling_reuses_a_ready_host_or_claims_a_released_mutex() {
        for existing in [true, false] {
            let mut host_checks = 0;
            let mut claim_attempts = 0;
            let mut waits = 0;
            let result = poll_host_or_claim(
                || {
                    host_checks += 1;
                    (existing && host_checks == 2).then_some("host")
                },
                || {
                    claim_attempts += 1;
                    Ok::<_, ()>((!existing && claim_attempts == 2).then_some("claim"))
                },
                || {
                    waits += 1;
                    true
                },
            )
            .unwrap();
            assert_eq!(waits, 1);
            match result {
                Some(HostClaim::Existing("host")) => {
                    assert!(existing);
                    assert_eq!(claim_attempts, 1);
                }
                Some(HostClaim::Claimed("claim")) => assert!(!existing),
                _ => panic!("unexpected host claim"),
            }
        }
    }
}
