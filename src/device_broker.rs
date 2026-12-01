//! Single-session privilege boundary. No listener, arbitrary commands, file paths,
//! or mutable configuration files cross this boundary.
use std::collections::HashSet;
use std::mem::size_of;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use windows::Win32::Foundation::{
    ERROR_ALREADY_EXISTS, FILETIME, GetLastError, HANDLE, LUID, WAIT_OBJECT_0, WAIT_TIMEOUT,
};
use windows::Win32::Security::Cryptography::{BCRYPT_USE_SYSTEM_PREFERRED_RNG, BCryptGenRandom};
use windows::Win32::System::RemoteDesktop::ProcessIdToSessionId;
use windows::Win32::System::Threading::{
    CreateEventW, EVENT_MODIFY_STATE, GetCurrentProcess, GetProcessTimes, OpenEventW,
    OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE,
    SYNCHRONIZATION_SYNCHRONIZE, SetEvent, WaitForSingleObject,
};
use windows::Win32::UI::Shell::{
    SEE_MASK_NOASYNC, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW, ShellExecuteExW,
};
use windows::Win32::UI::WindowsAndMessaging::SW_HIDE;
use windows::core::{PCWSTR, w};

use crate::limits::MAX_OUTPUTS;
use crate::session_gate::{
    SecurityDescriptor, SessionGate, VirtualDisplayConfig, VirtualMode, process_user_sid,
};
use crate::virtual_display::VirtualDisplay;

const POLL: Duration = Duration::from_millis(50);
const READY_TIMEOUT: Duration = Duration::from_secs(20);
const STOP_TIMEOUT_MS: u32 = 15_000;
const PROTOCOL: &str = "--lease-v1";

#[derive(Debug)]
struct Request {
    pid: u32,
    created: u64,
    nonce: String,
    adapter: Option<LUID>,
    displays: Vec<VirtualDisplayConfig>,
}

fn validate_modes(displays: &[VirtualDisplayConfig]) -> Result<(), String> {
    if displays.is_empty() || displays.len() > MAX_OUTPUTS {
        return Err("Invalid broker output count".into());
    }
    let mut seen = HashSet::new();
    for display in displays {
        display.validate().map_err(|e| e.to_string())?;
        if !seen.insert(display.connector_index) {
            return Err("Duplicate broker connector".into());
        }
    }
    Ok(())
}

fn next_number<T: std::str::FromStr>(
    args: &mut impl Iterator<Item = String>,
) -> Result<T, String> {
    args.next()
        .ok_or_else(|| "Missing broker argument".to_string())?
        .parse()
        .map_err(|_| "Invalid numeric broker argument".to_string())
}

impl Request {
    fn parse(mut args: impl Iterator<Item = String>) -> Result<Self, String> {
        if args.next().as_deref() != Some(PROTOCOL) {
            return Err("Unsupported broker protocol".into());
        }
        let pid: u32 = next_number(&mut args)?;
        let created: u64 = next_number(&mut args)?;
        let nonce = args.next().ok_or("Missing broker nonce")?;
        if pid == 0 || created == 0 || nonce.len() != 32
            || !nonce.bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        {
            return Err("Invalid broker client identity".into());
        }
        let adapter_flag: u8 = next_number(&mut args)?;
        let low: u32 = next_number(&mut args)?;
        let high: i32 = next_number(&mut args)?;
        let adapter = match adapter_flag {
            0 if low == 0 && high == 0 => None,
            1 => Some(LUID { LowPart: low, HighPart: high }),
            _ => return Err("Invalid broker adapter".into()),
        };
        let count: usize = next_number(&mut args)?;
        if count == 0 || count > MAX_OUTPUTS {
            return Err("Invalid broker output count".into());
        }
        let mut displays = Vec::with_capacity(count);
        for _ in 0..count {
            displays.push(VirtualDisplayConfig::new(
                next_number(&mut args)?,
                VirtualMode {
                    width: next_number(&mut args)?,
                    height: next_number(&mut args)?,
                    refresh_numerator: next_number(&mut args)?,
                    refresh_denominator: next_number(&mut args)?,
                },
            ));
        }
        if args.next().is_some() {
            return Err("Unexpected broker argument".into());
        }
        validate_modes(&displays)?;
        Ok(Self { pid, created, nonce, adapter, displays })
    }

    fn arguments(&self) -> String {
        let (flag, low, high) = self.adapter.map_or((0, 0, 0),
            |a| (1, a.LowPart, a.HighPart));
        let mut fields = vec![
            PROTOCOL.to_string(), self.pid.to_string(), self.created.to_string(),
            self.nonce.clone(), flag.to_string(), low.to_string(), high.to_string(),
            self.displays.len().to_string(),
        ];
        for d in &self.displays {
            fields.extend([
                d.connector_index.to_string(), d.mode.width.to_string(),
                d.mode.height.to_string(), d.mode.refresh_numerator.to_string(),
                d.mode.refresh_denominator.to_string(),
            ]);
        }
        fields.join(" ")
    }

    fn event_name(&self, suffix: &str) -> Vec<u16> {
        format!("Local\\SBMS-Broker-v1-{}-{}-{suffix}", self.pid, self.nonce)
            .encode_utf16().chain(Some(0)).collect()
    }
}

fn handle(value: &OwnedHandle) -> HANDLE {
    HANDLE(value.as_raw_handle())
}

fn owned(value: HANDLE) -> Result<OwnedHandle, String> {
    if value.is_invalid() {
        return Err("Windows returned an invalid broker handle".into());
    }
    Ok(unsafe { OwnedHandle::from_raw_handle(value.0) })
}

fn process_creation(process: HANDLE) -> Result<u64, String> {
    let (mut created, mut exited, mut kernel, mut user) = (
        FILETIME::default(), FILETIME::default(), FILETIME::default(), FILETIME::default(),
    );
    unsafe { GetProcessTimes(process, &mut created, &mut exited, &mut kernel, &mut user) }
        .map_err(|e| format!("Read client creation time: {e}"))?;
    Ok((u64::from(created.dwHighDateTime) << 32) | u64::from(created.dwLowDateTime))
}

fn session(pid: u32) -> Result<u32, String> {
    let mut value = 0;
    unsafe { ProcessIdToSessionId(pid, &mut value) }
        .map_err(|e| format!("Read client session: {e}"))?;
    Ok(value)
}

fn nonce() -> Result<String, String> {
    let mut bytes = [0u8; 16];
    let status = unsafe { BCryptGenRandom(None, &mut bytes, BCRYPT_USE_SYSTEM_PREFERRED_RNG) };
    if status.0 < 0 {
        return Err("Broker random generator failed".into());
    }
    Ok(bytes.iter().map(|b| format!("{b:02x}")).collect())
}

fn new_event(name: &[u16]) -> Result<OwnedHandle, String> {
    let descriptor = SecurityDescriptor::for_client_events().map_err(|e| e.to_string())?;
    let attributes = descriptor.attributes();
    let event = unsafe { CreateEventW(Some(&attributes), true, false, PCWSTR(name.as_ptr())) }
        .map_err(|e| format!("Create broker event: {e}"))?;
    let collision = unsafe { GetLastError() } == ERROR_ALREADY_EXISTS;
    let event = owned(event)?;
    if collision {
        return Err("Broker event already exists".into());
    }
    Ok(event)
}

fn signalled(event: &OwnedHandle) -> Result<bool, String> {
    match unsafe { WaitForSingleObject(handle(event), 0) } {
        WAIT_OBJECT_0 => Ok(true),
        WAIT_TIMEOUT => Ok(false),
        _ => Err("Broker wait failed".into()),
    }
}

fn launch(request: &Request) -> Result<OwnedHandle, String> {
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let directory = exe.parent().ok_or("Missing SBMS directory")?;
    let broker = directory.join("sbms-device-broker.exe");
    if !broker.is_file() {
        return Err("The SBMS device broker is missing".into());
    }
    let path: Vec<u16> = broker.as_os_str().encode_wide().chain(Some(0)).collect();
    let working: Vec<u16> = directory.as_os_str().encode_wide().chain(Some(0)).collect();
    let params: Vec<u16> = request.arguments().encode_utf16().chain(Some(0)).collect();
    let mut info = SHELLEXECUTEINFOW {
        cbSize: size_of::<SHELLEXECUTEINFOW>() as u32,
        fMask: SEE_MASK_NOASYNC | SEE_MASK_NOCLOSEPROCESS,
        lpVerb: w!("runas"),
        lpFile: PCWSTR(path.as_ptr()),
        lpParameters: PCWSTR(params.as_ptr()),
        lpDirectory: PCWSTR(working.as_ptr()),
        nShow: SW_HIDE.0,
        ..Default::default()
    };
    unsafe { ShellExecuteExW(&mut info) }
        .map_err(|e| format!("Device broker elevation failed or was cancelled: {e}"))?;
    owned(info.hProcess)
}

/// The ordinary client owns only the stop event and a waitable broker process handle.
pub(crate) struct BrokerLease {
    stop: OwnedHandle,
    process: Option<OwnedHandle>,
}

impl BrokerLease {
    pub(crate) fn start(
        displays: &[VirtualDisplayConfig],
        adapter: Option<LUID>,
        cancel: &AtomicBool,
    ) -> Result<Self, String> {
        validate_modes(displays)?;
        if cancel.load(Ordering::Acquire) {
            return Err("Mapping cancelled".into());
        }
        if crate::launch_broker::current_process_is_elevated().map_err(|e| e.to_string())? {
            return Err("Start SBMS as an ordinary user; only the device broker is elevated".into());
        }
        let request = Request {
            pid: std::process::id(),
            created: process_creation(unsafe { GetCurrentProcess() })?,
            nonce: nonce()?,
            adapter,
            displays: displays.to_vec(),
        };
        let ready = new_event(&request.event_name("ready"))?;
        let stop = new_event(&request.event_name("stop"))?;
        let mut lease = Self { stop, process: None };
        lease.process = Some(launch(&request)?);
        let deadline = Instant::now() + READY_TIMEOUT;
        loop {
            if cancel.load(Ordering::Acquire) {
                return Err("Mapping cancelled".into());
            }
            if signalled(lease.process.as_ref().expect("launched broker"))? {
                return Err("Device broker exited before becoming ready".into());
            }
            if signalled(&ready)? {
                return Ok(lease);
            }
            if Instant::now() >= deadline {
                return Err("Device broker readiness timed out".into());
            }
            thread::sleep(POLL);
        }
    }

    pub(crate) fn stop(mut self) -> Result<(), String> {
        self.release()
    }

    fn release(&mut self) -> Result<(), String> {
        unsafe { SetEvent(handle(&self.stop)) }.map_err(|e| format!("Stop broker: {e}"))?;
        if let Some(process) = self.process.take()
            && unsafe { WaitForSingleObject(handle(&process), STOP_TIMEOUT_MS) } != WAIT_OBJECT_0
        {
            return Err("Device broker did not exit within the cleanup bound".into());
        }
        Ok(())
    }
}

impl Drop for BrokerLease {
    fn drop(&mut self) {
        let _ = self.release();
    }
}

/// Entry point for the dedicated executable. The only privileged operations
/// are fixed SBMS gate and virtual-device creation, followed by bounded polling
/// of the original client's lifetime and its stop event.
pub fn run_broker(args: impl Iterator<Item = String>) -> Result<(), String> {
    let request = Request::parse(args)?;
    if !crate::launch_broker::current_process_is_elevated().map_err(|e| e.to_string())? {
        return Err("Device broker requires explicit elevation".into());
    }
    let client = owned(unsafe {
        OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE, false, request.pid)
    }.map_err(|e| format!("Open broker client: {e}"))?)?;
    let current = unsafe { GetCurrentProcess() };
    if process_creation(handle(&client))? != request.created
        || session(request.pid)? != session(std::process::id())?
        || process_user_sid(handle(&client)).map_err(|e| e.to_string())?
            != process_user_sid(current).map_err(|e| e.to_string())?
    {
        return Err("Broker client identity or session mismatch".into());
    }
    let ready = owned(unsafe {
        OpenEventW(EVENT_MODIFY_STATE, false, PCWSTR(request.event_name("ready").as_ptr()))
    }.map_err(|e| format!("Open broker readiness event: {e}"))?)?;
    let stop = owned(unsafe {
        OpenEventW(SYNCHRONIZATION_SYNCHRONIZE, false, PCWSTR(request.event_name("stop").as_ptr()))
    }.map_err(|e| format!("Open broker stop event: {e}"))?)?;
    if signalled(&client)? || signalled(&stop)? {
        return Ok(());
    }
    // Keep the gate alive until after the software device is released.
    let gate = SessionGate::create_many_with_adapter(&request.displays, request.adapter)
        .map_err(|e| e.to_string())?;
    let display = VirtualDisplay::create().map_err(|e| e.to_string())?;
    if !signalled(&client)? && !signalled(&stop)? {
        unsafe { SetEvent(handle(&ready)) }.map_err(|e| format!("Signal broker ready: {e}"))?;
        while !signalled(&client)? && !signalled(&stop)? {
            thread::sleep(POLL);
        }
    }
    drop(display);
    drop(gate);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(value: &str) -> impl Iterator<Item = String> + '_ {
        value.split_whitespace().map(str::to_owned)
    }

    #[test]
    fn fixed_protocol_rejects_invalid_or_unbounded_requests() {
        let prefix = "--lease-v1 42 123 0123456789abcdef0123456789abcdef 0 0 0";
        let valid = format!("{prefix} 1 0 1920 1080 60 1");
        let parsed = Request::parse(args(&valid)).unwrap();
        assert_eq!(parsed.arguments(), valid);
        for suffix in [
            "0", "999999", "1 0 0 1080 60 1",
            "1 0 1920 1080 60 0", "1 0 1920 1080 60 1 extra",
            "2 0 1920 1080 60 1 0 1920 1080 60 1",
        ] {
            assert!(Request::parse(args(&format!("{prefix} {suffix}"))).is_err());
        }
    }
}
