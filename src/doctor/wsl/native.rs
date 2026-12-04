//! The only host-dependent part of WSL doctor; never used by unit tests.

use super::{Observation, WslDoctorProbe};
use std::{
    io::Read,
    os::windows::process::CommandExt,
    path::PathBuf,
    process::{Command, Stdio},
    sync::mpsc,
    time::{Duration, Instant},
};

pub(super) struct NativeProbe;

const MAX_OUTPUT: u64 = 256 * 1024;
const TIMEOUT: Duration = Duration::from_secs(20);
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

impl WslDoctorProbe for NativeProbe {
    fn observe(&self, observation: &Observation) -> Result<String, String> {
        // Never resolve wsl.exe through a checkout or ambient PATH. Missing
        // system WSL is an observation, not an invitation to install it.
        let root = std::env::var_os("SystemRoot").ok_or("Windows system root is unavailable")?;
        let executable = PathBuf::from(root).join("System32").join("wsl.exe");
        if !executable.is_absolute() || !executable.is_file() {
            return Err("system wsl.exe is unavailable".into());
        }
        let mut child = Command::new(executable)
            .args(observation.arguments())
            .env("WSL_UTF8", "1")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .creation_flags(CREATE_NO_WINDOW)
            .spawn()
            .map_err(|error| format!("cannot observe WSL: {error}"))?;
        let stdout = child.stdout.take().ok_or("WSL output pipe unavailable")?;
        let (sender, receiver) = mpsc::sync_channel(1);
        // Drain concurrently so a full pipe cannot deadlock try_wait. Both
        // memory use and the wait for inherited output pipes are bounded.
        std::thread::spawn(move || {
            let mut bytes = Vec::new();
            let result = stdout.take(MAX_OUTPUT + 1).read_to_end(&mut bytes);
            let _ = sender.send(result.map(|_| bytes));
        });
        let started = Instant::now();
        let status = loop {
            match child.try_wait() {
                Ok(Some(status)) => break status,
                Ok(None) if started.elapsed() < TIMEOUT => {
                    std::thread::sleep(Duration::from_millis(25));
                }
                result => {
                    // Only the exact child created here is terminated.
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(match result {
                        Err(error) => format!("cannot wait for WSL observation: {error}"),
                        _ => "WSL observation timed out; no setup or login attempted".into(),
                    });
                }
            }
        };
        if !status.success() {
            return Err(format!(
                "WSL observation failed ({status}); no setup or login attempted"
            ));
        }
        let bytes = receiver
            .recv_timeout(Duration::from_millis(250))
            .map_err(|_| "WSL observation output unavailable")?
            .map_err(|_| "cannot read WSL observation output")?;
        if bytes.len() as u64 > MAX_OUTPUT {
            return Err("WSL observation exceeded the output limit".into());
        }
        super::decode_output(&bytes)
    }
}
