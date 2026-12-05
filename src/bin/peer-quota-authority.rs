//! One-shot SSH forced-command endpoint. This is intentionally independent of
//! the shared supervisor CLI. All arguments belong to a trusted local wrapper.
use multi_agent_runtime_system::peer_quota::{
    authority::{serve_stdio_once, AuthorityIdentity, PeerQuotaStore},
    PeerQuotaError,
};

fn run() -> Result<(), PeerQuotaError> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    if args.len() != 5 {
        return Err(PeerQuotaError::InvalidRequest);
    }
    let number = |index: usize| {
        args[index]
            .to_str()
            .and_then(|s| s.parse::<u64>().ok())
            .filter(|id| *id != 0)
            .ok_or(PeerQuotaError::InvalidRequest)
    };
    let store = PeerQuotaStore::new(
        std::path::PathBuf::from(&args[0]),
        AuthorityIdentity {
            authority_id: number(1)?,
            generation: number(2)?,
        },
        std::time::Duration::from_secs(2),
    )?;
    serve_stdio_once(&store, number(3)?, number(4)?)
}

fn main() {
    if multi_agent_runtime_system::maybe_run_pinned_helper_from_args().unwrap_or(false) {
        return;
    }
    if let Err(error) = run() {
        eprintln!("{error}");
        std::process::exit(1);
    }
}
