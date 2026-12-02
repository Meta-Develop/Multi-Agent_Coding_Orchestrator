//! Primary MARS CLI entrypoint, bound by the packaged Mars helper declaration.

use anyhow::Result;
use clap::{CommandFactory, FromArgMatches};
use multi_agent_runtime_system::cli::{route_literal_instruction_args, Cli};
use tracing_subscriber::EnvFilter;

fn main() -> Result<()> {
    if multi_agent_runtime_system::maybe_run_pinned_helper_from_args()? {
        return Ok(());
    }
    multi_agent_runtime_system::configure_libgit2_repository_extensions()?;
    run_cli()
}

#[tokio::main]
async fn run_cli() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::from_default_env())
        .init();

    let matches = Cli::command()
        .name(env!("CARGO_BIN_NAME"))
        .bin_name(env!("CARGO_BIN_NAME"))
        .get_matches_from(route_literal_instruction_args(std::env::args_os()));
    Cli::from_arg_matches(&matches)?.run()
}
