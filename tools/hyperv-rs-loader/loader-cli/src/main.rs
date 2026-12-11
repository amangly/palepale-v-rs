use loader_core::{CliContext, run_cli_exit_code};
use std::env;
use std::process::ExitCode;

fn main() -> ExitCode {
    let raw_args: Vec<String> = env::args().skip(1).collect();
    let ctx = CliContext {
        program_name: "loader-cli",
        embedded: None,
    };
    run_cli_exit_code(&raw_args, &ctx)
}
