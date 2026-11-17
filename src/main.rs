use std::process::ExitCode;

use clap::Parser as _;

fn main() -> ExitCode {
    let cli = ikepass::cli::Cli::parse();
    ikepass::cli::run(cli)
}
