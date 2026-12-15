/*
 * chrono-ikepass
 * main.rs
 *
 * Created by Kimiharu Miyakoshi on 2026/11/17.
 * Copyright © 2003-2026 Chronosystem Co., Ltd.
 * SPDX-License-Identifier: MIT OR Apache-2.0
 */

use std::process::ExitCode;

use clap::Parser as _;

fn main() -> ExitCode {
    let cli = ikepass::cli::Cli::parse();
    ikepass::cli::run(cli)
}
