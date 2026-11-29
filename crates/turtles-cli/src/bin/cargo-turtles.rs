#![forbid(unsafe_code)]

fn main() -> std::process::ExitCode {
    turtles_cli::run_cargo_subcommand_from_env().to_process_exit_code()
}
