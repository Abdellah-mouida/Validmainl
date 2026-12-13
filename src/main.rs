use clap::Parser;
use validmail::cli::CliArgs;
use validmail::config::RunConfig;

#[tokio::main]
async fn main() {
    let args = CliArgs::parse();
    let config = match RunConfig::from_cli(args) {
        Ok(cfg) => cfg,
        Err(err) => {
            eprintln!("error: {err}");
            std::process::exit(2);
        }
    };

    if let Err(err) = validmail::run(config).await {
        eprintln!("error: {err}");
        std::process::exit(1);
    }
}
