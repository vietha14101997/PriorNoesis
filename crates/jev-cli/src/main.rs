use clap::{Parser, Subcommand};
use jev_judgment::{noul_band, NoulBand};

#[derive(Parser)]
#[command(name = "jev", version, about = "JEV Suite v2.0 Native Rust Cognitive Runtime")]
struct Cli {
    #[arg(long, global = true, help = "Disable all network operations")]
    offline: bool,
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Inspect runtime capabilities and build mode
    Doctor,
    /// Offline question schema & noul band sanity check
    Lint {
        #[arg(long, default_value_t = 0.5)]
        sample_prob: f64,
    },
}

fn main() {
    let cli = Cli::parse();
    let online_compiled = cfg!(feature = "online");
    match cli.command {
        Commands::Doctor => {
            let out = serde_json::json!({
                "ok": true,
                "version": env!("CARGO_PKG_VERSION"),
                "online_compiled": online_compiled,
                "offline_flag": cli.offline,
                "judgment_available": true,
            });
            println!("{out}");
        }
        Commands::Lint { sample_prob } => {
            let band: NoulBand = noul_band(Some(sample_prob), 0.30, 0.70);
            println!("{}", serde_json::json!({"ok": true, "sample_band": band}));
        }
    }
}
