#![forbid(unsafe_code)]
//! Standalone Isolated Runtime server binary for Coracle (Adapter 2).
//!
//! ```text
//! coracle-local --token-auth-file tokens.csv [--bind 127.0.0.1:6443] [--data-dir DIR]
//!               [--wasm-path coracle_wasm.wasm] [--controller-interval-ms 1000]
//! coracle-local --print-kubeconfig TOKEN [--bind ADDR]
//! ```
//!
//! `tokens.csv` uses the Kubernetes static token file format
//! (`token,user,uid,"group1,group2"`); there are no built-in credentials.

use coracle_local::{
    generate_kubeconfig, start_server, StandaloneConfig, StaticTokenAuthenticator,
};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

fn usage_exit(msg: &str) -> ! {
    eprintln!("coracle-local: {msg}");
    eprintln!(
        "usage: coracle-local --token-auth-file FILE [--bind ADDR] [--data-dir DIR] \
         [--wasm-path FILE] [--controller-interval-ms MS] | --print-kubeconfig TOKEN [--bind ADDR]"
    );
    std::process::exit(2);
}

#[tokio::main]
async fn main() {
    let mut args = std::env::args().skip(1);
    let mut config = StandaloneConfig::new(
        PathBuf::from("./coracle-data"),
        StaticTokenAuthenticator::default(),
    );
    let mut print_kubeconfig_token: Option<String> = None;
    let mut token_file: Option<PathBuf> = None;

    while let Some(flag) = args.next() {
        let mut value = || {
            args.next()
                .unwrap_or_else(|| usage_exit(&format!("{flag} requires a value")))
        };
        match flag.as_str() {
            "--bind" => {
                config.bind_addr = value()
                    .parse::<SocketAddr>()
                    .unwrap_or_else(|_| usage_exit("--bind expects HOST:PORT"));
            }
            "--data-dir" => config.data_dir = PathBuf::from(value()),
            "--wasm-path" => config.wasm_module_path = PathBuf::from(value()),
            "--token-auth-file" => token_file = Some(PathBuf::from(value())),
            "--controller-interval-ms" => {
                let ms = value()
                    .parse::<u64>()
                    .unwrap_or_else(|_| usage_exit("--controller-interval-ms expects an integer"));
                config.controller_interval = (ms > 0).then(|| Duration::from_millis(ms));
            }
            "--print-kubeconfig" => print_kubeconfig_token = Some(value()),
            other => usage_exit(&format!("unknown argument {other}")),
        }
    }

    if let Some(token) = print_kubeconfig_token {
        let url = format!("http://{}", config.bind_addr);
        print!(
            "{}",
            generate_kubeconfig(&url, &token, "coracle-standalone")
        );
        return;
    }

    let Some(token_file) = token_file else {
        usage_exit("--token-auth-file is required (no built-in credentials are accepted)");
    };
    let text = std::fs::read_to_string(&token_file)
        .unwrap_or_else(|e| usage_exit(&format!("cannot read token file: {e}")));
    config.authenticator = StaticTokenAuthenticator::from_csv(&text)
        .unwrap_or_else(|e| usage_exit(&format!("invalid token file: {e}")));

    match start_server(config).await {
        Ok(srv) => {
            eprintln!("coracle-local listening on {}", srv.base_url());
            let _ = tokio::signal::ctrl_c().await;
            srv.shutdown().await;
        }
        Err(err) => {
            eprintln!("failed to start coracle-local: {err}");
            std::process::exit(1);
        }
    }
}
