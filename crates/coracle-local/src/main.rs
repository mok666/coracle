#![forbid(unsafe_code)]
//! Standalone Isolated Runtime server binary for Coracle (Adapter 2).

use coracle_local::{generate_kubeconfig, start_server, StandaloneConfig};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;

#[tokio::main]
async fn main() {
    let args: Vec<String> = std::env::args().collect();

    let mut bind_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 6443);
    let mut data_dir = PathBuf::from("./coracle-data");
    let mut wasm_path = StandaloneConfig::default_wasm_path();
    let mut print_kubeconfig_token: Option<String> = None;

    let mut i = 1usize;
    while i < args.len() {
        match args[i].as_str() {
            "--bind" => {
                if let Some(val) = args.get(i + 1) {
                    if let Ok(parsed) = val.parse::<SocketAddr>() {
                        bind_addr = parsed;
                    }
                    i += 2;
                    continue;
                }
            }
            "--data-dir" => {
                if let Some(val) = args.get(i + 1) {
                    data_dir = PathBuf::from(val);
                    i += 2;
                    continue;
                }
            }
            "--wasm-path" => {
                if let Some(val) = args.get(i + 1) {
                    wasm_path = PathBuf::from(val);
                    i += 2;
                    continue;
                }
            }
            "--print-kubeconfig" => {
                if let Some(val) = args.get(i + 1) {
                    print_kubeconfig_token = Some(val.clone());
                    i += 2;
                    continue;
                }
            }
            _ => {}
        }
        i += 1;
    }

    if let Some(token) = print_kubeconfig_token {
        let url = format!("http://{bind_addr}");
        print!(
            "{}",
            generate_kubeconfig(&url, &token, "coracle-standalone")
        );
        return;
    }

    let config = StandaloneConfig {
        data_dir,
        wasm_module_path: wasm_path,
        facet_fuel_limit: 50_000_000,
        bind_addr,
        role_bindings: Vec::new(),
        initial_time_ms: 0,
    };

    match start_server(config).await {
        Ok(srv) => {
            eprintln!("coracle-local listening on {}", srv.base_url());
            let _ = tokio::signal::ctrl_c().await;
            srv.shutdown();
        }
        Err(err) => {
            eprintln!("failed to start coracle-local: {err}");
            std::process::exit(1);
        }
    }
}
