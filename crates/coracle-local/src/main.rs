#![forbid(unsafe_code)]
//! Standalone Isolated Runtime server binary for Coracle (Adapter 2).
//!
//! ```text
//! coracle-local --token-auth-file tokens.csv [--bind 127.0.0.1:6443] [--data-dir DIR]
//!               [--wasm-path coracle_wasm.wasm] [--controller-interval-ms 1000]
//!               [--tls-cert FILE --tls-key FILE [--tls-ca-file FILE]] [--tls-san NAME]...
//!               [--insecure-plaintext]
//! coracle-local --print-kubeconfig --token-file FILE|- [--server URL] [--data-dir DIR]
//!               [--tls-ca-file FILE] [--bind ADDR]
//! ```
//!
//! The API is served over **TLS** by default: with `--tls-cert`/`--tls-key` the
//! operator's certificate is used, otherwise a private CA and server certificate are
//! generated once under `<data-dir>/tls/`. `--insecure-plaintext` serves plain HTTP and
//! is accepted only on a loopback bind address.
//!
//! `tokens.csv` uses the Kubernetes static token file format
//! (`token,user,uid,"group1,group2"`); there are no built-in credentials. Tokens for
//! `--print-kubeconfig` are read from a file or stdin, never from the command line.

use coracle_local::{
    generate_kubeconfig, read_token_source, start_server, StandaloneConfig,
    StaticTokenAuthenticator, TlsMaterial,
};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

fn usage_exit(msg: &str) -> ! {
    eprintln!("coracle-local: {msg}");
    eprintln!(
        "usage: coracle-local --token-auth-file FILE [--bind ADDR] [--data-dir DIR] \
         [--wasm-path FILE] [--controller-interval-ms MS] \
         [--tls-cert FILE --tls-key FILE [--tls-ca-file FILE]] [--tls-san NAME]... \
         [--insecure-plaintext]\n       \
         coracle-local --print-kubeconfig --token-file FILE|- [--server URL] \
         [--data-dir DIR] [--tls-ca-file FILE] [--bind ADDR]"
    );
    std::process::exit(2);
}

#[derive(Default)]
struct TlsArgs {
    cert: Option<PathBuf>,
    key: Option<PathBuf>,
    ca: Option<PathBuf>,
    sans: Vec<String>,
    insecure_plaintext: bool,
}

#[tokio::main]
async fn main() {
    let mut args = std::env::args().skip(1);
    let mut config = StandaloneConfig::new(
        PathBuf::from("./coracle-data"),
        StaticTokenAuthenticator::default(),
    );
    let mut print_kubeconfig = false;
    let mut kubeconfig_token: Option<String> = None;
    let mut server_url: Option<String> = None;
    let mut token_auth_file: Option<PathBuf> = None;
    let mut tls = TlsArgs::default();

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
            "--token-auth-file" => token_auth_file = Some(PathBuf::from(value())),
            "--controller-interval-ms" => {
                let ms = value()
                    .parse::<u64>()
                    .unwrap_or_else(|_| usage_exit("--controller-interval-ms expects an integer"));
                config.controller_interval = (ms > 0).then(|| Duration::from_millis(ms));
            }
            "--tls-cert" => tls.cert = Some(PathBuf::from(value())),
            "--tls-key" => tls.key = Some(PathBuf::from(value())),
            "--tls-ca-file" => tls.ca = Some(PathBuf::from(value())),
            "--tls-san" => tls.sans.push(value()),
            "--insecure-plaintext" => tls.insecure_plaintext = true,
            "--print-kubeconfig" => print_kubeconfig = true,
            "--token-file" => {
                kubeconfig_token =
                    Some(read_token_source(&value()).unwrap_or_else(|e| usage_exit(&e)));
            }
            "--server" => server_url = Some(value()),
            other => usage_exit(&format!("unknown argument {other}")),
        }
    }

    if print_kubeconfig {
        let Some(token) = kubeconfig_token else {
            usage_exit("--print-kubeconfig requires --token-file FILE (or - for stdin)");
        };
        let (scheme, ca_pem) = if tls.insecure_plaintext {
            ("http", None)
        } else {
            let ca_path = tls
                .ca
                .clone()
                .unwrap_or_else(|| coracle_local::tls::self_signed_ca_path(&config.data_dir));
            let ca = std::fs::read_to_string(&ca_path).unwrap_or_else(|e| {
                usage_exit(&format!(
                    "cannot read the CA certificate {} ({e}); start the server once to \
                     generate it, or pass --tls-ca-file",
                    ca_path.display()
                ))
            });
            ("https", Some(ca))
        };
        let url = server_url.unwrap_or_else(|| format!("{scheme}://{}", config.bind_addr));
        print!(
            "{}",
            generate_kubeconfig(&url, &token, "coracle-standalone", ca_pem.as_deref())
        );
        return;
    }

    let Some(token_auth_file) = token_auth_file else {
        usage_exit("--token-auth-file is required (no built-in credentials are accepted)");
    };
    let text = std::fs::read_to_string(&token_auth_file)
        .unwrap_or_else(|e| usage_exit(&format!("cannot read token file: {e}")));
    config.authenticator = StaticTokenAuthenticator::from_csv(&text)
        .unwrap_or_else(|e| usage_exit(&format!("invalid token file: {e}")));

    config.tls = match (tls.insecure_plaintext, tls.cert, tls.key) {
        (true, None, None) => None,
        (true, _, _) => {
            usage_exit("--insecure-plaintext cannot be combined with --tls-cert/--tls-key")
        }
        (false, Some(cert), Some(key)) => Some(
            TlsMaterial::from_files(&cert, &key, tls.ca.as_deref())
                .unwrap_or_else(|e| usage_exit(&e)),
        ),
        (false, None, None) => Some(
            coracle_local::tls::ensure_self_signed(
                &config.data_dir,
                config.bind_addr.ip(),
                &tls.sans,
            )
            .unwrap_or_else(|e| usage_exit(&e)),
        ),
        (false, _, _) => usage_exit("--tls-cert and --tls-key must be given together"),
    };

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
