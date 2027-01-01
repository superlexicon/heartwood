use std::path::PathBuf;

use anyhow::Result;
use reference_hws_showcase::RunningShowcaseCluster;

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "info".into()),
        )
        .init();

    let out_bundle_path = std::env::args()
        .nth(1)
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("./showcase_connection.json"));
    let base_port: u16 = std::env::var("HW_SHOWCASE_PORT")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(18443);
    let port_opt = if base_port == 0 { None } else { Some(base_port) };

    let tmp = tempfile::tempdir()?;
    let mut cluster = RunningShowcaseCluster::start(tmp.path(), port_opt).await?;
    let json_bytes = serde_json::to_vec_pretty(&cluster.bundle)?;
    std::fs::write(&out_bundle_path, &json_bytes)?;

    tracing::info!(
        endpoints = ?cluster.bundle.endpoints,
        bundle = %out_bundle_path.display(),
        "Heartwood 5-Node AllOrNothing Showcase Cluster online! Press Ctrl+C to stop."
    );
    println!("{}", String::from_utf8_lossy(&json_bytes));

    tokio::signal::ctrl_c().await?;
    cluster.shutdown().await
}
