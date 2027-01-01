use anyhow::Result;
use clap::Parser;
use heartwood_gateway::{CapabilityClaims, CapabilityTokenAuthority};
use heartwood_sdk::SideAppClient;
use reference_side_app::run_welcome_side_app_worker;

#[derive(Debug, Parser)]
#[command(name = "reference-side-app", about = "Stateless Scoped Heartwood Side-App Worker")]
struct Args {
    #[arg(long, env = "CORE_API_ENDPOINTS", default_value = "http://127.0.0.1:8080")]
    endpoints: String,

    #[arg(long, env = "SIDEAPP_TOKEN")]
    token: Option<String>,

    #[arg(long, env = "PLATFORM_SECRET", default_value = "dev-platform-secret-key")]
    platform_secret: String,
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "info".into()),
        )
        .init();

    let args = Args::parse();
    let endpoints: Vec<String> = args
        .endpoints
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect();

    let token = args.token.unwrap_or_else(|| {
        let auth = CapabilityTokenAuthority::new(args.platform_secret.as_bytes());
        auth.issue_token(&CapabilityClaims {
            service_name: "welcome-side-app".into(),
            scopes: vec![
                "changes:users".into(),
                "sql:write:welcome_dispatches".into(),
                "nosql:write:integration_logs".into(),
                "blobs:write".into(),
            ],
            exp_unix_secs: 0,
        })
    });

    let client = SideAppClient::new(endpoints, token);
    tracing::info!("Starting stateless welcome-side-app watching users.changes()...");
    run_welcome_side_app_worker(client, "welcome-side-app", None).await?;
    Ok(())
}
