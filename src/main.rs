mod auth;
mod config;
mod proxy;
mod redact;
mod server;
mod sse;

use crate::config::Config;
use crate::redact::Rules;
use crate::server::AppState;
use std::sync::Arc;
use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_writer(std::io::stdout)
        .with_env_filter(EnvFilter::from_default_env())
        .init();

    let config = Config::from_env();
    let rules = Arc::new(Rules::new(&config));
    let client = proxy::client();

    {
        let rules_bg = Arc::clone(&rules);
        let cfg = config.clone();
        let every = cfg.rules_refresh;
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(every).await;
                rules_bg.reload_from_file(&cfg);
            }
        });
    }

    let state = Arc::new(AppState { config, rules, client });
    server::run(state).await;
}
