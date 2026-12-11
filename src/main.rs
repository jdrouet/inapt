#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let tracing_config = inapt::tracing::Config::from_env()?;
    let tracer = tracing_config.install()?;

    let started = async {
        let config_path = std::env::var("CONFIG_PATH")
            .ok()
            .unwrap_or("./config.toml".into());
        let config = inapt::Config::from_path(config_path)?;
        config.build().await
    }
    .await;
    let app = match started {
        Ok(app) => app,
        Err(err) => {
            // The error chain can quote config lines holding secrets: export only the outer context.
            tracing::error!(error = %err, "startup failed");
            tracer.shutdown();
            return Err(err);
        }
    };
    let res = app.run().await;

    tracer.shutdown();

    res
}
