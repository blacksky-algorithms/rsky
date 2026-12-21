use clap::Parser;
use rsky_daemon::host::config::{retired, HostConfig};
use rsky_daemon::host::Host;
use rsky_daemon::SystemClock;
use std::future::IntoFuture;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use tokio::signal::unix::{signal, SignalKind};
use tokio_util::sync::CancellationToken;
use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .json()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();
    let config = HostConfig::parse();
    let set: Vec<String> = std::env::vars().map(|(name, _)| name).collect();
    for name in retired(set.iter().map(String::as_str)) {
        tracing::warn!(name, "this setting no longer has an effect");
    }

    let listener = tokio::net::TcpListener::bind(config.bind).await?;
    tracing::info!(bind = %config.bind, "listening");
    let stream_bind = config.stream_bind;
    let metrics_port = config.metrics_port;
    let host = Host::open(config, Arc::new(SystemClock)).await?;

    let stop = CancellationToken::new();
    let mut terminate = signal(SignalKind::terminate())?;
    let stopping = stop.clone();
    tokio::spawn(async move {
        tokio::select! {
            _ = terminate.recv() => {}
            _ = tokio::signal::ctrl_c() => {}
        }
        stopping.cancel();
    });
    let running = {
        let (host, stop) = (host.clone(), stop.clone());
        tokio::spawn(async move { host.run(stop).await })
    };
    let streaming = match stream_bind {
        Some(bind) => {
            let listener = tokio::net::TcpListener::bind(bind).await?;
            tracing::info!(%bind, "serving the stream");
            Some(tokio::spawn(
                host.clone().serve_stream(listener, stop.clone()),
            ))
        }
        None => None,
    };
    let measuring = match metrics_port {
        Some(port) => {
            let bind = SocketAddr::from((Ipv4Addr::UNSPECIFIED, port));
            let listener = tokio::net::TcpListener::bind(bind).await?;
            tracing::info!(%bind, "serving metrics");
            let serving = axum::serve(listener, host.metrics_router())
                .with_graceful_shutdown(stop.clone().cancelled_owned());
            Some(tokio::spawn(serving.into_future()))
        }
        None => None,
    };
    axum::serve(listener, host.router())
        .with_graceful_shutdown(stop.clone().cancelled_owned())
        .await?;
    stop.cancel();
    running.await?;
    if let Some(measuring) = measuring {
        measuring.await??;
    }
    if let Some(streaming) = streaming {
        streaming.await??;
    }
    Ok(())
}
