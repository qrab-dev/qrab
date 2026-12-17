use anyhow::{Context, Result, bail, ensure};
use bmc::{
    AppState,
    config::{Config, DEFAULT_LISTEN},
    proxy::Upstream,
};
use manager::pod;
use std::time::Duration;
use tokio::{
    signal::unix::{SignalKind, signal},
    sync::watch,
};

const USAGE: &str = "usage: qrab-bmc --socket /run/qrab-control/manager/control.sock
       qrab-bmc probe-health | probe-ready";

/// The commands and every setting the BMC reads, one per line.
const HELP: &str = "
--socket serves the VM of a qrab-manager through its control socket.
probe-health exits 0 while the BMC on BMC_LISTEN answers /healthz, and
probe-ready while it answers /readyz, which also needs the VM's manager.

Users sign in with the name and password of one of Redfish's local accounts,
through the Redfish behind BMC_REDFISH_URL, which checks them.

Settings (environment variables; an empty value counts as unset):
  BMC_LISTEN                   listener, loopback only (default 127.0.0.1:8080)
  BMC_PUBLIC_URL               the browser origin; required
  BMC_ALLOW_LOOPBACK_HTTP      true allows an http:// loopback BMC_PUBLIC_URL (default false)
  BMC_ASSETS_DIR               the page's files (default: the source tree's)
  BMC_REDFISH_URL              the Redfish for sign-in and /bmc/redfish
                               (default http://127.0.0.1:8081)";

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    match args[..] {
        ["--socket", socket] => serve(socket).await,
        ["probe-health"] => probe("/healthz").await,
        ["probe-ready"] => probe("/readyz").await,
        ["--help" | "-h"] => {
            println!("{USAGE}\n{HELP}");
            Ok(())
        }
        _ => bail!(USAGE),
    }
}

/// The exec probe: `path` on the BMC of this host must answer 200.
async fn probe(path: &str) -> Result<()> {
    let listen = std::env::var("BMC_LISTEN").unwrap_or_else(|_| DEFAULT_LISTEN.into());
    let bmc = Upstream::new(&format!("http://{listen}")).context("BMC_LISTEN")?;
    let status = bmc.status(axum::http::Method::GET, path, None).await;
    ensure!(
        matches!(status, Ok(axum::http::StatusCode::OK)),
        "the BMC is not ready"
    );
    Ok(())
}

/// Serves the VM of the manager behind `socket`. On SIGTERM (sent after the
/// manager exits) live streams get two seconds, then the process exits 0, an
/// orderly stop.
async fn serve(socket: &str) -> Result<()> {
    let config = Config::from_env()?;
    let redfish = Upstream::new(&config.redfish_url).context("BMC_REDFISH_URL")?;
    let listener = tokio::net::TcpListener::bind(config.listen).await?;
    eprintln!(
        "BMC started: listen={} origin={:?} redfish={} socket={socket}",
        config.listen, config.origin, config.redfish_url
    );
    let manager = pod::Remote::new(socket.into());
    let app = AppState::new(config, pod::Backend::Socket(manager.clone()), redfish);
    let app = bmc::router(app);

    let mut term = signal(SignalKind::terminate())?;
    let mut interrupt = signal(SignalKind::interrupt())?;
    let (stop, stopped) = watch::channel(());
    let server = axum::serve(listener, app).with_graceful_shutdown(closed(stopped));
    let mut server = std::pin::pin!(server.into_future());
    tokio::select! {
        result = &mut server => return Ok(result?),
        () = manager.mirror() => unreachable!("the event mirror never returns"),
        _ = term.recv() => {}
        _ = interrupt.recv() => {}
    }
    drop(stop);
    let _ = tokio::time::timeout(Duration::from_secs(2), server).await;
    eprintln!("BMC stopped");
    Ok(())
}

/// Resolves once the channel's sender is dropped.
async fn closed(mut stopped: watch::Receiver<()>) {
    let _ = stopped.changed().await;
}
