use std::time::Duration;

use anyhow::{anyhow, Result};
use tokio::sync::watch;

use crate::server::{build_servers_with_runtime, validate_config_for_startup};
use crate::{config, logger::log, outbound};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ProcessSignal {
    Shutdown,
    Reload,
}

async fn wait_for_process_signal() -> Result<ProcessSignal> {
    #[cfg(unix)]
    {
        let mut terminate =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
        let mut hangup = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup())?;
        tokio::select! {
            result = tokio::signal::ctrl_c() => {
                result?;
                Ok(ProcessSignal::Shutdown)
            }
            _ = terminate.recv() => Ok(ProcessSignal::Shutdown),
            _ = hangup.recv() => Ok(ProcessSignal::Reload),
        }
    }
    #[cfg(not(unix))]
    {
        tokio::signal::ctrl_c().await?;
        Ok(ProcessSignal::Shutdown)
    }
}

pub(crate) async fn run_servers(mut config: config::ServerConfig) -> Result<()> {
    let config_path = config
        .config_file
        .clone()
        .ok_or_else(|| anyhow!("configuration reload requires a configuration file"))?;
    let mut acme_settings = None;
    let (mut servers, mut acme_manager, connection_limits) =
        build_servers_with_runtime(config.clone(), None, None).await?;
    if acme_manager.is_some() {
        acme_settings = config.acme_settings()?;
    }

    loop {
        let limits = servers
            .first()
            .map(|server| server.connection_limits.clone());
        let shutdown_timeout = Duration::from_secs(config.shutdown_timeout_secs);
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let server_tasks = futures::future::try_join_all(
            servers
                .into_iter()
                .map(|server| server.run_with_shutdown(shutdown_rx.clone())),
        );
        tokio::pin!(server_tasks);

        let reload_config = loop {
            let signal = tokio::select! {
                result = &mut server_tasks => return result.map(|_| ()),
                signal = wait_for_process_signal() => signal?,
            };

            match signal {
                ProcessSignal::Shutdown => break None,
                ProcessSignal::Reload => match config::ServerConfig::load_from_file(&config_path)
                    .and_then(|candidate| {
                        validate_config_for_startup(&candidate)?;
                        candidate.outbound_policy.build()?;
                        Ok(candidate)
                    }) {
                    Ok(candidate) => {
                        if acme_manager.is_some() {
                            let candidate_acme = candidate.acme_settings()?;
                            if candidate_acme.as_ref() != acme_settings.as_ref() {
                                log::error!("Configuration reload rejected: changing [server.acme] requires a process restart");
                                continue;
                            }
                        }
                        break Some(candidate);
                    }
                    Err(error) => {
                        log::error!(error = %error, "Configuration reload rejected; keeping the current configuration");
                    }
                },
            }
        };

        let Some(candidate) = reload_config else {
            log::info!(
                timeout_secs = shutdown_timeout.as_secs(),
                "Shutdown signal received; waiting for active connections"
            );
            let _ = shutdown_tx.send(true);
            server_tasks.await?;
            if let Some(limits) = limits {
                let deadline = tokio::time::Instant::now() + shutdown_timeout;
                loop {
                    let active = limits.active_connection_count();
                    if active == 0 {
                        log::info!("All active connections closed");
                        break;
                    }
                    if tokio::time::Instant::now() >= deadline {
                        log::warn!(
                            active_connections = active,
                            "Shutdown timeout reached; closing remaining connections"
                        );
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
            }
            return Ok(());
        };

        log::info!("Configuration reload accepted; replacing inbound listeners");
        let _ = shutdown_tx.send(true);
        server_tasks.await?;

        let candidate_policy = candidate.outbound_policy.build()?;
        match build_servers_with_runtime(
            candidate.clone(),
            acme_manager.clone(),
            Some(connection_limits.clone()),
        )
        .await
        {
            Ok((new_servers, new_acme_manager, _)) => {
                outbound::replace(candidate_policy)?;
                connection_limits.update(
                    candidate.max_connections,
                    candidate.max_tls_handshakes,
                    candidate.max_connections_per_ip,
                );
                if new_acme_manager.is_some() && acme_settings.is_none() {
                    acme_settings = candidate.acme_settings()?;
                }
                acme_manager = new_acme_manager;
                config = candidate;
                servers = new_servers;
                log::info!("Configuration reload completed");
            }
            Err(error) => {
                log::error!(error = %error, "Configuration reload failed after listeners stopped; restoring the previous configuration");
                let (restored_servers, restored_manager, _) = build_servers_with_runtime(
                    config.clone(),
                    acme_manager.clone(),
                    Some(connection_limits.clone()),
                )
                .await?;
                servers = restored_servers;
                acme_manager = restored_manager;
            }
        }
    }
}
