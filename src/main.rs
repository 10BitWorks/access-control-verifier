use access_control_verifier::api::{AppState, NoopSink};
use access_control_verifier::app;
use access_control_verifier::crypto::Key;
use access_control_verifier::store::Store;
use anyhow::Context;
use clap::{Parser, Subcommand};
use std::env;
use std::process;
use std::sync::{Arc, Mutex};

#[derive(Parser, Debug)]
#[command(version, about)]
struct Args {
    #[command(subcommand)]
    cmd: Option<Command>,
}

#[derive(Subcommand, Debug)]
enum Command {
    Healthcheck,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt::init();
    let args = Args::parse();

    match args.cmd {
        Some(Command::Healthcheck) => {
            let bind_addr = env::var("BIND").unwrap_or_else(|_| "0.0.0.0:8000".to_string());
            // If it bound to 0.0.0.0, we can connect on 127.0.0.1
            let host_port = bind_addr.replace("0.0.0.0", "127.0.0.1");
            let url = format!("http://{}/healthz", host_port);

            // Simple HTTP GET
            let client = reqwest::Client::new();
            match client.get(&url).send().await {
                Ok(resp) if resp.status().is_success() => {
                    println!("ok");
                    return Ok(());
                }
                Ok(resp) => {
                    eprintln!("healthcheck failed: HTTP {}", resp.status());
                    process::exit(1);
                }
                Err(e) => {
                    eprintln!("healthcheck failed: {}", e);
                    process::exit(1);
                }
            }
        }
        None => {}
    }

    let master_key_hex = env::var("MASTER_KEY").unwrap_or_else(|_| {
        eprintln!("MASTER_KEY not set");
        process::exit(1);
    });

    let master = Key::from_hex(&master_key_hex).unwrap_or_else(|_| {
        eprintln!("Invalid MASTER_KEY hex");
        process::exit(1);
    });

    let db_path = env::var("DB_PATH").unwrap_or_else(|_| "access.db".to_string());
    let store = Store::open(&db_path).unwrap_or_else(|e| {
        eprintln!("Failed to open database {}: {}", db_path, e);
        process::exit(1);
    });

    let store_arc = Arc::new(Mutex::new(store));

    // One-shot identity migration. Databases written before 0.6.0 key every
    // `member_key` by Authentik *username*; this release keys by the stable
    // user `pk`. Fail-closed on purpose: once the roster sync writes
    // pk-keyed rows next to username-keyed tags, every tag reads as an
    // ex-member and doors deny. Restarting (restart: unless-stopped) retries.
    if !store_arc
        .lock()
        .map_err(|_| anyhow::anyhow!("store mutex poisoned"))?
        .member_keys_are_pk()
    {
        eprintln!("member_key scheme is 'username': migrating roster, tags, jobs, overrides and audit rows to Authentik pk");
        let sync_cfg = access_control_verifier::sync::SyncConfig::from_env().context(
            "AUTHENTIK_URL and AUTHENTIK_TOKEN are required to migrate member keys to pk",
        )?;
        anyhow::ensure!(
            sync_cfg.is_enabled(),
            "AUTHENTIK_TOKEN must be a real token to migrate member keys to pk"
        );
        let stats = access_control_verifier::sync::migrate_member_keys_to_pk(
            Arc::clone(&store_arc),
            &sync_cfg,
        )
        .await
        .context("member_key migration to pk failed; fix Authentik reachability and restart")?;
        let m = stats.migration;
        println!(
            "member_key migration to pk complete: {} users known, remapped members={} tags={} jobs={} overrides={} audit={}, unmapped (deleted users)={}",
            stats.users_seen, m.members, m.tags, m.jobs, m.overrides, m.audit_log, m.unmapped_members
        );
    }

    let jobs: Arc<dyn access_control_verifier::writer::JobPublisher>;
    let sink: Arc<dyn access_control_verifier::api::DecisionSink>;
    if env::var("MQTT_HOST").is_ok() {
        let mqtt_cfg = access_control_verifier::mqtt::MqttConfig::from_env();
        let spawned =
            access_control_verifier::mqtt::spawn(&mqtt_cfg, Arc::clone(&store_arc), master.clone());
        jobs = Arc::new(access_control_verifier::writer::MqttJobPublisher::new(
            spawned.client.clone(),
        ));
        sink = Arc::new(spawned.sink);
    } else {
        jobs = Arc::new(access_control_verifier::writer::NoopJobPublisher);
        sink = Arc::new(NoopSink);
    }

    let jobs_for_admin = Arc::clone(&jobs);
    let writer_state = access_control_verifier::writer::WriterState {
        store: Arc::clone(&store_arc),
        master: master.clone(),
        admin_token: env::var("ADMIN_BEARER_TOKEN").unwrap_or_default(),
        jobs,
    };

    let state = AppState {
        store: Arc::clone(&store_arc),
        master,
        secret: env::var("EMQX_SHARED_SECRET").unwrap_or_default(),
        sink,
        jobs: jobs_for_admin,
    };

    if let Ok(sync_cfg) = access_control_verifier::sync::SyncConfig::from_env() {
        if !sync_cfg.authentik_token.is_empty() && sync_cfg.authentik_token != "dummy" {
            println!(
                "Authentik sync enabled: group '{}' every {} min",
                sync_cfg.authentik_group, sync_cfg.sync_interval_minutes
            );
            access_control_verifier::sync::spawn_worker(store_arc.clone(), sync_cfg);
        } else {
            println!("Authentik sync disabled (token empty or placeholder)");
        }
    } else {
        println!("Authentik sync disabled (config not set)");
    }

    let bind_addr = env::var("BIND").unwrap_or_else(|_| "0.0.0.0:8000".to_string());

    let writer_router = access_control_verifier::writer::router(writer_state);
    let app = app(state, Some(writer_router));
    let listener = tokio::net::TcpListener::bind(&bind_addr).await?;
    println!("Listening on {}", bind_addr);
    axum::serve(listener, app).await?;

    Ok(())
}
