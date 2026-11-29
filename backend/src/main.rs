mod state;
mod routes;
mod security;
mod runtime;

#[cfg(test)]
mod sqlite_permissions_tests {
    use super::{
        prepare_private_sqlite_database, secure_created_sqlite_database, sqlite_database_path,
    };
    use std::fs;

    #[cfg(unix)]
    #[test]
    fn env_file_is_private_and_symlinks_are_rejected() {
        use std::os::unix::fs::{symlink, PermissionsExt};
        use super::secure_dotenv_file;

        let root = std::env::temp_dir()
            .join(format!("amnezia-panel-env-permissions-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&root).unwrap();
        let env_file = root.join(".env");
        fs::write(&env_file, "WIREGUARD_MASTER_KEY=deadbeef").unwrap();
        fs::set_permissions(&env_file, fs::Permissions::from_mode(0o644)).unwrap();

        secure_dotenv_file(&env_file).unwrap();
        assert_eq!(fs::metadata(&env_file).unwrap().permissions().mode() & 0o777, 0o600);

        let target = root.join("external.env");
        fs::write(&target, "DO_NOT_READ=1").unwrap();
        let link = root.join("linked.env");
        symlink(&target, &link).unwrap();
        assert!(secure_dotenv_file(&link).is_err());
        assert_eq!(fs::read_to_string(&target).unwrap(), "DO_NOT_READ=1");

        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn recognizes_sqlite_file_and_memory_urls() {
        assert_eq!(sqlite_database_path("sqlite://data/panel.db"), Some("data/panel.db"));
        assert_eq!(sqlite_database_path("sqlite:///var/lib/panel.db?mode=rwc"), Some("/var/lib/panel.db"));
        assert_eq!(sqlite_database_path("sqlite::memory:"), None);
    }

    #[cfg(unix)]
    #[test]
    fn database_directory_and_file_are_private_and_symlinks_are_rejected() {
        use std::os::unix::fs::{symlink, PermissionsExt};

        let root = std::env::temp_dir()
            .join(format!("amnezia-panel-sqlite-permissions-{}", uuid::Uuid::new_v4()));
        let directory = root.join("data");
        let database = directory.join("panel.db");
        fs::create_dir_all(&directory).unwrap();
        fs::set_permissions(&directory, fs::Permissions::from_mode(0o755)).unwrap();
        let url = format!("sqlite://{}", database.display());

        prepare_private_sqlite_database(&url).unwrap();
        assert_eq!(fs::metadata(&directory).unwrap().permissions().mode() & 0o777, 0o700);

        fs::write(&database, b"test").unwrap();
        secure_created_sqlite_database(&url).unwrap();
        assert_eq!(fs::metadata(&database).unwrap().permissions().mode() & 0o777, 0o600);

        let target = root.join("outside.db");
        fs::write(&target, b"do-not-touch").unwrap();
        let link = directory.join("linked.db");
        symlink(&target, &link).unwrap();
        let link_url = format!("sqlite://{}", link.display());
        assert!(prepare_private_sqlite_database(&link_url).is_err());
        assert_eq!(fs::read(&target).unwrap(), b"do-not-touch");

        fs::remove_dir_all(root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn rejects_symlink_database_parent() {
        use std::os::unix::fs::symlink;

        let root = std::env::temp_dir()
            .join(format!("amnezia-panel-sqlite-parent-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&root).unwrap();
        let real = root.join("real");
        let link = root.join("link");
        fs::create_dir_all(&real).unwrap();
        symlink(&real, &link).unwrap();
        let url = format!("sqlite://{}/panel.db", link.display());

        assert!(prepare_private_sqlite_database(&url).is_err());
        fs::remove_dir_all(root).unwrap();
    }
}

#[cfg(test)]
mod master_key_env_tests {
    use super::decode_master_key_value;

    #[test]
    fn empty_master_key_values_are_optional_for_preview_installations() {
        assert!(decode_master_key_value("WIREGUARD_MASTER_KEY", "").unwrap().is_none());
        assert!(decode_master_key_value("WIREGUARD_MASTER_KEY", "   ").unwrap().is_none());
    }

    #[test]
    fn master_key_values_must_be_exactly_32_bytes_of_hex() {
        let valid = "ab".repeat(32);
        let decoded = decode_master_key_value("WIREGUARD_MASTER_KEY", &valid).unwrap().unwrap();
        assert_eq!(&*decoded, &[0xab_u8; 32]);
        assert!(decode_master_key_value("WIREGUARD_MASTER_KEY", &"a".repeat(63)).is_err());
        assert!(decode_master_key_value("WIREGUARD_MASTER_KEY", &"zz".repeat(32)).is_err());
    }
}

#[cfg(test)]
mod migration_tests;

use std::{env, net::SocketAddr, path::Path, str::FromStr, sync::Arc, time::Duration};
use zeroize::Zeroizing;
use axum::{routing::get, Router};
use sqlx::sqlite::{SqliteConnectOptions, SqlitePoolOptions};
use tower_http::{limit::RequestBodyLimitLayer, trace::TraceLayer};
use tracing_subscriber::EnvFilter;

use crate::{
    routes::{auth, clients, configs, containers, interfaces, runtime as runtime_routes, setup, system},
    runtime::{DockerRuntime, HostRuntime, PreviewRuntime, RuntimeAdapter},
    state::AppState,
};

fn secure_dotenv_file(path: &Path) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let metadata = match std::fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error.into()),
    };
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return Err("The .env path must be a regular file, not a symlink".into());
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let current_uid = unsafe { libc::geteuid() };
        if metadata.uid() != current_uid {
            return Err("The .env file must be owned by the panel runtime user".into());
        }
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    }

    Ok(())
}

fn sqlite_database_path(database_url: &str) -> Option<&str> {
    let path = database_url.strip_prefix("sqlite://")?;
    let path = path.split('?').next().unwrap_or(path);
    if path.is_empty() || path == ":memory:" {
        None
    } else {
        Some(path)
    }
}

/// Create a private DB parent directory and reject symlinks/non-regular DB files.
/// A restrictive process umask also protects SQLite journal/WAL/SHM files.
fn prepare_private_sqlite_database(
    database_url: &str,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let Some(database_path) = sqlite_database_path(database_url) else {
        return Ok(());
    };
    let database_path = Path::new(database_path);
    let parent = database_path.parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));

    std::fs::create_dir_all(parent)?;
    let parent_meta = std::fs::symlink_metadata(parent)?;
    if parent_meta.file_type().is_symlink() || !parent_meta.is_dir() {
        return Err("SQLite database parent must be a real directory, not a symlink".into());
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let current_uid = unsafe { libc::geteuid() };
        let parent_uid = parent_meta.uid();
        let parent_mode = parent_meta.permissions().mode();
        if parent_uid != current_uid && parent_uid != 0 {
            return Err("SQLite database directory must be owned by root or the panel runtime user".into());
        }
        if parent_mode & 0o022 != 0 {
            return Err("SQLite database directory must not be writable by group or other users".into());
        }
        // Tighten a dedicated data directory, but never chmod the process CWD
        // or filesystem root when DATABASE_URL points at a file there.
        if parent != Path::new(".") && parent != Path::new("/") {
            if parent_uid != current_uid {
                return Err("A dedicated SQLite database directory must be owned by the panel runtime user".into());
            }
            std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700))?;
        }

        match std::fs::symlink_metadata(database_path) {
            Ok(metadata) => {
                if metadata.file_type().is_symlink() || !metadata.is_file() {
                    return Err("SQLite database path must be a regular file, not a symlink".into());
                }
                if metadata.uid() != current_uid {
                    return Err("SQLite database file must be owned by the panel runtime user".into());
                }
                std::fs::set_permissions(database_path, std::fs::Permissions::from_mode(0o600))?;
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
    }

    #[cfg(not(unix))]
    {
        let _ = (parent, database_path, parent_meta);
    }

    Ok(())
}

fn secure_created_sqlite_database(
    database_url: &str,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let Some(database_path) = sqlite_database_path(database_url) else {
        return Ok(());
    };
    let database_path = Path::new(database_path);
    let metadata = std::fs::symlink_metadata(database_path)?;
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return Err("SQLite database must be a regular file, not a symlink".into());
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let current_uid = unsafe { libc::geteuid() };
        if metadata.uid() != current_uid {
            return Err("SQLite database file is not owned by the panel runtime user".into());
        }
        std::fs::set_permissions(database_path, std::fs::Permissions::from_mode(0o600))?;
    }

    Ok(())
}

fn set_restrictive_process_umask() {
    #[cfg(unix)]
    unsafe {
        libc::umask(0o077);
    }
}

fn decode_master_key_value(
    variable: &str,
    raw_value: &str,
) -> Result<Option<Zeroizing<[u8; 32]>>, Box<dyn std::error::Error + Send + Sync>> {
    let value = Zeroizing::new(raw_value.to_owned());
    if value.trim().is_empty() {
        return Ok(None);
    }
    let decoded = Zeroizing::new(
        hex::decode(value.trim())
            .map_err(|_| format!("{variable} must be exactly 64 hexadecimal characters"))?
    );
    let key: [u8; 32] = decoded.as_slice().try_into()
        .map_err(|_| format!("{variable} must be exactly 64 hexadecimal characters"))?;
    Ok(Some(Zeroizing::new(key)))
}

fn read_master_key_env(
    variable: &str,
) -> Result<Option<Zeroizing<[u8; 32]>>, Box<dyn std::error::Error + Send + Sync>> {
    match env::var(variable) {
        Ok(value) => decode_master_key_value(variable, &value),
        Err(env::VarError::NotPresent) => Ok(None),
        Err(env::VarError::NotUnicode(_)) => {
            Err(format!("{variable} must contain UTF-8 hexadecimal characters").into())
        }
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    // Restrict newly created files before loading any local secret-bearing configuration.
    set_restrictive_process_umask();
    secure_dotenv_file(Path::new(".env"))?;
    dotenvy::dotenv().ok();
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")))
        .init();

    let database_url = env::var("DATABASE_URL").unwrap_or_else(|_| "sqlite://data/amnezia-panel.db".into());
    prepare_private_sqlite_database(&database_url)?;

    let options = SqliteConnectOptions::from_str(&database_url)?
        .create_if_missing(true)
        .foreign_keys(true);
    let pool = SqlitePoolOptions::new().max_connections(5).connect_with(options).await?;
    secure_created_sqlite_database(&database_url)?;
    sqlx::migrate!("./migrations").run(&pool).await?;
    let recovered_operations = runtime::recover_interrupted_operations(&pool).await?;
    if recovered_operations > 0 {
        tracing::warn!(
            recovered_operations,
            "Recovered interrupted VPN runtime operation(s); affected profiles require explicit cleanup"
        );
    }

    let runtime: Arc<dyn RuntimeAdapter> = match env::var("RUNTIME_MODE").as_deref() {
        Ok("docker") => Arc::new(DockerRuntime::new()),
        Ok("host") => Arc::new(HostRuntime::new()),
        Ok("preview") | Err(_) => Arc::new(PreviewRuntime),
        Ok(other) => return Err(format!("Unsupported RUNTIME_MODE '{other}'. Use 'preview', 'host' or 'docker'.").into()),
    };

    let wireguard_master_key = read_master_key_env("WIREGUARD_MASTER_KEY")?;
    let previous_master_key = read_master_key_env("WIREGUARD_MASTER_KEY_OLD")?;
    if previous_master_key.is_some() && wireguard_master_key.is_none() {
        return Err("WIREGUARD_MASTER_KEY_OLD requires WIREGUARD_MASTER_KEY".into());
    }

    if wireguard_master_key.is_none() {
        let encrypted_material_exists: i64 = sqlx::query_scalar(
            "SELECT
                EXISTS(SELECT 1 FROM panel_settings WHERE key = 'wireguard_master_key_fingerprint')
                OR EXISTS(SELECT 1 FROM protocol_containers
                    WHERE wireguard_server_private_key_encrypted IS NOT NULL
                       OR awg_header_protection_key_encrypted IS NOT NULL)
                OR EXISTS(SELECT 1 FROM clients
                    WHERE wireguard_private_key_encrypted IS NOT NULL
                       OR wireguard_preshared_key_encrypted IS NOT NULL)"
        )
        .fetch_one(&pool)
        .await?;
        if encrypted_material_exists != 0 {
            return Err("WIREGUARD_MASTER_KEY is empty or unset, but the database contains encrypted VPN secrets. Restore the correct 64-character key before starting the panel.".into());
        }
    }
    if let Some(new_key) = wireguard_master_key.as_deref() {
        let counts = security::master_key_rotation::ensure_master_key_fingerprint(
            &pool,
            previous_master_key.as_deref(),
            new_key,
        ).await?;
        if counts.private_keys + counts.preshared_keys + counts.header_protection_keys > 0 {
            tracing::info!(
                private_keys = counts.private_keys,
                preshared_keys = counts.preshared_keys,
                header_protection_keys = counts.header_protection_keys,
                "Re-encrypted stored VPN secrets with the configured WireGuard master key"
            );
        }
    }
    let wireguard_master_key = wireguard_master_key.map(Arc::new);

    let state = AppState {
        pool,
        cookie_secure: env::var("COOKIE_SECURE").map(|v| v == "true").unwrap_or(false),
        runtime,
        wireguard_master_key,
    };
    reconcile_running_host_interfaces(&state).await?;

    // Expired peers are revoked without requiring an administrator browser session.
    // The reaper runs only in explicitly enabled Host or Docker runtime mode.
    let expiry_state = state.clone();
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(30));
        loop {
            interval.tick().await;
            let revoked = interfaces::reap_expired_peers_once(&expiry_state).await;
            if revoked > 0 {
                tracing::info!(revoked, "Automatically revoked expired WireGuard/AmneziaWG client(s)");
            }
        }
    });

    let app = Router::new()
        .route("/api/health", get(system::health))
        .route("/api/setup/status", get(setup::status))
        .route("/api/setup/initialize", axum::routing::post(setup::initialize))
        .route("/api/auth/login", axum::routing::post(auth::login))
        .route("/api/auth/logout", axum::routing::post(auth::logout))
        .route("/api/auth/me", get(auth::me))
        .route("/api/runtime/status", get(runtime_routes::status))
        .route("/api/containers", get(containers::list).post(containers::create))
        .route("/api/containers/{container_id}/awg-profile", axum::routing::put(containers::update_awg_profile))
        .route("/api/containers/{container_id}/wireguard-server-key", axum::routing::post(containers::provision_wireguard_server_key))
        .route("/api/containers/{container_id}/awg-header-protection-key", axum::routing::post(containers::provision_awg_header_protection_key))
        .route("/api/containers/{container_id}/clients", axum::routing::post(clients::create))
        .route("/api/containers/{container_id}/server-config", get(configs::server_config))
        .route("/api/containers/{container_id}/start", axum::routing::post(interfaces::start))
        .route("/api/containers/{container_id}/stop", axum::routing::post(interfaces::stop))
        .route("/api/containers/{container_id}/peer-stats", get(interfaces::peer_stats))
        .route("/api/clients", get(clients::list))
        .route("/api/clients/{client_id}/disable", axum::routing::post(clients::disable))
        .route("/api/clients/{client_id}/subscription-token", axum::routing::post(clients::rotate_subscription_token))
        .route("/api/clients/{client_id}/preshared-key", axum::routing::post(clients::provision_client_preshared_key))
        .route("/api/clients/{client_id}/preshared-key/rotate", axum::routing::post(clients::rotate_client_preshared_key))
        .route("/api/clients/{client_id}/config", get(configs::client_config))
        .route("/api/clients/{client_id}/vpn-uri", get(configs::client_vpn_uri))
        .route("/api/clients/{client_id}/vpn-uri/qr.svg", get(configs::client_vpn_uri_qr))
        .route("/api/subscriptions/config", get(configs::subscription_config))
        .route("/api/subscriptions/vpn-uri", get(configs::subscription_vpn_uri))
        .route("/api/subscriptions/vpn-uri/qr.svg", get(configs::subscription_vpn_uri_qr))
        .with_state(state)
        .layer(RequestBodyLimitLayer::new(16 * 1024))
        .layer(TraceLayer::new_for_http());

    let host = env::var("HOST").unwrap_or_else(|_| "127.0.0.1".into());
    let port: u16 = env::var("PORT").unwrap_or_else(|_| "4000".into()).parse()?;
    let address: SocketAddr = format!("{host}:{port}").parse()?;
    let listener = tokio::net::TcpListener::bind(address).await?;
    tracing::info!("Amnezia Panel Rust API listening on http://{address}");
    axum::serve(listener, app).with_graceful_shutdown(shutdown_signal()).await?;
    Ok(())
}

/// Compare persisted "running" profiles with actual Linux interface state at startup.
async fn reconcile_running_host_interfaces(
    state: &AppState,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let runtime_mode = state.runtime.status().await.mode;
    if runtime_mode != "host" && runtime_mode != "docker" {
        return Ok(());
    }

    let rows = sqlx::query(
        "SELECT id, protocol FROM protocol_containers WHERE status = 'running' AND runtime_operation IS NULL"
    )
    .fetch_all(&state.pool)
    .await?;

    for row in rows {
        let profile_id: String = sqlx::Row::try_get(&row, "id")?;
        let protocol: String = sqlx::Row::try_get(&row, "protocol")?;
        let interface_name = match runtime::interface_name_for_profile(&protocol, &profile_id) {
            Ok(name) => name,
            Err(_) => continue,
        };
        match state.runtime.interface_is_up(&protocol, &interface_name).await {
            Ok(true) => {}
            Ok(false) => {
                let changed = sqlx::query(
                    "UPDATE protocol_containers SET status = 'error' WHERE id = ? AND status = 'running' AND runtime_operation IS NULL"
                )
                .bind(&profile_id)
                .execute(&state.pool)
                .await?;
                if changed.rows_affected() == 1 {
                    tracing::warn!(
                        container_id = %profile_id,
                        interface_name = %interface_name,
                        "Persisted VPN status was running, but the managed VPN interface/container is absent; profile marked for recovery"
                    );
                }
            }
            Err(error) => {
                tracing::warn!(
                    container_id = %profile_id,
                    interface_name = %interface_name,
                    error,
                    "Could not verify managed VPN interface/container state during startup; persisted status was left unchanged"
                );
            }
        }
    }
    Ok(())
}

async fn shutdown_signal() {
    let _ = tokio::signal::ctrl_c().await;
}
#[cfg(test)]
mod startup_reconciliation_tests {
    use std::{collections::HashSet, sync::Arc};

    use async_trait::async_trait;
    use sqlx::sqlite::SqlitePoolOptions;

    use crate::{
        runtime::{interface_name_for_profile, PeerRuntimeStat, RuntimeAdapter, RuntimeStatus},
        state::AppState,
    };

    struct FakeHostRuntime {
        existing_interfaces: HashSet<String>,
    }

    #[async_trait]
    impl RuntimeAdapter for FakeHostRuntime {
        async fn status(&self) -> RuntimeStatus {
            RuntimeStatus {
                mode: "host",
                available: true,
                engine: "linux-host",
                message: "test runtime".into(),
                can_manage_vpn: false,
            }
        }

        async fn interface_is_up(
            &self,
            _protocol: &str,
            interface_name: &str,
        ) -> Result<bool, &'static str> {
            Ok(self.existing_interfaces.contains(interface_name))
        }

        async fn peer_stats(
            &self,
            _protocol: &str,
            _interface_name: &str,
        ) -> Result<Vec<PeerRuntimeStat>, &'static str> {
            Ok(Vec::new())
        }
    }

    async fn state_with_profiles() -> AppState {
        let pool = SqlitePoolOptions::new()
            .max_connections(1)
            .connect("sqlite::memory:")
            .await
            .unwrap();
        sqlx::query(
            "CREATE TABLE protocol_containers (id TEXT PRIMARY KEY, protocol TEXT NOT NULL, status TEXT NOT NULL, runtime_operation TEXT)"
        ).execute(&pool).await.unwrap();

        sqlx::query(
            "INSERT INTO protocol_containers (id, protocol, status, runtime_operation) VALUES
             ('abcdef1234', 'wireguard', 'running', NULL),
             ('123456789a', 'amnezia-awg', 'running', NULL),
             ('9876543210', 'wireguard', 'stopped', NULL),
             ('abcdefabcd', 'openvpn', 'running', NULL)"
        ).execute(&pool).await.unwrap();

        let still_up = interface_name_for_profile("wireguard", "abcdef1234").unwrap();
        let runtime = FakeHostRuntime {
            existing_interfaces: HashSet::from([still_up]),
        };

        AppState {
            pool,
            cookie_secure: false,
            runtime: Arc::new(runtime),
            wireguard_master_key: None,
        }
    }

    #[tokio::test]
    async fn marks_missing_linux_interfaces_as_error_but_preserves_existing_and_unmanaged_profiles() {
        let state = state_with_profiles().await;
        super::reconcile_running_host_interfaces(&state).await.unwrap();

        let statuses = sqlx::query_as::<_, (String, String)>(
            "SELECT id, status FROM protocol_containers ORDER BY id"
        ).fetch_all(&state.pool).await.unwrap();
        let status_by_id: std::collections::HashMap<_, _> = statuses.into_iter().collect();

        assert_eq!(status_by_id["abcdef1234"], "running");
        assert_eq!(status_by_id["123456789a"], "error");
        assert_eq!(status_by_id["9876543210"], "stopped");
        // Unsupported protocols are intentionally left for their own runtime adapter.
        assert_eq!(status_by_id["abcdefabcd"], "running");
    }

    #[tokio::test]
    async fn does_not_reconcile_profiles_in_preview_mode() {
        let state = state_with_profiles().await;
        let runtime = crate::runtime::PreviewRuntime;
        let state = AppState {
            pool: state.pool.clone(),
            cookie_secure: state.cookie_secure,
            runtime: Arc::new(runtime),
            wireguard_master_key: None,
        };
        super::reconcile_running_host_interfaces(&state).await.unwrap();
        let status: String = sqlx::query_scalar(
            "SELECT status FROM protocol_containers WHERE id = '123456789a'"
        ).fetch_one(&state.pool).await.unwrap();
        assert_eq!(status, "running");
    }
}
