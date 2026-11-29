use std::{collections::HashSet, net::Ipv4Addr, str::FromStr};

use axum::{
    extract::{Path, Query, State},
    http::StatusCode,
    Json,
};
use axum_extra::extract::cookie::CookieJar;
use ipnet::Ipv4Net;
use serde::{Deserialize, Serialize};
use sqlx::FromRow;
use uuid::Uuid;

use crate::{
    routes::containers::profile_is_stopped,
    security::session::{hash_session_token, new_session_token},
    state::AppState,
};
use super::auth::authenticated_admin;

#[derive(Debug, Serialize, FromRow)]
pub struct ClientRecord {
    pub id: String,
    pub container_id: String,
    pub name: String,
    pub note: String,
    pub assigned_ip: String,
    pub enabled: bool,
    pub traffic_limit_bytes: i64,
    pub traffic_used_bytes: i64,
    pub expires_at: Option<String>,
    pub created_at: String,
    pub wireguard_public_key: Option<String>,
    pub wireguard_preshared_key_configured: bool,
}

#[derive(Deserialize)]
pub struct CreateClientRequest {
    name: String,
    note: Option<String>,
    traffic_limit_bytes: Option<i64>,
    expires_at: Option<String>,
}

#[derive(Deserialize)]
pub struct ListClientsQuery {
    container_id: Option<String>,
}

#[derive(Serialize)]
pub struct ClientList {
    items: Vec<ClientRecord>,
}

#[derive(Serialize)]
pub struct CreateClientResponse {
    item: ClientRecord,
    subscription_token: String,
    notice: &'static str,
}

#[derive(Serialize)]
pub struct RotateSubscriptionTokenResponse {
    client_id: String,
    subscription_token: String,
    notice: &'static str,
}

/// Best-effort recovery after a live peer was added but the database
/// finalization failed. The client is disabled in SQLite and the profile is
/// marked for explicit cleanup if the runtime could not be verified.
async fn recover_live_client_create_failure(
    state: &AppState,
    admin_id: i64,
    container_id: &str,
    client_id: &str,
    protocol: &str,
    interface_name: Option<&str>,
    public_key: Option<&str>,
    reason: &'static str,
) {
    let rollback_succeeded = match (interface_name, public_key) {
        (Some(interface), Some(key)) => {
            state.runtime.remove_peer(protocol, interface, key).await.is_ok()
        }
        _ => false,
    };
    let interface_verified_running = match interface_name {
        Some(interface) => state.runtime.interface_is_up(protocol, interface).await.unwrap_or(false),
        None => false,
    };
    let recovered_status = if rollback_succeeded && interface_verified_running {
        "running"
    } else {
        "error"
    };

    let mut persisted = false;
    if let Ok(mut tx) = state.pool.begin().await {
        let disabled = sqlx::query(
            "UPDATE clients SET enabled = 0 WHERE id = ? AND container_id = ?"
        ).bind(client_id).bind(container_id).execute(&mut *tx).await;
        let profile = sqlx::query(
            "UPDATE protocol_containers SET status = ?, revision = revision + 1, runtime_operation = NULL
             WHERE id = ? AND status = 'running' AND (runtime_operation = 'sync' OR runtime_operation IS NULL)"
        ).bind(recovered_status).bind(container_id).execute(&mut *tx).await;
        if disabled.is_ok() && profile.as_ref().is_ok_and(|result| result.rows_affected() == 1) {
            persisted = tx.commit().await.is_ok();
        }
    }

    if !persisted {
        tracing::error!(
            container_id = %container_id,
            client_id = %client_id,
            "Transactional live-client recovery failed; attempting guarded direct cleanup"
        );
        let _ = sqlx::query(
            "UPDATE clients SET enabled = 0 WHERE id = ? AND container_id = ?"
        ).bind(client_id).bind(container_id).execute(&state.pool).await;
        let _ = sqlx::query(
            "UPDATE protocol_containers SET status = 'error', revision = revision + 1, runtime_operation = NULL
             WHERE id = ? AND status = 'running' AND (runtime_operation = 'sync' OR runtime_operation IS NULL)"
        ).bind(container_id).execute(&state.pool).await;
    }

    let details = serde_json::json!({
        "client_id": client_id,
        "container_id": container_id,
        "reason": reason,
        "runtime_peer_rollback_succeeded": rollback_succeeded,
        "interface_verified_running": interface_verified_running,
        "profile_state": if rollback_succeeded && interface_verified_running { "running" } else { "error" }
    }).to_string();
    if let Err(error) = sqlx::query(
        "INSERT INTO audit_events (actor_admin_id, action, details_json) VALUES (?, 'client.live_create_recovered', ?)"
    ).bind(admin_id).bind(details).execute(&state.pool).await {
        tracing::error!(container_id = %container_id, client_id = %client_id, "Could not write live-client recovery audit: {error}");
    }
}

/// Reserve the first usable address for the VPN server interface.
fn first_available_client_ip(subnet: Ipv4Net, used: &HashSet<Ipv4Addr>) -> Option<Ipv4Addr> {
    subnet.hosts().skip(1).find(|address| !used.contains(address))
}

pub async fn list(
    State(state): State<AppState>,
    jar: CookieJar,
    Query(query): Query<ListClientsQuery>,
) -> Result<Json<ClientList>, StatusCode> {
    authenticated_admin(&state, &jar).await?;
    let items = if let Some(container_id) = query.container_id {
        sqlx::query_as::<_, ClientRecord>(
            "SELECT id, container_id, name, note, assigned_ip, enabled, traffic_limit_bytes, traffic_used_bytes, expires_at, created_at, wireguard_public_key, (wireguard_preshared_key_encrypted IS NOT NULL) AS wireguard_preshared_key_configured FROM clients WHERE container_id = ? ORDER BY created_at DESC"
        ).bind(container_id).fetch_all(&state.pool).await
    } else {
        sqlx::query_as::<_, ClientRecord>(
            "SELECT id, container_id, name, note, assigned_ip, enabled, traffic_limit_bytes, traffic_used_bytes, expires_at, created_at, wireguard_public_key, (wireguard_preshared_key_encrypted IS NOT NULL) AS wireguard_preshared_key_configured FROM clients ORDER BY created_at DESC"
        ).fetch_all(&state.pool).await
    }.map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    Ok(Json(ClientList { items }))
}

pub async fn create(
    State(state): State<AppState>,
    jar: CookieJar,
    Path(container_id): Path<String>,
    Json(input): Json<CreateClientRequest>,
) -> Result<Json<CreateClientResponse>, (StatusCode, &'static str)> {
    let (admin_id, _) = authenticated_admin(&state, &jar).await
        .map_err(|status| (status, "Authentication required"))?;
    let name = input.name.trim();
    if !(1..=48).contains(&name.len()) {
        return Err((StatusCode::BAD_REQUEST, "Client name must be 1-48 characters"));
    }
    let note = input.note.unwrap_or_default();
    if note.len() > 200 {
        return Err((StatusCode::BAD_REQUEST, "Note must be at most 200 characters"));
    }
    let traffic_limit = input.traffic_limit_bytes.unwrap_or(0);
    if traffic_limit < 0 {
        return Err((StatusCode::BAD_REQUEST, "Traffic limit cannot be negative"));
    }
    if let Some(expires_at) = &input.expires_at {
        let expiry = chrono::DateTime::parse_from_rfc3339(expires_at)
            .map_err(|_| (StatusCode::BAD_REQUEST, "Expiration must be an RFC3339 timestamp"))?;
        if expiry.with_timezone(&chrono::Utc) <= chrono::Utc::now() {
            return Err((StatusCode::BAD_REQUEST, "Expiration must be in the future"));
        }
    }

    let row = sqlx::query("SELECT subnet, protocol, wireguard_server_public_key, status, runtime_operation FROM protocol_containers WHERE id = ?")
        .bind(&container_id).fetch_optional(&state.pool).await
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "Database error"))?
        .ok_or((StatusCode::NOT_FOUND, "Container not found"))?;
    let subnet_text: String = sqlx::Row::try_get(&row, "subnet")
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "Database error"))?;
    let protocol: String = sqlx::Row::try_get(&row, "protocol")
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "Database error"))?;
    let container_status: String = sqlx::Row::try_get(&row, "status")
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "Database error"))?;
    let runtime_operation: Option<String> = sqlx::Row::try_get(&row, "runtime_operation")
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "Database error"))?;
    let live_apply = container_status == "running";
    let runtime_status = state.runtime.status().await;

    if live_apply {
        if protocol != "wireguard" && protocol != "amnezia-awg" {
            return Err((StatusCode::CONFLICT, "Live peer addition supports only WireGuard and AmneziaWG"));
        }
        if !matches!(runtime_status.mode, "host" | "docker") || !runtime_status.can_manage_vpn {
            return Err((StatusCode::SERVICE_UNAVAILABLE, "Live peer changes require an explicitly enabled Host or Docker runtime"));
        }
        if runtime_operation.is_some() {
            return Err((StatusCode::CONFLICT, "Another VPN runtime operation is in progress; retry after it finishes"));
        }
    } else if !profile_is_stopped(&container_status, runtime_operation.as_deref()) {
        return Err((StatusCode::CONFLICT, "VPN profile must be stopped before adding a client"));
    }

    if protocol == "amnezia-awg" || protocol == "wireguard" {
        let server_public_key: Option<String> = sqlx::Row::try_get(&row, "wireguard_server_public_key")
            .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "Database error"))?;
        if server_public_key.is_none() {
            return Err((StatusCode::CONFLICT, "Provision the server WireGuard key before creating clients"));
        }
    }
    let keypair = if protocol == "amnezia-awg" || protocol == "wireguard" {
        let master_key = state.wireguard_master_key.as_ref()
            .ok_or((StatusCode::SERVICE_UNAVAILABLE, "Set WIREGUARD_MASTER_KEY before creating WireGuard or AmneziaWG clients"))?;
        let (private_key, public_key) = crate::security::wireguard_keys::generate_keypair();
        let encrypted = crate::security::wireguard_keys::encrypt_private_key(master_key, &private_key)
            .map_err(|message| (StatusCode::INTERNAL_SERVER_ERROR, message))?;
        let preshared_key = crate::security::wireguard_keys::generate_peer_preshared_key();
        let encrypted_preshared = crate::security::wireguard_keys::encrypt_peer_preshared_key(master_key, &preshared_key)
            .map_err(|message| (StatusCode::INTERNAL_SERVER_ERROR, message))?;
        Some((public_key, encrypted, encrypted_preshared, preshared_key))
    } else {
        None
    };
    let subnet = Ipv4Net::from_str(&subnet_text)
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "Stored subnet is invalid"))?;

    let used_rows = sqlx::query("SELECT assigned_ip FROM clients WHERE container_id = ?")
        .bind(&container_id).fetch_all(&state.pool).await
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "Database error"))?;
    let mut used = HashSet::new();
    for row in used_rows {
        let address: String = sqlx::Row::try_get(&row, "assigned_ip")
            .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "Database error"))?;
        if let Ok(ip) = Ipv4Addr::from_str(&address) {
            used.insert(ip);
        }
    }
    let assigned_ip = first_available_client_ip(subnet, &used)
        .ok_or((StatusCode::CONFLICT, "No free IP addresses remain in this subnet"))?;

    let interface_name = if live_apply {
        Some(crate::runtime::interface_name_for_profile(&protocol, &container_id)
            .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "Could not derive interface name"))?)
    } else {
        None
    };

    // The same per-profile lock serializes live peer installation with stop,
    // revocation and the background expiry worker.
    if live_apply {
        let claimed = sqlx::query(
            "UPDATE protocol_containers SET runtime_operation = 'sync' WHERE id = ? AND status = 'running' AND runtime_operation IS NULL"
        ).bind(&container_id).execute(&state.pool).await
            .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "Could not claim live peer installation"))?;
        if claimed.rows_affected() != 1 {
            return Err((StatusCode::CONFLICT, "VPN profile state changed; refresh and retry"));
        }
    }

    let id = Uuid::new_v4().to_string();
    let subscription_token = new_session_token();
    let token_hash = hash_session_token(&subscription_token);
    let (public_key, encrypted_private_key, encrypted_preshared_key, preshared_key) = match keypair {
        Some((public_key, encrypted, encrypted_preshared, preshared_key)) => {
            (Some(public_key), Some(encrypted), Some(encrypted_preshared), Some(preshared_key))
        }
        None => (None, None, None, None),
    };
    let expected_status = container_status.clone();
    let expires_at = input.expires_at.clone();

    let creation_result: Result<(ClientRecord, i64), (StatusCode, &'static str)> = async {
        let mut tx = state.pool.begin().await
            .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "Could not begin client creation"))?;
        let insert_sql = if live_apply {
            "INSERT INTO clients (id, container_id, name, note, assigned_ip, enabled, subscription_token_hash, traffic_limit_bytes, expires_at, wireguard_public_key, wireguard_private_key_encrypted, wireguard_preshared_key_encrypted) SELECT ?, ?, ?, ?, ?, 1, ?, ?, ?, ?, ?, ? WHERE EXISTS (SELECT 1 FROM protocol_containers WHERE id = ? AND status = 'running' AND runtime_operation = 'sync')"
        } else {
            "INSERT INTO clients (id, container_id, name, note, assigned_ip, enabled, subscription_token_hash, traffic_limit_bytes, expires_at, wireguard_public_key, wireguard_private_key_encrypted, wireguard_preshared_key_encrypted) SELECT ?, ?, ?, ?, ?, 1, ?, ?, ?, ?, ?, ? WHERE EXISTS (SELECT 1 FROM protocol_containers WHERE id = ? AND status = ? AND runtime_operation IS NULL)"
        };
        let mut insert = sqlx::query(insert_sql)
            .bind(&id).bind(&container_id).bind(name).bind(note.trim())
            .bind(assigned_ip.to_string()).bind(&token_hash).bind(traffic_limit)
            .bind(expires_at).bind(&public_key).bind(&encrypted_private_key)
            .bind(&encrypted_preshared_key).bind(&container_id);
        if !live_apply {
            insert = insert.bind(&expected_status);
        }
        let insert_result = insert.execute(&mut *tx).await
            .map_err(|error| {
                if let sqlx::Error::Database(db_error) = &error {
                    if db_error.is_unique_violation() || db_error.message().contains("duplicate_client_ip") {
                        return (StatusCode::CONFLICT, "The selected client IP is already allocated; refresh and retry");
                    }
                }
                tracing::error!("Failed to create client: {error}");
                (StatusCode::INTERNAL_SERVER_ERROR, "Could not save client")
            })?;
        if insert_result.rows_affected() == 0 {
            return Err((StatusCode::CONFLICT, "VPN profile state changed while the client was being created; refresh and retry"));
        }

        let revision_sql = if live_apply {
            "UPDATE protocol_containers SET revision = revision + 1 WHERE id = ? AND status = 'running' AND runtime_operation = 'sync'"
        } else {
            "UPDATE protocol_containers SET revision = revision + 1 WHERE id = ? AND status = ? AND runtime_operation IS NULL"
        };
        let mut revision_update = sqlx::query(revision_sql).bind(&container_id);
        if !live_apply {
            revision_update = revision_update.bind(&expected_status);
        }
        let revision_update = revision_update.execute(&mut *tx).await
            .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "Could not advance VPN profile revision"))?;
        if revision_update.rows_affected() != 1 {
            return Err((StatusCode::CONFLICT, "VPN profile state changed while the client was being created; refresh and retry"));
        }
        let revision: i64 = sqlx::query_scalar("SELECT revision FROM protocol_containers WHERE id = ?")
            .bind(&container_id).fetch_one(&mut *tx).await
            .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "Could not read VPN profile revision"))?;
        let item = sqlx::query_as::<_, ClientRecord>(
            "SELECT id, container_id, name, note, assigned_ip, enabled, traffic_limit_bytes, traffic_used_bytes, expires_at, created_at, wireguard_public_key, (wireguard_preshared_key_encrypted IS NOT NULL) AS wireguard_preshared_key_configured FROM clients WHERE id = ?"
        ).bind(&id).fetch_one(&mut *tx).await
            .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "Could not read saved client"))?;

        if !live_apply {
            let details = serde_json::json!({
                "client_id": id,
                "container_id": container_id,
                "assigned_ip": assigned_ip.to_string(),
                "revision": revision,
                "runtime_applied": false
            }).to_string();
            sqlx::query("INSERT INTO audit_events (actor_admin_id, action, details_json) VALUES (?, 'client.created', ?)")
                .bind(admin_id).bind(details).execute(&mut *tx).await
                .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "Could not record client creation"))?;
        }
        tx.commit().await
            .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "Could not commit client creation"))?;
        Ok((item, revision))
    }.await;

    let (item, revision) = match creation_result {
        Ok(value) => value,
        Err(error) => {
            if live_apply {
                // Commit errors can have an ambiguous outcome. Disable a row if
                // SQLite did commit it, and always make a best-effort lock release.
                let _ = sqlx::query(
                    "UPDATE clients SET enabled = 0 WHERE id = ? AND container_id = ?"
                ).bind(&id).bind(&container_id).execute(&state.pool).await;
                let release = sqlx::query(
                    "UPDATE protocol_containers SET runtime_operation = NULL WHERE id = ? AND status = 'running' AND runtime_operation = 'sync'"
                ).bind(&container_id).execute(&state.pool).await;
                if let Err(release_error) = release {
                    tracing::error!(container_id = %container_id, "Could not release failed live client creation lock: {release_error}");
                }
            }
            return Err(error);
        }
    };

    if live_apply {
        let live_result: Result<(), (StatusCode, &'static str)> = async {
            let public_key = item.wireguard_public_key.as_deref()
                .or(public_key.as_deref())
                .ok_or((StatusCode::INTERNAL_SERVER_ERROR, "New live client has no WireGuard public key"))?;
            let interface_name = interface_name.as_deref()
                .ok_or((StatusCode::INTERNAL_SERVER_ERROR, "Live VPN interface name is missing"))?;
            let allowed_ip = format!("{}/32", item.assigned_ip);

            state.runtime.add_peer(
                &protocol,
                interface_name,
                public_key,
                &allowed_ip,
                preshared_key.clone(),
            ).await.map_err(|message| (StatusCode::BAD_GATEWAY, message))?;

            let mut tx = state.pool.begin().await
                .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "Peer installed, but could not finalize the profile update"))?;
            let released = sqlx::query(
                "UPDATE protocol_containers SET runtime_operation = NULL WHERE id = ? AND status = 'running' AND runtime_operation = 'sync'"
            ).bind(&container_id).execute(&mut *tx).await
                .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "Peer installed, but could not release the profile lock"))?;
            if released.rows_affected() != 1 {
                return Err((StatusCode::CONFLICT, "Peer installed, but profile state requires reconciliation"));
            }

            let details = serde_json::json!({
                "client_id": id,
                "container_id": container_id,
                "assigned_ip": assigned_ip.to_string(),
                "revision": revision,
                "runtime_applied": true
            }).to_string();
            sqlx::query(
                "INSERT INTO audit_events (actor_admin_id, action, details_json) VALUES (?, 'client.created', ?)"
            ).bind(admin_id).bind(details).execute(&mut *tx).await
                .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "Peer installed, but could not record client creation"))?;
            tx.commit().await
                .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "Peer installed, but could not commit client creation audit"))?;
            Ok(())
        }.await;

        if let Err((status, message)) = live_result {
            recover_live_client_create_failure(
                &state,
                admin_id,
                &container_id,
                &id,
                &protocol,
                interface_name.as_deref(),
                item.wireguard_public_key.as_deref().or(public_key.as_deref()),
                message,
            ).await;
            return Err((status, message));
        }
    }

    Ok(Json(CreateClientResponse {
        item,
        subscription_token,
        notice: if live_apply {
            "Peer was installed on the running VPN interface immediately. The subscription token is shown once; download the client .conf separately."
        } else {
            "Subscription token is shown once. This peer will be installed the next time the stopped VPN profile starts; a client .conf export is available separately."
        },
    }))
}

pub async fn rotate_subscription_token(
    State(state): State<AppState>,
    jar: CookieJar,
    Path(client_id): Path<String>,
) -> Result<Json<RotateSubscriptionTokenResponse>, (StatusCode, &'static str)> {
    let (admin_id, _) = authenticated_admin(&state, &jar).await
        .map_err(|status| (status, "Authentication required"))?;

    let row = sqlx::query(
        "SELECT enabled, expires_at FROM clients WHERE id = ?"
    ).bind(&client_id).fetch_optional(&state.pool).await
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "Database error"))?
        .ok_or((StatusCode::NOT_FOUND, "Client not found"))?;
    let enabled: bool = sqlx::Row::try_get(&row, "enabled")
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "Invalid client state"))?;
    if !enabled {
        return Err((StatusCode::CONFLICT, "Cannot issue a subscription token for a disabled client"));
    }
    let expires_at: Option<String> = sqlx::Row::try_get(&row, "expires_at")
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "Invalid client expiry"))?;
    if let Some(value) = &expires_at {
        let expires = chrono::DateTime::parse_from_rfc3339(value)
            .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "Client expiry timestamp is invalid"))?;
        if expires.with_timezone(&chrono::Utc) <= chrono::Utc::now() {
            return Err((StatusCode::GONE, "Client access has expired"));
        }
    }

    let subscription_token = new_session_token();
    let token_hash = hash_session_token(&subscription_token);
    let now = chrono::Utc::now().to_rfc3339();
    let mut tx = state.pool.begin().await
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "Could not begin subscription token rotation"))?;
    let updated = sqlx::query(
        "UPDATE clients SET subscription_token_hash = ? WHERE id = ? AND enabled = 1 AND expires_at IS ? AND (expires_at IS NULL OR julianday(expires_at) > julianday(?))"
    ).bind(token_hash).bind(&client_id).bind(&expires_at).bind(&now)
        .execute(&mut *tx).await
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "Could not rotate subscription token"))?;
    if updated.rows_affected() != 1 {
        return Err((StatusCode::CONFLICT, "Client access changed while rotating the token; refresh and retry"));
    }
    let details = serde_json::json!({
        "client_id": client_id,
        "rotated_at": now,
        "previous_token_invalidated": true
    }).to_string();
    sqlx::query(
        "INSERT INTO audit_events (actor_admin_id, action, details_json) VALUES (?, 'client.subscription_token.rotated', ?)"
    ).bind(admin_id).bind(details).execute(&mut *tx).await
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "Could not audit subscription token rotation"))?;
    tx.commit().await
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "Could not commit subscription token rotation"))?;

    Ok(Json(RotateSubscriptionTokenResponse {
        client_id,
        subscription_token,
        notice: "The previous subscription token is invalid. Save this new token now; it is shown only once.",
    }))
}

pub async fn provision_client_preshared_key(
    State(state): State<AppState>,
    jar: CookieJar,
    Path(client_id): Path<String>,
) -> Result<Json<ClientRecord>, (StatusCode, &'static str)> {
    let (admin_id, _) = authenticated_admin(&state, &jar).await
        .map_err(|status| (status, "Authentication required"))?;
    let master_key = state.wireguard_master_key.as_ref()
        .ok_or((StatusCode::SERVICE_UNAVAILABLE, "Set WIREGUARD_MASTER_KEY before provisioning peer preshared keys"))?;

    let row = sqlx::query(
        "SELECT c.container_id, c.enabled, c.expires_at, c.wireguard_public_key, c.wireguard_preshared_key_encrypted, p.protocol, p.status, p.runtime_operation FROM clients c JOIN protocol_containers p ON p.id = c.container_id WHERE c.id = ?"
    ).bind(&client_id).fetch_optional(&state.pool).await
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "Database error"))?
        .ok_or((StatusCode::NOT_FOUND, "Client not found"))?;

    let enabled: bool = sqlx::Row::try_get(&row, "enabled")
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "Invalid client state"))?;
    if !enabled {
        return Err((StatusCode::CONFLICT, "Enable the client before provisioning a preshared key"));
    }
    let expires_at: Option<String> = sqlx::Row::try_get(&row, "expires_at")
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "Invalid client expiry"))?;
    if let Some(value) = &expires_at {
        let expiry = chrono::DateTime::parse_from_rfc3339(value)
            .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "Client expiry timestamp is invalid"))?;
        if expiry.with_timezone(&chrono::Utc) <= chrono::Utc::now() {
            return Err((StatusCode::GONE, "Client access has expired"));
        }
    }

    let protocol: String = sqlx::Row::try_get(&row, "protocol")
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "Invalid client protocol"))?;
    if protocol != "wireguard" && protocol != "amnezia-awg" {
        return Err((StatusCode::BAD_REQUEST, "Peer preshared keys are supported only for WireGuard and AmneziaWG"));
    }
    let profile_status: String = sqlx::Row::try_get(&row, "status")
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "Invalid VPN profile state"))?;
    let runtime_operation: Option<String> = sqlx::Row::try_get(&row, "runtime_operation")
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "Invalid VPN runtime operation"))?;
    if !profile_is_stopped(&profile_status, runtime_operation.as_deref()) {
        return Err((StatusCode::CONFLICT, "Stop the VPN profile before provisioning a preshared key; it will be applied on the next start"));
    }
    let existing: Option<Vec<u8>> = sqlx::Row::try_get(&row, "wireguard_preshared_key_encrypted")
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "Invalid stored client preshared key"))?;
    if existing.is_some() {
        return Err((StatusCode::CONFLICT, "This client already has a preshared key"));
    }
    let public_key: Option<String> = sqlx::Row::try_get(&row, "wireguard_public_key")
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "Invalid client public key"))?;
    if public_key.is_none() {
        return Err((StatusCode::CONFLICT, "Client public key is missing"));
    }
    let container_id: String = sqlx::Row::try_get(&row, "container_id")
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "Invalid container reference"))?;

    let secret = crate::security::wireguard_keys::generate_peer_preshared_key();
    let encrypted = crate::security::wireguard_keys::encrypt_peer_preshared_key(master_key, &secret)
        .map_err(|message| (StatusCode::INTERNAL_SERVER_ERROR, message))?;
    let now = chrono::Utc::now().to_rfc3339();
    let mut tx = state.pool.begin().await
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "Could not begin peer preshared-key provisioning"))?;

    let updated = sqlx::query(
        "UPDATE clients SET wireguard_preshared_key_encrypted = ? WHERE id = ? AND enabled = 1 AND wireguard_preshared_key_encrypted IS NULL AND expires_at IS ? AND (expires_at IS NULL OR julianday(expires_at) > julianday(?)) AND EXISTS (SELECT 1 FROM protocol_containers WHERE id = ? AND status IN ('preview', 'stopped') AND runtime_operation IS NULL)"
    ).bind(&encrypted).bind(&client_id).bind(&expires_at).bind(&now).bind(&container_id)
        .execute(&mut *tx).await
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "Could not store client preshared key"))?;
    if updated.rows_affected() != 1 {
        return Err((StatusCode::CONFLICT, "Client or VPN profile changed while provisioning the preshared key; refresh and retry"));
    }

    let revision = sqlx::query(
        "UPDATE protocol_containers SET revision = revision + 1 WHERE id = ? AND status IN ('preview', 'stopped') AND runtime_operation IS NULL"
    ).bind(&container_id).execute(&mut *tx).await
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "Could not advance VPN profile revision"))?;
    if revision.rows_affected() != 1 {
        return Err((StatusCode::CONFLICT, "VPN profile state changed while provisioning the preshared key"));
    }
    let details = serde_json::json!({
        "client_id": client_id,
        "container_id": container_id,
        "algorithm": "wireguard-preshared-key",
        "secret_returned": false
    }).to_string();
    sqlx::query(
        "INSERT INTO audit_events (actor_admin_id, action, details_json) VALUES (?, 'client.preshared_key.provisioned', ?)"
    ).bind(admin_id).bind(details).execute(&mut *tx).await
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "Could not audit client preshared-key provisioning"))?;
    tx.commit().await
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "Could not commit client preshared-key provisioning"))?;

    let item = sqlx::query_as::<_, ClientRecord>(
        "SELECT id, container_id, name, note, assigned_ip, enabled, traffic_limit_bytes, traffic_used_bytes, expires_at, created_at, wireguard_public_key, (wireguard_preshared_key_encrypted IS NOT NULL) AS wireguard_preshared_key_configured FROM clients WHERE id = ?"
    ).bind(&client_id).fetch_one(&state.pool).await
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "Could not read updated client"))?;
    Ok(Json(item))
}

pub async fn rotate_client_preshared_key(
    State(state): State<AppState>,
    jar: CookieJar,
    Path(client_id): Path<String>,
) -> Result<Json<ClientRecord>, (StatusCode, &'static str)> {
    let (admin_id, _) = authenticated_admin(&state, &jar).await
        .map_err(|status| (status, "Authentication required"))?;
    let master_key = state.wireguard_master_key.as_ref()
        .ok_or((StatusCode::SERVICE_UNAVAILABLE, "Set WIREGUARD_MASTER_KEY before rotating peer preshared keys"))?;

    let row = sqlx::query(
        "SELECT c.container_id, c.enabled, c.expires_at, c.wireguard_preshared_key_encrypted, p.protocol, p.status, p.runtime_operation FROM clients c JOIN protocol_containers p ON p.id = c.container_id WHERE c.id = ?"
    ).bind(&client_id).fetch_optional(&state.pool).await
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "Database error"))?
        .ok_or((StatusCode::NOT_FOUND, "Client not found"))?;

    let enabled: bool = sqlx::Row::try_get(&row, "enabled")
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "Invalid client state"))?;
    if !enabled {
        return Err((StatusCode::CONFLICT, "Enable the client before rotating its preshared key"));
    }
    let expires_at: Option<String> = sqlx::Row::try_get(&row, "expires_at")
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "Invalid client expiry"))?;
    if let Some(value) = &expires_at {
        let expiry = chrono::DateTime::parse_from_rfc3339(value)
            .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "Client expiry timestamp is invalid"))?;
        if expiry.with_timezone(&chrono::Utc) <= chrono::Utc::now() {
            return Err((StatusCode::GONE, "Client access has expired"));
        }
    }

    let protocol: String = sqlx::Row::try_get(&row, "protocol")
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "Invalid client protocol"))?;
    if protocol != "wireguard" && protocol != "amnezia-awg" {
        return Err((StatusCode::BAD_REQUEST, "Peer preshared keys are supported only for WireGuard and AmneziaWG"));
    }
    let profile_status: String = sqlx::Row::try_get(&row, "status")
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "Invalid VPN profile state"))?;
    let runtime_operation: Option<String> = sqlx::Row::try_get(&row, "runtime_operation")
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "Invalid VPN runtime operation"))?;
    if !profile_is_stopped(&profile_status, runtime_operation.as_deref()) {
        return Err((StatusCode::CONFLICT, "Stop the VPN profile before rotating its preshared key; it will be applied on the next start"));
    }
    let existing: Option<Vec<u8>> = sqlx::Row::try_get(&row, "wireguard_preshared_key_encrypted")
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "Invalid stored client preshared key"))?;
    if existing.is_none() {
        return Err((StatusCode::CONFLICT, "This client has no preshared key to rotate; provision one first"));
    }
    let container_id: String = sqlx::Row::try_get(&row, "container_id")
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "Invalid container reference"))?;

    let secret = crate::security::wireguard_keys::generate_peer_preshared_key();
    let encrypted = crate::security::wireguard_keys::encrypt_peer_preshared_key(master_key, &secret)
        .map_err(|message| (StatusCode::INTERNAL_SERVER_ERROR, message))?;
    let now = chrono::Utc::now().to_rfc3339();
    let mut tx = state.pool.begin().await
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "Could not begin peer preshared-key rotation"))?;

    let updated = sqlx::query(
        "UPDATE clients SET wireguard_preshared_key_encrypted = ? WHERE id = ? AND enabled = 1 AND wireguard_preshared_key_encrypted IS NOT NULL AND expires_at IS ? AND (expires_at IS NULL OR julianday(expires_at) > julianday(?)) AND EXISTS (SELECT 1 FROM protocol_containers WHERE id = ? AND status IN ('preview', 'stopped') AND runtime_operation IS NULL)"
    ).bind(&encrypted).bind(&client_id).bind(&expires_at).bind(&now).bind(&container_id)
        .execute(&mut *tx).await
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "Could not rotate client preshared key"))?;
    if updated.rows_affected() != 1 {
        return Err((StatusCode::CONFLICT, "Client or VPN profile changed while rotating the preshared key; refresh and retry"));
    }

    let revision = sqlx::query(
        "UPDATE protocol_containers SET revision = revision + 1 WHERE id = ? AND status IN ('preview', 'stopped') AND runtime_operation IS NULL"
    ).bind(&container_id).execute(&mut *tx).await
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "Could not advance VPN profile revision"))?;
    if revision.rows_affected() != 1 {
        return Err((StatusCode::CONFLICT, "VPN profile state changed while rotating the preshared key"));
    }
    let details = serde_json::json!({
        "client_id": client_id,
        "container_id": container_id,
        "algorithm": "wireguard-preshared-key",
        "rotated": true,
        "secret_returned": false
    }).to_string();
    sqlx::query(
        "INSERT INTO audit_events (actor_admin_id, action, details_json) VALUES (?, 'client.preshared_key.rotated', ?)"
    ).bind(admin_id).bind(details).execute(&mut *tx).await
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "Could not audit client preshared-key rotation"))?;
    tx.commit().await
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "Could not commit client preshared-key rotation"))?;

    let item = sqlx::query_as::<_, ClientRecord>(
        "SELECT id, container_id, name, note, assigned_ip, enabled, traffic_limit_bytes, traffic_used_bytes, expires_at, created_at, wireguard_public_key, (wireguard_preshared_key_encrypted IS NOT NULL) AS wireguard_preshared_key_configured FROM clients WHERE id = ?"
    ).bind(&client_id).fetch_one(&state.pool).await
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "Could not read updated client"))?;
    Ok(Json(item))
}

pub async fn disable(
    State(state): State<AppState>,
    jar: CookieJar,
    Path(client_id): Path<String>,
) -> Result<StatusCode, (StatusCode, &'static str)> {
    let (admin_id, _) = authenticated_admin(&state, &jar).await
        .map_err(|status| (status, "Authentication required"))?;

    let existing = sqlx::query(
        "SELECT c.container_id, c.enabled, c.wireguard_public_key, p.protocol, p.status, p.runtime_operation FROM clients c JOIN protocol_containers p ON p.id = c.container_id WHERE c.id = ?"
    )
        .bind(&client_id).fetch_optional(&state.pool).await
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "Database error"))?
        .ok_or((StatusCode::NOT_FOUND, "Client not found"))?;
    let container_id: String = sqlx::Row::try_get(&existing, "container_id")
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "Database error"))?;
    let enabled: bool = sqlx::Row::try_get(&existing, "enabled")
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "Database error"))?;
    if !enabled {
        return Ok(StatusCode::NO_CONTENT);
    }
    let protocol: String = sqlx::Row::try_get(&existing, "protocol")
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "Database error"))?;
    let profile_status: String = sqlx::Row::try_get(&existing, "status")
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "Database error"))?;
    let runtime_operation: Option<String> = sqlx::Row::try_get(&existing, "runtime_operation")
        .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "Database error"))?;
    if runtime_operation.is_some() {
        return Err((StatusCode::CONFLICT, "A VPN runtime operation is in progress; retry after it finishes"));
    }

    let runtime_applied = if profile_status == "running" {
        if protocol != "wireguard" && protocol != "amnezia-awg" {
            return Err((StatusCode::CONFLICT, "Live revocation supports only WireGuard and AmneziaWG"));
        }
        let runtime_status = state.runtime.status().await;
        if !matches!(runtime_status.mode, "host" | "docker") || !runtime_status.can_manage_vpn {
            return Err((StatusCode::SERVICE_UNAVAILABLE, "Live peer changes require an explicitly enabled Host or Docker runtime"));
        }
        let public_key: Option<String> = sqlx::Row::try_get(&existing, "wireguard_public_key")
            .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "Database error"))?;
        let public_key = public_key
            .ok_or((StatusCode::CONFLICT, "This running client has no WireGuard public key"))?;
        let interface_name = crate::runtime::interface_name_for_profile(&protocol, &container_id)
            .map_err(|message| (StatusCode::BAD_REQUEST, message))?;
        let claimed = sqlx::query(
            "UPDATE protocol_containers SET runtime_operation = 'sync' WHERE id = ? AND status = 'running' AND runtime_operation IS NULL"
        ).bind(&container_id).execute(&state.pool).await
            .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "Could not claim live peer revocation"))?;
        if claimed.rows_affected() != 1 {
            return Err((StatusCode::CONFLICT, "VPN profile state changed; refresh and retry"));
        }
        if let Err(message) = state.runtime.remove_peer(&protocol, &interface_name, &public_key).await {
            let _ = sqlx::query(
                "UPDATE protocol_containers SET runtime_operation = NULL WHERE id = ? AND status = 'running' AND runtime_operation = 'sync'"
            ).bind(&container_id).execute(&state.pool).await;
            return Err((StatusCode::CONFLICT, message));
        }
        true
    } else if profile_status == "preview" || profile_status == "stopped" {
        false
    } else {
        return Err((StatusCode::CONFLICT, "VPN profile is in an error state; reconcile or stop the interface before revoking this client"));
    };

    let transaction_result: Result<(), (StatusCode, &'static str)> = async {
        let mut tx = state.pool.begin().await
            .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "Could not begin client revocation"))?;
        let result = if runtime_applied {
            sqlx::query(
                "UPDATE clients SET enabled = 0 WHERE id = ? AND enabled = 1 AND EXISTS (SELECT 1 FROM protocol_containers WHERE id = ? AND status = 'running' AND runtime_operation = 'sync')"
            ).bind(&client_id).bind(&container_id).execute(&mut *tx).await
        } else {
            sqlx::query(
                "UPDATE clients SET enabled = 0 WHERE id = ? AND enabled = 1 AND EXISTS (SELECT 1 FROM protocol_containers WHERE id = ? AND status IN ('preview', 'stopped') AND runtime_operation IS NULL)"
            ).bind(&client_id).bind(&container_id).execute(&mut *tx).await
        }.map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "Could not disable client"))?;
        if result.rows_affected() != 1 {
            return Err((StatusCode::CONFLICT, "Client or VPN profile changed concurrently; refresh and reconcile runtime state"));
        }

        let profile_update = if runtime_applied {
            sqlx::query(
                "UPDATE protocol_containers SET revision = revision + 1, runtime_operation = NULL WHERE id = ? AND status = 'running' AND runtime_operation = 'sync'"
            ).bind(&container_id).execute(&mut *tx).await
        } else {
            sqlx::query(
                "UPDATE protocol_containers SET revision = revision + 1 WHERE id = ? AND status IN ('preview', 'stopped') AND runtime_operation IS NULL"
            ).bind(&container_id).execute(&mut *tx).await
        }.map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "Could not advance profile revision"))?;
        if profile_update.rows_affected() != 1 {
            return Err((StatusCode::CONFLICT, "VPN profile state changed while revoking the client"));
        }

        let details = serde_json::json!({
            "client_id": client_id,
            "container_id": container_id,
            "runtime_applied": runtime_applied
        }).to_string();
        sqlx::query("INSERT INTO audit_events (actor_admin_id, action, details_json) VALUES (?, 'client.disabled', ?)")
            .bind(admin_id).bind(details).execute(&mut *tx).await
            .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "Could not record client revocation"))?;
        tx.commit().await
            .map_err(|_| (StatusCode::INTERNAL_SERVER_ERROR, "Could not commit client revocation"))?;
        Ok(())
    }.await;

    if let Err(error) = transaction_result {
        if runtime_applied {
            // Runtime removal already happened. Keep the client revoked in the
            // database where possible, and mark the profile for explicit cleanup.
            let _ = sqlx::query("UPDATE clients SET enabled = 0 WHERE id = ? AND container_id = ?")
                .bind(&client_id).bind(&container_id).execute(&state.pool).await;
            let _ = sqlx::query(
                "UPDATE protocol_containers SET status = 'error', revision = revision + 1, runtime_operation = NULL WHERE id = ? AND status = 'running' AND runtime_operation = 'sync'"
            ).bind(&container_id).execute(&state.pool).await;
        }
        return Err(error);
    }
    Ok(StatusCode::NO_CONTENT)
}

#[cfg(test)]
mod tests {
    use super::first_available_client_ip;
    use ipnet::Ipv4Net;
    use std::{collections::HashSet, net::Ipv4Addr, str::FromStr};
    use sqlx::sqlite::SqlitePoolOptions;

    #[tokio::test]
    async fn subscription_token_rotation_invalidates_previous_token_and_rejects_expired_clients() {
        use crate::security::session::hash_session_token;
        use chrono::{Duration, Utc};

        let pool = SqlitePoolOptions::new()
            .max_connections(1)
            .connect("sqlite::memory:")
            .await
            .unwrap();
        sqlx::query(
            "CREATE TABLE clients (
                id TEXT PRIMARY KEY,
                enabled BOOLEAN NOT NULL,
                expires_at TEXT,
                subscription_token_hash TEXT NOT NULL UNIQUE
            )"
        ).execute(&pool).await.unwrap();

        let old_token = "0123456789abcdef0123456789abcdef";
        let new_token = "abcdef0123456789abcdef0123456789";
        let expired_token = "fedcba9876543210fedcba9876543210";
        let future_expiry = (Utc::now() + Duration::days(1)).to_rfc3339();
        let past_expiry = (Utc::now() - Duration::minutes(1)).to_rfc3339();
        sqlx::query(
            "INSERT INTO clients (id, enabled, expires_at, subscription_token_hash) VALUES
                ('active', 1, ?, ?), ('expired', 1, ?, ?)"
        )
        .bind(&future_expiry).bind(hash_session_token(old_token))
        .bind(&past_expiry).bind(hash_session_token(expired_token))
        .execute(&pool).await.unwrap();

        let now = Utc::now().to_rfc3339();
        let active_update = sqlx::query(
            "UPDATE clients SET subscription_token_hash = ?
             WHERE id = 'active' AND enabled = 1 AND expires_at IS ?
               AND (expires_at IS NULL OR julianday(expires_at) > julianday(?))"
        ).bind(hash_session_token(new_token)).bind(&Some(future_expiry.clone())).bind(&now)
            .execute(&pool).await.unwrap();
        let expired_update = sqlx::query(
            "UPDATE clients SET subscription_token_hash = ?
             WHERE id = 'expired' AND enabled = 1 AND expires_at IS ?
               AND (expires_at IS NULL OR julianday(expires_at) > julianday(?))"
        ).bind(hash_session_token(new_token)).bind(&Some(past_expiry.clone())).bind(&now)
            .execute(&pool).await.unwrap();

        assert_eq!(active_update.rows_affected(), 1);
        assert_eq!(expired_update.rows_affected(), 0);
        let old_matches: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM clients WHERE subscription_token_hash = ?"
        ).bind(hash_session_token(old_token)).fetch_one(&pool).await.unwrap();
        let new_matches: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM clients WHERE subscription_token_hash = ?"
        ).bind(hash_session_token(new_token)).fetch_one(&pool).await.unwrap();
        assert_eq!(old_matches, 0);
        assert_eq!(new_matches, 1);
    }

    #[tokio::test]
    async fn peer_preshared_key_provisioning_requires_enabled_unexpired_client_and_stopped_profile() {
        let pool = SqlitePoolOptions::new()
            .max_connections(1)
            .connect("sqlite::memory:")
            .await
            .unwrap();
        sqlx::query(
            "CREATE TABLE protocol_containers (
                id TEXT PRIMARY KEY,
                status TEXT NOT NULL,
                runtime_operation TEXT
            )"
        ).execute(&pool).await.unwrap();
        sqlx::query(
            "CREATE TABLE clients (
                id TEXT PRIMARY KEY,
                container_id TEXT NOT NULL,
                enabled BOOLEAN NOT NULL,
                expires_at TEXT,
                wireguard_preshared_key_encrypted BLOB
            )"
        ).execute(&pool).await.unwrap();

        sqlx::query(
            "INSERT INTO protocol_containers (id, status, runtime_operation) VALUES
                ('stopped', 'stopped', NULL),
                ('running', 'running', NULL),
                ('busy', 'stopped', 'sync')"
        ).execute(&pool).await.unwrap();

        let now = chrono::Utc::now();
        let future = (now + chrono::Duration::days(1)).to_rfc3339();
        let past = (now - chrono::Duration::minutes(1)).to_rfc3339();
        sqlx::query(
            "INSERT INTO clients (id, container_id, enabled, expires_at, wireguard_preshared_key_encrypted) VALUES
                ('valid', 'stopped', 1, ?, NULL),
                ('expired', 'stopped', 1, ?, NULL),
                ('disabled', 'stopped', 0, ?, NULL),
                ('running-profile', 'running', 1, ?, NULL),
                ('busy-profile', 'busy', 1, ?, NULL),
                ('already-protected', 'stopped', 1, ?, X'50534B31')"
        )
        .bind(&future).bind(&past).bind(&future).bind(&future).bind(&future).bind(&future)
        .execute(&pool).await.unwrap();

        let now_text = chrono::Utc::now().to_rfc3339();
        let encrypted = vec![0x50_u8, 0x53, 0x4b, 0x31, 0x01];
        let try_provision = |client_id: &'static str, container_id: &'static str, expiry: Option<String>| {
            let pool = pool.clone();
            let encrypted = encrypted.clone();
            let now_text = now_text.clone();
            async move {
                sqlx::query(
                    "UPDATE clients SET wireguard_preshared_key_encrypted = ?
                     WHERE id = ? AND enabled = 1
                       AND wireguard_preshared_key_encrypted IS NULL
                       AND expires_at IS ?
                       AND (expires_at IS NULL OR julianday(expires_at) > julianday(?))
                       AND EXISTS (
                         SELECT 1 FROM protocol_containers
                         WHERE id = ? AND status IN ('preview', 'stopped')
                           AND runtime_operation IS NULL
                       )"
                )
                .bind(encrypted).bind(client_id).bind(&expiry).bind(&now_text).bind(container_id)
                .execute(&pool).await.unwrap().rows_affected()
            }
        };

        assert_eq!(try_provision("valid", "stopped", Some(future.clone())).await, 1);
        assert_eq!(try_provision("expired", "stopped", Some(past)).await, 0);
        assert_eq!(try_provision("disabled", "stopped", Some(future.clone())).await, 0);
        assert_eq!(try_provision("running-profile", "running", Some(future.clone())).await, 0);
        assert_eq!(try_provision("busy-profile", "busy", Some(future.clone())).await, 0);
        assert_eq!(try_provision("already-protected", "stopped", Some(future)).await, 0);

        let configured: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM clients WHERE wireguard_preshared_key_encrypted IS NOT NULL"
        ).fetch_one(&pool).await.unwrap();
        assert_eq!(configured, 2);
    }

    #[tokio::test]
    async fn peer_preshared_key_rotation_requires_existing_key_and_stopped_unexpired_client() {
        let pool = SqlitePoolOptions::new()
            .max_connections(1)
            .connect("sqlite::memory:")
            .await
            .unwrap();
        sqlx::query(
            "CREATE TABLE protocol_containers (
                id TEXT PRIMARY KEY,
                status TEXT NOT NULL,
                runtime_operation TEXT
            )"
        ).execute(&pool).await.unwrap();
        sqlx::query(
            "CREATE TABLE clients (
                id TEXT PRIMARY KEY,
                container_id TEXT NOT NULL,
                enabled BOOLEAN NOT NULL,
                expires_at TEXT,
                wireguard_preshared_key_encrypted BLOB
            )"
        ).execute(&pool).await.unwrap();
        sqlx::query(
            "INSERT INTO protocol_containers (id, status, runtime_operation) VALUES
                ('stopped', 'stopped', NULL),
                ('running', 'running', NULL),
                ('busy', 'stopped', 'sync')"
        ).execute(&pool).await.unwrap();

        let now = chrono::Utc::now();
        let future = (now + chrono::Duration::days(1)).to_rfc3339();
        let past = (now - chrono::Duration::minutes(1)).to_rfc3339();
        sqlx::query(
            "INSERT INTO clients (id, container_id, enabled, expires_at, wireguard_preshared_key_encrypted) VALUES
                ('valid', 'stopped', 1, ?, X'50534B31'),
                ('expired', 'stopped', 1, ?, X'50534B31'),
                ('disabled', 'stopped', 0, ?, X'50534B31'),
                ('running-profile', 'running', 1, ?, X'50534B31'),
                ('busy-profile', 'busy', 1, ?, X'50534B31'),
                ('missing-key', 'stopped', 1, ?, NULL)"
        )
        .bind(&future).bind(&past).bind(&future).bind(&future).bind(&future).bind(&future)
        .execute(&pool).await.unwrap();

        let now_text = chrono::Utc::now().to_rfc3339();
        let replacement = vec![0x50_u8, 0x53, 0x4b, 0x31, 0x02];
        let try_rotate = |client_id: &'static str, container_id: &'static str, expiry: Option<String>| {
            let pool = pool.clone();
            let replacement = replacement.clone();
            let now_text = now_text.clone();
            async move {
                sqlx::query(
                    "UPDATE clients SET wireguard_preshared_key_encrypted = ?
                     WHERE id = ? AND enabled = 1
                       AND wireguard_preshared_key_encrypted IS NOT NULL
                       AND expires_at IS ?
                       AND (expires_at IS NULL OR julianday(expires_at) > julianday(?))
                       AND EXISTS (
                         SELECT 1 FROM protocol_containers
                         WHERE id = ? AND status IN ('preview', 'stopped')
                           AND runtime_operation IS NULL
                       )"
                )
                .bind(replacement).bind(client_id).bind(&expiry).bind(&now_text).bind(container_id)
                .execute(&pool).await.unwrap().rows_affected()
            }
        };

        assert_eq!(try_rotate("valid", "stopped", Some(future.clone())).await, 1);
        assert_eq!(try_rotate("expired", "stopped", Some(past)).await, 0);
        assert_eq!(try_rotate("disabled", "stopped", Some(future.clone())).await, 0);
        assert_eq!(try_rotate("running-profile", "running", Some(future.clone())).await, 0);
        assert_eq!(try_rotate("busy-profile", "busy", Some(future.clone())).await, 0);
        assert_eq!(try_rotate("missing-key", "stopped", Some(future)).await, 0);

        let replaced: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM clients WHERE wireguard_preshared_key_encrypted = X'50534B3102'"
        ).fetch_one(&pool).await.unwrap();
        assert_eq!(replaced, 1);
    }

    #[tokio::test]
    async fn database_guard_rejects_duplicate_client_ip_for_same_container() {
        let pool = SqlitePoolOptions::new()
            .max_connections(1)
            .connect("sqlite::memory:")
            .await
            .unwrap();
        sqlx::query(
            "CREATE TABLE clients (id TEXT PRIMARY KEY, container_id TEXT NOT NULL, assigned_ip TEXT NOT NULL)"
        ).execute(&pool).await.unwrap();
        sqlx::raw_sql(include_str!("../../migrations/0006_client_ip_allocation_guard.sql"))
            .execute(&pool).await.unwrap();

        sqlx::query("INSERT INTO clients (id, container_id, assigned_ip) VALUES ('a', 'vpn-a', '10.66.0.2')")
            .execute(&pool).await.unwrap();
        let duplicate = sqlx::query(
            "INSERT INTO clients (id, container_id, assigned_ip) VALUES ('b', 'vpn-a', '10.66.0.2')"
        ).execute(&pool).await.unwrap_err();
        assert!(duplicate.to_string().contains("duplicate_client_ip"));

        // The same address is valid in a different isolated VPN container.
        sqlx::query("INSERT INTO clients (id, container_id, assigned_ip) VALUES ('c', 'vpn-b', '10.66.0.2')")
            .execute(&pool).await.unwrap();
    }

    #[tokio::test]
    async fn database_guard_rejects_duplicate_ip_updates() {
        let pool = SqlitePoolOptions::new()
            .max_connections(1)
            .connect("sqlite::memory:")
            .await
            .unwrap();
        sqlx::query(
            "CREATE TABLE clients (id TEXT PRIMARY KEY, container_id TEXT NOT NULL, assigned_ip TEXT NOT NULL)"
        ).execute(&pool).await.unwrap();
        sqlx::raw_sql(include_str!("../../migrations/0006_client_ip_allocation_guard.sql"))
            .execute(&pool).await.unwrap();

        sqlx::query("INSERT INTO clients (id, container_id, assigned_ip) VALUES ('a', 'vpn-a', '10.66.0.2'), ('b', 'vpn-a', '10.66.0.3')")
            .execute(&pool).await.unwrap();
        let duplicate = sqlx::query("UPDATE clients SET assigned_ip = '10.66.0.2' WHERE id = 'b'")
            .execute(&pool).await.unwrap_err();
        assert!(duplicate.to_string().contains("duplicate_client_ip"));
    }

    #[test]
    fn reserves_first_usable_address_for_server() {
        let subnet = Ipv4Net::from_str("10.66.0.0/24").unwrap();
        let used = HashSet::new();
        assert_eq!(
            first_available_client_ip(subnet, &used),
            Some(Ipv4Addr::new(10, 66, 0, 2))
        );
    }

    #[test]
    fn skips_allocated_addresses_and_detects_exhaustion() {
        let subnet = Ipv4Net::from_str("10.66.0.0/30").unwrap();
        let mut used = HashSet::new();
        used.insert(Ipv4Addr::new(10, 66, 0, 2));
        assert_eq!(first_available_client_ip(subnet, &used), None);
    }
}
