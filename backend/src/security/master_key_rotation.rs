use std::io;

use sha2::{Digest, Sha256};
use sqlx::{Row, SqlitePool};
use zeroize::Zeroizing;

use super::wireguard_keys::{
    decrypt_header_protection_key, decrypt_peer_preshared_key, decrypt_private_key,
    encrypt_header_protection_key, encrypt_peer_preshared_key, encrypt_private_key,
};

const FINGERPRINT_SETTING: &str = "wireguard_master_key_fingerprint";

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct MasterKeyRotationCounts {
    pub private_keys: u64,
    pub preshared_keys: u64,
    pub header_protection_keys: u64,
}

fn fingerprint(key: &[u8; 32]) -> String {
    hex::encode(Sha256::digest(key))
}

fn crypto_error(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

/// Rewrap every stored VPN secret inside one SQLite transaction. The old key
/// must match the fingerprint stored in panel_settings.
pub async fn ensure_master_key_fingerprint(
    pool: &SqlitePool,
    old_key: Option<&[u8; 32]>,
    new_key: &[u8; 32],
) -> Result<MasterKeyRotationCounts, Box<dyn std::error::Error + Send + Sync>> {
    let new_fingerprint = fingerprint(new_key);
    let mut tx = pool.begin().await?;

    let stored_fingerprint: Option<String> = sqlx::query_scalar(
        "SELECT value FROM panel_settings WHERE key = ?"
    )
    .bind(FINGERPRINT_SETTING)
    .fetch_optional(&mut *tx)
    .await?;

    if stored_fingerprint.as_deref() == Some(new_fingerprint.as_str()) {
        tx.rollback().await?;
        return Ok(MasterKeyRotationCounts::default());
    }

    if let Some(stored) = stored_fingerprint.as_deref() {
        let Some(old_key) = old_key else {
            return Err(crypto_error(
                "WIREGUARD_MASTER_KEY changed; set WIREGUARD_MASTER_KEY_OLD to the previously active key"
            ).into());
        };
        if fingerprint(old_key) != stored {
            return Err(crypto_error(
                "WIREGUARD_MASTER_KEY_OLD does not match the database master-key fingerprint"
            ).into());
        }
    }

    let mut counts = MasterKeyRotationCounts::default();
    if let Some(old_key) = old_key {
        if old_key != new_key {
            counts = rewrap_encrypted_material(&mut tx, old_key, new_key).await?;
        } else if stored_fingerprint.is_none() {
            verify_encrypted_material(&mut tx, new_key).await?;
        }
    } else if stored_fingerprint.is_none() {
        // On legacy installs without a fingerprint, verify that the proposed
        // key can decrypt all existing secrets before recording it as current.
        verify_encrypted_material(&mut tx, new_key).await?;
    }

    sqlx::query(
        "INSERT INTO panel_settings (key, value) VALUES (?, ?)
         ON CONFLICT(key) DO UPDATE SET value = excluded.value"
    )
    .bind(FINGERPRINT_SETTING)
    .bind(&new_fingerprint)
    .execute(&mut *tx)
    .await?;

    let (action, details) = if old_key.is_some_and(|old| old != new_key) {
        (
            "crypto.master_key.rotated",
            serde_json::json!({
                "private_keys": counts.private_keys,
                "preshared_keys": counts.preshared_keys,
                "header_protection_keys": counts.header_protection_keys,
                "all_rewrapped_in_single_transaction": true
            }),
        )
    } else {
        (
            "crypto.master_key.fingerprint_initialized",
            serde_json::json!({
                "fingerprint_initialized": true,
                "secret_rotation_performed": false
            }),
        )
    };
    sqlx::query(
        "INSERT INTO audit_events (actor_admin_id, action, details_json) VALUES (NULL, ?, ?)"
    )
    .bind(action)
    .bind(details.to_string())
    .execute(&mut *tx)
    .await?;

    tx.commit().await?;
    Ok(counts)
}

async fn verify_encrypted_material(
    tx: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
    key: &[u8; 32],
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let server_rows = sqlx::query(
        "SELECT wireguard_server_private_key_encrypted
         FROM protocol_containers
         WHERE wireguard_server_private_key_encrypted IS NOT NULL"
    ).fetch_all(&mut **tx).await?;
    for row in server_rows {
        let encrypted: Vec<u8> = row.try_get("wireguard_server_private_key_encrypted")?;
        let _plaintext = decrypt_private_key(key, &encrypted).map_err(crypto_error)?;
    }

    let client_rows = sqlx::query(
        "SELECT wireguard_private_key_encrypted
         FROM clients WHERE wireguard_private_key_encrypted IS NOT NULL"
    ).fetch_all(&mut **tx).await?;
    for row in client_rows {
        let encrypted: Vec<u8> = row.try_get("wireguard_private_key_encrypted")?;
        let _plaintext = decrypt_private_key(key, &encrypted).map_err(crypto_error)?;
    }

    let psk_rows = sqlx::query(
        "SELECT wireguard_preshared_key_encrypted
         FROM clients WHERE wireguard_preshared_key_encrypted IS NOT NULL"
    ).fetch_all(&mut **tx).await?;
    for row in psk_rows {
        let encrypted: Vec<u8> = row.try_get("wireguard_preshared_key_encrypted")?;
        let _plaintext = decrypt_peer_preshared_key(key, &encrypted).map_err(crypto_error)?;
    }

    let header_rows = sqlx::query(
        "SELECT awg_header_protection_key_encrypted
         FROM protocol_containers WHERE awg_header_protection_key_encrypted IS NOT NULL"
    ).fetch_all(&mut **tx).await?;
    for row in header_rows {
        let encrypted: Vec<u8> = row.try_get("awg_header_protection_key_encrypted")?;
        let _plaintext = decrypt_header_protection_key(key, &encrypted).map_err(crypto_error)?;
    }
    Ok(())
}

async fn rewrap_encrypted_material(
    tx: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
    old_key: &[u8; 32],
    new_key: &[u8; 32],
) -> Result<MasterKeyRotationCounts, Box<dyn std::error::Error + Send + Sync>> {
    let mut counts = MasterKeyRotationCounts::default();

    let server_rows = sqlx::query(
        "SELECT id, wireguard_server_private_key_encrypted
         FROM protocol_containers
         WHERE wireguard_server_private_key_encrypted IS NOT NULL"
    ).fetch_all(&mut **tx).await?;
    for row in server_rows {
        let id: String = row.try_get("id")?;
        let encrypted: Vec<u8> = row.try_get("wireguard_server_private_key_encrypted")?;
        let plaintext = decrypt_private_key(old_key, &encrypted).map_err(crypto_error)?;
        let rewrapped = encrypt_private_key(new_key, &plaintext).map_err(crypto_error)?;
        sqlx::query(
            "UPDATE protocol_containers SET wireguard_server_private_key_encrypted = ? WHERE id = ?"
        ).bind(rewrapped).bind(id).execute(&mut **tx).await?;
        counts.private_keys += 1;
    }

    let client_rows = sqlx::query(
        "SELECT id, wireguard_private_key_encrypted
         FROM clients WHERE wireguard_private_key_encrypted IS NOT NULL"
    ).fetch_all(&mut **tx).await?;
    for row in client_rows {
        let id: String = row.try_get("id")?;
        let encrypted: Vec<u8> = row.try_get("wireguard_private_key_encrypted")?;
        let plaintext = decrypt_private_key(old_key, &encrypted).map_err(crypto_error)?;
        let rewrapped = encrypt_private_key(new_key, &plaintext).map_err(crypto_error)?;
        sqlx::query(
            "UPDATE clients SET wireguard_private_key_encrypted = ? WHERE id = ?"
        ).bind(rewrapped).bind(id).execute(&mut **tx).await?;
        counts.private_keys += 1;
    }

    let psk_rows = sqlx::query(
        "SELECT id, wireguard_preshared_key_encrypted
         FROM clients WHERE wireguard_preshared_key_encrypted IS NOT NULL"
    ).fetch_all(&mut **tx).await?;
    for row in psk_rows {
        let id: String = row.try_get("id")?;
        let encrypted: Vec<u8> = row.try_get("wireguard_preshared_key_encrypted")?;
        let plaintext: Zeroizing<[u8; 32]> =
            decrypt_peer_preshared_key(old_key, &encrypted).map_err(crypto_error)?;
        let rewrapped = encrypt_peer_preshared_key(new_key, &plaintext).map_err(crypto_error)?;
        sqlx::query(
            "UPDATE clients SET wireguard_preshared_key_encrypted = ? WHERE id = ?"
        ).bind(rewrapped).bind(id).execute(&mut **tx).await?;
        counts.preshared_keys += 1;
    }

    let header_rows = sqlx::query(
        "SELECT id, awg_header_protection_key_encrypted
         FROM protocol_containers WHERE awg_header_protection_key_encrypted IS NOT NULL"
    ).fetch_all(&mut **tx).await?;
    for row in header_rows {
        let id: String = row.try_get("id")?;
        let encrypted: Vec<u8> = row.try_get("awg_header_protection_key_encrypted")?;
        let plaintext: Zeroizing<[u8; 32]> =
            decrypt_header_protection_key(old_key, &encrypted).map_err(crypto_error)?;
        let rewrapped = encrypt_header_protection_key(new_key, &plaintext).map_err(crypto_error)?;
        sqlx::query(
            "UPDATE protocol_containers SET awg_header_protection_key_encrypted = ? WHERE id = ?"
        ).bind(rewrapped).bind(id).execute(&mut **tx).await?;
        counts.header_protection_keys += 1;
    }

    Ok(counts)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::security::wireguard_keys::{
        decrypt_header_protection_key, decrypt_peer_preshared_key, decrypt_private_key,
        encrypt_header_protection_key, encrypt_peer_preshared_key, encrypt_private_key,
    };
    use sqlx::sqlite::SqlitePoolOptions;

    async fn test_pool() -> SqlitePool {
        let pool = SqlitePoolOptions::new()
            .max_connections(1)
            .connect("sqlite::memory:")
            .await.unwrap();
        sqlx::query("CREATE TABLE panel_settings (key TEXT PRIMARY KEY, value TEXT NOT NULL)")
            .execute(&pool).await.unwrap();
        sqlx::query(
            "CREATE TABLE protocol_containers (
                id TEXT PRIMARY KEY,
                wireguard_server_private_key_encrypted BLOB,
                awg_header_protection_key_encrypted BLOB
            )"
        ).execute(&pool).await.unwrap();
        sqlx::query(
            "CREATE TABLE clients (
                id TEXT PRIMARY KEY,
                wireguard_private_key_encrypted BLOB,
                wireguard_preshared_key_encrypted BLOB
            )"
        ).execute(&pool).await.unwrap();
        sqlx::query(
            "CREATE TABLE audit_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                actor_admin_id INTEGER,
                action TEXT NOT NULL,
                details_json TEXT NOT NULL
            )"
        ).execute(&pool).await.unwrap();
        pool
    }

    #[tokio::test]
    async fn rewraps_every_secret_type_atomically_and_is_idempotent() {
        let pool = test_pool().await;
        let old_key = [0x11_u8; 32];
        let new_key = [0x22_u8; 32];
        let server_private = [0x31_u8; 32];
        let client_private = [0x32_u8; 32];
        let psk = [0x33_u8; 32];
        let hpk = [0x34_u8; 32];

        sqlx::query(
            "INSERT INTO protocol_containers (id, wireguard_server_private_key_encrypted, awg_header_protection_key_encrypted)
             VALUES ('server', ?, ?)"
        ).bind(encrypt_private_key(&old_key, &server_private).unwrap())
            .bind(encrypt_header_protection_key(&old_key, &hpk).unwrap())
            .execute(&pool).await.unwrap();
        sqlx::query(
            "INSERT INTO clients (id, wireguard_private_key_encrypted, wireguard_preshared_key_encrypted)
             VALUES ('client', ?, ?)"
        ).bind(encrypt_private_key(&old_key, &client_private).unwrap())
            .bind(encrypt_peer_preshared_key(&old_key, &psk).unwrap())
            .execute(&pool).await.unwrap();

        let counts = ensure_master_key_fingerprint(&pool, Some(&old_key), &new_key).await.unwrap();
        assert_eq!(counts, MasterKeyRotationCounts {
            private_keys: 2, preshared_keys: 1, header_protection_keys: 1,
        });

        let server_cipher: Vec<u8> = sqlx::query_scalar(
            "SELECT wireguard_server_private_key_encrypted FROM protocol_containers WHERE id='server'"
        ).fetch_one(&pool).await.unwrap();
        let client_cipher: Vec<u8> = sqlx::query_scalar(
            "SELECT wireguard_private_key_encrypted FROM clients WHERE id='client'"
        ).fetch_one(&pool).await.unwrap();
        let psk_cipher: Vec<u8> = sqlx::query_scalar(
            "SELECT wireguard_preshared_key_encrypted FROM clients WHERE id='client'"
        ).fetch_one(&pool).await.unwrap();
        let hpk_cipher: Vec<u8> = sqlx::query_scalar(
            "SELECT awg_header_protection_key_encrypted FROM protocol_containers WHERE id='server'"
        ).fetch_one(&pool).await.unwrap();

        assert_eq!(&*decrypt_private_key(&new_key, &server_cipher).unwrap(), &server_private);
        assert_eq!(&*decrypt_private_key(&new_key, &client_cipher).unwrap(), &client_private);
        assert_eq!(&*decrypt_peer_preshared_key(&new_key, &psk_cipher).unwrap(), &psk);
        assert_eq!(&*decrypt_header_protection_key(&new_key, &hpk_cipher).unwrap(), &hpk);
        assert!(decrypt_private_key(&old_key, &server_cipher).is_err());

        let second = ensure_master_key_fingerprint(&pool, Some(&old_key), &new_key).await.unwrap();
        assert_eq!(second, MasterKeyRotationCounts::default());
        let after: Vec<u8> = sqlx::query_scalar(
            "SELECT wireguard_server_private_key_encrypted FROM protocol_containers WHERE id='server'"
        ).fetch_one(&pool).await.unwrap();
        assert_eq!(after, server_cipher);
    }

    #[tokio::test]
    async fn a_late_decryption_failure_rolls_back_earlier_rewraps() {
        let pool = test_pool().await;
        let old_key = [0x91_u8; 32];
        let new_key = [0x92_u8; 32];
        let original_server = encrypt_private_key(&old_key, &[0x93_u8; 32]).unwrap();
        sqlx::query(
            "INSERT INTO protocol_containers (id, wireguard_server_private_key_encrypted) VALUES ('server', ?)"
        ).bind(&original_server).execute(&pool).await.unwrap();
        sqlx::query(
            "INSERT INTO clients (id, wireguard_preshared_key_encrypted) VALUES ('bad-client', X'50534B310000')"
        ).execute(&pool).await.unwrap();
        sqlx::query("INSERT INTO panel_settings (key, value) VALUES (?, ?)")
            .bind(FINGERPRINT_SETTING).bind(fingerprint(&old_key))
            .execute(&pool).await.unwrap();

        assert!(ensure_master_key_fingerprint(&pool, Some(&old_key), &new_key).await.is_err());
        let after: Vec<u8> = sqlx::query_scalar(
            "SELECT wireguard_server_private_key_encrypted FROM protocol_containers WHERE id = 'server'"
        ).fetch_one(&pool).await.unwrap();
        assert_eq!(after, original_server);
        assert_eq!(&*decrypt_private_key(&old_key, &after).unwrap(), &[0x93_u8; 32]);
        let stored_fingerprint: String = sqlx::query_scalar(
            "SELECT value FROM panel_settings WHERE key = ?"
        ).bind(FINGERPRINT_SETTING).fetch_one(&pool).await.unwrap();
        assert_eq!(stored_fingerprint, fingerprint(&old_key));
    }

    #[tokio::test]
    async fn wrong_old_key_refuses_rotation_without_mutating_ciphertext() {
        let pool = test_pool().await;
        let old_key = [0x41_u8; 32];
        let wrong_key = [0x42_u8; 32];
        let new_key = [0x43_u8; 32];
        let private = [0x55_u8; 32];
        let encrypted = encrypt_private_key(&old_key, &private).unwrap();
        sqlx::query(
            "INSERT INTO protocol_containers (id, wireguard_server_private_key_encrypted) VALUES ('server', ?)"
        ).bind(&encrypted).execute(&pool).await.unwrap();
        sqlx::query("INSERT INTO panel_settings (key, value) VALUES (?, ?)")
            .bind(FINGERPRINT_SETTING).bind(fingerprint(&old_key))
            .execute(&pool).await.unwrap();

        assert!(ensure_master_key_fingerprint(&pool, Some(&wrong_key), &new_key).await.is_err());
        let after: Vec<u8> = sqlx::query_scalar(
            "SELECT wireguard_server_private_key_encrypted FROM protocol_containers WHERE id='server'"
        ).fetch_one(&pool).await.unwrap();
        assert_eq!(after, encrypted);
        assert_eq!(&*decrypt_private_key(&old_key, &after).unwrap(), &private);
    }

    #[tokio::test]
    async fn refuses_changed_key_when_old_key_is_missing() {
        let pool = test_pool().await;
        let old_key = [0x61_u8; 32];
        let new_key = [0x62_u8; 32];
        sqlx::query("INSERT INTO panel_settings (key, value) VALUES (?, ?)")
            .bind(FINGERPRINT_SETTING).bind(fingerprint(&old_key))
            .execute(&pool).await.unwrap();
        assert!(ensure_master_key_fingerprint(&pool, None, &new_key).await.is_err());
    }

    #[tokio::test]
    async fn refuses_to_initialize_fingerprint_if_existing_secret_cannot_be_decrypted() {
        let pool = test_pool().await;
        let encrypted_with_other_key = encrypt_private_key(&[0x81_u8; 32], &[0x82_u8; 32]).unwrap();
        sqlx::query(
            "INSERT INTO protocol_containers (id, wireguard_server_private_key_encrypted) VALUES ('server', ?)"
        ).bind(&encrypted_with_other_key).execute(&pool).await.unwrap();

        assert!(ensure_master_key_fingerprint(&pool, None, &[0x83_u8; 32]).await.is_err());
        let fingerprint_count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM panel_settings WHERE key = ?"
        ).bind(FINGERPRINT_SETTING).fetch_one(&pool).await.unwrap();
        assert_eq!(fingerprint_count, 0);
        let stored: Vec<u8> = sqlx::query_scalar(
            "SELECT wireguard_server_private_key_encrypted FROM protocol_containers WHERE id = 'server'"
        ).fetch_one(&pool).await.unwrap();
        assert_eq!(stored, encrypted_with_other_key);
    }

    #[tokio::test]
    async fn initializes_fingerprint_when_master_key_is_first_configured() {
        let pool = test_pool().await;
        let key = [0x71_u8; 32];
        let counts = ensure_master_key_fingerprint(&pool, None, &key).await.unwrap();
        assert_eq!(counts, MasterKeyRotationCounts::default());
        let stored: String = sqlx::query_scalar(
            "SELECT value FROM panel_settings WHERE key = ?"
        ).bind(FINGERPRINT_SETTING).fetch_one(&pool).await.unwrap();
        assert_eq!(stored, fingerprint(&key));
    }
}
