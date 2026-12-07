//! Ephemeral in-memory relay.
//!
//! - Stores opaque ciphertext only
//! - TTL expiry
//! - GET with valid token deletes on claim (single-use)
//! - Structured logs never include blob contents

#![forbid(unsafe_code)]

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::routing::{get, post};
use axum::{Json, Router};
use key_delivery_core::EncryptedBlob;
use serde::{Deserialize, Serialize};
use tokio::sync::Mutex;
use uuid::Uuid;

/// Directory-advertised cover rate limit (clients must honor).
pub const DEFAULT_MAX_COVER_RPS: f64 = 2.0;

#[derive(Clone)]
pub struct RelayState {
    inner: Arc<Mutex<Store>>,
    pub max_cover_rps: f64,
}

struct Store {
    blobs: HashMap<Uuid, StoredBlob>,
}

struct StoredBlob {
    blob: EncryptedBlob,
    token: String,
    expires_at: Instant,
    /// When true, this was cover traffic (still opaque; no content logged).
    is_cover: bool,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct PutRequest {
    pub blob: EncryptedBlob,
    pub single_use_token: String,
    /// TTL seconds from now.
    pub ttl_secs: u64,
    #[serde(default)]
    pub is_cover: bool,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct PutResponse {
    pub blob_id: Uuid,
    pub expires_in_secs: u64,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct GetRequest {
    pub single_use_token: String,
}

#[derive(Debug, Serialize)]
pub struct GetResponse {
    pub blob: EncryptedBlob,
}

#[derive(Debug, Serialize)]
pub struct DirectoryInfo {
    pub max_cover_rps: f64,
    pub service: &'static str,
}

impl RelayState {
    pub fn new(max_cover_rps: f64) -> Self {
        Self {
            inner: Arc::new(Mutex::new(Store {
                blobs: HashMap::new(),
            })),
            max_cover_rps,
        }
    }

    async fn purge_expired(store: &mut Store) {
        let now = Instant::now();
        store.blobs.retain(|_, v| v.expires_at > now);
    }
}

pub fn app(state: RelayState) -> Router {
    Router::new()
        .route("/v1/directory", get(directory))
        .route("/v1/blobs", post(put_blob))
        .route("/v1/blobs/:id/claim", post(claim_blob))
        .route("/v1/blobs/:id", axum::routing::delete(delete_blob))
        .with_state(state)
}

async fn directory(State(state): State<RelayState>) -> Json<DirectoryInfo> {
    Json(DirectoryInfo {
        max_cover_rps: state.max_cover_rps,
        service: "midnight-key-delivery-relay",
    })
}

async fn put_blob(
    State(state): State<RelayState>,
    Json(req): Json<PutRequest>,
) -> Result<(StatusCode, Json<PutResponse>), StatusCode> {
    if req.ttl_secs == 0 {
        return Err(StatusCode::BAD_REQUEST);
    }
    let id = Uuid::new_v4();
    let expires_at = Instant::now() + Duration::from_secs(req.ttl_secs);
    {
        let mut store = state.inner.lock().await;
        RelayState::purge_expired(&mut store).await;
        // Intentionally log metadata only — never ciphertext.
        tracing::info!(
            blob_id = %id,
            ttl_secs = req.ttl_secs,
            is_cover = req.is_cover,
            ciphertext_len = req.blob.ciphertext.len(),
            "blob stored"
        );
        store.blobs.insert(
            id,
            StoredBlob {
                blob: req.blob,
                token: req.single_use_token,
                expires_at,
                is_cover: req.is_cover,
            },
        );
    }
    Ok((
        StatusCode::CREATED,
        Json(PutResponse {
            blob_id: id,
            expires_in_secs: req.ttl_secs,
        }),
    ))
}

/// Claim = GET + delete-on-success (single-use token).
async fn claim_blob(
    State(state): State<RelayState>,
    Path(id): Path<Uuid>,
    Json(req): Json<GetRequest>,
) -> Result<Json<GetResponse>, StatusCode> {
    let mut store = state.inner.lock().await;
    RelayState::purge_expired(&mut store).await;
    let entry = store.blobs.remove(&id).ok_or(StatusCode::NOT_FOUND)?;
    if Instant::now() >= entry.expires_at {
        tracing::info!(blob_id = %id, "claim rejected: expired");
        return Err(StatusCode::GONE);
    }
    if entry.token != req.single_use_token {
        // Put it back — wrong token must not burn the blob for the real recipient.
        store.blobs.insert(id, entry);
        tracing::warn!(blob_id = %id, "claim rejected: bad token");
        return Err(StatusCode::UNAUTHORIZED);
    }
    tracing::info!(
        blob_id = %id,
        is_cover = entry.is_cover,
        ciphertext_len = entry.blob.ciphertext.len(),
        "blob claimed and deleted"
    );
    Ok(Json(GetResponse { blob: entry.blob }))
}

async fn delete_blob(
    State(state): State<RelayState>,
    Path(id): Path<Uuid>,
) -> StatusCode {
    let mut store = state.inner.lock().await;
    if store.blobs.remove(&id).is_some() {
        tracing::info!(blob_id = %id, "blob deleted");
        StatusCode::NO_CONTENT
    } else {
        StatusCode::NOT_FOUND
    }
}

pub async fn serve(addr: SocketAddr, max_cover_rps: f64) -> anyhow::Result<()> {
    let state = RelayState::new(max_cover_rps);
    let app = app(state);
    tracing::info!(%addr, max_cover_rps, "relay listening");
    let listener = tokio::net::TcpListener::bind(addr).await?;
    axum::serve(listener, app).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use key_delivery_core::EncryptedBlob;
    use tower::ServiceExt;

    fn sample_blob() -> EncryptedBlob {
        EncryptedBlob {
            ciphertext: vec![1, 2, 3, 4],
            nonce: [9; 12],
        }
    }

    #[tokio::test]
    async fn put_claim_deletes() {
        let app = app(RelayState::new(1.0));
        let put = Request::builder()
            .method("POST")
            .uri("/v1/blobs")
            .header("content-type", "application/json")
            .body(Body::from(
                serde_json::to_vec(&PutRequest {
                    blob: sample_blob(),
                    single_use_token: "tok-a".into(),
                    ttl_secs: 60,
                    is_cover: false,
                })
                .unwrap(),
            ))
            .unwrap();
        let res = app.clone().oneshot(put).await.unwrap();
        assert_eq!(res.status(), StatusCode::CREATED);
        let bytes = axum::body::to_bytes(res.into_body(), 1024).await.unwrap();
        let put_res: PutResponse = serde_json::from_slice(&bytes).unwrap();

        let claim = Request::builder()
            .method("POST")
            .uri(format!("/v1/blobs/{}/claim", put_res.blob_id))
            .header("content-type", "application/json")
            .body(Body::from(
                serde_json::to_vec(&GetRequest {
                    single_use_token: "tok-a".into(),
                })
                .unwrap(),
            ))
            .unwrap();
        let res = app.clone().oneshot(claim).await.unwrap();
        assert_eq!(res.status(), StatusCode::OK);

        let claim2 = Request::builder()
            .method("POST")
            .uri(format!("/v1/blobs/{}/claim", put_res.blob_id))
            .header("content-type", "application/json")
            .body(Body::from(
                serde_json::to_vec(&GetRequest {
                    single_use_token: "tok-a".into(),
                })
                .unwrap(),
            ))
            .unwrap();
        let res = app.oneshot(claim2).await.unwrap();
        assert_eq!(res.status(), StatusCode::NOT_FOUND);
    }
}
