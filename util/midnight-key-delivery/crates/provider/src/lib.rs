//! Client → provider HTTP API (end users never talk to node RPC directly).

#![forbid(unsafe_code)]

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::routing::{get, post};
use axum::{Json, Router};
use key_delivery_core::{EncryptedBlob, RelayHint, ShareId, ShareScheme, DEFAULT_SHARE_SCHEME};
use key_delivery_locator::{
    build_locator, publish_locators, ChainLocatorClient, MockChain, ReRequestSignal,
};
use key_delivery_scheduler::LocatorMode;
use serde::{Deserialize, Serialize};
use tokio::sync::Mutex;
use uuid::Uuid;

#[derive(Clone)]
pub struct ProviderState {
    pub chain: MockChain,
    inner: Arc<Mutex<ProviderInner>>,
    pub default_relay_base: String,
}

#[derive(Default)]
struct ProviderInner {
    keysets: HashMap<Uuid, KeysetRecord>,
}

#[derive(Clone, Debug)]
struct KeysetRecord {
    share_scheme: ShareScheme,
    locator_mode: LocatorMode,
    layers: HashMap<u8, LayerRecord>,
}

#[derive(Clone, Debug, Default)]
struct LayerRecord {
    hints: Vec<RelayHint>,
}

#[derive(Debug, Deserialize)]
pub struct CreateKeysetRequest {
    #[serde(default)]
    pub locator_mode: Option<LocatorMode>,
    #[serde(default)]
    pub share_threshold: Option<u8>,
    #[serde(default)]
    pub share_total: Option<u8>,
}

#[derive(Debug, Serialize)]
pub struct CreateKeysetResponse {
    pub keyset_id: Uuid,
    pub share_scheme: ShareScheme,
    pub locator_mode: LocatorMode,
}

#[derive(Debug, Deserialize)]
pub struct UploadShareRequest {
    pub layer: u8,
    pub share_index: u8,
    pub blob: EncryptedBlob,
    pub single_use_token: String,
    pub ttl_secs: u64,
    /// In production the provider PUTs to relays; scaffold stores hint locally
    /// and optionally forwards when `relay_put_url` is set via env wiring.
    #[serde(default)]
    pub relay_base_url: Option<String>,
    #[serde(default)]
    pub blob_id: Option<Uuid>,
}

#[derive(Debug, Serialize)]
pub struct UploadShareResponse {
    pub accepted: bool,
    pub hint: RelayHint,
}

#[derive(Debug, Deserialize)]
pub struct EnqueueLocatorRequest {
    pub layer: u8,
    pub recipient_key_material_hex: String,
}

#[derive(Debug, Serialize)]
pub struct StatusResponse {
    pub keyset_id: Uuid,
    pub layers: Vec<u8>,
    pub locator_mode: LocatorMode,
}

#[derive(Debug, Deserialize)]
pub struct ReRequestApiRequest {
    pub missing_layers: Vec<u8>,
    pub encrypted_signal: Vec<u8>,
}

impl ProviderState {
    pub fn new(default_relay_base: String) -> Self {
        Self {
            chain: MockChain::new(),
            inner: Arc::new(Mutex::new(ProviderInner::default())),
            default_relay_base,
        }
    }
}

pub fn app(state: ProviderState) -> Router {
    Router::new()
        .route("/v1/keysets", post(create_keyset))
        .route("/v1/keysets/:id/shares", post(upload_share))
        .route("/v1/keysets/:id/locator", post(enqueue_locator))
        .route("/v1/keysets/:id/status", get(status))
        .route("/v1/keysets/:id/re-request", post(re_request))
        .with_state(state)
}

async fn create_keyset(
    State(state): State<ProviderState>,
    Json(req): Json<CreateKeysetRequest>,
) -> Json<CreateKeysetResponse> {
    let scheme = ShareScheme {
        threshold: req.share_threshold.unwrap_or(DEFAULT_SHARE_SCHEME.threshold),
        total: req.share_total.unwrap_or(DEFAULT_SHARE_SCHEME.total),
    };
    let mode = req.locator_mode.unwrap_or(LocatorMode::Single);
    let id = Uuid::new_v4();
    let mut g = state.inner.lock().await;
    g.keysets.insert(
        id,
        KeysetRecord {
            share_scheme: scheme,
            locator_mode: mode,
            layers: HashMap::new(),
        },
    );
    Json(CreateKeysetResponse {
        keyset_id: id,
        share_scheme: scheme,
        locator_mode: mode,
    })
}

async fn upload_share(
    State(state): State<ProviderState>,
    Path(id): Path<Uuid>,
    Json(req): Json<UploadShareRequest>,
) -> Result<Json<UploadShareResponse>, StatusCode> {
    let mut g = state.inner.lock().await;
    let ks = g.keysets.get_mut(&id).ok_or(StatusCode::NOT_FOUND)?;
    let share_index = ShareId::new(req.share_index).map_err(|_| StatusCode::BAD_REQUEST)?;
    let relay_base = req
        .relay_base_url
        .unwrap_or_else(|| state.default_relay_base.clone());
    let blob_id = req.blob_id.unwrap_or_else(Uuid::new_v4);
    let hint = RelayHint {
        relay_base_url: relay_base,
        blob_id,
        share_index,
        single_use_token: req.single_use_token,
    };
    // Note: ciphertext length only — never log blob contents.
    tracing::info!(
        keyset_id = %id,
        layer = req.layer,
        share = req.share_index,
        ciphertext_len = req.blob.ciphertext.len(),
        ttl_secs = req.ttl_secs,
        "share upload accepted (opaque)"
    );
    let layer = ks.layers.entry(req.layer).or_default();
    layer.hints.push(hint.clone());
    // Keep blob out of provider durable logs; in real deploy provider forwards to relay immediately.
    let _ = req.blob;
    Ok(Json(UploadShareResponse {
        accepted: true,
        hint,
    }))
}

async fn enqueue_locator(
    State(state): State<ProviderState>,
    Path(id): Path<Uuid>,
    Json(req): Json<EnqueueLocatorRequest>,
) -> Result<StatusCode, StatusCode> {
    let (mode, scheme, hints) = {
        let g = state.inner.lock().await;
        let ks = g.keysets.get(&id).ok_or(StatusCode::NOT_FOUND)?;
        let layer = ks.layers.get(&req.layer).ok_or(StatusCode::BAD_REQUEST)?;
        (ks.locator_mode, ks.share_scheme, layer.hints.clone())
    };
    let recipient = hex::decode(req.recipient_key_material_hex).map_err(|_| StatusCode::BAD_REQUEST)?;
    let env = build_locator(id, req.layer, scheme, hints, &recipient);
    publish_locators(&state.chain, mode, vec![env])
        .await
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    Ok(StatusCode::ACCEPTED)
}

async fn status(
    State(state): State<ProviderState>,
    Path(id): Path<Uuid>,
) -> Result<Json<StatusResponse>, StatusCode> {
    let g = state.inner.lock().await;
    let ks = g.keysets.get(&id).ok_or(StatusCode::NOT_FOUND)?;
    let mut layers: Vec<u8> = ks.layers.keys().copied().collect();
    layers.sort_unstable();
    Ok(Json(StatusResponse {
        keyset_id: id,
        layers,
        locator_mode: ks.locator_mode,
    }))
}

async fn re_request(
    State(state): State<ProviderState>,
    Path(id): Path<Uuid>,
    Json(req): Json<ReRequestApiRequest>,
) -> Result<Json<ReRequestSignal>, StatusCode> {
    let signal = ReRequestSignal {
        signal_tx_id: String::new(),
        keyset_id: id,
        missing_layers: req.missing_layers,
        encrypted_signal: req.encrypted_signal,
    };
    let out = state
        .chain
        .post_re_request(signal)
        .await
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    Ok(Json(out))
}

pub async fn serve(addr: SocketAddr, relay_base: String) -> anyhow::Result<()> {
    let state = ProviderState::new(relay_base);
    tracing::info!(%addr, "provider API listening");
    let listener = tokio::net::TcpListener::bind(addr).await?;
    axum::serve(listener, app(state)).await?;
    Ok(())
}
