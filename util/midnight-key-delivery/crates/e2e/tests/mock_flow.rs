//! Mock/dev e2e: IMAP ciphertext stays local; keys via 2-of-3 relays + locator stubs.
//! No Midnight mainnet/Preview spend.

use std::net::SocketAddr;
use std::time::Duration;

use key_delivery_core::{
    reconstruct_layer_key, EncryptedBlob, ShareId, DEFAULT_SHARE_SCHEME,
};
use key_delivery_locator::{
    acknowledge_full_key_disclaimer, build_locator, ensure_full_key_allowed, publish_locators,
    ChainLocatorClient, FullKeyFallbackSettings, MockChain, ReRequestSignal,
};
use key_delivery_relay::{app as relay_app, PutRequest, RelayState};
use key_delivery_scheduler::{KeyDeliveryScheduler, LocatorMode, SchedulerConfig};
use tokio::net::TcpListener;
use uuid::Uuid;

async fn spawn_relay() -> (SocketAddr, reqwest::Client) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let state = RelayState::new(100.0);
    tokio::spawn(async move {
        axum::serve(listener, relay_app(state)).await.unwrap();
    });
    (addr, reqwest::Client::new())
}

#[tokio::test]
async fn mock_publish_fetch_reconstruct_with_re_request() {
    let (relay_addr, http) = spawn_relay().await;
    let relay_base = format!("http://{relay_addr}");

    let recipient = b"recipient-viewing-material";
    let keyset_id = Uuid::new_v4();
    // Threefish-1024 sized key (128 bytes)
    let layer0_key: Vec<u8> = (0..128).map(|i| (i * 3) as u8).collect();

    let mut cfg = SchedulerConfig::default();
    cfg.delay_min = Duration::from_millis(0);
    cfg.delay_max = Duration::from_millis(0);
    cfg.cover_hourly_cap = 10;
    cfg.max_cover_rps = 100.0;
    cfg.locator_mode = LocatorMode::Bulletin;

    let mut sched = KeyDeliveryScheduler::new(cfg.clone());
    let puts = sched
        .schedule_layer(keyset_id, 0, layer0_key.clone(), recipient)
        .unwrap();
    assert_eq!(puts.len(), 3);

    // Cover traffic is budgeted and optional.
    let _ = sched.maybe_schedule_cover_dummy();

    // Upload all 3 shares to relay (encrypt-before-upload already done).
    let mut hints = Vec::new();
    let mut stored: Vec<(ShareId, EncryptedBlob)> = Vec::new();
    for put in &puts {
        let token = format!("tok-{}-{}", keyset_id, u8::from(put.share_id));
        let res = http
            .post(format!("{relay_base}/v1/blobs"))
            .json(&PutRequest {
                blob: put.blob.clone(),
                single_use_token: token.clone(),
                ttl_secs: 3600,
                is_cover: false,
            })
            .send()
            .await
            .unwrap();
        assert!(res.status().is_success());
        let body: serde_json::Value = res.json().await.unwrap();
        let blob_id: Uuid = serde_json::from_value(body["blob_id"].clone()).unwrap();
        hints.push(key_delivery_core::RelayHint {
            relay_base_url: relay_base.clone(),
            blob_id,
            share_index: put.share_id,
            single_use_token: token,
        });
        stored.push((put.share_id, put.blob.clone()));
    }

    // Locator bulletin batch (stub — no chain spend).
    let chain = MockChain::new();
    let env = build_locator(keyset_id, 0, DEFAULT_SHARE_SCHEME, hints.clone(), recipient);
    let posted = publish_locators(&chain, LocatorMode::Bulletin, vec![env])
        .await
        .unwrap();
    assert_eq!(posted.len(), 1);
    assert_eq!(posted[0].envelopes.len(), 1);

    // Recipient claims only 2 shares (2-of-3) — drop the last hint.
    let mut claimed = Vec::new();
    for hint in hints.iter().take(2) {
        let res = http
            .post(format!(
                "{}/v1/blobs/{}/claim",
                hint.relay_base_url, hint.blob_id
            ))
            .json(&serde_json::json!({ "single_use_token": hint.single_use_token }))
            .send()
            .await
            .unwrap();
        assert!(res.status().is_success());
        let body: serde_json::Value = res.json().await.unwrap();
        let blob: EncryptedBlob = serde_json::from_value(body["blob"].clone()).unwrap();
        claimed.push((hint.share_index, blob));
    }

    let reconstructed =
        reconstruct_layer_key(keyset_id, 0, recipient, &claimed, DEFAULT_SHARE_SCHEME).unwrap();
    assert_eq!(reconstructed, layer0_key);

    // Simulate missing share path: re-request on-chain signal (stub), sender re-publishes.
    let signal = chain
        .post_re_request(ReRequestSignal {
            signal_tx_id: String::new(),
            keyset_id,
            missing_layers: vec![0],
            encrypted_signal: b"opaque-rereq".to_vec(),
        })
        .await
        .unwrap();
    assert!(signal.signal_tx_id.starts_with("mock-rereq-tx-"));
    assert_eq!(chain.re_requests().await.len(), 1);

    // Full-key fallback is gated.
    let mut fb = FullKeyFallbackSettings::default();
    assert!(ensure_full_key_allowed(&fb).is_err());
    acknowledge_full_key_disclaimer(&mut fb, true);
    assert!(ensure_full_key_allowed(&fb).is_ok());
}

#[tokio::test]
async fn single_locator_mode_posts_per_envelope() {
    let chain = MockChain::new();
    let e1 = build_locator(Uuid::new_v4(), 0, DEFAULT_SHARE_SCHEME, vec![], b"r");
    let e2 = build_locator(e1.keyset_id, 1, DEFAULT_SHARE_SCHEME, vec![], b"r");
    let out = publish_locators(&chain, LocatorMode::Single, vec![e1, e2])
        .await
        .unwrap();
    assert_eq!(out.len(), 2);
}
