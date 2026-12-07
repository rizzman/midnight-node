//! On-chain locator path stubs (Preview / mock).
//!
//! Real Compact/Wallet SDK submit is out of scope for this scaffold — no chain spend.

#![forbid(unsafe_code)]

use std::collections::HashMap;
use std::sync::Arc;

use async_trait::async_trait;
use key_delivery_core::{locator_mac, LocatorEnvelopeV1, RelayHint};
use key_delivery_scheduler::LocatorMode;
use serde::{Deserialize, Serialize};
use tokio::sync::Mutex;
use uuid::Uuid;

/// Stub record of a posted locator (or bulletin batch).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PostedLocator {
    pub tx_id: String,
    pub mode: LocatorMode,
    pub envelopes: Vec<LocatorEnvelopeV1>,
}

/// On-chain re-request signal (recipient-encrypted stub body).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ReRequestSignal {
    pub signal_tx_id: String,
    pub keyset_id: Uuid,
    pub missing_layers: Vec<u8>,
    /// Opaque recipient-encrypted payload (stub: base64-ish bytes).
    pub encrypted_signal: Vec<u8>,
}

#[derive(Clone, Debug, Default)]
pub struct FullKeyFallbackSettings {
    pub enabled: bool,
    pub disclaimer_acknowledged: bool,
    pub dont_show_again: bool,
}

#[derive(Debug, thiserror::Error)]
pub enum LocatorError {
    #[error("full-key on-chain fallback requires disclaimer acknowledgement")]
    FullKeyDisclaimerRequired,
    #[error("full-key on-chain fallback is disabled")]
    FullKeyDisabled,
}

/// Disclaimer modal gate for optional Compact full-key on-chain path.
pub fn acknowledge_full_key_disclaimer(
    settings: &mut FullKeyFallbackSettings,
    dont_show_again: bool,
) {
    settings.disclaimer_acknowledged = true;
    settings.dont_show_again = dont_show_again;
    settings.enabled = true;
}

pub fn ensure_full_key_allowed(settings: &FullKeyFallbackSettings) -> Result<(), LocatorError> {
    if !settings.enabled {
        return Err(LocatorError::FullKeyDisabled);
    }
    if !settings.disclaimer_acknowledged && !settings.dont_show_again {
        return Err(LocatorError::FullKeyDisclaimerRequired);
    }
    if !settings.disclaimer_acknowledged {
        return Err(LocatorError::FullKeyDisclaimerRequired);
    }
    Ok(())
}

#[async_trait]
pub trait ChainLocatorClient: Send + Sync {
    async fn post_locators(
        &self,
        mode: LocatorMode,
        envelopes: Vec<LocatorEnvelopeV1>,
    ) -> anyhow::Result<PostedLocator>;

    async fn post_re_request(&self, signal: ReRequestSignal) -> anyhow::Result<ReRequestSignal>;

    async fn post_full_key_fallback(
        &self,
        keyset_id: Uuid,
        layer: u8,
        encrypted_key: Vec<u8>,
    ) -> anyhow::Result<String>;
}

/// In-memory mock chain for Preview/dev e2e.
#[derive(Clone, Default)]
pub struct MockChain {
    inner: Arc<Mutex<MockChainInner>>,
}

#[derive(Default)]
struct MockChainInner {
    locators: Vec<PostedLocator>,
    re_requests: Vec<ReRequestSignal>,
    full_keys: Vec<(Uuid, u8, Vec<u8>)>,
    tx_counter: u64,
}

impl MockChain {
    pub fn new() -> Self {
        Self::default()
    }

    pub async fn locators(&self) -> Vec<PostedLocator> {
        self.inner.lock().await.locators.clone()
    }

    pub async fn re_requests(&self) -> Vec<ReRequestSignal> {
        self.inner.lock().await.re_requests.clone()
    }
}

#[async_trait]
impl ChainLocatorClient for MockChain {
    async fn post_locators(
        &self,
        mode: LocatorMode,
        envelopes: Vec<LocatorEnvelopeV1>,
    ) -> anyhow::Result<PostedLocator> {
        let mut g = self.inner.lock().await;
        g.tx_counter += 1;
        let posted = PostedLocator {
            tx_id: format!("mock-locator-tx-{}", g.tx_counter),
            mode,
            envelopes,
        };
        tracing::info!(
            tx_id = %posted.tx_id,
            mode = ?posted.mode,
            count = posted.envelopes.len(),
            "stub locator post (no chain spend)"
        );
        g.locators.push(posted.clone());
        Ok(posted)
    }

    async fn post_re_request(&self, mut signal: ReRequestSignal) -> anyhow::Result<ReRequestSignal> {
        let mut g = self.inner.lock().await;
        g.tx_counter += 1;
        signal.signal_tx_id = format!("mock-rereq-tx-{}", g.tx_counter);
        tracing::info!(
            tx_id = %signal.signal_tx_id,
            keyset_id = %signal.keyset_id,
            missing = ?signal.missing_layers,
            "stub re-request signal (no chain spend)"
        );
        g.re_requests.push(signal.clone());
        Ok(signal)
    }

    async fn post_full_key_fallback(
        &self,
        keyset_id: Uuid,
        layer: u8,
        encrypted_key: Vec<u8>,
    ) -> anyhow::Result<String> {
        let mut g = self.inner.lock().await;
        g.tx_counter += 1;
        let tx = format!("mock-fullkey-tx-{}", g.tx_counter);
        tracing::warn!(
            %tx,
            %keyset_id,
            layer,
            "stub FULL KEY on-chain fallback (disclaimer path; no chain spend)"
        );
        g.full_keys.push((keyset_id, layer, encrypted_key));
        Ok(tx)
    }
}

/// Build a locator envelope and attach MAC.
pub fn build_locator(
    keyset_id: Uuid,
    layer: u8,
    share_scheme: key_delivery_core::ShareScheme,
    relay_hints: Vec<RelayHint>,
    recipient_key_material: &[u8],
) -> LocatorEnvelopeV1 {
    let mut env = LocatorEnvelopeV1 {
        keyset_id,
        layer,
        share_scheme,
        relay_hints,
        mac: [0u8; 32],
    };
    env.mac = locator_mac(&env, recipient_key_material);
    env
}

/// Helper: post according to locator mode (single = one tx per envelope; bulletin = one tx batch).
pub async fn publish_locators<C: ChainLocatorClient>(
    client: &C,
    mode: LocatorMode,
    envelopes: Vec<LocatorEnvelopeV1>,
) -> anyhow::Result<Vec<PostedLocator>> {
    match mode {
        LocatorMode::Single => {
            let mut out = Vec::new();
            for env in envelopes {
                out.push(client.post_locators(mode, vec![env]).await?);
            }
            Ok(out)
        }
        LocatorMode::Bulletin => Ok(vec![client.post_locators(mode, envelopes).await?]),
    }
}

/// Pending re-publish jobs keyed by keyset (sender side watches mock chain).
#[derive(Default)]
pub struct ReRequestInbox {
    pub by_keyset: HashMap<Uuid, Vec<ReRequestSignal>>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use key_delivery_core::DEFAULT_SHARE_SCHEME;

    #[test]
    fn disclaimer_gate() {
        let mut s = FullKeyFallbackSettings::default();
        assert!(ensure_full_key_allowed(&s).is_err());
        acknowledge_full_key_disclaimer(&mut s, true);
        assert!(ensure_full_key_allowed(&s).is_ok());
    }

    #[tokio::test]
    async fn single_vs_bulletin() {
        let chain = MockChain::new();
        let env = build_locator(
            Uuid::new_v4(),
            0,
            DEFAULT_SHARE_SCHEME,
            vec![],
            b"rk",
        );
        let single = publish_locators(&chain, LocatorMode::Single, vec![env.clone(), env.clone()])
            .await
            .unwrap();
        assert_eq!(single.len(), 2);

        let chain2 = MockChain::new();
        let batch = publish_locators(&chain2, LocatorMode::Bulletin, vec![env.clone(), env])
            .await
            .unwrap();
        assert_eq!(batch.len(), 1);
        assert_eq!(batch[0].envelopes.len(), 2);
    }
}
