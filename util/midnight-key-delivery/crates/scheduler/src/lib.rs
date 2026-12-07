//! Client-side key delivery scheduler.
//!
//! - Encrypt-before-upload + wipe plaintext
//! - Hours-scale random delays (configurable; tests use short windows)
//! - Budgeted cover traffic: hourly cap, max_cover_rps, 429 backoff, real preempts dummies

#![forbid(unsafe_code)]

use std::time::{Duration, Instant};

use key_delivery_core::{
    prepare_layer_shares, wipe_bytes, EncryptedBlob, LayerPublishPlan, ShareId, ShareScheme,
    DEFAULT_SHARE_SCHEME,
};
use rand::Rng;
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::Zeroize;

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum LocatorMode {
    /// One chain tx per locator.
    Single,
    /// Bulletin-batch locators into one Compact/bulletin tx.
    Bulletin,
}

#[derive(Clone, Debug)]
pub struct SchedulerConfig {
    pub share_scheme: ShareScheme,
    pub locator_mode: LocatorMode,
    /// Inclusive delay window for real publishes.
    pub delay_min: Duration,
    pub delay_max: Duration,
    /// Max dummy put/get operations per rolling hour.
    pub cover_hourly_cap: u32,
    /// From relay directory; clients must honor.
    pub max_cover_rps: f64,
}

impl Default for SchedulerConfig {
    fn default() -> Self {
        Self {
            share_scheme: DEFAULT_SHARE_SCHEME,
            locator_mode: LocatorMode::Single,
            // Production default is hours-scale; tests override.
            delay_min: Duration::from_secs(60 * 60),
            delay_max: Duration::from_secs(6 * 60 * 60),
            cover_hourly_cap: 120,
            max_cover_rps: 2.0,
        }
    }
}

#[derive(Debug)]
pub struct ScheduledSharePut {
    pub keyset_id: Uuid,
    pub layer: u8,
    pub share_id: ShareId,
    pub blob: EncryptedBlob,
    pub delay: Duration,
    pub is_cover: bool,
}

#[derive(Debug)]
pub struct CoverBudget {
    window_start: Instant,
    used_in_window: u32,
    last_cover_at: Option<Instant>,
    backoff_until: Option<Instant>,
    hourly_cap: u32,
    max_cover_rps: f64,
}

impl CoverBudget {
    pub fn new(hourly_cap: u32, max_cover_rps: f64) -> Self {
        Self {
            window_start: Instant::now(),
            used_in_window: 0,
            last_cover_at: None,
            backoff_until: None,
            hourly_cap,
            max_cover_rps,
        }
    }

    fn roll_window(&mut self) {
        if self.window_start.elapsed() >= Duration::from_secs(3600) {
            self.window_start = Instant::now();
            self.used_in_window = 0;
        }
    }

    /// Real key traffic always allowed; does not consume cover budget.
    pub fn note_real_traffic(&mut self) {
        // Preempt: clear pending backoff so real traffic is not delayed by cover 429s.
        self.backoff_until = None;
    }

    pub fn on_cover_429(&mut self) {
        let backoff = Duration::from_secs(30);
        self.backoff_until = Some(Instant::now() + backoff);
    }

    /// Returns true if a dummy put/get may proceed now.
    pub fn try_consume_cover_slot(&mut self) -> bool {
        self.roll_window();
        if let Some(until) = self.backoff_until {
            if Instant::now() < until {
                return false;
            }
            self.backoff_until = None;
        }
        if self.used_in_window >= self.hourly_cap {
            return false;
        }
        if self.max_cover_rps > 0.0 {
            if let Some(last) = self.last_cover_at {
                let min_gap = Duration::from_secs_f64(1.0 / self.max_cover_rps);
                if last.elapsed() < min_gap {
                    return false;
                }
            }
        }
        self.used_in_window += 1;
        self.last_cover_at = Some(Instant::now());
        true
    }
}

pub struct KeyDeliveryScheduler {
    pub config: SchedulerConfig,
    pub cover: CoverBudget,
}

impl KeyDeliveryScheduler {
    pub fn new(config: SchedulerConfig) -> Self {
        let cover = CoverBudget::new(config.cover_hourly_cap, config.max_cover_rps);
        Self { config, cover }
    }

    /// Encrypt-before-upload: consumes `key_bytes` (wiped), returns delayed share puts.
    pub fn schedule_layer(
        &mut self,
        keyset_id: Uuid,
        layer: u8,
        mut key_bytes: Vec<u8>,
        recipient_key_material: &[u8],
    ) -> anyhow::Result<Vec<ScheduledSharePut>> {
        let plan = prepare_layer_shares(
            keyset_id,
            layer,
            &key_bytes,
            recipient_key_material,
            self.config.share_scheme,
        )?;
        wipe_bytes(&mut key_bytes);
        key_bytes.zeroize();
        self.cover.note_real_traffic();
        Ok(schedule_plan(&self.config, plan, false))
    }

    /// Maybe enqueue a cover dummy (opaque random blob schedule item). Caller uploads if Some.
    pub fn maybe_schedule_cover_dummy(&mut self) -> Option<ScheduledSharePut> {
        if !self.cover.try_consume_cover_slot() {
            return None;
        }
        let mut noise = vec![0u8; 64];
        rand::thread_rng().fill(&mut noise[..]);
        let blob = EncryptedBlob {
            ciphertext: noise,
            nonce: {
                let mut n = [0u8; 12];
                rand::thread_rng().fill(&mut n);
                n
            },
        };
        Some(ScheduledSharePut {
            keyset_id: Uuid::nil(),
            layer: 255,
            share_id: ShareId::new(1).ok()?,
            blob,
            delay: Duration::from_millis(0),
            is_cover: true,
        })
    }

    pub fn on_cover_rejected_429(&mut self) {
        self.cover.on_cover_429();
    }
}

fn schedule_plan(
    config: &SchedulerConfig,
    plan: LayerPublishPlan,
    is_cover: bool,
) -> Vec<ScheduledSharePut> {
    let mut rng = rand::thread_rng();
    let mut puts = Vec::new();
    for (share_id, blob) in plan.blobs {
        let delay = random_delay(config, &mut rng);
        puts.push(ScheduledSharePut {
            keyset_id: plan.keyset_id,
            layer: plan.layer,
            share_id,
            blob,
            delay,
            is_cover,
        });
    }
    // Out-of-order: shuffle scheduled puts.
    for i in (1..puts.len()).rev() {
        let j = rng.gen_range(0..=i);
        puts.swap(i, j);
    }
    puts
}

fn random_delay(config: &SchedulerConfig, rng: &mut impl Rng) -> Duration {
    if config.delay_max <= config.delay_min {
        return config.delay_min;
    }
    let lo = config.delay_min.as_millis() as u64;
    let hi = config.delay_max.as_millis() as u64;
    Duration::from_millis(rng.gen_range(lo..=hi))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn cover_budget_caps_and_preempt() {
        // max_cover_rps = 0.0 disables inter-call gap so the hourly cap is what we test.
        let mut budget = CoverBudget::new(2, 0.0);
        assert!(budget.try_consume_cover_slot());
        assert!(budget.try_consume_cover_slot());
        assert!(!budget.try_consume_cover_slot());
        budget.note_real_traffic();
        // Real traffic does not free hourly cap — still capped.
        assert!(!budget.try_consume_cover_slot());
    }

    #[test]
    fn schedule_wipes_and_splits() {
        let mut cfg = SchedulerConfig::default();
        cfg.delay_min = Duration::from_millis(1);
        cfg.delay_max = Duration::from_millis(5);
        let mut sched = KeyDeliveryScheduler::new(cfg);
        let key = vec![7u8; 128];
        let puts = sched
            .schedule_layer(Uuid::new_v4(), 0, key, b"recipient")
            .unwrap();
        assert_eq!(puts.len(), 3);
        assert!(puts.iter().all(|p| !p.is_cover));
    }
}
