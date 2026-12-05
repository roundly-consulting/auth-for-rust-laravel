//! Laravel's fixed-window `RateLimiter` (`increment`, `attempts`, `availableIn`, `clear`) on the
//! default cache store, so limits trip at the PHP twin's moments (Laravel Rust's own limiter is
//! GCRA).

use std::time::Duration;

use laravel::cache::Repository;

use crate::error::Result;

fn store() -> Result<Repository> {
    Ok(laravel::cache::manager().default_store()?)
}

fn now() -> i64 {
    laravel::now().timestamp().as_second()
}

/// Adds `amount` to the window of `key` (PHP `RateLimiter::increment`) and returns the hits.
pub(crate) async fn increment(key: &str, decay: i64, amount: i64) -> Result<i64> {
    let store = store()?;
    let ttl = Duration::from_secs(decay.max(1).unsigned_abs());
    store
        .add(&format!("{key}:timer"), now().saturating_add(decay), ttl)
        .await?;
    let added = store.add(key, 0, ttl).await?;
    let hits = store.increment(key, amount).await?.unwrap_or(amount);
    if !added && hits == 1 {
        store.put(key, 1, ttl).await?;
    }
    Ok(hits)
}

/// The hits in the window (PHP `RateLimiter::attempts`).
pub(crate) async fn attempts(key: &str) -> Result<i64> {
    Ok(store()?.get::<i64>(key).await?.unwrap_or(0))
}

/// Seconds until the window resets (PHP `RateLimiter::availableIn`).
pub(crate) async fn available_in(key: &str) -> Result<i64> {
    let timer = store()?.get::<i64>(&format!("{key}:timer")).await?.unwrap_or(0);
    Ok((timer - now()).max(0))
}

/// Resets the window (PHP `RateLimiter::clear`).
pub(crate) async fn clear(key: &str) -> Result<()> {
    let store = store()?;
    store.forget(key).await?;
    store.forget(&format!("{key}:timer")).await?;
    Ok(())
}
