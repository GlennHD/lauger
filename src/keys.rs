//! Scripts don't sign in: they send an Elasticsearch API key with each request, as
//! `Authorization: ApiKey ...`. Elasticsearch is asked about a key once every few
//! minutes, and in between lauger remembers the answer.
//!
//! Keys are remembered by their hash. The key itself is only in the access of the
//! analyst it stands for, in memory, for as long as that is remembered or a search
//! that it started runs.

use crate::auth::Analyst;
use axum::http::{HeaderMap, header};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

/// A revoked key works for at most this long, which API.md promises.
const REMEMBERED: Duration = Duration::from_secs(5 * 60);

/// None means that Elasticsearch refused the key. Remembering that too keeps a script
/// with an old key from asking over and over.
type Answer = Option<Arc<Analyst>>;
/// Locked while Elasticsearch is asked, so that many requests at once ask only once
type Place = Arc<tokio::sync::Mutex<Option<(Instant, Answer)>>>;

#[derive(Default)]
pub struct Keys(Mutex<HashMap<[u8; 32], Place>>);

fn is_fresh(known: &Option<(Instant, Answer)>) -> bool {
    known.as_ref().is_some_and(|(asked, _)| asked.elapsed() < REMEMBERED)
}

impl Keys {
    /// Who a key stands for. `ask` finds out, if that is not known or too long ago. If it
    /// fails, nothing is remembered and the key is not used.
    pub async fn find<E>(&self, key: &str, ask: impl AsyncFnOnce() -> Result<Answer, E>) -> Result<Answer, E> {
        let place = {
            let mut keys = self.0.lock().unwrap_or_else(PoisonError::into_inner);
            keys.retain(|_, place| {
                Arc::strong_count(place) > 1 || place.try_lock().is_ok_and(|known| is_fresh(&known))
            });
            keys.entry(Sha256::digest(key).into()).or_default().clone()
        };
        let mut known = place.lock().await;
        if !is_fresh(&known) {
            *known = None;
            // Counted from before asking, or a slow answer would add to the time
            let asked = Instant::now();
            *known = Some((asked, ask().await?));
        }
        Ok(known.as_ref().and_then(|(_, answer)| answer.clone()))
    }

    /// As if all keys had been asked about this long ago
    #[cfg(test)]
    pub fn age(&self, time: Duration) {
        for place in self.0.lock().unwrap().values() {
            if let Some((asked, _)) = &mut *place.try_lock().unwrap() {
                *asked = asked.checked_sub(time).expect("computer started recently");
            }
        }
    }
}

/// The API key sent with a request, if there is one. Other kinds of `Authorization` can
/// be for a proxy, so they are ignored.
pub fn sent(headers: &HeaderMap) -> Option<&str> {
    let values = headers.get_all(header::AUTHORIZATION).into_iter().filter_map(|value| value.to_str().ok());
    let mut schemes = values.map(|value| value.trim().split_once(' ').unwrap_or((value.trim(), "")));
    schemes.find(|(scheme, _)| scheme.eq_ignore_ascii_case("ApiKey")).map(|(_, key)| key)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    #[test]
    fn only_api_keys_are_read() {
        let read = |value: &str| {
            let headers = HeaderMap::from_iter([(header::AUTHORIZATION, value.parse().unwrap())]);
            sent(&headers).map(String::from)
        };
        assert_eq!(read("ApiKey aWQ6a2V5").as_deref(), Some("aWQ6a2V5"));
        assert_eq!(read("apikey id:key").as_deref(), Some("id:key"));
        assert_eq!(read("ApiKey").as_deref(), Some(""), "refused, rather than using a cookie instead");
        assert_eq!(read("Basic Ym9iOnB3"), None);
        assert_eq!(sent(&HeaderMap::new()), None);
    }

    #[tokio::test]
    async fn answers_are_remembered_for_a_while_and_failures_are_not() {
        let keys = Keys::default();
        let asked = Cell::new(0);
        let find = async |key: &str, answer: Result<Answer, ()>| {
            keys.find(key, async || {
                asked.set(asked.get() + 1);
                tokio::task::yield_now().await;
                answer
            })
            .await
        };
        // Many at once ask once, and a refusal is remembered as well
        let all = futures::future::join_all((0..10).map(|_| find("a", Ok(None)))).await;
        assert!(all.iter().all(|answer| matches!(answer, Ok(None))));
        assert_eq!(asked.get(), 1);
        keys.age(REMEMBERED - Duration::from_secs(5));
        find("a", Err(())).await.unwrap();
        assert_eq!(asked.get(), 1);
        keys.age(Duration::from_secs(5));
        assert!(find("a", Err(())).await.is_err(), "Elasticsearch did not answer");
        assert!(find("a", Err(())).await.is_err());
        assert_eq!(asked.get(), 3);
        // Old ones are forgotten
        find("b", Ok(None)).await.unwrap();
        keys.age(REMEMBERED);
        find("c", Ok(None)).await.unwrap();
        assert_eq!(keys.0.lock().unwrap().len(), 1);
    }
}
