//! Decides whose request goes to Elasticsearch next, so that many searches can
//! share one cluster.
//!
//! The search with the fewest requests running goes first, then the one that has
//! used the least search time. Searches of frozen data can take a minute each,
//! so they may only fill some of the slots. The rest stay free for quick ones.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};
use tokio::sync::oneshot;

pub struct Queue {
    state: Mutex<State>,
}

struct State {
    free: usize,
    free_frozen: usize,
    waiting: Vec<Waiting>,
    members: HashMap<u64, Used>,
    next_member: u64,
}

#[derive(Default)]
struct Used {
    running: usize,
    time: Duration,
}

struct Waiting {
    member: u64,
    frozen: bool,
    turn: oneshot::Sender<Slot>,
}

/// One search's place in the queue. It leaves when this is dropped.
pub struct Member {
    queue: Arc<Queue>,
    id: u64,
}

/// Permission to have one request running, until this is dropped
pub struct Slot {
    queue: Arc<Queue>,
    member: u64,
    frozen: bool,
    start: Instant,
}

impl Queue {
    /// Returns the first member. `frozen` is how many of the slots searches of
    /// frozen data may use.
    pub fn start(slots: usize, frozen: usize) -> Member {
        let state = State {
            free: slots,
            free_frozen: frozen.min(slots),
            waiting: Vec::new(),
            members: HashMap::new(),
            next_member: 0,
        };
        Arc::new(Queue { state: Mutex::new(state) }).join()
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn join(self: &Arc<Self>) -> Member {
        let mut state = self.state();
        let id = state.next_member;
        state.next_member += 1;
        // Start level with the busy searches, not with a head start of hours
        let busy = |(id, used): &(&u64, &Used)| used.running > 0 || state.waiting.iter().any(|w| w.member == **id);
        let time = state.members.iter().filter(busy).map(|(_, used)| used.time).min().unwrap_or_default();
        state.members.insert(id, Used { running: 0, time });
        Member { queue: self.clone(), id }
    }

    /// Hand out free slots to whoever should go next.
    fn hand_out(self: &Arc<Self>) {
        loop {
            let mut state = self.state();
            state.waiting.retain(|waiting| !waiting.turn.is_closed());
            if state.free == 0 {
                return;
            }
            let next = state
                .waiting
                .iter()
                .enumerate()
                .filter(|(_, waiting)| !waiting.frozen || state.free_frozen > 0)
                .min_by_key(|(place, waiting)| {
                    let used = state.members.get(&waiting.member);
                    (used.map(|used| (used.running, used.time)), *place)
                })
                .map(|(place, _)| place);
            let Some(place) = next else {
                return;
            };
            let Waiting { member, frozen, turn } = state.waiting.remove(place);
            state.free -= 1;
            state.free_frozen -= usize::from(frozen);
            if let Some(used) = state.members.get_mut(&member) {
                used.running += 1;
            }
            drop(state); // a slot nobody takes is given back at once, which needs the lock
            let _ = turn.send(Slot { queue: self.clone(), member, frozen, start: Instant::now() });
        }
    }
}

impl Member {
    /// Another member of the same queue
    pub fn join(&self) -> Member {
        self.queue.join()
    }

    /// How many searches have a request waiting for a turn
    #[cfg(test)]
    pub fn members_waiting(&self) -> usize {
        let waiting = &self.queue.state().waiting;
        waiting.iter().map(|w| w.member).collect::<std::collections::HashSet<_>>().len()
    }

    /// Wait for a turn.
    pub async fn slot(&self, frozen: bool) -> Slot {
        let (turn, my_turn) = oneshot::channel();
        self.queue.state().waiting.push(Waiting { member: self.id, frozen, turn });
        self.queue.hand_out();
        my_turn.await.expect("the queue never drops a waiting request")
    }
}

impl Drop for Member {
    fn drop(&mut self) {
        self.queue.state().members.remove(&self.id);
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        let mut state = self.queue.state();
        state.free += 1;
        state.free_frozen += usize::from(self.frozen);
        if let Some(used) = state.members.get_mut(&self.member) {
            used.running -= 1;
            used.time += self.start.elapsed();
        }
        drop(state);
        self.queue.hand_out();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures::FutureExt;

    #[tokio::test]
    async fn frozen_searches_leave_room_for_quick_ones() {
        let first = Queue::start(3, 2);
        let _a = first.slot(true).await;
        let _b = first.slot(true).await;
        assert!(first.slot(true).now_or_never().is_none());
        assert!(first.join().slot(false).now_or_never().is_some());
    }

    #[tokio::test]
    async fn the_search_with_the_least_running_goes_next() {
        let busy = Queue::start(2, 2);
        let (a, _b) = (busy.slot(false).await, busy.slot(false).await);
        let new = busy.join();
        // The busy search asked first, but already has a request running
        let (mut more, mut newcomer) = (Box::pin(busy.slot(false)), Box::pin(new.slot(false)));
        assert!((&mut more).now_or_never().is_none());
        assert!((&mut newcomer).now_or_never().is_none());
        drop(a);
        let _new = (&mut newcomer).now_or_never().expect("the new search goes first");
        assert!((&mut more).now_or_never().is_none());
    }

    #[tokio::test]
    async fn requests_that_give_up_do_not_hold_a_slot() {
        let member = Queue::start(1, 1);
        let slot = member.slot(false).await;
        let mut gone = Box::pin(member.slot(false));
        assert!((&mut gone).now_or_never().is_none());
        drop(gone);
        drop(slot);
        assert!(member.slot(false).now_or_never().is_some());
    }
}
