//! Decides whose request goes to Elasticsearch next, so that many analysts can
//! share one cluster.
//!
//! The analyst with the fewest requests running goes first, then the one that has
//! used the least search time. The same rule then picks one of their searches, so
//! ten searches get no more turns than one. Searches of low priority go after all
//! others. Searches of frozen data can take a minute each, so they may only fill
//! some of the slots. The rest stay free for quick ones.

use std::collections::HashMap;
use std::hash::Hash;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};
use tokio::sync::oneshot;

pub struct Queue {
    state: Mutex<State>,
}

/// How many requests may run at once
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Slots {
    pub all: usize,
    /// How many of them searches of frozen data may use
    pub frozen: usize,
    /// The hour at which frozen data may be searched again, if it may not be now
    pub frozen_from: Option<u32>,
    /// How many of them one analyst may use
    pub each: usize,
}

struct State {
    slots: Slots,
    running: usize,
    running_frozen: usize,
    waiting: Vec<Waiting>,
    members: HashMap<u64, Seat>,
    analysts: HashMap<Arc<str>, Analyst>,
    next_member: u64,
}

#[derive(Default, Clone, Copy)]
struct Used {
    running: usize,
    time: Duration,
}

struct Seat {
    analyst: Arc<str>,
    low: bool,
    used: Used,
}

#[derive(Default)]
struct Analyst {
    members: usize,
    used: Used,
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
    analyst: Arc<str>,
}

/// Looks at a member without keeping its place
pub struct Watch {
    queue: Arc<Queue>,
    id: u64,
}

/// What a search, or all of them, are asking of the cluster
#[derive(Debug, Default, PartialEq, serde::Serialize)]
pub struct Load {
    /// Requests running now
    pub running: usize,
    /// Requests waiting for a turn
    pub waiting: usize,
    /// Time its finished requests took, added up
    pub seconds: u64,
}

/// Permission to have one request running, until this is dropped
pub struct Slot {
    queue: Arc<Queue>,
    member: u64,
    analyst: Arc<str>,
    frozen: bool,
    start: Instant,
}

/// The least time used by those who are busy. Whoever comes back after a break starts
/// level with them, not with a head start of hours.
fn level<K: Eq + Hash>(used: impl Iterator<Item = (K, Used)>, busy: impl Fn(&K) -> bool) -> Duration {
    used.filter(|(key, used)| used.running > 0 || busy(key)).map(|(_, used)| used.time).min().unwrap_or_default()
}

impl State {
    fn wait(&mut self, member: u64, analyst: &Arc<str>, frozen: bool, turn: oneshot::Sender<Slot>) {
        let waits = |id: &u64| self.waiting.iter().any(|waiting| waiting.member == *id);
        let analyst_of = |waiting: &Waiting| self.members.get(&waiting.member).map(|seat| &seat.analyst);
        let analyst_waits = |name: &&Arc<str>| self.waiting.iter().any(|waiting| analyst_of(waiting) == Some(*name));

        let others = self.analysts.iter().map(|(name, analyst)| (name, analyst.used));
        let analyst_level = level(others, analyst_waits);
        let siblings = self.members.iter().filter(|(_, seat)| seat.analyst == *analyst);
        let member_level = level(siblings.map(|(id, seat)| (*id, seat.used)), waits);
        let (analyst_idle, member_idle) = (!analyst_waits(&analyst), !waits(&member));

        if let Some(Analyst { used, .. }) = self.analysts.get_mut(analyst)
            && analyst_idle
            && used.running == 0
        {
            used.time = used.time.max(analyst_level);
        }
        if let Some(Seat { used, .. }) = self.members.get_mut(&member)
            && member_idle
            && used.running == 0
        {
            used.time = used.time.max(member_level);
        }
        self.waiting.push(Waiting { member, frozen, turn });
    }

    /// The place in line of the request that should go next, if any can
    fn next(&self) -> Option<usize> {
        if self.running >= self.slots.all {
            return None;
        }
        let frozen_too = self.slots.frozen_from.is_none() && self.running_frozen < self.slots.frozen;
        let candidates = self.waiting.iter().enumerate().filter(|(_, waiting)| !waiting.frozen || frozen_too);
        let ranked = candidates.filter_map(|(place, waiting)| {
            let seat = self.members.get(&waiting.member)?;
            let analyst = self.analysts.get(&seat.analyst)?.used;
            let rank = (seat.low, analyst.running, analyst.time, seat.used.running, seat.used.time, place);
            (analyst.running < self.slots.each).then_some(rank)
        });
        ranked.min().map(|rank| rank.5)
    }

    /// Everything a member or an analyst has used
    fn used(&mut self, member: u64, analyst: &Arc<str>) -> impl Iterator<Item = &mut Used> {
        let seat = self.members.get_mut(&member).map(|seat| &mut seat.used);
        seat.into_iter().chain(self.analysts.get_mut(analyst).map(|analyst| &mut analyst.used))
    }
}

impl Queue {
    /// Returns the first member. `frozen` is how many of the slots searches of
    /// frozen data may use.
    pub fn start(slots: usize, frozen: usize) -> Member {
        let state = State {
            slots: Slots { all: slots, frozen, frozen_from: None, each: slots },
            running: 0,
            running_frozen: 0,
            waiting: Vec::new(),
            members: HashMap::new(),
            analysts: HashMap::new(),
            next_member: 0,
        };
        Arc::new(Queue { state: Mutex::new(state) }).join("".into())
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn join(self: &Arc<Self>, analyst: Arc<str>) -> Member {
        let mut state = self.state();
        let id = state.next_member;
        state.next_member += 1;
        state.members.insert(id, Seat { analyst: analyst.clone(), low: false, used: Used::default() });
        state.analysts.entry(analyst.clone()).or_default().members += 1;
        Member { queue: self.clone(), id, analyst }
    }

    /// Hand out free slots to whoever should go next.
    fn hand_out(self: &Arc<Self>) {
        loop {
            let mut state = self.state();
            state.waiting.retain(|waiting| !waiting.turn.is_closed());
            let Some(place) = state.next() else {
                return;
            };
            let Waiting { member, frozen, turn } = state.waiting.remove(place);
            let Some(analyst) = state.members.get(&member).map(|seat| seat.analyst.clone()) else {
                continue;
            };
            state.running += 1;
            state.running_frozen += usize::from(frozen);
            state.used(member, &analyst).for_each(|used| used.running += 1);
            drop(state); // a slot nobody takes is given back at once, which needs the lock
            let _ = turn.send(Slot { queue: self.clone(), member, analyst, frozen, start: Instant::now() });
        }
    }
}

impl Member {
    /// Another member of the same queue, for the same analyst
    pub fn join(&self) -> Member {
        self.queue.join(self.analyst.clone())
    }

    /// Another member of the same queue, for this analyst
    pub fn join_as(&self, analyst: &str) -> Member {
        self.queue.join(analyst.into())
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
        self.queue.state().wait(self.id, &self.analyst, frozen, turn);
        self.queue.hand_out();
        my_turn.await.expect("the queue never drops a waiting request")
    }

    pub fn watch(&self) -> Watch {
        Watch { queue: self.queue.clone(), id: self.id }
    }

    /// Change how many requests may run at once. Those already running finish.
    pub fn set_slots(&self, slots: Slots) {
        self.queue.state().slots = slots;
        self.queue.hand_out();
    }

    /// What all members together are asking of the cluster, and how many of the
    /// requests running are for frozen data
    pub fn total(&self) -> (Load, usize) {
        let state = self.queue.state();
        let waiting = state.waiting.iter().filter(|waiting| !waiting.turn.is_closed()).count();
        (Load { running: state.running, waiting, seconds: 0 }, state.running_frozen)
    }
}

impl Watch {
    /// Let everyone else go first.
    pub fn set_low(&self, low: bool) {
        if let Some(seat) = self.queue.state().members.get_mut(&self.id) {
            seat.low = low;
        }
    }

    /// If this search can do nothing until frozen data may be searched again, the hour of that
    pub fn rests_until(&self) -> Option<u32> {
        let state = self.queue.state();
        let running = state.members.get(&self.id)?.used.running;
        let mut waiting =
            state.waiting.iter().filter(|waiting| waiting.member == self.id && !waiting.turn.is_closed()).peekable();
        let rests = running == 0 && waiting.peek().is_some() && waiting.all(|waiting| waiting.frozen);
        state.slots.frozen_from.filter(|_| rests)
    }

    pub fn load(&self) -> Load {
        let state = self.queue.state();
        let used = state.members.get(&self.id).map(|seat| seat.used).unwrap_or_default();
        let waiting =
            state.waiting.iter().filter(|waiting| waiting.member == self.id && !waiting.turn.is_closed()).count();
        Load { running: used.running, waiting, seconds: used.time.as_secs() }
    }
}

impl Drop for Member {
    fn drop(&mut self) {
        let mut state = self.queue.state();
        state.members.remove(&self.id);
        if let Some(analyst) = state.analysts.get_mut(&self.analyst) {
            analyst.members -= 1;
            if analyst.members == 0 {
                state.analysts.remove(&self.analyst);
            }
        }
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        let time = self.start.elapsed();
        let mut state = self.queue.state();
        state.running -= 1;
        state.running_frozen -= usize::from(self.frozen);
        // An analyst who left and came back since starts from nothing
        state.used(self.member, &self.analyst).for_each(|used| {
            used.running = used.running.saturating_sub(1);
            used.time += time;
        });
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
    async fn frozen_requests_wait_for_their_hours() {
        let first = Queue::start(2, 2);
        let slots = Slots { all: 2, frozen: 2, frozen_from: Some(20), each: 2 };
        let running = first.slot(true).await;
        first.set_slots(slots); // what runs goes on
        let mut frozen = Box::pin(first.slot(true));
        assert!((&mut frozen).now_or_never().is_none());
        assert_eq!(first.watch().rests_until(), None, "one is still running");
        drop(running);
        assert!((&mut frozen).now_or_never().is_none());
        assert_eq!(first.watch().rests_until(), Some(20));
        assert!(first.join().slot(false).now_or_never().is_some());
        first.set_slots(Slots { frozen_from: None, ..slots });
        assert!(frozen.now_or_never().is_some());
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

    /// Give out one slot at a time, and count whose turns they were. Every one of the
    /// members always has a request waiting.
    async fn turns(first: &Member, members: &[&Member], rounds: usize) -> Vec<usize> {
        let mut held = Some(first.slot(false).await);
        let mut waiting: Vec<_> = members.iter().map(|member| Box::pin(member.slot(false))).collect();
        assert!(waiting.iter_mut().all(|slot| slot.now_or_never().is_none()));
        let mut turns = vec![0; members.len()];
        for _ in 0..rounds {
            // Every turn takes about as long. Waiting also lets tokio go on with this
            // test, which it stops after many calls in a row.
            tokio::time::sleep(Duration::from_millis(1)).await;
            drop(held.take());
            let (n, slot) =
                waiting.iter_mut().enumerate().find_map(|(n, slot)| Some((n, slot.now_or_never()?))).unwrap();
            turns[n] += 1;
            held = Some(slot);
            waiting[n] = Box::pin(members[n].slot(false));
            assert!((&mut waiting[n]).now_or_never().is_none());
        }
        turns
    }

    #[tokio::test]
    async fn twenty_searches_get_no_more_turns_than_one() {
        let first = Queue::start(1, 1);
        let many: Vec<Member> = (0..20).map(|_| first.join_as("ann")).collect();
        let one = first.join_as("bob");
        let members: Vec<&Member> = many.iter().chain([&one]).collect();
        let turns = turns(&first, &members, 200).await;
        // The time of each turn varies a little, so not exactly half
        assert!((80..=120).contains(&turns[20]), "{turns:?}");
        assert!(turns[..20].iter().all(|turns| *turns > 0), "{turns:?}");
    }

    #[tokio::test]
    async fn low_priority_goes_last_until_it_is_raised() {
        let first = Queue::start(1, 1);
        let (low, normal) = (first.join_as("ann"), first.join_as("bob"));
        low.watch().set_low(true);
        assert_eq!(turns(&first, &[&low, &normal], 10).await, [0, 10]);
        low.watch().set_low(false);
        assert!(turns(&first, &[&low, &normal], 20).await[0] > 5);
        // With nobody else around it carries on
        low.watch().set_low(true);
        assert_eq!(turns(&first, &[&low], 5).await, [5]);
    }

    #[tokio::test]
    async fn limits_can_change_while_requests_run() {
        let first = Queue::start(4, 4);
        let (ann, bob) = (first.join_as("ann"), first.join_as("bob"));
        first.set_slots(Slots { all: 3, frozen: 1, frozen_from: None, each: 2 });
        let a = ann.slot(true).await;
        let _b = ann.slot(false).await;
        assert!(ann.join().slot(false).now_or_never().is_none(), "ann has two already");
        assert!(bob.slot(true).now_or_never().is_none(), "one frozen request is running");
        let _c = bob.slot(false).await;
        assert!(bob.slot(false).now_or_never().is_none(), "three are running");
        assert_eq!((first.total().0.running, first.total().1), (3, 1));

        let mut more = Box::pin(ann.slot(false));
        assert!((&mut more).now_or_never().is_none());
        assert_eq!((ann.watch().load().running, ann.watch().load().waiting), (2, 1));
        first.set_slots(Slots { all: 4, frozen: 1, frozen_from: None, each: 3 });
        let _more = (&mut more).now_or_never().expect("raising the limit lets it through");

        // Lowering it stops nothing, but nothing new starts until enough have finished
        first.set_slots(Slots { all: 1, frozen: 1, frozen_from: None, each: 1 });
        drop(a);
        assert!(bob.slot(false).now_or_never().is_none());
        assert_eq!(first.total().0.running, 3);
    }

    #[tokio::test]
    async fn coming_back_from_a_break_gives_no_head_start() {
        let first = Queue::start(1, 1);
        let (busy, back) = (first.join_as("ann"), first.join_as("bob"));
        {
            let mut state = first.queue.state();
            for name in ["", "ann"] {
                state.analysts.get_mut(name).unwrap().used.time = Duration::from_secs(3600);
            }
        }
        let turns = turns(&first, &[&busy, &back], 20).await;
        assert!((5..=15).contains(&turns[0]), "{turns:?}");
    }
}
