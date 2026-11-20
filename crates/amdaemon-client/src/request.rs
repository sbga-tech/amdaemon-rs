//! Requests to the daemon: the per-controller queue and the [`RequestState`] handle a caller polls
//! (`ctrl::RequestExecuter`, `amdaemon::RequestState`, `spec/client/core.md` §5).
//!
//! Every requestable block has one wire request (`generation`, `task`, `info`) and one response (`generation`,
//! `succeeded`). A controller queues requests locally and sends the front one when the wire is idle
//! (`request.generation <= response.generation`, unsigned): the new generation is
//! `max(request, response) + 1`. The request completes once the response generation catches up.
//!
//! A [`RequestState`] is a shared handle, not a value: it reads the queue's live progress. It is *sent* once its
//! request was promoted to the wire (or a later one completed), *done* once it (or a later one) completed, and
//! *succeeded* once its own completion reported success. An empty handle (refused request) is false everywhere.

use std::collections::VecDeque;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

/// Progress of one queue, shared with its handles. Sequences start at 1; 0 means none.
#[derive(Debug, Default)]
struct Progress {
    in_flight: AtomicU64,
    last_completed: AtomicU64,
}

#[derive(Debug)]
struct Tracked {
    sequence: u64,
    progress: Arc<Progress>,
    succeeded: AtomicBool,
}

/// Handle of a queued request (`amdaemon::RequestState`).
#[derive(Debug, Clone, Default)]
pub struct RequestState(Option<Arc<Tracked>>);

impl RequestState {
    /// The handle of a refused request: every predicate is false.
    pub fn empty() -> Self {
        Self(None)
    }

    /// The request was accepted into a queue (`operator bool`).
    pub fn is_valid(&self) -> bool {
        self.0.is_some()
    }

    /// The request was promoted to the wire, or a later request of the same queue already completed.
    pub fn is_sent(&self) -> bool {
        self.0.as_ref().is_some_and(|tracked| {
            let progress = &tracked.progress;
            progress.in_flight.load(Ordering::Acquire) >= tracked.sequence
                || progress.last_completed.load(Ordering::Acquire) >= tracked.sequence
        })
    }

    /// The request, or a later request of the same queue, completed.
    pub fn is_done(&self) -> bool {
        self.0
            .as_ref()
            .is_some_and(|tracked| tracked.progress.last_completed.load(Ordering::Acquire) >= tracked.sequence)
    }

    /// The request completed and the daemon reported success.
    pub fn is_succeeded(&self) -> bool {
        self.0.as_ref().is_some_and(|tracked| tracked.succeeded.load(Ordering::Acquire))
    }

    /// Both handles track the same request.
    pub fn same_request(&self, other: &Self) -> bool {
        match (&self.0, &other.0) {
            (Some(a), Some(b)) => Arc::ptr_eq(a, b),
            _ => false,
        }
    }
}

/// One queued request: its task, its typed payload and its handle.
#[derive(Debug)]
pub(crate) struct Queued<T> {
    pub task: u32,
    pub info: T,
    tracked: Arc<Tracked>,
}

impl<T> Queued<T> {
    /// The handle of this request.
    pub fn state(&self) -> RequestState {
        RequestState(Some(Arc::clone(&self.tracked)))
    }
}

/// What [`Executor::try_send`] put on the wire.
#[derive(Debug)]
pub(crate) struct Sent<'a, T> {
    /// The new request generation.
    pub generation: u32,
    /// The promoted request.
    pub request: &'a Queued<T>,
}

/// The local queue of one requestable block (`RequestExecuter`).
#[derive(Debug)]
pub(crate) struct Executor<T> {
    pending: VecDeque<Queued<T>>,
    in_flight: Option<Queued<T>>,
    progress: Arc<Progress>,
    next_sequence: u64,
}

impl<T> Default for Executor<T> {
    fn default() -> Self {
        Self { pending: VecDeque::new(), in_flight: None, progress: Arc::default(), next_sequence: 1 }
    }
}

impl<T> Executor<T> {
    /// Appends a request and returns its handle.
    pub fn enqueue(&mut self, task: u32, info: T) -> RequestState {
        let tracked = Arc::new(Tracked {
            sequence: self.next_sequence,
            progress: Arc::clone(&self.progress),
            succeeded: AtomicBool::new(false),
        });
        self.next_sequence += 1;
        let queued = Queued { task, info, tracked };
        let state = queued.state();
        self.pending.push_back(queued);
        state
    }

    /// Queued requests that are not on the wire yet, front first.
    pub fn pending(&self) -> &VecDeque<Queued<T>> {
        &self.pending
    }

    /// Queued requests that are not on the wire yet, for merging into a queued request.
    pub fn pending_mut(&mut self) -> &mut VecDeque<Queued<T>> {
        &mut self.pending
    }

    /// The request on the wire.
    pub fn in_flight(&self) -> Option<&Queued<T>> {
        self.in_flight.as_ref()
    }

    /// Promotes the front request when the wire is idle and returns what to write: the request header gets
    /// `generation` and `task`, the info bytes the serialised payload.
    pub fn try_send(&mut self, request_generation: u32, response_generation: u32) -> Option<Sent<'_, T>> {
        if self.in_flight.is_some() || request_generation > response_generation {
            return None;
        }
        let next = self.pending.pop_front()?;
        self.progress.in_flight.store(next.tracked.sequence, Ordering::Release);
        let generation = request_generation.max(response_generation).wrapping_add(1);
        Some(Sent { generation, request: self.in_flight.insert(next) })
    }

    /// Completes the request on the wire once the response caught up with it; returns it for task-specific
    /// completion work.
    pub fn try_complete(
        &mut self,
        request_generation: u32,
        response_generation: u32,
        succeeded: bool,
    ) -> Option<Queued<T>> {
        if self.in_flight.is_none() || request_generation > response_generation {
            return None;
        }
        let done = self.in_flight.take()?;
        done.tracked.succeeded.store(succeeded, Ordering::Release);
        self.progress.last_completed.store(done.tracked.sequence, Ordering::Release);
        self.progress.in_flight.store(0, Ordering::Release);
        Some(done)
    }

    /// Requests are queued, on the wire, or the wire request is still unanswered.
    pub fn is_busy(&self, request_generation: u32, response_generation: u32) -> bool {
        !self.pending.is_empty() || self.in_flight.is_some() || request_generation > response_generation
    }

    /// Withdraws the queued request `state` tracks (a blocking request the daemon was not ready for); `false` when
    /// it is not queued (already on the wire, done, or never queued here).
    pub fn cancel(&mut self, state: &RequestState) -> bool {
        let Some(tracked) = &state.0 else { return false };
        let before = self.pending.len();
        self.pending.retain(|queued| !Arc::ptr_eq(&queued.tracked, tracked));
        self.pending.len() != before
    }

    /// Forgets every request (daemon restart); handles of earlier requests are no longer sent or done.
    pub fn reset(&mut self) {
        self.pending.clear();
        self.in_flight = None;
        self.progress.in_flight.store(0, Ordering::Release);
        self.progress.last_completed.store(0, Ordering::Release);
    }
}
