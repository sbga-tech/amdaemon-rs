use std::fmt::Debug;
use std::io;
use std::sync::Arc;
use std::time::Duration;

use crate::Unsupported;

#[derive(Debug, Clone, Copy)]
pub struct Turn {
    pub now: Duration,
    pub blocking: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step {
    Done,
    Wait(Duration),
}

pub trait Task: Send {
    fn step(&mut self, turn: Turn) -> Step;
}

pub trait Handle: Send + Debug {
    fn stop(self: Box<Self>);
    fn detach(self: Box<Self>);
}

#[derive(Debug)]
pub struct Worker {
    handle: Option<Box<dyn Handle>>,
}

impl Worker {
    pub fn new(handle: Box<dyn Handle>) -> Self {
        Self { handle: Some(handle) }
    }

    pub fn detach(mut self) {
        if let Some(handle) = self.handle.take() {
            handle.detach();
        }
    }
}

impl Drop for Worker {
    fn drop(&mut self) {
        if let Some(handle) = self.handle.take() {
            handle.stop();
        }
    }
}

pub trait Workers: Debug + Send + Sync {
    fn start(&self, name: &str, task: Box<dyn Task>) -> io::Result<Worker>;

    fn now(&self) -> Duration;

    fn turn(&self) {}
}

struct Once<F>(Option<F>);

impl<F: FnOnce() + Send> Task for Once<F> {
    fn step(&mut self, _turn: Turn) -> Step {
        if let Some(job) = self.0.take() {
            job();
        }
        Step::Done
    }
}

pub fn once(workers: &dyn Workers, name: &str, job: impl FnOnce() + Send + 'static) -> io::Result<()> {
    workers.start(name, Box::new(Once(Some(job)))).map(Worker::detach)
}

impl Workers for Unsupported {
    fn start(&self, _name: &str, _task: Box<dyn Task>) -> io::Result<Worker> {
        Err(io::ErrorKind::Unsupported.into())
    }

    fn now(&self) -> Duration {
        Duration::ZERO
    }
}

#[cfg(not(target_arch = "wasm32"))]
mod threads {
    use std::sync::LazyLock;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::thread::{self, JoinHandle};
    use std::time::Instant;

    use super::*;

    static START: LazyLock<Instant> = LazyLock::new(Instant::now);

    fn elapsed() -> Duration {
        START.elapsed()
    }

    #[derive(Debug, Clone, Copy, Default)]
    pub struct Threads;

    #[derive(Debug)]
    struct ThreadHandle {
        stop: Arc<AtomicBool>,
        join: JoinHandle<()>,
    }

    impl Handle for ThreadHandle {
        fn stop(self: Box<Self>) {
            self.stop.store(true, Ordering::Release);
            self.join.thread().unpark();
            let _ = self.join.join();
        }

        fn detach(self: Box<Self>) {}
    }

    impl Workers for Threads {
        fn start(&self, name: &str, mut task: Box<dyn Task>) -> io::Result<Worker> {
            LazyLock::force(&START);
            let stop = Arc::new(AtomicBool::new(false));
            let flag = Arc::clone(&stop);
            let join = thread::Builder::new().name(name.into()).spawn(move || {
                while !flag.load(Ordering::Acquire) {
                    match task.step(Turn { now: elapsed(), blocking: true }) {
                        Step::Done => break,
                        Step::Wait(pause) => thread::park_timeout(pause),
                    }
                }
            })?;
            Ok(Worker::new(Box::new(ThreadHandle { stop, join })))
        }

        fn now(&self) -> Duration {
            elapsed()
        }
    }
}

#[cfg(not(target_arch = "wasm32"))]
pub use threads::Threads;

pub(crate) fn builtin() -> Arc<dyn Workers> {
    #[cfg(not(target_arch = "wasm32"))]
    {
        Arc::new(Threads)
    }
    #[cfg(target_arch = "wasm32")]
    {
        Arc::new(Unsupported)
    }
}
