//! Requests run one at a time in order, and dropping the worker stops the child
//! it is waiting on.

use std::path::PathBuf;
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};

use anyhow::{Context, Result, bail};
use ray_proto::ipc::IpcMessage;
use tokio_util::sync::CancellationToken;

use super::child_process::{run_ray, set_startup};
use super::rpc::Client;
use super::snapshot::snapshot;
use crate::model::Snapshot;

pub(crate) enum Work {
    Initialize,
    Refresh,
    Request(Box<IpcMessage>),
    Batch(Vec<IpcMessage>),
    Console(Vec<String>),
    Startup(bool),
    Disconnect,
    Quit,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct WorkId(u64);

#[derive(Debug)]
pub(crate) struct Update {
    pub id: WorkId,
    pub snapshot: Result<Box<Snapshot>, String>,
    pub output: Option<Result<String, String>>,
    pub quit: bool,
}

struct Job {
    id: WorkId,
    work: Work,
    cancelled: CancellationToken,
}

#[derive(Default)]
struct Queue {
    pending: Option<Job>,
    running: Option<CancellationToken>,
    closing: bool,
}

#[derive(Default)]
struct Shared {
    queue: Mutex<Queue>,
    ready: Condvar,
    update: Mutex<Option<Update>>,
}

pub(crate) struct Worker {
    shared: Arc<Shared>,
    next_id: u64,
    thread: Option<JoinHandle<Result<()>>>,
}

impl Worker {
    pub fn start(ray: PathBuf, app: PathBuf, notify: impl Fn() + Send + 'static) -> Result<Self> {
        let client = Client::new()?;
        Self::start_with(
            move |id, work, cancelled| {
                let quit = matches!(work, Work::Quit);
                let start_service = matches!(&work, Work::Initialize);
                let output = match work {
                    Work::Initialize | Work::Refresh => None,
                    Work::Request(request) => Some(client.run(*request, cancelled)),
                    Work::Batch(requests) => Some((|| -> Result<String> {
                        let mut last = String::new();
                        for request in requests {
                            last = client.run(request, cancelled)?;
                        }
                        Ok(last)
                    })()),
                    Work::Console(args) => Some(run_ray(&ray, &args, cancelled)),
                    Work::Startup(enabled) => Some(set_startup(&app, enabled, cancelled)),
                    Work::Disconnect | Work::Quit => Some(client.run(IpcMessage::Down, cancelled)),
                }
                .map(|result| result.map_err(|error| format!("{error:#}")));
                let snapshot = if quit {
                    // Quit must not wait on unrelated status and settings reads,
                    // including when disconnect failed and the UI needs its error.
                    Err("Could not disconnect Rayfish.".into())
                } else {
                    snapshot(&client, cancelled, start_service)
                        .map(Box::new)
                        .map_err(|error| format!("{error:#}"))
                };
                let quit = quit && output.as_ref().is_some_and(Result::is_ok);
                Update {
                    id,
                    snapshot,
                    output,
                    quit,
                }
            },
            notify,
        )
    }

    pub(super) fn start_with(
        execute: impl Fn(WorkId, Work, &CancellationToken) -> Update + Send + 'static,
        notify: impl Fn() + Send + 'static,
    ) -> Result<Self> {
        let shared = Arc::new(Shared::default());
        let owner = shared.clone();
        let thread = thread::Builder::new()
            .name("rayfish-ui".into())
            .spawn(move || {
                loop {
                    let job = {
                        let queue = owner
                            .queue
                            .lock()
                            .map_err(|_| anyhow::anyhow!("The command queue was poisoned."))?;
                        let mut queue = owner
                            .ready
                            .wait_while(queue, |queue| queue.pending.is_none() && !queue.closing)
                            .map_err(|_| anyhow::anyhow!("The command queue was poisoned."))?;
                        if queue.closing {
                            return Ok(());
                        }
                        let job = queue
                            .pending
                            .take()
                            .context("the ready command queue is empty")?;
                        queue.running = Some(job.cancelled.clone());
                        job
                    };
                    let update = execute(job.id, job.work, &job.cancelled);
                    let mut queue = owner
                        .queue
                        .lock()
                        .map_err(|_| anyhow::anyhow!("The command queue was poisoned."))?;
                    queue.running = None;
                    if queue.closing {
                        return Ok(());
                    }
                    if !job.cancelled.is_cancelled() {
                        // A single result slot keeps delivery bounded. A newer completion
                        // supersedes a result the UI has not consumed yet.
                        *owner
                            .update
                            .lock()
                            .map_err(|_| anyhow::anyhow!("The command result was poisoned."))? =
                            Some(update);
                        drop(queue);
                        notify();
                    }
                }
            })
            .context("starting the desktop command worker")?;
        Ok(Self {
            shared,
            next_id: 0,
            thread: Some(thread),
        })
    }

    pub fn submit(&mut self, work: Work) -> Result<WorkId> {
        self.enqueue(work, false)
    }

    pub fn interrupt(&mut self, work: Work) -> Result<WorkId> {
        self.enqueue(work, true)
    }

    fn enqueue(&mut self, work: Work, interrupt: bool) -> Result<WorkId> {
        let id = WorkId(
            self.next_id
                .checked_add(1)
                .context("the command identifier overflowed")?,
        );
        let mut queue = self
            .shared
            .queue
            .lock()
            .map_err(|_| anyhow::anyhow!("The command queue was poisoned."))?;
        if queue.closing
            || self
                .thread
                .as_ref()
                .is_none_or(|thread| thread.is_finished())
        {
            bail!("The command worker has stopped.");
        }
        if interrupt {
            if let Some(running) = &queue.running {
                running.cancel();
            }
            if let Some(pending) = queue.pending.take() {
                pending.cancelled.cancel();
            }
        } else if queue.pending.is_some() {
            bail!("The command queue is full.");
        }
        queue.pending = Some(Job {
            id,
            work,
            cancelled: CancellationToken::new(),
        });
        self.next_id = id.0;
        self.shared.ready.notify_one();
        if let Some(thread) = &self.thread {
            thread.thread().unpark();
        }
        Ok(id)
    }

    pub fn take_update(&self) -> Result<Option<Update>> {
        Ok(self
            .shared
            .update
            .lock()
            .map_err(|_| anyhow::anyhow!("The command result was poisoned."))?
            .take())
    }
}

impl Drop for Worker {
    fn drop(&mut self) {
        // A poisoned queue still needs to cancel and reap its child on shutdown.
        let mut queue = self
            .shared
            .queue
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        queue.closing = true;
        if let Some(running) = &queue.running {
            running.cancel();
        }
        queue.pending = None;
        self.shared.ready.notify_one();
        drop(queue);
        if let Some(thread) = self.thread.take() {
            thread.thread().unpark();
            match thread.join() {
                Ok(Ok(())) => {}
                Ok(Err(error)) => eprintln!("The command worker failed: {error:#}"),
                Err(_) => eprintln!("The command worker panicked."),
            }
        }
    }
}
