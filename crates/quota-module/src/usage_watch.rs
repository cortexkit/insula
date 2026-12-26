//! Lossy route notices share quota-sample change detection, not bus delivery.
//!
//! The writer pulls from these queues only when ordinary replies are ready to
//! yield. No watcher owns a sending task or a place in the reply channel, so a
//! stalled reader cannot make the refresher await egress capacity.

use std::{
    collections::VecDeque,
    sync::{
        atomic::{AtomicU64, Ordering},
        Mutex,
    },
};

use serde_json::{json, Value};
use subc_protocol::{AdmissionClass, Flags, Frame, FrameType, Priority};
use tokio::sync::Notify;

pub const USAGE_WATCH_OP: &str = "usage.watch";
pub const MAX_WATCHERS: usize = 64;
pub const NOTICE_CAPACITY: usize = 16;

#[derive(Clone, Copy, PartialEq, Eq)]
struct Target {
    ver: u8,
    channel: u16,
    epoch: u32,
    corr: u64,
}

impl Target {
    fn of(frame: &Frame) -> Self {
        Self {
            ver: frame.header.ver,
            channel: frame.header.channel,
            epoch: frame.header.epoch,
            corr: frame.header.corr,
        }
    }

    fn frame(self, ty: FrameType, body: Vec<u8>) -> Frame {
        let flags = Flags::new(false, Priority::Interactive, ty == FrameType::StreamEnd);
        let flags = if ty == FrameType::StreamData {
            flags.with_admission_class(AdmissionClass::Sheddable)
        } else {
            flags
        };
        Frame::build_with_version(
            self.ver,
            ty,
            flags,
            self.channel,
            self.epoch,
            self.corr,
            body,
        )
        .expect("watch frames have a bounded, serialized notice body")
    }
}

struct Watch {
    target: Target,
    seq: u64,
    queue: VecDeque<Value>,
}

#[derive(Default)]
struct State {
    streams: VecDeque<Watch>,
    ends: VecDeque<Target>,
    stopped: bool,
}

type NoticeKey<'a> = (&'a str, Option<&'a str>, Option<&'a str>, Option<&'a str>);

pub struct UsageWatches {
    epoch: String,
    state: Mutex<State>,
    wake: Notify,
    dropped: AtomicU64,
}

impl UsageWatches {
    pub fn new(epoch: String) -> Self {
        Self {
            epoch,
            state: Mutex::new(State::default()),
            wake: Notify::new(),
            dropped: AtomicU64::new(0),
        }
    }

    pub fn subscribe(&self, frame: &Frame) -> Result<(), (&'static str, &'static str)> {
        // The method alone makes this a subscription; the SUBSCRIPTION flag
        // (bit 7) is accepted but not required. The TypeScript subc client
        // deliberately doesn't send bit 7 yet, because decoders built against
        // subc-protocol 0.20.0 and older reject it as a reserved bit, so
        // requiring it would refuse every host plugin. Claustrum's
        // auth.watch_scoped accepts the same unflagged request.
        let mut state = self.state.lock().unwrap_or_else(|p| p.into_inner());
        if state.stopped {
            return Err(("shutting_down", "usage watches are stopping"));
        }
        let target = Target::of(frame);
        if state.streams.iter().any(|watch| watch.target == target) {
            return Err((
                "duplicate_watch",
                "this correlation already has a usage watch",
            ));
        }
        if state.streams.len() >= MAX_WATCHERS {
            return Err(("usage_watch_limit", "at most 64 usage watches may be open"));
        }
        let mut watch = Watch {
            target,
            seq: 0,
            queue: VecDeque::new(),
        };
        self.enqueue(&mut watch, None);
        state.streams.push_back(watch);
        self.wake.notify_one();
        Ok(())
    }

    fn enqueue(&self, watch: &mut Watch, key: Option<NoticeKey<'_>>) {
        watch.seq = watch
            .seq
            .checked_add(1)
            .expect("usage watch sequence exhausted");
        let mut notice = json!({"kind":"changed", "epoch":self.epoch, "seq":watch.seq});
        if let Some((provider, account, person, credential)) = key {
            notice["provider"] = json!(provider);
            if let Some(account) = account {
                notice["account"] = json!(account);
            } else if let Some(credential) = credential {
                notice["credentialRef"] = json!(credential);
            }
            // Names the seat of a workspace published one row per person;
            // absent for every other row, whose notices keep their bytes.
            if let Some(person) = person {
                notice["personId"] = json!(person);
            }
        }
        if watch.queue.len() == NOTICE_CAPACITY {
            watch.queue.pop_front();
            self.dropped.fetch_add(1, Ordering::Relaxed);
        }
        watch.queue.push_back(notice);
    }

    pub fn changed(
        &self,
        provider: &str,
        account: Option<&str>,
        person: Option<&str>,
        credential: Option<&str>,
    ) {
        let mut state = self.state.lock().unwrap_or_else(|p| p.into_inner());
        for watch in &mut state.streams {
            self.enqueue(watch, Some((provider, account, person, credential)));
        }
        self.wake.notify_one();
    }

    pub fn cancel(&self, frame: &Frame) {
        let target = Target::of(frame);
        let mut state = self.state.lock().unwrap_or_else(|p| p.into_inner());
        state.streams.retain(|watch| watch.target != target);
        state.ends.retain(|end| *end != target);
    }

    pub fn close_route(&self, frame: &Frame) {
        let mut state = self.state.lock().unwrap_or_else(|p| p.into_inner());
        let matches = |target: Target| {
            target.channel == frame.header.channel && target.epoch == frame.header.epoch
        };
        state.streams.retain(|watch| !matches(watch.target));
        state.ends.retain(|end| !matches(*end));
    }

    pub fn shutdown(&self) {
        let mut state = self.state.lock().unwrap_or_else(|p| p.into_inner());
        state.stopped = true;
        while let Some(watch) = state.streams.pop_front() {
            // Terminals are not lossy notices: reserve one per admitted stream,
            // discard stale changes, and let the writer drain these on shutdown.
            state.ends.push_back(watch.target);
        }
        self.wake.notify_one();
    }

    pub fn try_next(&self) -> Option<Frame> {
        let mut state = self.state.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(target) = state.ends.pop_front() {
            return Some(target.frame(FrameType::StreamEnd, Vec::new()));
        }
        // Rotate even idle streams so one busy account cannot starve a watch
        // behind it. The scan and all retained state are bounded by MAX_WATCHERS.
        for _ in 0..state.streams.len() {
            let mut watch = state.streams.pop_front().unwrap();
            let frame = watch.queue.pop_front().map(|notice| {
                watch
                    .target
                    .frame(FrameType::StreamData, serde_json::to_vec(&notice).unwrap())
            });
            state.streams.push_back(watch);
            if frame.is_some() {
                return frame;
            }
        }
        None
    }

    pub async fn next(&self) -> Frame {
        loop {
            let notified = self.wake.notified();
            if let Some(frame) = self.try_next() {
                return frame;
            }
            notified.await;
        }
    }

    pub fn metrics(&self) -> Value {
        let state = self.state.lock().unwrap_or_else(|p| p.into_inner());
        json!({"usageWatchers":state.streams.len(),
            "usageWatchNoticesDropped":self.dropped.load(Ordering::Relaxed)})
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request(channel: u16, epoch: u32, corr: u64) -> Frame {
        Frame::build(
            FrameType::Request,
            Flags::new(false, Priority::Interactive, false),
            channel,
            epoch,
            corr,
            Vec::new(),
        )
        .unwrap()
    }

    #[test]
    fn duplicate_watches_and_subscriptions_after_shutdown_are_refused() {
        let watches = UsageWatches::new("drops-epoch".into());
        let first = request(5, 7, 91);
        watches.subscribe(&first).unwrap();
        assert_eq!(
            watches.subscribe(&first),
            Err((
                "duplicate_watch",
                "this correlation already has a usage watch"
            ))
        );
        assert_eq!(watches.metrics()["usageWatchers"], 1);

        // A reused correlation on a new binding is not a duplicate.
        watches.subscribe(&request(5, 8, 91)).unwrap();
        watches.shutdown();
        assert_eq!(
            watches.subscribe(&request(5, 7, 92)),
            Err(("shutting_down", "usage watches are stopping"))
        );
    }

    #[test]
    fn notices_skip_idle_watches_and_rotate_between_ready_watches() {
        let watches = UsageWatches::new("drops-epoch".into());
        assert_eq!(
            watches.metrics(),
            json!({"usageWatchers": 0, "usageWatchNoticesDropped": 0})
        );
        assert!(watches.try_next().is_none());
        for corr in [91, 92] {
            watches.subscribe(&request(5, 7, corr)).unwrap();
            // When the second watch opens, the first is idle at the head.
            assert_eq!(watches.try_next().unwrap().header.corr, corr);
        }

        watches.changed("synthetic", Some("one"), None, None);
        watches.changed("synthetic", Some("two"), None, None);
        for (corr, seq) in [(91, 2), (92, 2), (91, 3), (92, 3)] {
            let frame = watches.try_next().unwrap();
            assert_eq!(
                (frame.header.ty, frame.header.corr),
                (FrameType::StreamData, corr)
            );
            assert_eq!(
                frame.header.flags.0,
                Flags::new(false, Priority::Interactive, false)
                    .with_admission_class(AdmissionClass::Sheddable)
                    .0
            );
            let notice: Value = serde_json::from_slice(&frame.body).unwrap();
            assert_eq!(notice["seq"], seq);
        }
        assert!(watches.try_next().is_none());
    }

    /// A seat of a workspace published one row per person is named in its
    /// notice; every other notice has no `personId` and keeps its bytes.
    #[test]
    fn a_seat_notice_names_its_person_and_others_do_not() {
        let watches = UsageWatches::new("drops-epoch".into());
        watches.subscribe(&request(5, 7, 91)).unwrap();
        assert!(watches.try_next().is_some());
        watches.changed("codex", Some("workspace-1"), Some("person-1"), None);
        watches.changed("codex", Some("workspace-2"), None, None);
        let seat: Value = serde_json::from_slice(&watches.try_next().unwrap().body).unwrap();
        assert_eq!(
            seat,
            json!({"kind":"changed","epoch":"drops-epoch","seq":2,"provider":"codex",
                "account":"workspace-1","personId":"person-1"})
        );
        let merged = watches.try_next().unwrap().body;
        assert_eq!(
            String::from_utf8(merged).unwrap(),
            r#"{"account":"workspace-2","epoch":"drops-epoch","kind":"changed","provider":"codex","seq":3}"#
        );
    }

    #[test]
    fn cancel_and_route_close_remove_only_matching_pending_terminals() {
        let watches = UsageWatches::new("drops-epoch".into());
        let cancelled = request(5, 7, 91);
        watches.subscribe(&cancelled).unwrap();
        for (channel, epoch, corr) in [(5, 8, 91), (6, 7, 91), (6, 8, 92), (6, 7, 93)] {
            watches.subscribe(&request(channel, epoch, corr)).unwrap();
        }
        watches.shutdown();
        watches.cancel(&cancelled);
        watches.close_route(&request(6, 7, 99));

        // Pending changes were discarded at shutdown, even on surviving bindings.
        for (channel, epoch, corr) in [(5, 8, 91), (6, 8, 92)] {
            let end = watches.try_next().unwrap();
            assert_eq!(end.header.ty, FrameType::StreamEnd);
            assert_eq!(
                (end.header.channel, end.header.epoch, end.header.corr),
                (channel, epoch, corr)
            );
            assert!(end.body.is_empty());
            assert_eq!(
                end.header.flags.0,
                Flags::new(false, Priority::Interactive, true).0
            );
        }
        assert!(watches.try_next().is_none());
    }
}
