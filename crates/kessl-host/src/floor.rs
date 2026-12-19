//! Shared control: when several guests may control the computer, one of them has it at a
//! time (the others' keyboard and mouse are ignored). A guest takes it by clicking, typing or
//! scrolling once whoever has it has been idle for [`HANDOVER`] with nothing held down; plain
//! mouse moves never take it (a guest only watching does not steal it by hovering).

use std::collections::BTreeMap;
use std::time::{Duration, Instant};
use tokio::sync::watch;

/// How long the guest in control must be idle before another one takes over.
pub const HANDOVER: Duration = Duration::from_secs(2);

/// What guests are told.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct FloorView {
    /// Who has control (guest id, name).
    pub holder: Option<(u64, String)>,
    /// Guests that may control.
    pub guests: u32,
}

#[derive(Debug)]
struct State {
    names: BTreeMap<u64, String>,
    holder: Option<u64>,
    last_input: Instant,
    /// The guest in control holds keys or buttons down: never taken from it then.
    busy: bool,
}

#[derive(Debug)]
pub struct Floor {
    state: parking_lot::Mutex<State>,
    view: watch::Sender<FloorView>,
}

/// What a guest's input does.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Intent {
    /// Click, key press, wheel, text: takes control if it can.
    Take,
    /// Moves (and the like): only from the guest in control.
    Follow,
}

impl Default for Floor {
    fn default() -> Self {
        Self::new()
    }
}

impl Floor {
    pub fn new() -> Self {
        Self {
            state: parking_lot::Mutex::new(State {
                names: BTreeMap::new(),
                holder: None,
                last_input: Instant::now(),
                busy: false,
            }),
            view: watch::Sender::new(FloorView::default()),
        }
    }

    pub fn watch(&self) -> watch::Receiver<FloorView> {
        self.view.subscribe()
    }

    fn publish(&self, s: &State) {
        let view = FloorView {
            holder: s.holder.and_then(|h| s.names.get(&h).map(|n| (h, n.clone()))),
            guests: s.names.len() as u32,
        };
        self.view.send_if_modified(|v| {
            let changed = *v != view;
            *v = view;
            changed
        });
    }

    pub fn join(&self, id: u64, name: &str) {
        let mut s = self.state.lock();
        s.names.insert(id, name.to_string());
        self.publish(&s);
    }

    pub fn leave(&self, id: u64) {
        let mut s = self.state.lock();
        s.names.remove(&id);
        if s.holder == Some(id) {
            s.holder = None;
            s.busy = false;
        }
        self.publish(&s);
    }

    /// Whether guest `id`'s input goes to the computer (at `now`). `busy`: it holds keys or
    /// buttons down after this input.
    pub fn allow(&self, id: u64, intent: Intent, busy: bool, now: Instant) -> bool {
        let mut s = self.state.lock();
        let allowed = match s.holder {
            Some(h) if h == id => true,
            Some(_) if intent == Intent::Follow => false,
            Some(_) if s.busy || now.saturating_duration_since(s.last_input) < HANDOVER => false,
            None if intent == Intent::Follow => false,
            _ => {
                tracing::info!("{} has control", s.names.get(&id).map_or("a guest", |n| n.as_str()));
                s.holder = Some(id);
                self.publish(&s);
                true
            }
        };
        if allowed {
            s.last_input = now;
            s.busy = busy;
        }
        allowed
    }

    /// Whether guest `id` has control.
    pub fn holds(&self, id: u64) -> bool {
        self.state.lock().holder == Some(id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_at_a_time() {
        let f = Floor::new();
        let rx = f.watch();
        f.join(1, "alice");
        f.join(2, "bob");
        let t0 = Instant::now();
        // moves alone take nothing
        assert!(!f.allow(1, Intent::Follow, false, t0));
        assert_eq!(rx.borrow().holder, None);
        // a click takes it when free
        assert!(f.allow(1, Intent::Take, false, t0));
        assert_eq!(rx.borrow().holder, Some((1, "alice".into())));
        assert_eq!(rx.borrow().guests, 2);
        // bob cannot while alice is active
        assert!(!f.allow(2, Intent::Take, false, t0 + Duration::from_millis(500)));
        assert!(!f.allow(2, Intent::Follow, false, t0 + Duration::from_secs(5)));
        // alice keeps moving: still active
        assert!(f.allow(1, Intent::Follow, false, t0 + Duration::from_millis(1500)));
        assert!(!f.allow(2, Intent::Take, false, t0 + Duration::from_millis(3000)));
        // idle long enough: bob takes over
        assert!(f.allow(2, Intent::Take, false, t0 + Duration::from_millis(3600)));
        assert!(f.holds(2) && !f.holds(1));
        assert!(!f.allow(1, Intent::Follow, false, t0 + Duration::from_millis(3700)));
    }

    #[test]
    fn never_while_something_is_held() {
        let f = Floor::new();
        f.join(1, "alice");
        f.join(2, "bob");
        let t0 = Instant::now();
        assert!(f.allow(1, Intent::Take, true, t0)); // a drag starts
        assert!(!f.allow(2, Intent::Take, false, t0 + Duration::from_secs(30)));
        assert!(f.allow(1, Intent::Follow, false, t0 + Duration::from_secs(31))); // released
        assert!(f.allow(2, Intent::Take, false, t0 + Duration::from_secs(34)));
    }

    #[test]
    fn leaving_frees_it() {
        let f = Floor::new();
        let rx = f.watch();
        f.join(1, "alice");
        f.join(2, "bob");
        let t0 = Instant::now();
        assert!(f.allow(1, Intent::Take, true, t0));
        f.leave(1);
        assert_eq!(*rx.borrow(), FloorView { holder: None, guests: 1 });
        assert!(f.allow(2, Intent::Take, false, t0));
    }
}
