//! Clipboard handoff mechanism (D10): the broker copies a secret to the
//! session clipboard, schedules a bounded auto-clear, and returns nothing of
//! its value to the agent. The paste is the deliberate human moment; the
//! auto-clear bounds the exposure window.
//!
//! Honest residual (recorded in D10): until cleared, the clipboard content
//! is readable by other apps in the session — NeverDisclose holds for the
//! broker's return path, not for the clipboard itself. The clear window is
//! the bound; a failed clear is logged, and the next fill or session end
//! bounds it further.
//!
//! Mechanism boundary: [`ClipboardMechanism`] is the seam unit tests inject
//! (in-memory recorder); deployment uses [`SessionClipboard`], which spawns
//! the session's clipboard tool (wl-copy on Wayland, xclip on X11). The
//! daemon starts without a graphical session — AppFill then fails honestly
//! at handoff time rather than at startup.

use std::io::Write;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use crate::error::CapbrokerError;

/// The clipboard mechanism seam. `Send + Sync` so the handoff can share one
/// instance across clearer threads.
pub trait ClipboardMechanism: Send + Sync {
    /// Place `text` on the clipboard, replacing prior content.
    fn set(&self, text: &str) -> Result<(), CapbrokerError>;
    /// Empty the clipboard.
    fn clear(&self) -> Result<(), CapbrokerError>;
}

/// Deployment mechanism: spawn the session's clipboard tool. Detection is
/// per-operation (the daemon's environment is fixed at spawn, but honest
/// failure beats a startup-time guess): Wayland via `wl-copy`, X11 fallback
/// via `xclip`. Empty payload clears (both tools accept empty stdin).
pub struct SessionClipboard;

impl ClipboardMechanism for SessionClipboard {
    fn set(&self, text: &str) -> Result<(), CapbrokerError> {
        self.run_tool(text.as_bytes())
    }

    fn clear(&self) -> Result<(), CapbrokerError> {
        self.run_tool(b"")
    }
}

impl SessionClipboard {
    fn run_tool(&self, payload: &[u8]) -> Result<(), CapbrokerError> {
        let (mut cmd, label) = if std::env::var_os("WAYLAND_DISPLAY").is_some() {
            let mut c = Command::new("wl-copy");
            c.stdin(Stdio::piped());
            (c, "wl-copy")
        } else if std::env::var_os("DISPLAY").is_some() {
            let mut c = Command::new("xclip");
            c.args(["-selection", "clipboard"]);
            c.stdin(Stdio::piped());
            (c, "xclip")
        } else {
            return Err(CapbrokerError::Denied(
                "no clipboard session available (WAYLAND_DISPLAY/DISPLAY unset); \
                 AppFill handoff requires a graphical session"
                    .into(),
            ));
        };
        let mut child = cmd
            .spawn()
            .map_err(|e| CapbrokerError::Adapter(format!("{label} spawn failed: {e}")))?;
        let mut stdin = child
            .stdin
            .take()
            .ok_or_else(|| CapbrokerError::Internal("piped stdin missing".into()))?;
        stdin
            .write_all(payload)
            .map_err(|e| CapbrokerError::Adapter(format!("{label} stdin write failed: {e}")))?;
        drop(stdin); // EOF — the tool processes the payload and exits.
        let status = child
            .wait()
            .map_err(|e| CapbrokerError::Adapter(format!("{label} wait failed: {e}")))?;
        if !status.success() {
            return Err(CapbrokerError::Adapter(format!(
                "{label} exited with {status}"
            )));
        }
        Ok(())
    }
}

/// Bounded auto-clear handoff. Each fill increments a generation counter;
/// the clearer thread fires only if its generation is still current, so an
/// overlapping fill never gets its fresh secret cleared early by a stale
/// timer (and a stale clear can never wipe a newer one).
pub struct ClipboardHandoff {
    mechanism: Arc<dyn ClipboardMechanism>,
    generation: Arc<AtomicU64>,
    clear_after: Duration,
}

impl ClipboardHandoff {
    pub fn new(mechanism: Arc<dyn ClipboardMechanism>, clear_after: Duration) -> Self {
        Self {
            mechanism,
            generation: Arc::new(AtomicU64::new(0)),
            clear_after,
        }
    }

    /// Validate UTF-8 (the text clipboard carries text), place the secret,
    /// and schedule the auto-clear. Returns only after the set succeeded —
    /// a failed set spawns no clearer (nothing is on the clipboard).
    pub fn handoff(&self, secret: &[u8]) -> Result<(), CapbrokerError> {
        let text = std::str::from_utf8(secret).map_err(|_| {
            CapbrokerError::Denied(
                "secret is not valid UTF-8; the text clipboard cannot carry it".into(),
            )
        })?;
        self.mechanism.set(text)?;

        let gen = self.generation.fetch_add(1, Ordering::SeqCst) + 1;
        let generation = Arc::clone(&self.generation);
        let mechanism = Arc::clone(&self.mechanism);
        let delay = self.clear_after;
        std::thread::Builder::new()
            .name("clipboard-clear".into())
            .spawn(move || {
                std::thread::sleep(delay);
                if generation.load(Ordering::SeqCst) == gen {
                    if let Err(e) = mechanism.clear() {
                        // Not fatal: the next fill's clear or session end
                        // bounds the exposure. Logged, never silent.
                        tracing::warn!(
                            error = %e,
                            "clipboard auto-clear failed; secret remains until next fill"
                        );
                    }
                }
            })
            .map_err(|e| {
                CapbrokerError::Internal(format!("clipboard clear thread spawn failed: {e}"))
            })?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// In-memory recorder: captures sets, counts clears, optionally fails.
    struct MockClipboard {
        sets: Mutex<Vec<String>>,
        clears: AtomicU64,
        fail_set: AtomicBool,
    }

    impl MockClipboard {
        fn new() -> Arc<Self> {
            Arc::new(Self {
                sets: Mutex::new(Vec::new()),
                clears: AtomicU64::new(0),
                fail_set: AtomicBool::new(false),
            })
        }
    }

    use std::sync::atomic::AtomicBool;
    use std::sync::Mutex;

    impl ClipboardMechanism for MockClipboard {
        fn set(&self, text: &str) -> Result<(), CapbrokerError> {
            if self.fail_set.load(Ordering::SeqCst) {
                return Err(CapbrokerError::Adapter("mock set failure".into()));
            }
            self.sets.lock().unwrap().push(text.to_string());
            Ok(())
        }

        fn clear(&self) -> Result<(), CapbrokerError> {
            self.clears.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }
    }

    #[test]
    fn test_handoff_sets_then_auto_clears() {
        let mock = MockClipboard::new();
        let handoff = ClipboardHandoff::new(Arc::clone(&mock) as _, Duration::from_millis(30));
        handoff.handoff(b"hunter2").unwrap();
        assert_eq!(*mock.sets.lock().unwrap(), vec!["hunter2".to_string()]);
        assert_eq!(mock.clears.load(Ordering::SeqCst), 0, "not cleared yet");
        std::thread::sleep(Duration::from_millis(200));
        assert_eq!(mock.clears.load(Ordering::SeqCst), 1, "auto-clear fired");
    }

    #[test]
    fn test_overlapping_fill_only_latest_is_cleared() {
        // Two fills inside one window: the stale clearer must skip (its
        // generation is no longer current), so the fresh secret survives
        // until its own timer — and exactly one clear happens.
        let mock = MockClipboard::new();
        let handoff = ClipboardHandoff::new(Arc::clone(&mock) as _, Duration::from_millis(60));
        handoff.handoff(b"first").unwrap();
        handoff.handoff(b"second").unwrap();
        std::thread::sleep(Duration::from_millis(300));
        assert_eq!(
            *mock.sets.lock().unwrap(),
            vec!["first".to_string(), "second".to_string()]
        );
        assert_eq!(
            mock.clears.load(Ordering::SeqCst),
            1,
            "only the current generation clears"
        );
    }

    #[test]
    fn test_non_utf8_secret_rejected_without_touching_clipboard() {
        let mock = MockClipboard::new();
        let handoff = ClipboardHandoff::new(Arc::clone(&mock) as _, Duration::from_millis(10));
        let err = handoff.handoff(&[0xff, 0xfe]).unwrap_err();
        assert!(err.to_string().contains("UTF-8"), "{err}");
        std::thread::sleep(Duration::from_millis(50));
        assert!(mock.sets.lock().unwrap().is_empty());
        assert_eq!(mock.clears.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn test_failed_set_spawns_no_clearer() {
        let mock = MockClipboard::new();
        mock.fail_set.store(true, Ordering::SeqCst);
        let handoff = ClipboardHandoff::new(Arc::clone(&mock) as _, Duration::from_millis(10));
        assert!(handoff.handoff(b"secret").is_err());
        std::thread::sleep(Duration::from_millis(50));
        // Nothing was placed, so nothing may be cleared — and no thread ran.
        assert_eq!(mock.clears.load(Ordering::SeqCst), 0);
    }
}
