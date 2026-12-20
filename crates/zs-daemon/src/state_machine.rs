//! Finite State Machine (`IDLE -> ARMING -> ISOLATED -> RESTORING`) with Smart Launcher-Stub
//! Child Tracking (e.g., `PlayRDR2.exe` -> `RDR2.exe`).

use crate::etw_monitor::ProcessLifecycleEvent;
use std::collections::HashMap;
use std::time::{Duration, Instant};
use tracing::info;
use zs_common::ipc::{DaemonState, IsolationTier};
use zs_common::normalize_exe_name;
use zs_common::profiles::{GameProfile, ProfileStore, TargetMatch};
use zs_common::ruleset::RulesetIndex;

#[derive(Debug, Clone)]
struct PendingStub {
    expected_profile: GameProfile,
    launched_at: Instant,
}

/// Active isolation session metadata tracked while in `ISOLATED`.
#[derive(Debug, Clone)]
pub struct ActiveSession {
    pub target_pid: u32,
    pub target_exe: String,
    pub display_name: String,
    pub tier: IsolationTier,
    pub started_at: Instant,
}

/// Deterministic single-owner state machine coordinating target detection and isolation lifecycle.
pub struct IsolationStateMachine {
    state: DaemonState,
    active_session: Option<ActiveSession>,
    pending_stubs: HashMap<u32, PendingStub>,
}

/// High-level transition action emitted by the FSM so the daemon can invoke OS actuators.
#[derive(Debug, Clone)]
pub enum StateAction {
    None,
    ArmTarget {
        pid: u32,
        exe_path: String,
        display_name: String,
        tier: IsolationTier,
    },
    MidSessionProcessSpawned {
        pid: u32,
        image_name: String,
    },
    RestoreSession {
        previous: ActiveSession,
    },
}

impl IsolationStateMachine {
    pub fn new() -> Self {
        Self {
            state: DaemonState::Idle,
            active_session: None,
            pending_stubs: HashMap::new(),
        }
    }

    #[cfg(test)]
    pub fn state(&self) -> DaemonState {
        self.state
    }

    /// Process an incoming kernel ETW process lifecycle event and return the resulting state action.
    pub fn on_process_event(
        &mut self,
        event: &ProcessLifecycleEvent,
        profiles: &ProfileStore,
        ruleset: &RulesetIndex,
    ) -> StateAction {
        // Expire stale launcher stubs older than 60 seconds.
        self.pending_stubs
            .retain(|_, stub| stub.launched_at.elapsed() < Duration::from_secs(60));

        match event {
            ProcessLifecycleEvent::Started {
                pid,
                parent_pid,
                image_name,
            } => self.handle_started(*pid, *parent_pid, image_name, profiles, ruleset),
            ProcessLifecycleEvent::Stopped { pid } => self.handle_stopped(*pid),
        }
    }

    fn handle_started(
        &mut self,
        pid: u32,
        parent_pid: u32,
        image_name: &str,
        profiles: &ProfileStore,
        ruleset: &RulesetIndex,
    ) -> StateAction {
        let exe_lower = normalize_exe_name(image_name);

        // If already isolated, report mid-session spawns (e.g., Adobe/Windows updaters waking up)
        // so Phase 2 can immediately EcoQoS/freeze them.
        if self.state == DaemonState::Isolated {
            return StateAction::MidSessionProcessSpawned {
                pid,
                image_name: image_name.to_string(),
            };
        }

        if self.state != DaemonState::Idle {
            return StateAction::None;
        }

        // Check if this child was spawned by a pending launcher stub (e.g., PlayRDR2.exe -> RDR2.exe).
        if let Some(stub) = self.pending_stubs.get(&parent_pid).cloned() {
            if stub
                .expected_profile
                .exe_name
                .eq_ignore_ascii_case(&exe_lower)
            {
                info!(
                    pid,
                    parent_pid,
                    target = %stub.expected_profile.display_name,
                    "Smart Launcher-Stub promoted to real target process"
                );
                self.pending_stubs.remove(&parent_pid);
                return self.begin_arming(
                    pid,
                    image_name.to_string(),
                    stub.expected_profile.display_name,
                    stub.expected_profile.tier,
                );
            }
        }

        // Match against direct user profiles, launcher stubs, or watched game folders.
        match profiles.match_launched_process(image_name, &ruleset.folder_watch_ignored_exes) {
            Some(TargetMatch::DirectProfile(profile)) => self.begin_arming(
                pid,
                image_name.to_string(),
                profile.display_name,
                profile.tier,
            ),
            Some(TargetMatch::LauncherStub {
                stub_exe,
                expected_profile,
            }) => {
                info!(
                    pid,
                    stub = %stub_exe,
                    waiting_for = %expected_profile.exe_name,
                    "Launcher stub detected; watching for child game executable"
                );
                self.pending_stubs.insert(
                    pid,
                    PendingStub {
                        expected_profile,
                        launched_at: Instant::now(),
                    },
                );
                StateAction::None
            }
            Some(TargetMatch::WatchedFolder {
                folder_rule,
                exe_name,
                exe_path,
            }) => self.begin_arming(pid, exe_path, exe_name, folder_rule.default_tier),
            None => StateAction::None,
        }
    }

    fn handle_stopped(&mut self, pid: u32) -> StateAction {
        if self.state == DaemonState::Isolated {
            if let Some(ref session) = self.active_session {
                if session.target_pid == pid {
                    self.state = DaemonState::Restoring;
                    let previous = self.active_session.take().expect("active session present");
                    self.state = DaemonState::Idle;
                    return StateAction::RestoreSession { previous };
                }
            }
        }
        StateAction::None
    }

    fn begin_arming(
        &mut self,
        pid: u32,
        exe_path: String,
        display_name: String,
        tier: IsolationTier,
    ) -> StateAction {
        self.state = DaemonState::Arming;
        self.active_session = Some(ActiveSession {
            target_pid: pid,
            target_exe: exe_path.clone(),
            display_name: display_name.clone(),
            tier,
            started_at: Instant::now(),
        });
        self.state = DaemonState::Isolated;
        StateAction::ArmTarget {
            pid,
            exe_path,
            display_name,
            tier,
        }
    }
}

impl Default for IsolationStateMachine {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn launcher_stub_promotes_to_rdr2_and_restores_on_exit() {
        let rules = RulesetIndex::load_embedded().expect("rules");
        let mut profiles = ProfileStore::default();
        profiles.add_manual_exe(
            "Red Dead Redemption 2",
            r"D:\Games\RDR2\RDR2.exe",
            IsolationTier::Aggressive,
        );
        profiles.profiles[0]
            .launcher_stubs
            .push("playrdr2.exe".to_string());

        let mut fsm = IsolationStateMachine::new();
        assert_eq!(fsm.state(), DaemonState::Idle);

        // 1. Launcher stub spawns
        let act1 = fsm.on_process_event(
            &ProcessLifecycleEvent::Started {
                pid: 5000,
                parent_pid: 1000,
                image_name: r"D:\Games\RDR2\PlayRDR2.exe".to_string(),
            },
            &profiles,
            &rules,
        );
        assert!(matches!(act1, StateAction::None));
        assert_eq!(fsm.state(), DaemonState::Idle);

        // 2. Real RDR2.exe spawns from stub
        let act2 = fsm.on_process_event(
            &ProcessLifecycleEvent::Started {
                pid: 5100,
                parent_pid: 5000,
                image_name: r"D:\Games\RDR2\RDR2.exe".to_string(),
            },
            &profiles,
            &rules,
        );
        assert!(matches!(act2, StateAction::ArmTarget { pid: 5100, .. }));
        assert_eq!(fsm.state(), DaemonState::Isolated);

        // 3. Stub exits — must NOT restore because real game PID 5100 is still running!
        let act3 = fsm.on_process_event(
            &ProcessLifecycleEvent::Stopped { pid: 5000 },
            &profiles,
            &rules,
        );
        assert!(matches!(act3, StateAction::None));
        assert_eq!(fsm.state(), DaemonState::Isolated);

        // 4. Real RDR2.exe exits — triggers RestoreSession immediately
        let act4 = fsm.on_process_event(
            &ProcessLifecycleEvent::Stopped { pid: 5100 },
            &profiles,
            &rules,
        );
        assert!(matches!(act4, StateAction::RestoreSession { .. }));
        assert_eq!(fsm.state(), DaemonState::Idle);
    }
}
