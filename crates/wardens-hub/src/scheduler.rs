//! The 1 s tick (D7.0): every `tick`, each live worker re-checks its timeouts.
use tokio::time::MissedTickBehavior;

use crate::AppState;
use crate::worker::ElectionCmd;

pub(crate) async fn run(app: AppState) {
    let mut interval = tokio::time::interval(app.config.timeouts.tick);
    interval.set_missed_tick_behavior(MissedTickBehavior::Skip);
    loop {
        tokio::select! {
            biased;
            _ = app.dead.wait() => return,
            _ = interval.tick() => {
                for h in app.worker_handles() {
                    let _ = h.cmds.try_send(ElectionCmd::Tick);
                }
            }
        }
    }
}
