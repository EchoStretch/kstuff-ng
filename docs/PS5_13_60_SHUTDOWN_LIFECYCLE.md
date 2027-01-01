# PS5 13.60 full-shutdown guard

## Field report — 2026-12-25

The user reports that the issue recurred after the earlier positive test. During full shutdown the console appeared to turn back on for about two seconds and then turn off again. The paired DualSense could not start it. After pressing the console power button, startup appeared to stop briefly before the console booted normally. No on-screen error was reported.

The user first noticed the issue after updating to kstuff-ng v1.05. The exact ELF used for this recurrence, the physical indicator sequence and system logs have not been verified. The cause remains unconfirmed. Host tests and SDK compilation do not validate physical power transitions.

## Revised diagnosis — 2026-12-25

Comparison of kstuff-ng v1.04, v1.05 and this fork added two facts:

- v1.05 merged `beb7ff0` (PR #68), which allows `MAIN_ON_STANDBY` (500)
  resume and adds a bounded non-awake gate denial. Upstream issue #85 reports
  a Rest Mode regression on 13.60 after that update.
- The previous guard only watched `SceSystemStateMgrInfo` state 100
  (`SHUTDOWN_ON_GOING`). It ignored `SceSystemStateMgrStatus` request bits and
  skipped the cleanup that v1.04 performed on non-working states.

This revision closes both gaps while keeping the Rest Mode path from PR #68.

## Problem

After upgrading to kstuff-ng v1.05, a firmware-13.60 user reported that the
DualSense sometimes no longer powers on the console after normal shutdown,
although the physical power button works. This is correlated with the update;
it does **not** establish root cause.

The OS state flag `SceSystemStateMgrInfo` uses low-state **100**
(`SHUTDOWN_ON_GOING`) for full power-off. This is distinct from suspend-going
(300), connected standby (500) and working (1000). The state value can change
late; `SceSystemStateMgrStatus` reports turn-off (`0x100`), reboot (`0x200`),
enter-standby (`0x400`) and ShellUI shutdown-in-progress (`0x200000`) request
bits earlier. v1.05 treats state 500 as awake so that Connected Standby
(`BG_DAILY_CHECK`) can service `forceResumeAllApps()`. That makes an explicit
shutdown request the only reliable way to tell full power-off from rest when
the state is still 500 or 1000.

## Safeguard

- Poll both `SceSystemStateMgrInfo` and `SceSystemStateMgrStatus`. Full
  shutdown/reboot is recognised from state 100, `TURN_OFF_REQUEST`,
  `REBOOT_REQUEST`, or `SHELLUI_SHUTDOWN_IN_PROGRESS` without a standby
  request or `MAIN_ON_STANDBY`. If the status flag is unavailable, the
  monitor falls back to the state value alone.
- On the first shutdown observation, close FPKG readiness and release the
  persistent A53 transport **once** (`power_monitor_fail_closed(monitor, 0)`),
  then park. This is the cleanup v1.04 performed on non-working states. The
  parked monitor starts no further A53 transaction, mount work or
  security-flag change during power-off.
- Answer an outstanding ShellCore gate request with FAILED + ACK + IDLE
  (without any A53 or mount work), instead of leaving ShellCore waiting up
  to the 60-second resume timeout. A stale READY answer is never kept.
- The ShellUI watcher avoids new remote patches while the shutdown flag is
  set; it checks before and after the shared kernel R/W lock and closes its
  process event queue while quiescing. The shutdown flag remains latched if
  the event handle is lost or another non-working state follows. A confirmed
  WORKING (1000) observation, or an explicit rest-mode standby request, lifts
  the latch.
- Rest mode (`ENTER_STANDBY_REQUEST` / `MAIN_ON_STANDBY`) keeps the existing
  suspend/resume gates and the PR #68 `BG_DAILY_CHECK` resume path unchanged.
- Hooks and resident code are **never unloaded** by a generic signal: the
  kernel or ShellCore may still hold references to their memory.
- Before resident hooks are installed, both flags are checked. If full
  shutdown or reboot is already in progress, installation is refused.
- During boot (`INITIALIZING`, 10), the monitor keeps readiness closed without
  writing it and does not expect a resume request. It installs the patch once
  `WORKING` is reached. A boot-time `FPKG_RESUME_REQUEST` waits for the first
  awake state instead of being denied with EIO by the PR #68 grace timer. The
  grace denial applies only after an awake state has been observed.
- klog reports `lifecycle: SHUTDOWN_ON_GOING`,
  `lifecycle: left SHUTDOWN_ON_GOING` and `state=%u status=0x%llx
  pattern=0x%llx`. These are observations, not proof of completed power-off or
  controller-wake compatibility.

## Limits

This is a precautionary hardening change. A sustained hardware fix has not
been verified. The guard and cleanup need at least one successful state/status
poll while the OS is still running; a sudden power cut, blocked scheduler, OS
panic, or state loss before that observation cannot be handled. The one-shot
cleanup is best-effort and is not retried during shutdown. After shutdown has
been seen, read/open failures do not re-enable FPKG operations.
The native ShellCore suspend/resume wrapper and its bounded timeouts remain
unchanged. Pending requests observed after full shutdown began are completed
as FAILED, never as READY; do not make the hook fail open without evidence
that retained mount contexts are safe.
SDK compilation and static tests cannot validate physical shutdown.

For isolated PS5 13.60 qualification, preserve a known-working ELF for
rollback. The preview ELF published on 2026-12-24 does not contain this
revision. With other payload versions unchanged, test full shutdown (with and
without a retained FPKG mount), rest mode and `BG_DAILY_CHECK` resume,
front-button cold boot, controller-button power-on and the brief power-on
symptom. Record klog `manager: state=... status=...` transitions and
differentiate an actual failed power-off from a finished shutdown followed by
controller wake failure. Do not autodeploy a candidate until those cycles are
verified.

## Follow-up hardening (2026-12-20)

- Preflight `SceSystemStateMgrInfo` before the resident gate and kernel hooks
  are installed. If the OS already reports state 100, abort the installation
  without adding kernel/ShellCore hooks. The 2026-12-25 revision extends this
  check to `SceSystemStateMgrStatus` and reboot requests.
- On monitor initialization, recognize an already active shutdown before
  performing generic non-working A53 cleanup; keep readiness fail-closed.
- Distinguish a **recoverable pthread startup failure** (return +1, main
  thread becomes the FPKG gate consumer) from a **fatal readiness error**
  (return -1, no unqualified monitor). The resident must not exit after hooks
  were installed. This change only affects rare error paths, not regular
  startup in WORKING/MAIN_ON_STANDBY.
- No new firmware offsets or arbitrary kernel callbacks were introduced.

## Follow-up: watcher event-wait responsiveness

The ShellUI watcher used to block indefinitely in `kevent()` when no patch
retry was pending. It now wakes at most once per second to observe the
process-local shutdown state. Critically, an idle timeout **does not**
perform `find_pid()`, retaining the previous no-1-Hz-discovery optimization.
The shutdown guard is also rechecked immediately after `kevent()` returns,
before processing stale process events.

An orphaned pending completion is explicitly marked FAILED rather than
risking a stale READY response on shutdown. This path touches only the
userland named event flag; it does not attempt kernel/A53 teardown.

## Follow-up: skip readiness control write after initial shutdown detection

If the very first monitor state sample already reports `SHUTDOWN_ON_GOING`
(or a shutdown/reboot status bit), do not call `publish_ready(0)`: the
installed core starts with FPKG readiness closed, and publishing OFF again
would make an unnecessary kernel control transaction during console power-off.
The same rule applies while the OS is still `INITIALIZING`. A later confirmed
awake state revalidates and publishes FPKG readiness using the normal path.
