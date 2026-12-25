# PS5 13.60 full-shutdown guard — 2026-12-20

## Field report — 2026-12-25

The user reports that the issue recurred after the earlier positive test. During full shutdown the console appeared to turn back on for about two seconds and then turn off again. The paired DualSense could not start it. After pressing the console power button, startup appeared to stop briefly before the console booted normally. No on-screen error was reported.

The user first noticed the issue after updating to kstuff-ng v1.05. The exact ELF used for this recurrence, the physical indicator sequence and system logs have not been verified. The cause remains unconfirmed. Host tests and SDK compilation do not validate physical power transitions.

## Problem

After upgrading to kstuff-ng v1.05, a firmware-13.60 user reported that the
DualSense sometimes no longer powers on the console after normal shutdown,
although the physical power button works. This is correlated with the update;
it does **not** establish root cause.

The OS state flag `SceSystemStateMgrInfo` uses low-state **100**
(`SHUTDOWN_ON_GOING`) for full power-off. This is distinct from suspend-going
(300), connected standby (500) and working (1000). The generic non-working
branch of the FPKG monitor previously could enter `fpkg_manager_suspend()`
during state 100 and invoke the A53 transport shutdown in the power transition.

## Safeguard

- On observation of state 100, atomically publish a process-local shutdown
  flag and park the FPKG power monitor without touching A53, retained FPKG
  mounts or security flags. An outstanding ShellCore gate request is
  answered with FAILED + ACK + IDLE (without any A53 or mount work), instead
  of leaving ShellCore waiting up to the 60-second resume timeout.
- The ShellUI watcher avoids new remote patches while this flag is set; it
  checks before and after the shared kernel R/W lock and closes its process
  event queue while quiescing. The shutdown flag remains latched if the
  event handle is lost or another non-working state follows. Only a confirmed
  WORKING (1000) observation clears the flag after a cancelled shutdown.
- Existing suspend/resume gates for 300/500/1000 are unchanged.
- Hooks and resident code are **never unloaded** by a generic signal: the
  kernel or ShellCore may still hold references to their memory.
- klog reports `lifecycle: SHUTDOWN_ON_GOING` and
  `lifecycle: left SHUTDOWN_ON_GOING`. These are state observations, not proof
  of completed power-off or controller-wake compatibility.

## Limits

This was initially implemented as precautionary hardening. On
2026-12-23, the PS5 13.60 user reported that the updated build had been
tested and was working. Detailed test logs and independent reproduction of
the original wake issue were not provided, so this is a positive field
report, not proof of root cause or comprehensive hardware validation.

The guard needs an initial successful state-100 poll; a sudden power cut,
blocked scheduler, OS panic, or state loss before that observation cannot be
handled. After state 100 has been seen, subsequent read/open failures do not
re-enable FPKG operations.
The native ShellCore suspend/resume wrapper and its bounded timeouts remain
unchanged. Only pending requests observed after full shutdown began are
completed as FAILED, never as READY; do not make the hook fail open without
evidence that retained mount contexts are safe.
SDK compilation and static tests cannot validate physical shutdown.

For isolated PS5 13.60 qualification, preserve a known-working ELF for
rollback. With other payload versions unchanged, test normal shutdown,
front-button cold boot, controller-button power-on and rest/resume. Record
klog state transitions and differentiate an actual failed power-off from a
finished shutdown followed by controller wake failure. Do not autodeploy a
candidate until those cycles are verified.

## Follow-up hardening

- Preflight `SceSystemStateMgrInfo` before the resident gate and kernel hooks
  are installed. If the OS already reports state 100, abort the installation
  without adding kernel/ShellCore hooks.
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

If the very first monitor state sample already reports `SHUTDOWN_ON_GOING`,
do not call `publish_ready(0)`: the installed core starts with FPKG readiness
closed, and publishing OFF again would make an unnecessary kernel control
transaction during console power-off. A later confirmed WORKING state
revalidates and publishes FPKG readiness using the normal path.
