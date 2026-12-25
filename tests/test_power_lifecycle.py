"""Static PS5 power-off contracts; not a console hardware qualification."""
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
M = (ROOT / "src/fpkg/fpkg_manager.c").read_text()
H = (ROOT / "src/fpkg/fpkg_manager.h").read_text()
S = (ROOT / "src/ldr/shellui_patch.c").read_text()
MAIN = (ROOT / "src/main.c").read_text()

class FullShutdownContract(unittest.TestCase):
    def test_shutdown_distinct_from_standby(self):
        self.assertIn("SYSTEM_STATE_INITIALIZING = 10U", M)
        self.assertIn("SYSTEM_STATE_SHUTDOWN_ON_GOING = 100U", M)
        self.assertIn("SYSTEM_STATE_MAIN_ON_STANDBY = 500U", M)
        self.assertIn("SYSTEM_STATE_WORKING = 1000U", M)
        self.assertIn("SYSTEM_STATUS_TURN_OFF_REQUEST 0x100ULL", M)
        self.assertIn("SYSTEM_STATUS_REBOOT_REQUEST 0x200ULL", M)
        self.assertIn("SYSTEM_STATUS_ENTER_STANDBY_REQUEST 0x400ULL", M)
        self.assertIn("SYSTEM_STATUS_SHELLUI_SHUTDOWN_IN_PROGRESS 0x200000ULL", M)
        allows = M.split("static int system_state_allows_fpkg(", 1)[1].split("}", 1)[0]
        self.assertNotIn("SYSTEM_STATE_SHUTDOWN_ON_GOING", allows)
        self.assertNotIn("SYSTEM_STATE_SUSPEND_ON_GOING", allows)

    def test_monitor_quiesces_once_and_parks_on_power_off(self):
        x = M.split("static void *power_monitor_main(", 1)[1]
        branch = x.split("if(shutting_down)", 1)[1].split("if(was_shutting_down)", 1)[0]
        self.assertIn("continue;", branch)
        self.assertIn("__atomic_store_n(&g_shutdown_in_progress", x)
        self.assertLess(x.index("__atomic_store_n(&g_shutdown_in_progress"),
                        x.index("if(shutting_down)"))
        self.assertLess(x.index("if(shutting_down)"),
                        x.index("poll_power_gate_request(monitor, working, state)"))
        self.assertIn("if(!was_shutting_down)", branch)
        self.assertIn("power_monitor_fail_closed(monitor, 0);", branch)
        self.assertLess(branch.index("if(!was_shutting_down)"),
                        branch.index("power_monitor_fail_closed(monitor, 0);"))
        self.assertLess(branch.index("power_monitor_fail_closed(monitor, 0);"),
                        branch.index("reject_power_gate_for_shutdown(monitor);"))
        self.assertNotIn("poll_power_gate_request(", branch)
        self.assertNotIn("restore_fpkg_ready(", branch)
        self.assertNotIn("a53_transport_", branch)
        self.assertIn("int shutting_down = full_shutdown ||", x)
        self.assertIn("monitor->shutdown_from_state100", x)
        lost = x.split("if(open_system_state_flag(&monitor->event_flag, &pattern))", 1)[1]
        lost = lost.split("unsigned state = system_state(pattern)", 1)[0]
        self.assertEqual(lost.count("if(!fpkg_manager_shutting_down())"), 2)
        self.assertEqual(lost.count("power_monitor_fail_closed(monitor, 0)"), 2)

    def test_status_bits_cover_shutdown_and_keep_rest_path(self):
        helper = M.split("static int system_status_requests_full_shutdown(", 1)[1]
        helper = helper.split("static int open_named_state_flag", 1)[0]
        self.assertIn("SYSTEM_STATE_SHUTDOWN_ON_GOING", helper)
        self.assertIn("SYSTEM_STATUS_TURN_OFF_REQUEST", helper)
        self.assertIn("SYSTEM_STATUS_REBOOT_REQUEST", helper)
        self.assertIn("SYSTEM_STATUS_SHELLUI_SHUTDOWN_IN_PROGRESS", helper)
        self.assertIn("SYSTEM_STATE_MAIN_ON_STANDBY", helper)
        self.assertIn("!system_status_requests_standby(status)", helper)
        standby = M.split("static int system_status_requests_standby(", 1)[1]
        standby = standby.split("/* Full power-off", 1)[0]
        self.assertIn("SYSTEM_STATUS_ENTER_STANDBY_REQUEST", standby)
        self.assertIn("SYSTEM_STATUS_TURN_OFF_REQUEST", standby)
        x = M.split("static void *power_monitor_main(", 1)[1]
        self.assertIn("open_system_status_flag(&monitor->status_flag, &status)", x)
        self.assertIn("int standby_request = system_status_requests_standby(status);", x)
        self.assertIn("int full_shutdown = system_status_requests_full_shutdown(state, status);", x)
        self.assertIn("int working = system_state_allows_fpkg(state) && !full_shutdown;", x)
        self.assertIn("state=%u status=0x%llx pattern=0x%llx", x)

    def test_ready_ack_checks_live_state_and_status(self):
        req = M.split("static void complete_resume_gate_request(", 1)[1]
        req = req.split("uint64_t result = ready ?", 1)[0]
        self.assertIn("if(!system_snapshot_allows_fpkg(monitor))", req)
        snap = M.split("static int system_snapshot_allows_fpkg(", 1)[1]
        snap = snap.split("static void complete_resume_gate_request", 1)[0]
        self.assertIn("monitor->status_flag >= 0", snap)
        self.assertIn("system_status_requests_full_shutdown(state, status)", snap)

    def test_boot_initializing_waits_for_working_and_does_not_deny_resume(self):
        startup = M.split("int fpkg_manager_start_power_monitor(void)", 1)[1]
        self.assertIn("initial_state == SYSTEM_STATE_INITIALIZING", startup)
        self.assertIn("initial_state != SYSTEM_STATE_INITIALIZING", startup)
        self.assertIn("power_monitor_fail_closed(&g_power_monitor, 0);", startup)
        wait = M.split("if(request == FPKG_RESUME_REQUEST && !working)", 1)[1]
        wait = wait.split("/* Give OnResume", 1)[0]
        self.assertIn("if(!monitor->awake_seen)", wait)
        self.assertIn("return;", wait)
        self.assertIn("FPKG_RESUME_NONAWAKE_GRACE_POLLS", M)
        x = M.split("static void *power_monitor_main(", 1)[1]
        boot = x.split("if(!working)", 1)[1]
        boot = boot.split("else if(!monitor->security_flag_restore_pending", 1)[0]
        self.assertIn("state == SYSTEM_STATE_INITIALIZING ||", boot)
        self.assertIn("state == SYSTEM_STATE_INVALID", boot)
        self.assertIn("power_monitor_fail_closed(monitor, 0);", boot)
        self.assertIn("power_monitor_fail_closed(monitor, 1);", boot)
        self.assertIn("monitor->awake_seen = 1", x)

    def test_pending_power_gate_is_denied_during_shutdown(self):
        helper = M.split("static void reject_power_gate_for_shutdown(", 1)[1].split(
            "static int restore_sleep_security_flag(", 1)[0]
        self.assertIn("if(monitor->resume_requested)", helper)
        self.assertIn("if(monitor->completion_bits)", helper)
        self.assertIn("if(!sceKernelSetEventFlag(g_resume_gate, monitor->completion_bits))", helper)
        self.assertIn("monitor->completion_bits = 0;", helper)
        self.assertIn("FPKG_RESUME_FAILED | FPKG_RESUME_IDLE", helper)
        self.assertIn("sceKernelPollEventFlag(g_resume_gate, FPKG_POWER_REQUESTS", helper)
        self.assertIn("complete_resume_gate_request(monitor, 0)", helper)
        for forbidden in ("fpkg_manager_suspend(", "fpkg_manager_resume(",
                          "prepare_suspend_contexts(", "restore_sleep_security_flag(",
                          "clear_sleep_security_flag(", "a53_transport_",
                          "kernel_copyin(", "kernel_copyout("):
            self.assertNotIn(forbidden, helper)
        monitor = M.split("static void *power_monitor_main(", 1)[1]
        branch = monitor.split("if(shutting_down)", 1)[1].split(
            "if(was_shutting_down)", 1)[0]
        self.assertIn("reject_power_gate_for_shutdown(monitor);", branch)
        self.assertLess(branch.index("reject_power_gate_for_shutdown(monitor);"),
                        branch.index("continue;"))

    def test_reject_initial_install_if_shutdown_in_progress(self):
        prepare = M.split("int fpkg_manager_prepare_resume_gate(void)", 1)[1]
        self.assertIn("open_system_state_flag(&initial_state_flag, &initial_pattern)", prepare)
        self.assertIn("open_system_status_flag(&initial_status_flag, &initial_status)", prepare)
        self.assertIn("unsigned initial_state = have_initial_state", prepare)
        self.assertIn("system_status_requests_full_shutdown(initial_state, initial_status)", prepare)
        self.assertLess(prepare.index("system_status_requests_full_shutdown(initial_state, initial_status)"),
                        prepare.index("resolve_fpkg_kekcall_target()"))
        self.assertIn("sceKernelCloseEventFlag(initial_state_flag)", prepare)
        self.assertIn("sceKernelCloseEventFlag(initial_status_flag)", prepare)

    def test_startup_quiesces_and_distinguishes_fallback_from_fatal(self):
        startup = M.split("int fpkg_manager_start_power_monitor(void)", 1)[1]
        self.assertIn("system_status_requests_full_shutdown(initial_state, status)", startup)
        self.assertLess(startup.index("system_status_requests_full_shutdown(initial_state, status)"),
                        startup.index("power_monitor_fail_closed(&g_power_monitor, 1)"))
        self.assertIn("if(!fpkg_manager_shutting_down() &&", startup)
        self.assertIn("initial_state != SYSTEM_STATE_INITIALIZING", startup)
        self.assertLess(startup.index("system_status_requests_full_shutdown(initial_state, status)"),
                        startup.index("publish_ready(0)"))
        self.assertIn("return 1;", startup)
        self.assertIn("if(!fpkg_manager_shutting_down())", startup)
        self.assertIn("if(fpkg_monitor_rv > 0)", MAIN)
        self.assertIn("else if(fpkg_monitor_rv < 0)", MAIN)

    def test_shellui_quiesces_and_checks_both_sides_of_lock(self):
        self.assertIn("int fpkg_manager_shutting_down(void);", H)
        patch = S.split("static bool patch_new_shellui(", 1)[1]
        self.assertLess(patch.index("fpkg_manager_shutting_down()"),
                        patch.index("kstuff_krw_lock()"))
        locked = patch.index("kstuff_krw_lock()")
        self.assertLess(patch.index("if (fpkg_manager_shutting_down())", locked),
                        patch.index("kernel_get_proc(pid)", locked))
        watcher = S.split("static void *shellui_patch_thread(", 1)[1]
        self.assertLess(watcher.index("if (fpkg_manager_shutting_down())"),
                        watcher.index("kqueue()"))

    def test_shellui_wait_bounded_but_idle_scans_suppressed(self):
        watcher = S.split("static void *shellui_patch_thread(", 1)[1]
        self.assertIn("int nev = kevent(kq, NULL, 0, &event, 1, &timeout);", watcher)
        self.assertIn("if (fpkg_manager_shutting_down())\n            continue;", watcher)
        no_events = watcher.split("if (nev == 0) {", 1)[1].split(
            "if (event.flags & EV_ERROR)", 1)[0]
        self.assertIn("if (!retry_until_patched && retry_checks == 0)", no_events)
        self.assertLess(no_events.index("if (!retry_until_patched"),
                        no_events.index('find_pid("SceShellUI")'))

    def test_no_live_hook_unload(self):
        self.assertIn("for(;;)", MAIN)
        self.assertIn("sleep(1);", MAIN)
        self.assertNotIn("pthread_cancel(", M)
        self.assertNotIn("pthread_cancel(", S)

if __name__ == "__main__":
    unittest.main()
