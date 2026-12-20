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
        self.assertIn("SYSTEM_STATE_SHUTDOWN_ON_GOING = 100U", M)
        self.assertIn("SYSTEM_STATE_MAIN_ON_STANDBY = 500U", M)
        self.assertIn("SYSTEM_STATE_WORKING = 1000U", M)
        allows = M.split("static int system_state_allows_fpkg(", 1)[1].split("}", 1)[0]
        self.assertNotIn("SYSTEM_STATE_SHUTDOWN_ON_GOING", allows)

    def test_monitor_bypasses_gate_and_a53_on_power_off(self):
        x = M.split("static void *power_monitor_main(", 1)[1]
        branch = x.split("if(shutting_down)", 1)[1].split("if(was_shutting_down)", 1)[0]
        self.assertIn("continue;", branch)
        self.assertIn("__atomic_store_n(&g_shutdown_in_progress", x)
        self.assertLess(x.index("__atomic_store_n(&g_shutdown_in_progress"),
                        x.index("if(shutting_down)"))
        self.assertLess(x.index("if(shutting_down)"),
                        x.index("poll_power_gate_request(monitor, working, state)"))
        self.assertNotIn("fpkg_manager_suspend(", branch)
        self.assertNotIn("poll_power_gate_request(", branch)
        self.assertNotIn("restore_fpkg_ready(", branch)
        self.assertNotIn("a53_transport_", branch)
        self.assertIn("int shutting_down = state == SYSTEM_STATE_SHUTDOWN_ON_GOING", x)
        self.assertIn("(was_shutting_down && state != SYSTEM_STATE_WORKING)", x)
        lost = x.split("if(open_system_state_flag(&monitor->event_flag, &pattern))", 1)[1]
        lost = lost.split("unsigned state = system_state(pattern)", 1)[0]
        self.assertEqual(lost.count("if(!fpkg_manager_shutting_down())"), 2)
        self.assertEqual(lost.count("power_monitor_fail_closed(monitor, 0)"), 2)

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
        self.assertIn("system_state(initial_pattern) == SYSTEM_STATE_SHUTDOWN_ON_GOING", prepare)
        self.assertLess(prepare.index("system_state(initial_pattern)"),
                        prepare.index("resolve_fpkg_kekcall_target()"))
        self.assertIn("sceKernelCloseEventFlag(initial_state_flag)", prepare)

    def test_startup_quiesces_and_distinguishes_fallback_from_fatal(self):
        startup = M.split("int fpkg_manager_start_power_monitor(void)", 1)[1]
        self.assertIn("initial_state == SYSTEM_STATE_SHUTDOWN_ON_GOING", startup)
        self.assertLess(startup.index("initial_state == SYSTEM_STATE_SHUTDOWN_ON_GOING"),
                        startup.index("power_monitor_fail_closed(&g_power_monitor, 1)"))
        self.assertIn("if(!fpkg_manager_shutting_down() && publish_ready(0))", startup)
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
