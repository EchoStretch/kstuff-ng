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

    def test_no_live_hook_unload(self):
        self.assertIn("for(;;)", MAIN)
        self.assertIn("sleep(1);", MAIN)
        self.assertNotIn("pthread_cancel(", M)
        self.assertNotIn("pthread_cancel(", S)

if __name__ == "__main__":
    unittest.main()
