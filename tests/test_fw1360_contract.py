"""Static firmware 13.60 compatibility checks.

These guards prevent accidental profile/timeout drift in future merges.
They are not proof of A53 correctness or of physical PS5 power transitions.
"""
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

def source(path):
    return (ROOT / path).read_text(encoding="utf-8")

class Firmware1360Contracts(unittest.TestCase):
    def test_default_firmware_policy_is_exactly_1360(self):
        makefile = source("Makefile")
        policy = source("include/fpkg-firmware-policy.h")
        self.assertIn("FPKG_FW_14_PLUS ?= 0", makefile)
        self.assertIn("FPKG_RESUME_TIMEOUT_US ?= 60000000", makefile)
        self.assertIn("#define FPKG_ENABLE_FW_14_PLUS 0", policy)
        self.assertIn("#define KSTUFF_FPKG_MAX_FIRMWARE 0x1360U", policy)

    def test_1360_core_and_shellcore_profiles_present(self):
        offsets = source("src/core/offsets.c")
        profile = source("include/fpkg-firmware-profile.h")
        self.assertIn("case 0x1360: set_offsets_1360(); break;", offsets)
        self.assertEqual(profile.count("{0x1360U,"), 1)
        self.assertIn("0x6a3450U, 0x6a3e42U, 0x6a3b6cU", profile)
        self.assertIn("FPKG_VERIFY_SUCCESS_PACKED_STACK_150", profile)
        shellcore = source("src/core/shellcore_patches/13_60.h")
        for target in ("retail", "testkit", "devkit"):
            self.assertIn("shellcore_patches_1360_" + target, shellcore)

    def test_1360_fpkg_target_and_a53_profiles(self):
        target = source("src/fpkg/fpkg_profiles.inc")
        transport = source("src/fpkg/fpkg_msgbuf_profiles.inc")
        self.assertIn('.firmware = 0x13600000U, .name = "13.60"', target)
        for console in ("RETAIL", "TESTKIT", "DEVKIT"):
            self.assertIn("0x13600000U, FPKG_TARGET_" + console + ", 64U", target)
            entries = [line for line in transport.splitlines()
                       if "FPKG_MSGBUF_ENTRY(0x13600000U, FPKG_TARGET_" +
                       console + "," in line]
            self.assertEqual(len(entries), 1)
        # Retail and devkit have different firmware-specific msgbuf offsets.
        ret = next(line for line in transport.splitlines()
                   if "0x13600000U, FPKG_TARGET_RETAIL" in line)
        dev = next(line for line in transport.splitlines()
                   if "0x13600000U, FPKG_TARGET_DEVKIT" in line)
        self.assertNotEqual(ret.split(", ", 2)[2], dev.split(", ", 2)[2])

    def test_a53_quiet_window_not_shortened_without_hardware_evidence(self):
        transport = source("src/fpkg/a53_transport.c")
        self.assertIn("QUIET_READS = 3, QUIET_INTERVAL_US = 1000000", transport)

if __name__ == "__main__":
    unittest.main()
