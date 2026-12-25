#pragma once

int fpkg_manager_prepare_resume_gate(void);
int fpkg_manager_start_power_monitor(void);
int fpkg_manager_firmware_supported(void);
/* True while full power-off or reboot is in progress. Rest-mode standby does
 * not latch this flag. */
int fpkg_manager_shutting_down(void);
void fpkg_manager_run_power_monitor(void);
