#pragma once

int fpkg_manager_prepare_resume_gate(void);
int fpkg_manager_start_power_monitor(void);
int fpkg_manager_firmware_supported(void);
/* True while the power monitor sees SHUTDOWN_ON_GOING (100). */
int fpkg_manager_shutting_down(void);
void fpkg_manager_run_power_monitor(void);
