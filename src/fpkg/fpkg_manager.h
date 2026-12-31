#pragma once

int fpkg_manager_prepare_resume_gate(void);
int fpkg_manager_start_power_monitor(void);
/* Blocks until the first FPKG install attempt resolves, or timeout_ms elapses (returns 0 on timeout). */
int fpkg_manager_wait_initial_install(unsigned timeout_ms);
int fpkg_manager_firmware_supported(void);
int fpkg_manager_shutting_down(void);
void fpkg_manager_run_power_monitor(void);
