#ifndef KSTUFF_BACKPORK_SHELLCORE_H
#define KSTUFF_BACKPORK_SHELLCORE_H

#include <stddef.h>

/* Start the fakelib service and install the ShellCore launch hooks. */
int backpork_shellcore_start(void);

/* Read the title currently passing through ShellCore's launch callback. */
int backpork_shellcore_pending_title(char *title_id, size_t title_id_size);

/* Clear the pending title once the process watcher has matched its PID. */
void backpork_shellcore_clear_pending_title(const char *title_id);

#endif
