#ifndef KSTUFF_BACKPORK_H
#define KSTUFF_BACKPORK_H

/* Start the resident fakelib overlay watcher. The function is idempotent. */
int backpork_start(void);

/* Run the watcher on the calling thread, matching standalone BackPork. */
void backpork_run(void);

/* Mount the title's app0 fakelib over its sandbox common/lib directory. */
int backpork_mount_title(const char *title_id);

/* Release a title mount after launch failure or process exit. */
void backpork_unmount_title(const char *title_id);

#endif
