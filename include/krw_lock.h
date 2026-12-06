#ifndef KSTUFF_KRW_LOCK_H
#define KSTUFF_KRW_LOCK_H

/* Serializes users of the SDK's process-global kernel R/W pipe and sockets. */
void kstuff_krw_lock(void);
void kstuff_krw_unlock(void);

#endif
