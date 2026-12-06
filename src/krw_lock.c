#include "krw_lock.h"

#include <pthread.h>

static pthread_mutex_t g_krw_mutex = PTHREAD_MUTEX_INITIALIZER;

void kstuff_krw_lock(void)
{
    pthread_mutex_lock(&g_krw_mutex);
}

void kstuff_krw_unlock(void)
{
    pthread_mutex_unlock(&g_krw_mutex);
}
