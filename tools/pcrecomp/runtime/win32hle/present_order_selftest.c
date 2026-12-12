/* White-box regression of the actual selector, copy/swap ownership and reopen. */
#include <unistd.h>
#include "present.c"
const recomp_dispatch_entry_t recomp_dispatch_table[] = {{0,0}};
const uint32_t recomp_dispatch_count = 0;
static int fails;
static void check(const char *s,int ok) { if (!ok) { printf("FAIL %s\n",s); fails++; } }
static void take(int expected) {
    pthread_mutex_lock(&g_mtx);
    int idx=present_take_ready_locked();
    check("FIFO sequence",idx>=0 && *g_pool[idx].px==(uint32_t)expected);
    if (idx>=0) g_pool[idx].state=BUF_FREE;
    pthread_mutex_unlock(&g_mtx);
}
static void queue_test(int swap) {
    uint32_t storage[4]={0}, *producer=&storage[0], *external[3]={&storage[1],&storage[2],&storage[3]};
    hle_present_set_pool(swap ? external : NULL,swap ? 3 : 0,1,1);
    hle_present_main_init();
    pthread_mutex_lock(&g_mtx);
    check("pool alloc",pool_alloc_locked(1,1)==0); g_w=g_h=1; g_frames_in=0;
    pthread_mutex_unlock(&g_mtx);
    for (uint32_t f=1;f<=3;f++) {
        *producer=f;
        if (swap) hle_present_frame_swap(&producer); else hle_present_frame(producer);
    }
    take(1); *producer=4;
    if (swap) hle_present_frame_swap(&producer); else hle_present_frame(producer);
    take(2); take(3); take(4);
    pthread_mutex_lock(&g_mtx);
    pool_free_all_locked(); g_state=ST_STOPPED; g_w=g_h=0;
    pthread_mutex_unlock(&g_mtx);
    hle_present_set_pool(NULL,0,0,0);
}
static void *close_after_open(void *p) {
    (void)p;
    pthread_mutex_lock(&g_mtx);
    while (!g_open_done) pthread_cond_wait(&g_cv,&g_mtx);
    pthread_mutex_unlock(&g_mtx);
    hle_present_close(); return NULL;
}
int main(void) {
    queue_test(0); queue_test(1);
    hle_present_main_init();
    pthread_mutex_lock(&g_mtx);
    pool_alloc_locked(1,1); g_w=g_h=1;
    pthread_mutex_unlock(&g_mtx);
    uint32_t f=1; hle_present_frame(&f);
    pthread_mutex_lock(&g_mtx);
    g_open_req=1; g_open_w=g_open_h=1;
    pthread_mutex_unlock(&g_mtx);
    pthread_t th; pthread_create(&th,NULL,close_after_open,NULL);
    hle_present_main_loop(); pthread_join(th,NULL);
    check("reopen with queued frame completes",g_open_done && g_open_ok);
    printf("present_order_selftest: %d failure(s)\n",fails);
    return fails!=0;
}
