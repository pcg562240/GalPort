/* Stream generations, late producers/closers, pause and queue preservation. */
#include <stdio.h>
#include <stdint.h>
#include <pthread.h>
#include <stdatomic.h>
#include <unistd.h>
#include "win32hle.h"
const recomp_dispatch_entry_t recomp_dispatch_table[] = {{0,0}};
const uint32_t recomp_dispatch_count = 0;
static int fails;
static void check(const char *s, int ok) { if (!ok) { printf("FAIL %s\n",s); fails++; } }
static atomic_int finish;
static void *late_producer(void *p) {
    int id = *(int *)p;
    int16_t pcm[2] = {1234,1234};
    while (!atomic_load(&finish)) {
        hle_audio_stream_push(id,pcm,1);
        hle_audio_stream_gain(id,0.5f);
        hle_audio_stream_pause(id,0);
        hle_audio_stream_close(id);
    }
    return NULL;
}
int main(void) {
    check("invalid rate",hle_audio_stream_open(0,2)<0);
    check("invalid channels",hle_audio_stream_open(44100,3)<0);
    int old=hle_audio_stream_open(44100,2);
    check("open",old>=0); if (old<0) return 1;
    hle_audio_stream_close(old);
    int id=hle_audio_stream_open(44100,2);
    check("reused slot has fresh handle",id>=0 && id!=old);
    hle_audio_stream_pause(id,1);
    int16_t pcm[4096*2]={0};
    hle_audio_stream_push(id,pcm,4096);
    check("queued",hle_audio_stream_queued(id)==4096);
    usleep(80000);
    check("paused cursor does not consume PCM",hle_audio_stream_queued(id)==4096);
    hle_audio_stream_close(old);
    hle_audio_stream_push(old,pcm,4096);
    hle_audio_stream_gain(old,0.0f);
    hle_audio_stream_pause(old,0);
    check("late operations do not change new stream",hle_audio_stream_queued(id)==4096);
    hle_audio_stream_pause(id,0);
    usleep(80000);
    check("resume consumes PCM",hle_audio_stream_queued(id)<4096);
    hle_audio_stream_close(id);
    hle_audio_stream_push(id,pcm,1);
    check("closed id is empty",hle_audio_stream_queued(id)==0);
    pthread_t th; pthread_create(&th,NULL,late_producer,&old);
    for (int i=0;i<1000;i++) {
        int fresh=hle_audio_stream_open(44100,2);
        if (fresh<0) { check("stress open",0); break; }
        hle_audio_stream_pause(fresh,1);
        hle_audio_stream_push(fresh,pcm,64);
        if (hle_audio_stream_queued(fresh)!=64) { check("stale handle isolation",0); break; }
        hle_audio_stream_close(fresh);
    }
    atomic_store(&finish,1); pthread_join(th,NULL);
    hle_audio_stream_push(-1,NULL,-1);
    printf("audio_stream_selftest: %d failure(s)\n",fails);
    return fails!=0;
}
