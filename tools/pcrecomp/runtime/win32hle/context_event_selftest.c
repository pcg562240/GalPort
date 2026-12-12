/* A nested native-to-guest call starts stdcall even when the enclosing
 * guest-to-native call is thiscall; x87 exact integers belong to the guest. */
#include "win32hle.h"
#include "host.h"
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>

const recomp_dispatch_entry_t recomp_dispatch_table[]={{0,0}};
const uint32_t recomp_dispatch_count=0;
static int fails;
static void check(const char *s,int ok) {if(!ok){fprintf(stderr,"FAIL: %s\n",s);fails++;}}
static void std_shim(void) {
    check("callback starts stdcall",!g_icall_thiscall);
    g_st_i64[0]=123;
    RET(A32(0),1);
}
static const win32hle_shim custom[]={{"ctx_regression_std_callback",std_shim},{NULL,NULL}};
static void *other_context(void *unused) {
    (void)unused;
    mach_enter();
    check("new thread has clean call convention and x87 shadow",!g_icall_thiscall && !g_st_i64[0]);
    g_icall_thiscall=0;
    g_st_i64[0]=-17;
    mach_leave();
    return NULL;
}
static uint32_t call(const char *name,int n,uint32_t *a){return hle_call_guest(hle_resolve(name),n,a);}
static atomic_int stopping;
static void *async_signals(void *arg) {
    uint64_t token=*(uint64_t *)arg;
    while(!atomic_load(&stopping))hle_set_event_token(token);
    return NULL;
}
int main(void) {
    hle_mem_init();recomp_host_init();win32hle_register(custom);
    mach_enter();
    g_icall_thiscall=1;g_st_i64[0]=INT64_C(9007199254740993);
    uint32_t esp=g_esp, a=0x11223344u;
    check("callback sees its real stack argument",call("ctx_regression_std_callback",1,&a)==a);
    check("nested return restores caller state",g_esp==esp && g_icall_thiscall==1 && g_st_i64[0]==INT64_C(9007199254740993));
    hle_block_begin();
    pthread_t other;
    if(pthread_create(&other,NULL,other_context,NULL))abort();
    pthread_join(other,NULL);
    hle_block_end();
    check("machine handoff restores thiscall and x87 shadow",g_icall_thiscall==1 && g_st_i64[0]==INT64_C(9007199254740993));
    g_icall_thiscall=0;
    mach_leave();

    uint32_t ea[4]={0,1,0,0}, h=call("CreateEventA",4,ea);
    uint64_t stale=hle_handle_token(h,HLE_H_EVENT);
    check("event token captured",h && stale);
    hle_set_event_token(stale);
    uint32_t wa[2]={h,0};
    check("live event signalled",call("WaitForSingleObject",2,wa)==0);
    if(pthread_create(&other,NULL,async_signals,&stale))abort();
    call("CloseHandle",1,&h);
    uint32_t replacement=call("CreateEventA",4,ea);
    check("same slot reused",replacement==h);
    for(int i=0;i<1024;i++)hle_set_event_token(stale);
    atomic_store(&stopping,1);pthread_join(other,NULL);
    wa[0]=replacement;
    check("old async token never wakes replacement",call("WaitForSingleObject",2,wa)==258);
    hle_set_event(replacement);
    check("raw synchronized signal still works",call("WaitForSingleObject",2,wa)==0);
    call("CloseHandle",1,&replacement);
    printf("context_event_selftest: %d failure(s)\n",fails);
    return fails!=0;
}
