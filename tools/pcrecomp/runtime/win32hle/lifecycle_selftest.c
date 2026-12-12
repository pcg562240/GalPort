#include <stdio.h>
#include <string.h>
#include "win32hle.h"
#include "host.h"
static void worker(void) { hle_scratch(4096); RET(0,1); }
static void exiting(void) { uint32_t code=7;hle_call_guest(hle_resolve("ExitThread"),1,&code); }
const recomp_dispatch_entry_t recomp_dispatch_table[]={{0x00401000u,worker},{0x00402000u,exiting}};
const uint32_t recomp_dispatch_count=2;
static int fails;
static void check(const char*s,int x){if(!x){printf("FAIL %s\n",s);fails++;}}
static uint32_t call(const char*n,int c,uint32_t*a){return hle_call_guest(hle_resolve(n),c,a);}
int main(void){
 hle_mem_init();recomp_host_init();
 uint32_t name=hle_guest_strdup("lifecycle-event"),ea[4]={0,1,0,name};
 uint32_t h=call("CreateEventA",4,ea),h2=call("CreateEventA",4,ea);
 check("existing name gives independent handle",h && h2 && h!=h2);
 call("CloseHandle",1,&h);check("second handle survives",hle_handle_type(h2)==HLE_H_EVENT);
 uint32_t ma[3]={0,0,name};check("type collision",call("CreateMutexA",3,ma)==0);
 call("CloseHandle",1,&h2);h=call("CreateEventA",4,ea);check("name recreated after last close",hle_handle_type(h)==HLE_H_EVENT);call("CloseHandle",1,&h);
 uint32_t before=hle_vm_reserve(0,65536);
 for(int i=0;i<128;i++){
  uint32_t a[6]={0,0,(i&1)?0x00401000u:0x00402000u,0,0,0};h=call("CreateThread",6,a);
  uint32_t dup=hle_handle_dup(h);call("CloseHandle",1,&h);
  uint32_t wait[2]={dup,5000};check("thread completed",call("WaitForSingleObject",2,wait)==0);call("CloseHandle",1,&dup);
 }
 uint32_t after=hle_vm_reserve(0,65536);printf("guest VA drift after 128 completed threads: %u\n",after-before);
 check("bounded guest stacks/scratch",after-before<16*1024*1024);
 printf("lifecycle_selftest: %d failure(s)\n",fails);return fails!=0;
}
