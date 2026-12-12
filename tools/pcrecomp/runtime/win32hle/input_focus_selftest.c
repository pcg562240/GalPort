#include <stdio.h>
#include <string.h>
#include "win32hle.h"
#include "host.h"
static int callbacks, fails;
static void wndproc(void) { callbacks++; RET(1,4); }
const recomp_dispatch_entry_t recomp_dispatch_table[]={{0x00401000u,wndproc}};
const uint32_t recomp_dispatch_count=1;
static uint32_t call(const char *name,int n,uint32_t *a) { return hle_call_guest(hle_resolve(name),n,a); }
static void check(const char *s,int ok) { if (!ok) { printf("FAIL %s\n",s); fails++; } }
int main(void) {
    hle_mem_init(); recomp_host_init();
    uint32_t name=hle_guest_strdup("focus-test"),wc=hle_va(hle_alloc(40));
    MEM32(wc+4)=0x00401000u; MEM32(wc+36)=name;
    call("RegisterClassA",1,&wc);
    uint32_t args[12]={0,name,name,0x10000000u,0,0,32,32,0,0,0,0};
    uint32_t hwnd=call("CreateWindowExA",12,args);
    check("window created",hwnd!=0);
    uint32_t msg,wp,lp;
    while (hle_msg_pop(&msg,&wp,&lp)) {}
    hle_input_key(1,0x14,0); hle_input_key(0,0x14,0); /* CapsLock toggle */
    hle_input_key(1,0xA2,0x1d); hle_input_key(1,0xA3,0x1d);
    hle_input_key(1,'A',0x1e); hle_input_key(1,0xA4,0x38);
    call("SetCapture",1,&hwnd); hle_input_mouse(0x0201u,1,1);
    while (hle_msg_pop(&msg,&wp,&lp)) {}
    int before=callbacks;
    hle_input_focus(0);
    check("focus change does not execute guest on native thread",callbacks==before);
    check("left/right/generic Ctrl released",!(hle_input_vk(0xA2)&0x80) && !(hle_input_vk(0xA3)&0x80) && !(hle_input_vk(0x11)&0x80));
    check("keyboard/mouse released",!(hle_input_vk('A')&0x80) && !(hle_input_vk(1)&0x80) && !(hle_input_vk(0x12)&0x80));
    check("toggle preserved",(hle_input_vk(0x14)&1)!=0);
    int up=0,lost=0,mouse_up=0;
    while (hle_msg_pop(&msg,&wp,&lp)) {
        if (msg==0x0101u && wp==0x11u) up++;
        if (msg==0x0008u) lost++;
        if (msg==0x0202u) mouse_up++;
    }
    check("queued keyups and focus loss",up==2 && lost==1 && mouse_up==1);
    check("capture cleared",call("GetCapture",0,NULL)==0);
    hle_input_focus(1);
    check("focus gain cannot restore stale Ctrl",!(hle_input_vk(0x11)&0x80));
    printf("input_focus_selftest: %d failure(s)\n",fails);
    return fails!=0;
}
