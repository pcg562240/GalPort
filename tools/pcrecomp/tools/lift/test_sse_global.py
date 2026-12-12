"""Global-register SSE vs independent x86 execution (Rosetta on Apple Silicon).
Unicorn's Apple ARM cache initialization traps on some macOS CPUs, so this
reference uses actual x86 instructions in a separate executable, not our C helper.
"""
from pathlib import Path
import ctypes as C, random, subprocess, tempfile, sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
from lift32 import Lifter
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
def main():
    md=Cs(CS_ARCH_X86,CS_MODE_32);md.detail=True
    cases=[bytes.fromhex('660f'+op+'da') for op in ['60','61','62','68','69','6a']]
    cases += [bytes.fromhex('660f'+op+'db') for op in ['60','61','62','68','69','6a']]  # source aliases destination
    cases += [bytes.fromhex('660f3a0fda')+bytes([n]) for n in [0,1,8,15,16,17,31,32,255]]
    cases += [bytes.fromhex(pre+'0f70da')+bytes([n]) for pre in ['f2','f3'] for n in [0,27,255]]
    cases += [bytes.fromhex('660f3a63da')+bytes([n]) for n in range(128)]
    text='#include "recomp_types.h"\nxmm_t g_xmm[8]; uint32_t g_eax,g_ecx,g_edx,g_ebx,g_esp,g_ebp,g_esi,g_edi;\n#define _xmm g_xmm\n#define ecx g_ecx\n'
    for k,code in enumerate(cases):
        lif=Lifter(iat_map={},lifted=set()); insn=next(md.disasm(code,0x1000)); stmts=' '.join(lif.lift_instruction(insn))
        assert 'UNIMPLEMENTED' not in stmts,stmts
        text+=f'void op{k}(const void*a,const void*b,void*out,uint32_t*state){{ memcpy(&g_xmm[3],a,16);memcpy(&g_xmm[2],b,16); uint32_t _flag_a=0,_flag_b=0,_flag_k=0,_cf=0; {stmts} memcpy(out,&g_xmm[3],16);state[0]=g_ecx;state[1]=_flag_a; }}\n'
    root=Path(__file__).resolve().parents[2]/'runtime/recomp32'
    with tempfile.TemporaryDirectory(prefix='sse-global-') as tmp:
        src=Path(tmp)/'s.c';src.write_text(text);so=Path(tmp)/'s.so'
        subprocess.run(['cc','-shared','-fPIC','-O2','-I'+str(root),str(src),'-o',str(so)],check=True)
        lib=C.CDLL(str(so));r=random.Random(71)
        ref='#include <stdio.h>\n#include <stdint.h>\nint main(void){unsigned k; unsigned long long a[2],b[2],out[2],f;unsigned idx; while(scanf("%u %llx %llx %llx %llx",&k,&a[0],&a[1],&b[0],&b[1])==5){switch(k){\n'
        for k,code in enumerate(cases):
            raw=','.join('0x%02x'%x for x in code)
            ref+=f'case {k}: __asm__ volatile("movdqu (%2), %%xmm3\\nmovdqu (%3), %%xmm2\\nxorl %%ecx, %%ecx\\n.byte {raw}\\nmovdqu %%xmm3, (%4)\\npushfq\\npopq %0\\nmovl %%ecx, %1" : "=r"(f),"=r"(idx) : "r"(a),"r"(b),"r"(out) : "ecx","xmm2","xmm3","cc","memory"); break;\n'
        ref+='} printf("%016llx %016llx %u %llu\\n",out[0],out[1],idx,f); } return 0;}\n'
        rp=Path(tmp)/'ref.c';rp.write_text(ref);exe=Path(tmp)/'ref'
        subprocess.run(['cc',*(['-arch','x86_64'] if sys.platform=='darwin' else []),'-O2','-msse4.2',str(rp),'-o',str(exe)],check=True)
        trials=[]
        for k,code in enumerate(cases):
            for trial in range(32):
                a=bytes(r.randrange(0,5) if trial<24 else r.randrange(256) for _ in range(16)); b=bytes(r.randrange(0,5) if trial<24 else r.randrange(256) for _ in range(16))
                trials.append((k,code,a,b))
        inp=''.join(f'{k} {int.from_bytes(a[:8],"little"):x} {int.from_bytes(a[8:],"little"):x} {int.from_bytes(b[:8],"little"):x} {int.from_bytes(b[8:],"little"):x}\n' for k,_,a,b in trials)
        refout=subprocess.run([str(exe)],input=inp,capture_output=True,text=True,check=True,timeout=30).stdout.splitlines()
        assert len(refout)==len(trials),(len(refout),len(trials))
        for (k,code,a,b),line in zip(trials,refout):
            lo,hi,idx,flags=line.split(); want=int(lo,16).to_bytes(8,'little')+int(hi,16).to_bytes(8,'little')
            out=C.create_string_buffer(16);state=(C.c_uint32*2)();getattr(lib,'op'+str(k))(C.c_char_p(a),C.c_char_p(b),out,state)
            assert out.raw==want,(code.hex(),a,b,out.raw,want)
            if code[:4]==bytes.fromhex('660f3a63'):
                assert state[0]==int(idx) and (state[1]&0x8d5)==(int(flags)&0x8d5),(code.hex(),a,b,list(state),idx,flags)
    print('global SSE differential:',len(trials),'cases passed')
if __name__=='__main__':main()
