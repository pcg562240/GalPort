"""Where a lifted x86-32 function resumes after one of its catch blocks.

The runtime half is runtime/native32/eh32.c, which has the whole scheme. A
guest throw that a function catches ends with the catch funclet returning an
address *inside that function* (`mov eax, offset $L; ret`), and execution
continues there with the frame's ebp and saved esp. Lifted, that address must
be a label the function's local dispatch can reach, and the function needs a
landing pad for the runtime to longjmp to. This module finds both from the
same data MSVC's __CxxFrameHandler reads:

    push ebp; mov ebp, esp; push -1; push offset handler
    mov eax, fs:[0]; push eax; mov fs:[0], esp       <- installs the frame
    handler:  mov eax, offset FuncInfo; jmp __CxxFrameHandler
    FuncInfo: magic 0x1993052x, maxState, pUnwindMap, nTryBlocks, pTryBlockMap
    TryBlockMapEntry: tryLow, tryHigh, catchHigh, nCatches, pHandlerArray
    HandlerType: adjectives, pType, dispCatchObj, addressOfHandler

The frame's handlers put ebp at record + 12. With `push ebp; mov ebp, esp`
first that is the function's own ebp (entry esp - 4); a frame-pointer-omitted
function (`push -1; push handler; mov eax, fs:[0]` at entry, how VC6 /O2
builds most of them) has it at entry esp itself. frame() works out which by
counting the prologue's pushes, and the runtime matches a landing pad by it.

__try/__except frames (_except_handler3) are found the same way:

    push ebp; mov ebp, esp; push -1; push offset scopetable
    push offset __except_handler3; mov eax, fs:[0]; push eax; mov fs:[0], esp
    scopetable[i]: enclosing level, filter, handler (12 bytes)

and _except_handler3 enters an __except block (filter != 0) by calling its
handler address with ebp = record + 16. Those addresses are the resume
points. The filters and __finally blocks are called and return, so they are
ordinary entries (disasm32.eh_entries); an __except block must NOT be a
dispatch entry, or the call would run it as a function of its own.
"""
import struct

EH_MAGICS = (0x19930520, 0x19930521, 0x19930522)
PROLOGUE_WINDOW = 12     # instructions: the frame is installed right at entry
FUNCLET_WINDOW = 0x800   # bytes of a catch funclet scanned for its returns
STUB_WINDOW = 40         # bytes of a handler stub searched for its FuncInfo


def funcinfo(read, handler):
    """FuncInfo VA a C++ EH handler stub names, or None. The stub is
    `mov eax, FuncInfo; jmp __CxxFrameHandler`, after a /GS cookie check in
    VC8 and later (so the mov is searched for in its first bytes)."""
    h = read(handler, STUB_WINDOW + 7) or b''
    for k in range(min(len(h) - 6, STUB_WINDOW)):
        if h[k] == 0xB8 and (h[k + 5] == 0xE9 or h[k + 5:k + 7] == bytes((0xFF, 0x25))):
            fi = struct.unpack_from('<I', h, k + 1)[0]
            m = read(fi, 4)
            if m and len(m) == 4 and struct.unpack('<I', m)[0] in EH_MAGICS:
                return fi
    return None


def catch_funclets(read, fi):
    """Every catch funclet VA a FuncInfo names."""
    ntry, tries = struct.unpack('<II', read(fi + 12, 8))
    out = []
    for t in range(min(ntry, 4096)):
        _lo, _hi, _chi, ncatch, handlers = struct.unpack('<5I', read(tries + 20 * t, 20))
        for c in range(min(ncatch, 256)):
            out.append(struct.unpack('<I', read(handlers + 16 * c + 12, 4))[0])
    return out


_EAX_REGS = ('eax', 'ax', 'al', 'ah')


def funclet_returns(md, read, va):
    """Addresses a catch funclet returns (`mov eax, imm32` before `ret`).

    MSVC commonly schedules non-EAX state stores (e.g. `mov [ebp-X], 1`)
    between `mov eax, imm32` and `ret`, so keep the loaded immediate across
    instructions that do not overwrite EAX or leave the funclet.
    """
    code = read(va, FUNCLET_WINDOW) or b''
    out, eax_imm = set(), None
    prev_m, prev_op = None, ''
    for idx, ins in enumerate(md.disasm(code, va)):
        m, op = ins.mnemonic, ins.op_str.strip()
        if m == 'int3':
            break
        if idx > 1 and prev_m == 'push' and prev_op == 'ebp' and m == 'mov' and op == 'ebp, esp':
            break
        if m == 'ret':
            if op == '' and eax_imm is not None:
                out.add(eax_imm)
            eax_imm = None
            prev_m, prev_op = m, op
            continue
        if m == 'mov' and op.startswith('eax, 0x'):
            eax_imm = int(op[5:], 16)
            prev_m, prev_op = m, op
            continue
        dst = op.split(',', 1)[0].strip() if ',' in op else op
        if (m in ('call', 'jmp', 'leave', 'cbw', 'cwde', 'cdq', 'lahf', 'cpuid', 'rdtsc', 'pop')
                or (m == 'mov' and op == 'esp, ebp')
                or dst in _EAX_REGS
                or (m == 'xchg' and any(p.strip() in _EAX_REGS for p in op.split(',')))):
            eax_imm = None
        prev_m, prev_op = m, op
    return out


def _int(text):
    try:
        return int(text, 0)
    except ValueError:
        return None


def scope_table(read, table, levels):
    """(filter, handler) for each of a scope table's first `levels` entries."""
    out = []
    for k in range(min(levels, 256)):
        raw = read(table + 12 * k, 12)
        if not raw or len(raw) < 12:
            break
        _enclosing, flt, handler = struct.unpack('<3I', raw)
        out.append((flt, handler))
    return out


def try_levels(insns):
    """1 + the highest __try level the body sets (`mov [ebp-4], N`)."""
    top = -1
    for ins in insns:
        if ins.mnemonic == 'mov' and ins.op_str.startswith('dword ptr [ebp - 4], '):
            n = _int(ins.op_str.rsplit(', ', 1)[1])
            if n is not None and 0 <= n < 0x10000:
                top = max(top, n)
    return top + 1


def _reg_of(op):
    op = op.strip()
    return op if op in ('eax','ebx','ecx','edx','esi','edi','ebp','esp') else None


def _int(op):
    """capstone 打印成 `- 0xc` / `+ 0x10`，去掉符号后的空格再解析。"""
    if op is None:
        return None
    t = str(op).strip().replace(' ', '')
    try:
        return int(t, 0)
    except (TypeError, ValueError):
        return None


def frame(md, read, insns):
    """None if the function installs no MSVC EH frame in its prologue; else
    (resume points, off).

    off = E - B, E = entry guest ESP, B = the frame base funclets need.
    For C++ EH, B = R + 12 where R is the address written to fs:[0].

    R is resolved from the registration instruction:
      - ebp-relative  `lea r,[ebp+D]`  -> R = ebp + D, ebp = E-4 after
        `push ebp; mov ebp, esp`, so B = E-4+D+12 and off = -(D+8).
      - esp-relative / `mov fs:[0], esp` -> R = ESP + D with ESP = E-d at
        that point, so off = d - D - 12.
    `d` comes from the tracked ESP delta (push/pop/sub esp/add esp); any
    instruction that changes ESP in a way this cannot model (and esp, imm,
    mov esp, ...) makes an esp-relative record unsupported.

    handler/state/prev are read from the recorded stack slots (R+0/+4/+8),
    not from "the last immediate pushed": VS2013 pushes registers and a
    /GS cookie after `prev`, so the last immediate is not the handler.
    """
    state = {'d': 0, 'push_bytes': 0, 'slots': {}, 'reg': {}, 'bad_esp': False}
    has_fp = (len(insns) >= 2 and insns[0].mnemonic == 'push'
              and insns[0].op_str == 'ebp'
              and insns[1].mnemonic == 'mov' and insns[1].op_str == 'ebp, esp')
    window = max(PROLOGUE_WINDOW, 48)

    def invalidate(reg):
        state['reg'].pop(reg, None)

    for ins in insns[:window]:
        m, op = ins.mnemonic, ins.op_str
        if m == 'push':
            state['d'] += 4
            state['push_bytes'] += 4
            addr = None
            v = _int(op)
            reg = _reg_of(op)
            if v is not None:
                state['slots'][-state['d']] = ('imm', v & 0xFFFFFFFF)
                invalidate(reg) if reg else None
            else:
                k = state['reg'].get(reg) if reg else None
                state['slots'][-state['d']] = ('reg', k) if k else ('unk', None)
                if reg:
                    invalidate(reg)
        elif m == 'pop':
            state['d'] -= 4
        elif m == 'sub' and op.startswith('esp, '):
            n = _int(op.split(', ', 1)[1])
            if n is None:
                state['bad_esp'] = True
            else:
                state['d'] += n
        elif m == 'add' and op.startswith('esp, '):
            n = _int(op.split(', ', 1)[1])
            if n is None:
                state['bad_esp'] = True
            else:
                state['d'] -= n
        elif m in ('and', 'mov') and op.startswith('esp, '):
            state['bad_esp'] = True
        elif m == 'lea':
            if ', [' not in op:
                continue
            dst, mem = op.split(',', 1)
            dst = dst.strip()
            mem = mem.strip()
            base = None
            disp = None
            for b in ('ebp', 'esp'):
                if mem.startswith('[' + b):
                    base = b
                    rest = mem[len(b) + 1:].rstrip(']').strip()
                    disp = _int(rest) if rest else 0
                    break
            if base and disp is not None:
                state['reg'][dst] = ('lin', base, disp, state['d'])
            else:
                invalidate(dst)
        elif m == 'mov' and op.startswith('dword ptr fs:[0], '):
            src = op.rsplit(', ', 1)[1].strip()
            if src == 'esp':
                base, disp, at_d = 'esp', 0, state['d']
            else:
                k = state['reg'].get(src)
                if not k or k[0] != 'lin':
                    continue
                _, base, disp, at_d = k
            if base == 'ebp':
                if not has_fp:
                    return None          # ebp-relative record without a frame pointer
                off = -(disp + 8)        # ebp = E-4 ; B = ebp+disp+12
            else:
                if state['bad_esp']:
                    return None          # ESP model broken: refuse to guess
                off = at_d - disp - 12   # R = E-at_d+disp ; B = R+12
            # resolve handler = slot at R+4, state = slot at R+8
            r_off = -(off + 12) - (state['d'] if False else 0)
            # R relative to E: R = B - 12 = (E - off) - 12  ->  R = -off-12
            R = -off - 12
            h = state['slots'].get(R + 4)
            st = state['slots'].get(R + 8)
            handler = h[1] if h and h[0] == 'imm' else None
            if handler is None:
                return None
            fi = funcinfo(read, handler)
            if fi is not None:
                out = set()
                for f in catch_funclets(read, fi):
                    out |= funclet_returns(md, read, f)
                return out, off
            # SEH3/SEH4：R+8 是 scope table，R+4 是 _except_handler3/4
            sc = state['slots'].get(R + 8)
            if sc and sc[0] == 'imm' and sc[1]:
                out = {h for flt, h in scope_table(read, sc[1], try_levels(insns)) if flt}
                # SEH 沿用 upstream 的 push 深度口径
                return (out, state['push_bytes'] - 16) if out else None
            return None
        # calls clobber eax/ecx/edx
        if m == 'call':
            for r in ('eax', 'ecx', 'edx'):
                invalidate(r)
        elif m == 'xor' and op.replace(' ', '').split(',')[0] == op.replace(' ', '').split(',')[-1]:
            invalidate(op.split(',')[0].strip())
        elif m in ('mov', 'add', 'sub', 'and', 'or') and ',' in op:
            dst = op.split(',')[0].strip()
            if _reg_of(dst) and not op.startswith('dword ptr [') and not op.startswith('word ptr ['):
                if m == 'mov' or not (op.startswith(dst + ', ') and dst in state['reg']
                                      and m == 'add'):
                    invalidate(dst)
    return None


def resume_points(md, read, insns):
    """frame()'s resume points alone, for drivers written before it."""
    f = frame(md, read, insns)
    return None if f is None else f[0]


def _selftest():
    from capstone import Cs, CS_ARCH_X86, CS_MODE_32
    md = Cs(CS_ARCH_X86, CS_MODE_32)
    mem = {}

    def put(va, raw):
        mem.update({va + i: b for i, b in enumerate(raw)})

    def read(va, n):
        return bytes(mem.get(va + i, 0xCC) for i in range(n))
    # An MSVC6 guarded function at 0x1000: handler stub at 0x2000, FuncInfo at
    # 0x3000, one try block with one catch(...) whose funclet at 0x1100 resumes
    # at 0x1050.
    put(0x1000, bytes.fromhex('558bec6aff6800200000' '64a100000000' '50' '64892500000000'))
    put(0x2000, bytes.fromhex('b800300000' 'e900000000'))
    put(0x3000, struct.pack('<5I', 0x19930520, 1, 0x3100, 1, 0x3200))
    put(0x3200, struct.pack('<5I', 0, 0, 1, 1, 0x3300))
    put(0x3300, struct.pack('<4I', 0, 0, 0, 0x1100))
    put(0x1100, bytes.fromhex('b850100000' 'c3'))
    insns = list(md.disasm(read(0x1000, 24), 0x1000))
    assert resume_points(md, read, insns) == {0x1050}, resume_points(md, read, insns)
    # A plain function.
    assert resume_points(md, read, list(md.disasm(bytes.fromhex('558bec33c05dc3'), 0x4000))) is None
    # The same frame, frame-pointer omitted: the handlers' ebp is entry esp.
    put(0x1400, bytes.fromhex('6aff6800200000' '64a100000000' '50' '64892500000000'))
    fpo = list(md.disasm(read(0x1400, 24), 0x1400))
    assert frame(md, read, fpo) == ({0x1050}, 0), frame(md, read, fpo)
    assert frame(md, read, insns) == ({0x1050}, 4)
    # A __try with two levels: 0 an __except (filter 0x1700, block 0x1710),
    # 1 a __finally (no filter, so no resume point).
    put(0x1600, bytes.fromhex('558bec6aff6800400000' '6800500000' '64a100000000' '50' '64892500000000'
                              'c745fc00000000' 'c745fc01000000'))
    put(0x4000, struct.pack('<6I', 0xFFFFFFFF, 0x1700, 0x1710, 0, 0, 0x1720))
    put(0x5000, bytes.fromhex('558bec'))       # _except_handler3: not a FuncInfo stub
    seh = list(md.disasm(read(0x1600, 40), 0x1600))
    assert frame(md, read, seh) == ({0x1710}, 4), frame(md, read, seh)
    # Catch funclet with scheduled stack stores between `mov eax, imm32` and `ret`,
    # plus negative check when EAX is clobbered before `ret`.
    put(0x1800, bytes.fromhex('b860100000' 'c745e801000000' 'c3'))  # mov eax,0x1060; mov [ebp-0x18],1; ret
    assert funclet_returns(md, read, 0x1800) == {0x1060}, funclet_returns(md, read, 0x1800)
    put(0x1820, bytes.fromhex('b870100000' '33c0' 'c3'))            # mov eax,0x1070; xor eax,eax; ret
    assert funclet_returns(md, read, 0x1820) == set(), funclet_returns(md, read, 0x1820)
    print('eh32 selftest: ok')


if __name__ == '__main__':
    _selftest()
