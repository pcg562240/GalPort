"""SSE and SSE2 for lift32: the xmm instructions, on lift32's global registers.

lift32 had none. The VC6-era titles never needed it; anything built with
/arch:SSE (VC 2005 and later, for float code) is full of it, and a scalar
`mulss` that lifts as a no-op leaves every float in the game wrong without a
single crash. Tiberium Wars has 212,000 of them, 120,000 of those movss.

The register file is `_xmm[8]` (xmm_t, runtime/recomp32/recomp_types.h),
global beside `_mm` and saved per guest thread by native32. Lanes are
read through the union, so bits pass through untouched and a float lane
never visits the x87. Memory goes through MEM32/MEM64 and xmm_ld/xmm_st.

lift_sse() returns the C for one instruction, or None when it is not an SSE
instruction it knows; lift32 then carries on, and an unknown xmm instruction
still lifts as a counted UNIMPLEMENTED line.

Covered: the scalar and packed float arithmetic, moves, compares (comiss
and friends set EFLAGS the way sahf does, as a FK_EFLAGS word), shuffles and
unpacks, the conversions, ldmxcsr/stmxcsr, and the integer SSE2 forms that
MSVC's code and its CRT's SSE2 math library use (pxor/pand/por/pandn,
psrldq/pslldq, punpck*qdq, pshufd, paddd/psubd, movd/movq, the lane shifts,
pcmpeq/pcmpgt, pextrw/pinsrw, pmovmskb, pmaxsw/pminsw). Not the rest of
packed integer SSE2: anything else with an xmm operand lifts as a counted
UNIMPLEMENTED line, never as its MMX namesake.
Checked against hardware by tools/lift/difftest.py (the sse.* cases).
"""

from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_OP_REG, X86_REG_XMM0

XMM_REGS = {X86_REG_XMM0 + i: i for i in range(8)}

# cmpXXps and friends: capstone names the predicate in the mnemonic.
CMP_PRED = {'eq': 0, 'lt': 1, 'le': 2, 'unord': 3, 'neq': 4, 'nlt': 5, 'nle': 6, 'ord': 7}

ARITH = {'add': '({a} + {b})', 'sub': '({a} - {b})', 'mul': '({a} * {b})', 'div': '({a} / {b})',
         'min': 'sse_min{t}({a}, {b})', 'max': 'sse_max{t}({a}, {b})',
         'sqrt': 'sqrt{f}({b})', 'rcp': '(1.0{F} / {b})', 'rsqrt': '(1.0{F} / sqrt{f}({b}))'}
BITWISE = {'and': '{a} & {b}', 'andn': '~{a} & {b}', 'or': '{a} | {b}', 'xor': '{a} ^ {b}'}
# psXXx on xmm: (lane kind, lane bits, arithmetic).
SHIFTS = {'psrlw': ('u16', 16, 0), 'psrld': ('u32', 32, 0), 'psrlq': ('u64', 64, 0),
          'psllw': ('u16', 16, 0), 'pslld': ('u32', 32, 0), 'psllq': ('u64', 64, 0),
          'psraw': ('i16', 16, 1), 'psrad': ('i32', 32, 1)}
# pcmpXXx on xmm: (lane kind, C comparison); the gt forms are signed.
PCMP = {'pcmpeqb': ('u8', '=='), 'pcmpeqw': ('u16', '=='), 'pcmpeqd': ('u32', '=='), 'pcmpeqq': ('u64', '=='),
        'pcmpgtb': ('i8', '>'), 'pcmpgtw': ('i16', '>'), 'pcmpgtd': ('i32', '>'), 'pcmpgtq': ('i64', '>')}
_CT = {'u8': 'uint8_t', 'u16': 'uint16_t', 'u32': 'uint32_t', 'u64': 'uint64_t'}

# SSE4.1 pmovsx / pmovzx: (src_bytes, n_lanes, src_field_signed, src_field_unsigned, dst_field_s, dst_field_u)
PMOVX = {
    'bw': (8, 8, 'i8',  'u8',  'i16', 'u16'),
    'bd': (4, 4, 'i8',  'u8',  'i32', 'u32'),
    'bq': (2, 2, 'i8',  'u8',  'i64', 'u64'),
    'wd': (8, 4, 'i16', 'u16', 'i32', 'u32'),
    'wq': (4, 2, 'i16', 'u16', 'i64', 'u64'),
    'dq': (8, 2, 'i32', 'u32', 'i64', 'u64'),
}


def _xi(op):
    return XMM_REGS.get(op.reg) if op.type == X86_OP_REG else None


def is_sse(m, ops):
    """Whether lift_sse should see this instruction at all."""
    return (any(_xi(o) is not None for o in ops) or m.startswith('cvt')
            or m in ('ldmxcsr', 'stmxcsr'))


def lift_sse(L, m, ops, comment, insn_addr: int = 0):
    """C lines for one SSE instruction; None if it is not one this handles."""
    if not is_sse(m, ops):
        return None

    def addr(op):
        return L._fmt_mem_addr(op.mem)

    def X(op):                     # the whole register (an xmm_t rvalue)
        i = _xi(op)
        return f"_xmm[{i}]" if i is not None else f"xmm_ld({addr(op)})"

    def lane(op, k, kind):         # lane k of a register or memory operand, as kind
        i = _xi(op)
        if i is not None:
            return f"_xmm[{i}].{kind}[{k}]"
        size = 8 if kind in ('f64', 'u64') else 4
        a = addr(op) + (f" + {k * size}" if k else '')
        if kind == 'f32':
            return f"sse_f32(MEM32({a}))"
        if kind == 'f64':
            return f"sse_f64(MEM64({a}))"
        return f"MEM{size * 8}({a})"

    def one(c):
        return [f"{c} {comment}"]

    d = ops[0] if ops else None
    s = ops[1] if len(ops) > 1 else None
    di = _xi(d) if d is not None else None

    # ---- MXCSR -------------------------------------------------------------
    if m == 'ldmxcsr':
        return one(f"g_mxcsr = MEM32({addr(d)});")
    if m == 'stmxcsr':
        return one(f"MEM32({addr(d)}) = g_mxcsr;")

    # ---- moves -------------------------------------------------------------
    # movss/movsd: a load from memory zeroes the rest of the register; between
    # registers only the low lane moves.
    if m in ('movss', 'movsd') and len(ops) == 2:
        k = 'u32' if m == 'movss' else 'u64'
        mem = 'MEM32' if m == 'movss' else 'MEM64'
        if di is not None and _xi(s) is not None:
            return one(f"_xmm[{di}].{k}[0] = _xmm[{_xi(s)}].{k}[0];")
        if di is not None:
            return one(f"_xmm[{di}].u64[0] = {mem}({addr(s)}); _xmm[{di}].u64[1] = 0;")
        return one(f"{mem}({addr(d)}) = _xmm[{_xi(s)}].{k}[0];")
    if m in ('movaps', 'movups', 'movapd', 'movupd', 'movdqa', 'movdqu', 'lddqu',
             'movntps', 'movntpd', 'movntdq'):
        if di is not None:
            return one(f"_xmm[{di}] = {X(s)};")
        return one(f"xmm_st({addr(d)}, _xmm[{_xi(s)}]);")
    if m in ('movlps', 'movlpd', 'movhps', 'movhpd'):
        h = 1 if m.startswith('movh') else 0
        if di is not None:
            return one(f"_xmm[{di}].u64[{h}] = MEM64({addr(s)});")
        return one(f"MEM64({addr(d)}) = _xmm[{_xi(s)}].u64[{h}];")
    if m == 'movlhps':
        return one(f"_xmm[{di}].u64[1] = _xmm[{_xi(s)}].u64[0];")
    if m == 'movhlps':
        return one(f"_xmm[{di}].u64[0] = _xmm[{_xi(s)}].u64[1];")
    if m == 'movd':
        if di is not None:
            return one(f"_xmm[{di}].u64[0] = (uint32_t)({L._fmt_read(s)}); _xmm[{di}].u64[1] = 0;")
        return one(f"{L._fmt_write(d, f'_xmm[{_xi(s)}].u32[0]')};")
    if m == 'movq':
        if di is not None:
            src = L._mm_read(s) if _xi(s) is None else f"_xmm[{_xi(s)}].u64[0]"
            return one(f"_xmm[{di}].u64[0] = {src}; _xmm[{di}].u64[1] = 0;")
        return one(f"{L._mm_write(d, f'_xmm[{_xi(s)}].u64[0]')};")
    if m == 'movdq2q':
        return one(f"{L._mm_write(d, f'_xmm[{_xi(s)}].u64[0]')};")
    if m == 'movq2dq':
        return one(f"_xmm[{di}].u64[0] = {L._mm_read(s)}; _xmm[{di}].u64[1] = 0;")
    if m in ('movmskps', 'movmskpd'):
        n = 4 if m == 'movmskps' else 2
        k = 'u32' if n == 4 else 'u64'
        sh = 31 if n == 4 else 63
        bits = ' | '.join(f"(uint32_t)((_xmm[{_xi(s)}].{k}[{j}] >> {sh}) << {j})" for j in range(n))
        return one(f"{L._fmt_write(d, f'({bits})')};")

    # ---- compares into EFLAGS ------------------------------------------------
    if m in ('comiss', 'ucomiss', 'comisd', 'ucomisd'):
        k = 'f32' if m.endswith('ss') else 'f64'
        L._flag_state = ('eflags', '_flag_a, _flag_b')
        L._flag_seq += 1
        return one(f"_flag_a = SSE_COMI(_xmm[{di}].{k}[0], {lane(s, 0, k)}); _flag_b = 0; "
                   f"_cf = _flag_a & 1u;")

    # ---- arithmetic ----------------------------------------------------------
    for suffix, kind, n in (('ss', 'f32', 1), ('ps', 'f32', 4), ('sd', 'f64', 1), ('pd', 'f64', 2)):
        if not m.endswith(suffix):
            continue
        op = m[:-2]
        if op in ARITH:
            t, f, F = ('f', 'f', 'f') if kind == 'f32' else ('d', '', '')
            ct = 'float' if kind == 'f32' else 'double'
            if n == 1:     # scalar: lane 0 only, the rest of the register stays
                expr = ARITH[op].format(a=f"_xmm[{di}].{kind}[0]", b="_s", t=t, f=f, F=F)
                return one(f"{{ {ct} _s = {lane(s, 0, kind)}; _xmm[{di}].{kind}[0] = ({ct}){expr}; }}")
            out = []
            for j in range(n):
                expr = ARITH[op].format(a=f"_d.{kind}[{j}]", b=f"_s{j}", t=t, f=f, F=F)
                out.append(f"_d.{kind}[{j}] = ({'float' if kind == 'f32' else 'double'}){expr};")
            srcs = ' '.join(f"{'float' if kind == 'f32' else 'double'} _s{j} = {lane(s, j, kind)};"
                            for j in range(n))
            return one(f"{{ {srcs} xmm_t _d = _xmm[{di}]; {' '.join(out)} _xmm[{di}] = _d; }}")
        if op in BITWISE and suffix in ('ps', 'pd'):
            return _bitwise(BITWISE[op], di, X(s), comment)
        if op.startswith('cmp') and op[3:] in CMP_PRED or op == 'cmp':
            p = CMP_PRED[op[3:]] if op != 'cmp' else ops[2].imm & 7
            k = 'u32' if kind == 'f32' else 'u64'
            mask = '' if kind == 'f32' else '(uint64_t)(int64_t)(int32_t)'
            out = ' '.join(f"_xmm[{di}].{k}[{j}] = {mask}sse_cmp_pred(_xmm[{di}].{kind}[{j}], _s{j}, {p});"
                           for j in range(n))
            srcs = ' '.join(f"double _s{j} = {lane(s, j, kind)};" for j in range(n))
            return one(f"{{ {srcs} {out} }}")

    # ---- shuffles and unpacks --------------------------------------------------
    if m == 'shufps':
        i = ops[2].imm
        sel = [f"_d.u32[{i & 3}]", f"_d.u32[{(i >> 2) & 3}]", f"_s.u32[{(i >> 4) & 3}]", f"_s.u32[{(i >> 6) & 3}]"]
        return one(f"{{ xmm_t _s = {X(s)}, _d = _xmm[{di}]; "
                   + ' '.join(f"_xmm[{di}].u32[{j}] = {v};" for j, v in enumerate(sel)) + " }")
    if m == 'shufpd':
        i = ops[2].imm
        return one(f"{{ xmm_t _s = {X(s)}, _d = _xmm[{di}]; _xmm[{di}].u64[0] = _d.u64[{i & 1}]; "
                   f"_xmm[{di}].u64[1] = _s.u64[{(i >> 1) & 1}]; }}")
    if m == 'pshufd':
        i = ops[2].imm
        return one(f"{{ xmm_t _s = {X(s)}; "
                   + ' '.join(f"_xmm[{di}].u32[{j}] = _s.u32[{(i >> (2 * j)) & 3}];" for j in range(4)) + " }")
    if m in ('pshuflw', 'pshufhw'):
        imm, base = ops[2].imm, 4 if m == 'pshufhw' else 0
        return one(f"{{ xmm_t _s = {X(s)}; _xmm[{di}] = _s; "
                   + ' '.join(f"_xmm[{di}].u16[{base+j}] = _s.u16[{base+((imm >> (2*j)) & 3)}];" for j in range(4)) + " }")
    if m in ('punpcklbw','punpckhbw','punpcklwd','punpckhwd','punpckldq','punpckhdq'):
        bits = {'bw':8, 'wd':16, 'dq':32}[m[-2:]]
        n = 128 // bits // 2
        base = n if m[6] == 'h' else 0
        return one(f"{{ xmm_t _s = {X(s)}, _d = _xmm[{di}]; "
                   f"for (int _k=0; _k<{n}; _k++) {{ _xmm[{di}].u{bits}[2*_k] = _d.u{bits}[{base}+_k]; "
                   f"_xmm[{di}].u{bits}[2*_k+1] = _s.u{bits}[{base}+_k]; }} }}")
    if m == 'palignr':
        imm = ops[2].imm & 255
        return one(f"{{ xmm_t _s = {X(s)}, _d = _xmm[{di}]; for (int _k=0; _k<16; _k++) {{ "
                   f"int _j=_k+{imm}; _xmm[{di}].u8[_k] = _j<16 ? _s.u8[_j] : _j<32 ? _d.u8[_j-16] : 0; }} }}")
    if m == 'pcmpistri':
        L._flag_state = ('eflags', '_flag_a, _flag_b')
        L._flag_seq += 1
        return one(f"_flag_a = sse_pcmpistri(_xmm[{di}], {X(s)}, {ops[2].imm & 255}u, &ecx); "
                   "_flag_b = 0; _cf = _flag_a & 1u;")
    if m == 'pcmpestri':
        L._flag_state = ('eflags', '_flag_a, _flag_b')
        L._flag_seq += 1
        return one(f"_flag_a = sse_pcmpestri(_xmm[{di}], (int32_t)eax, {X(s)}, (int32_t)edx, "
                   f"{ops[2].imm & 255}u, &ecx); _flag_b = 0; _cf = _flag_a & 1u;")
    if m == 'pshufb' and di is not None:
        return one(f"{{ xmm_t _s = {X(s)}, _d = _xmm[{di}]; for (int _k = 0; _k < 16; _k++) "
                   f"_xmm[{di}].u8[_k] = (_s.u8[_k] & 0x80u) ? 0u : _d.u8[_s.u8[_k] & 15u]; }}")
    if m == 'movddup' and di is not None:
        v = f"_xmm[{_xi(s)}].u64[0]" if _xi(s) is not None else f"MEM64({addr(s)})"
        return one(f"{{ uint64_t _q = {v}; _xmm[{di}].u64[0] = _q; _xmm[{di}].u64[1] = _q; }}")
    if m in ('movshdup', 'movsldup') and di is not None:
        off = 1 if m == 'movshdup' else 0
        return one(f"{{ xmm_t _s = {X(s)}; _xmm[{di}].u32[0] = _xmm[{di}].u32[1] = _s.u32[{off}]; "
                   f"_xmm[{di}].u32[2] = _xmm[{di}].u32[3] = _s.u32[{2 + off}]; }}")
    if m in ('haddps', 'hsubps') and di is not None:
        o = '+' if m == 'haddps' else '-'
        return one(f"{{ xmm_t _s = {X(s)}, _d = _xmm[{di}]; "
                   f"_xmm[{di}].f32[0] = _d.f32[0] {o} _d.f32[1]; _xmm[{di}].f32[1] = _d.f32[2] {o} _d.f32[3]; "
                   f"_xmm[{di}].f32[2] = _s.f32[0] {o} _s.f32[1]; _xmm[{di}].f32[3] = _s.f32[2] {o} _s.f32[3]; }}")
    if m in ('haddpd', 'hsubpd') and di is not None:
        o = '+' if m == 'haddpd' else '-'
        return one(f"{{ xmm_t _s = {X(s)}, _d = _xmm[{di}]; "
                   f"_xmm[{di}].f64[0] = _d.f64[0] {o} _d.f64[1]; _xmm[{di}].f64[1] = _s.f64[0] {o} _s.f64[1]; }}")
    if m in ('unpcklps', 'unpckhps'):
        a, b = (0, 1) if m == 'unpcklps' else (2, 3)
        return one(f"{{ xmm_t _s = {X(s)}, _d = _xmm[{di}]; _xmm[{di}].u32[0] = _d.u32[{a}]; "
                   f"_xmm[{di}].u32[1] = _s.u32[{a}]; _xmm[{di}].u32[2] = _d.u32[{b}]; "
                   f"_xmm[{di}].u32[3] = _s.u32[{b}]; }}")
    if m in ('unpcklpd', 'unpckhpd', 'punpcklqdq', 'punpckhqdq'):
        h = 1 if 'h' in m[5:7] or m == 'punpckhqdq' else 0
        return one(f"{{ xmm_t _s = {X(s)}, _d = _xmm[{di}]; _xmm[{di}].u64[0] = _d.u64[{h}]; "
                   f"_xmm[{di}].u64[1] = _s.u64[{h}]; }}")

    # ---- integer SSE2 on xmm ---------------------------------------------------
    if m in ('pxor', 'pand', 'por', 'pandn') and di is not None:
        return _bitwise(BITWISE[{'pxor': 'xor', 'pand': 'and', 'por': 'or', 'pandn': 'andn'}[m]],
                        di, X(s), comment)
    if m in ('psrldq', 'pslldq'):
        n = ops[1].imm
        if n > 15:
            return one(f"_xmm[{di}].u64[0] = _xmm[{di}].u64[1] = 0;")
        idx = f"_k + {n}" if m == 'psrldq' else f"_k - {n}"
        return one(f"{{ xmm_t _s = _xmm[{di}]; for (int _k = 0; _k < 16; _k++) "
                   f"_xmm[{di}].u8[_k] = ({idx} >= 0 && {idx} < 16) ? _s.u8[{idx}] : 0; }}")
    if m in ('paddb', 'psubb', 'paddw', 'psubw', 'paddd', 'psubd', 'paddq', 'psubq') and di is not None:
        k, n = {'b': ('u8', 16), 'w': ('u16', 8), 'd': ('u32', 4), 'q': ('u64', 2)}[m[-1]]
        o = '+' if m.startswith('padd') else '-'
        return one(f"{{ xmm_t _s = {X(s)}; for (int _k = 0; _k < {n}; _k++) "
                   f"_xmm[{di}].{k}[_k] {o}= _s.{k}[_k]; }}")
    if m in ('paddsb', 'psubsb', 'paddsw', 'psubsw', 'paddusb', 'psubusb', 'paddusw', 'psubusw') and di is not None:
        o = '+' if m.startswith('padd') else '-'
        if m.endswith('usb') or m.endswith('usw'):
            k, n, lo, hi = ('u8', 16, 0, 255) if m.endswith('b') else ('u16', 8, 0, 65535)
        else:
            k, n, lo, hi = ('i8', 16, -128, 127) if m.endswith('b') else ('i16', 8, -32768, 32767)
        ct = {'u8': 'uint8_t', 'u16': 'uint16_t', 'i8': 'int8_t', 'i16': 'int16_t'}[k]
        return one(f"{{ xmm_t _s = {X(s)}; for (int _k = 0; _k < {n}; _k++) "
                   f"_xmm[{di}].{k}[_k] = ({ct})mmx_clamp((int)_xmm[{di}].{k}[_k] {o} (int)_s.{k}[_k], {lo}, {hi}); }}")
    if m == 'pmullw' and di is not None:
        return one(f"{{ xmm_t _s = {X(s)}; for (int _k = 0; _k < 8; _k++) "
                   f"_xmm[{di}].u16[_k] = (uint16_t)((int32_t)_xmm[{di}].i16[_k] * (int32_t)_s.i16[_k]); }}")
    if m == 'pmulhw' and di is not None:
        return one(f"{{ xmm_t _s = {X(s)}; for (int _k = 0; _k < 8; _k++) "
                   f"_xmm[{di}].i16[_k] = (int16_t)(((int32_t)_xmm[{di}].i16[_k] * (int32_t)_s.i16[_k]) >> 16); }}")
    if m == 'pmulhuw' and di is not None:
        return one(f"{{ xmm_t _s = {X(s)}; for (int _k = 0; _k < 8; _k++) "
                   f"_xmm[{di}].u16[_k] = (uint16_t)(((uint32_t)_xmm[{di}].u16[_k] * (uint32_t)_s.u16[_k]) >> 16); }}")
    if m == 'pmulhrsw' and di is not None:
        return one(f"{{ xmm_t _s = {X(s)}; for (int _k = 0; _k < 8; _k++) "
                   f"_xmm[{di}].i16[_k] = (int16_t)(((((int32_t)_xmm[{di}].i16[_k] * (int32_t)_s.i16[_k]) >> 14) + 1) >> 1); }}")
    if m == 'pmulld' and di is not None:
        return one(f"{{ xmm_t _s = {X(s)}; for (int _k = 0; _k < 4; _k++) _xmm[{di}].u32[_k] *= _s.u32[_k]; }}")
    if m == 'pmuludq' and di is not None:
        return one(f"{{ xmm_t _s = {X(s)}, _d = _xmm[{di}]; "
                   f"_xmm[{di}].u64[0] = (uint64_t)_d.u32[0] * (uint64_t)_s.u32[0]; "
                   f"_xmm[{di}].u64[1] = (uint64_t)_d.u32[2] * (uint64_t)_s.u32[2]; }}")
    if m == 'pmuldq' and di is not None:
        return one(f"{{ xmm_t _s = {X(s)}, _d = _xmm[{di}]; "
                   f"_xmm[{di}].i64[0] = (int64_t)_d.i32[0] * (int64_t)_s.i32[0]; "
                   f"_xmm[{di}].i64[1] = (int64_t)_d.i32[2] * (int64_t)_s.i32[2]; }}")
    if m == 'pmaddwd' and di is not None:
        return one(f"{{ xmm_t _s = {X(s)}, _d = _xmm[{di}]; for (int _k = 0; _k < 4; _k++) "
                   f"_xmm[{di}].i32[_k] = (int32_t)_d.i16[2*_k] * (int32_t)_s.i16[2*_k] + "
                   f"(int32_t)_d.i16[2*_k+1] * (int32_t)_s.i16[2*_k+1]; }}")
    if m == 'pmaddubsw' and di is not None:
        return one(f"{{ xmm_t _s = {X(s)}, _d = _xmm[{di}]; for (int _k = 0; _k < 8; _k++) "
                   f"_xmm[{di}].i16[_k] = (int16_t)mmx_clamp((int)_d.u8[2*_k] * (int)_s.i8[2*_k] + "
                   f"(int)_d.u8[2*_k+1] * (int)_s.i8[2*_k+1], -32768, 32767); }}")
    if m in ('packsswb', 'packuswb', 'packssdw', 'packusdw') and di is not None:
        if m == 'packsswb':
            body = ("for (int _k = 0; _k < 8; _k++) { "
                    f"_xmm[{di}].i8[_k] = (int8_t)mmx_clamp(_d.i16[_k], -128, 127); "
                    f"_xmm[{di}].i8[8+_k] = (int8_t)mmx_clamp(_s.i16[_k], -128, 127); }}")
        elif m == 'packuswb':
            body = ("for (int _k = 0; _k < 8; _k++) { "
                    f"_xmm[{di}].u8[_k] = (uint8_t)mmx_clamp(_d.i16[_k], 0, 255); "
                    f"_xmm[{di}].u8[8+_k] = (uint8_t)mmx_clamp(_s.i16[_k], 0, 255); }}")
        elif m == 'packssdw':
            body = ("for (int _k = 0; _k < 4; _k++) { "
                    f"_xmm[{di}].i16[_k] = (int16_t)mmx_clamp(_d.i32[_k], -32768, 32767); "
                    f"_xmm[{di}].i16[4+_k] = (int16_t)mmx_clamp(_s.i32[_k], -32768, 32767); }}")
        else:
            body = ("for (int _k = 0; _k < 4; _k++) { "
                    f"_xmm[{di}].u16[_k] = (uint16_t)mmx_clamp(_d.i32[_k], 0, 65535); "
                    f"_xmm[{di}].u16[4+_k] = (uint16_t)mmx_clamp(_s.i32[_k], 0, 65535); }}")
        return one(f"{{ xmm_t _s = {X(s)}, _d = _xmm[{di}]; {body} }}")
    if m in ('phaddw', 'phsubw', 'phaddsw', 'phsubsw') and di is not None:
        o = '+' if m.startswith('phadd') else '-'
        if m.endswith('sw'):
            return one(f"{{ xmm_t _s = {X(s)}, _d = _xmm[{di}]; for (int _k = 0; _k < 4; _k++) {{ "
                       f"_xmm[{di}].i16[_k] = (int16_t)mmx_clamp((int)_d.i16[2*_k] {o} (int)_d.i16[2*_k+1], -32768, 32767); "
                       f"_xmm[{di}].i16[4+_k] = (int16_t)mmx_clamp((int)_s.i16[2*_k] {o} (int)_s.i16[2*_k+1], -32768, 32767); }} }}")
        return one(f"{{ xmm_t _s = {X(s)}, _d = _xmm[{di}]; for (int _k = 0; _k < 4; _k++) {{ "
                   f"_xmm[{di}].u16[_k] = (uint16_t)(_d.u16[2*_k] {o} _d.u16[2*_k+1]); "
                   f"_xmm[{di}].u16[4+_k] = (uint16_t)(_s.u16[2*_k] {o} _s.u16[2*_k+1]); }} }}")
    if m in ('phaddd', 'phsubd') and di is not None:
        o = '+' if m == 'phaddd' else '-'
        return one(f"{{ xmm_t _s = {X(s)}, _d = _xmm[{di}]; "
                   f"_xmm[{di}].u32[0] = _d.u32[0] {o} _d.u32[1]; _xmm[{di}].u32[1] = _d.u32[2] {o} _d.u32[3]; "
                   f"_xmm[{di}].u32[2] = _s.u32[0] {o} _s.u32[1]; _xmm[{di}].u32[3] = _s.u32[2] {o} _s.u32[3]; }}")
    # Lane shifts. The count is an immediate or the low quadword of an xmm or
    # memory operand, and a count at or past the lane width zeroes the lane
    # (all sign bits for psra*), where C calls the shift undefined.
    if m in SHIFTS and di is not None:
        k, bits, arith = SHIFTS[m]
        cnt = f"{s.imm & 0xFF}u" if s.type == X86_OP_IMM else f"{lane(s, 0, 'u64')}"
        if arith:
            st = 'i16' if bits == 16 else 'i32'
            body = f"_xmm[{di}].{st}[_k] = _xmm[{di}].{st}[_k] >> (_c > {bits - 1} ? {bits - 1} : (int)_c);"
        else:
            o = '>>' if m.startswith('psrl') else '<<'
            body = f"_xmm[{di}].{k}[_k] = _c > {bits - 1} ? 0 : ({_CT[k]})(_xmm[{di}].{k}[_k] {o} _c);"
        return one(f"{{ uint64_t _c = {cnt}; for (int _k = 0; _k < {128 // bits}; _k++) {body} }}")
    if m in PCMP and di is not None:
        k, o = PCMP[m]
        n = {'u8': 16, 'i8': 16, 'u16': 8, 'i16': 8, 'u32': 4, 'i32': 4, 'u64': 2, 'i64': 2}[k]
        uk = {'i8': 'u8', 'i16': 'u16', 'i32': 'u32', 'i64': 'u64'}.get(k, k)
        return one(f"{{ xmm_t _s = {X(s)}; for (int _k = 0; _k < {n}; _k++) "
                   f"_xmm[{di}].{uk}[_k] = (_xmm[{di}].{k}[_k] {o} _s.{k}[_k]) ? ~({_CT[uk]})0 : 0; }}")
    if m in ('pmaxub', 'pminub', 'pmaxsb', 'pminsb', 'pmaxuw', 'pminuw',
             'pmaxsw', 'pminsw', 'pmaxud', 'pminud', 'pmaxsd', 'pminsd') and di is not None:
        o = '>' if m.startswith('pmax') else '<'
        k, n = {'ub': ('u8', 16), 'sb': ('i8', 16), 'uw': ('u16', 8),
                'sw': ('i16', 8), 'ud': ('u32', 4), 'sd': ('i32', 4)}[m[4:]]
        return one(f"{{ xmm_t _s = {X(s)}; for (int _k = 0; _k < {n}; _k++) "
                   f"if (_s.{k}[_k] {o} _xmm[{di}].{k}[_k]) _xmm[{di}].{k}[_k] = _s.{k}[_k]; }}")
    if m in ('pavgb', 'pavgw') and di is not None:
        k, n, ct = ('u8', 16, 'uint8_t') if m == 'pavgb' else ('u16', 8, 'uint16_t')
        return one(f"{{ xmm_t _s = {X(s)}; for (int _k = 0; _k < {n}; _k++) "
                   f"_xmm[{di}].{k}[_k] = ({ct})(((uint32_t)_xmm[{di}].{k}[_k] + (uint32_t)_s.{k}[_k] + 1u) >> 1); }}")
    if m == 'psadbw' and di is not None:
        return one(f"{{ xmm_t _s = {X(s)}, _d = _xmm[{di}]; uint64_t _lo = 0, _hi = 0; "
                   f"for (int _k = 0; _k < 8; _k++) {{ "
                   f"int _d0 = (int)_d.u8[_k] - (int)_s.u8[_k]; _lo += (uint64_t)(_d0 < 0 ? -_d0 : _d0); "
                   f"int _d1 = (int)_d.u8[8+_k] - (int)_s.u8[8+_k]; _hi += (uint64_t)(_d1 < 0 ? -_d1 : _d1); }} "
                   f"_xmm[{di}].u64[0] = _lo; _xmm[{di}].u64[1] = _hi; }}")
    if m in ('pabsb', 'pabsw', 'pabsd') and di is not None:
        sk, uk, n = {'b': ('i8', 'u8', 16), 'w': ('i16', 'u16', 8), 'd': ('i32', 'u32', 4)}[m[-1]]
        return one(f"{{ xmm_t _s = {X(s)}; for (int _k = 0; _k < {n}; _k++) {{ "
                   f"int64_t _v = _s.{sk}[_k]; _xmm[{di}].{uk}[_k] = ({_CT[uk]})(_v < 0 ? -_v : _v); }} }}")
    if m in ('psignb', 'psignw', 'psignd') and di is not None:
        sk, uk, n = {'b': ('i8', 'u8', 16), 'w': ('i16', 'u16', 8), 'd': ('i32', 'u32', 4)}[m[-1]]
        return one(f"{{ xmm_t _s = {X(s)}; for (int _k = 0; _k < {n}; _k++) {{ "
                   f"int64_t _sv = _s.{sk}[_k]; _xmm[{di}].{uk}[_k] = _sv < 0 ? ({_CT[uk]})(0u - _xmm[{di}].{uk}[_k]) "
                   f": _sv == 0 ? 0 : _xmm[{di}].{uk}[_k]; }} }}")
    if (m.startswith('pmovsx') or m.startswith('pmovzx')) and m[6:] in PMOVX and di is not None:
        sb, n, s_i, s_u, d_i, d_u = PMOVX[m[6:]]
        sf, df = (s_i, d_i) if m.startswith('pmovsx') else (s_u, d_u)
        if _xi(s) is not None:
            ld = f"xmm_t _s = _xmm[{_xi(s)}];"
        elif sb == 8:
            ld = f"xmm_t _s = {{0}}; _s.u64[0] = MEM64({addr(s)});"
        elif sb == 4:
            ld = f"xmm_t _s = {{0}}; _s.u32[0] = MEM32({addr(s)});"
        else:
            ld = f"xmm_t _s = {{0}}; _s.u16[0] = MEM16({addr(s)});"
        return one(f"{{ {ld} for (int _k = 0; _k < {n}; _k++) _xmm[{di}].{df}[_k] = _s.{sf}[_k]; }}")
    if m == 'pblendw' and di is not None:
        imm = ops[2].imm & 255
        return one(f"{{ xmm_t _s = {X(s)}; for (int _k = 0; _k < 8; _k++) "
                   f"if (({imm}u >> _k) & 1u) _xmm[{di}].u16[_k] = _s.u16[_k]; }}")
    if m == 'pblendvb' and di is not None:
        return one(f"{{ xmm_t _s = {X(s)}, _m = _xmm[0]; for (int _k = 0; _k < 16; _k++) "
                   f"if (_m.u8[_k] & 0x80u) _xmm[{di}].u8[_k] = _s.u8[_k]; }}")
    if m in ('blendps', 'blendpd') and di is not None:
        imm = ops[2].imm & 255
        k, n = ('u32', 4) if m == 'blendps' else ('u64', 2)
        return one(f"{{ xmm_t _s = {X(s)}; for (int _k = 0; _k < {n}; _k++) "
                   f"if (({imm}u >> _k) & 1u) _xmm[{di}].{k}[_k] = _s.{k}[_k]; }}")
    if m in ('blendvps', 'blendvpd') and di is not None:
        k, sh, n = ('u32', 31, 4) if m == 'blendvps' else ('u64', 63, 2)
        return one(f"{{ xmm_t _s = {X(s)}, _m = _xmm[0]; for (int _k = 0; _k < {n}; _k++) "
                   f"if ((_m.{k}[_k] >> {sh}) & 1u) _xmm[{di}].{k}[_k] = _s.{k}[_k]; }}")
    if m == 'pextrb' and _xi(s) is not None:
        return one(f"{L._fmt_write(d, f'(uint32_t)_xmm[{_xi(s)}].u8[{ops[2].imm & 15}]')};")
    if m == 'pinsrb' and di is not None:
        return one(f"_xmm[{di}].u8[{ops[2].imm & 15}] = (uint8_t)({L._fmt_read(s)});")
    if m == 'pextrd' and _xi(s) is not None:
        return one(f"{L._fmt_write(d, f'_xmm[{_xi(s)}].u32[{ops[2].imm & 3}]')};")
    if m == 'pinsrd' and di is not None:
        return one(f"_xmm[{di}].u32[{ops[2].imm & 3}] = (uint32_t)({L._fmt_read(s)});")
    if m == 'extractps' and _xi(s) is not None:
        return one(f"{L._fmt_write(d, f'_xmm[{_xi(s)}].u32[{ops[2].imm & 3}]')};")
    if m == 'ptest' and di is not None:
        L._flag_state = ('eflags', '_flag_a, _flag_b')
        L._flag_seq += 1
        return one(f"{{ xmm_t _s = {X(s)}, _d = _xmm[{di}]; "
                   f"uint32_t _zf = (((_d.u64[0] & _s.u64[0]) | (_d.u64[1] & _s.u64[1])) == 0) ? 0x40u : 0u; "
                   f"uint32_t _c = (((~_d.u64[0] & _s.u64[0]) | (~_d.u64[1] & _s.u64[1])) == 0) ? 0x01u : 0u; "
                   f"_flag_a = _zf | _c; _flag_b = 0; _cf = _c; }}")
    if m == 'maskmovdqu' and di is not None and _xi(s) is not None:
        return one(f"{{ xmm_t _d = _xmm[{di}], _m = _xmm[{_xi(s)}]; "
                   f"for (int _k = 0; _k < 16; _k++) if (_m.u8[_k] & 0x80u) MEM8(edi + _k) = _d.u8[_k]; }}")
    if m == 'pextrw' and _xi(s) is not None:
        return one(f"{L._fmt_write(d, f'(uint32_t)_xmm[{_xi(s)}].u16[{ops[2].imm & 7}]')};")
    if m == 'pinsrw' and di is not None:
        return one(f"_xmm[{di}].u16[{ops[2].imm & 7}] = (uint16_t)({L._fmt_read(s)});")
    if m == 'pmovmskb' and _xi(s) is not None:
        return one(f"{{ uint32_t _m = 0; for (int _k = 0; _k < 16; _k++) "
                   f"_m |= (uint32_t)(_xmm[{_xi(s)}].u8[_k] >> 7) << _k; "
                   f"{L._fmt_write(d, '_m')}; }}")

    # ---- conversions ------------------------------------------------------------
    if m in ('cvtsi2ss', 'cvtsi2sd'):
        k, t = ('f32', 'float') if m == 'cvtsi2ss' else ('f64', 'double')
        return one(f"_xmm[{di}].{k}[0] = ({t})(int32_t)({L._fmt_read(s)});")
    if m in ('cvtss2si', 'cvttss2si', 'cvtsd2si', 'cvttsd2si'):
        k = 'f32' if 'ss' in m else 'f64'
        trunc = 1 if m.startswith('cvtt') else 0
        return one(f"{L._fmt_write(d, f'(uint32_t)sse_cvt_i32((double){lane(s, 0, k)}, {trunc})')};")
    if m == 'cvtss2sd':
        return one(f"_xmm[{di}].f64[0] = (double){lane(s, 0, 'f32')};")
    if m == 'cvtsd2ss':
        return one(f"_xmm[{di}].f32[0] = (float){lane(s, 0, 'f64')};")
    if m in ('cvtps2pi', 'cvttps2pi'):
        trunc = 1 if m.startswith('cvtt') else 0
        lo = f"(uint32_t)sse_cvt_i32((double){lane(s, 0, 'f32')}, {trunc})"
        hi = f"(uint32_t)sse_cvt_i32((double){lane(s, 1, 'f32')}, {trunc})"
        return one(f"{L._mm_write(d, f'((uint64_t){hi} << 32 | {lo})')};")
    if m == 'cvtpi2ps':
        return one(f"{{ uint64_t _v = {L._mm_read(s)}; _xmm[{di}].f32[0] = (float)(int32_t)_v; "
                   f"_xmm[{di}].f32[1] = (float)(int32_t)(_v >> 32); }}")
    if m == 'cvtdq2ps':
        return one(f"{{ xmm_t _s = {X(s)}; for (int _k = 0; _k < 4; _k++) _xmm[{di}].f32[_k] = (float)_s.i32[_k]; }}")
    if m in ('cvtps2dq', 'cvttps2dq'):
        trunc = 1 if m.startswith('cvtt') else 0
        return one(f"{{ xmm_t _s = {X(s)}; for (int _k = 0; _k < 4; _k++) "
                   f"_xmm[{di}].i32[_k] = sse_cvt_i32((double)_s.f32[_k], {trunc}); }}")
    if m == 'cvtps2pd':
        return one(f"{{ float _a = {lane(s, 0, 'f32')}, _b = {lane(s, 1, 'f32')}; "
                   f"_xmm[{di}].f64[0] = _a; _xmm[{di}].f64[1] = _b; }}")
    if m == 'cvtpd2ps':
        return one(f"{{ xmm_t _s = {X(s)}; _xmm[{di}].f32[0] = (float)_s.f64[0]; "
                   f"_xmm[{di}].f32[1] = (float)_s.f64[1]; _xmm[{di}].u64[1] = 0; }}")
    if m == 'cvtdq2pd':
        return one(f"{{ int32_t _a = (int32_t){lane(s, 0, 'u32')}, _b = (int32_t){lane(s, 1, 'u32')}; "
                   f"_xmm[{di}].f64[0] = _a; _xmm[{di}].f64[1] = _b; }}")
    if m in ('cvtpd2dq', 'cvttpd2dq') and di is not None:
        trunc = 1 if m.startswith('cvtt') else 0
        return one(f"{{ xmm_t _s = {X(s)}; _xmm[{di}].i32[0] = sse_cvt_i32(_s.f64[0], {trunc}); "
                   f"_xmm[{di}].i32[1] = sse_cvt_i32(_s.f64[1], {trunc}); _xmm[{di}].u64[1] = 0; }}")
    if m in ('roundss', 'roundsd') and di is not None and len(ops) >= 3:
        imm = ops[2].imm & 255
        if m == 'roundss':
            return one(f"_xmm[{di}].f32[0] = sse_round_f({lane(s, 0, 'f32')}, {imm}u);")
        return one(f"_xmm[{di}].f64[0] = sse_round_d({lane(s, 0, 'f64')}, {imm}u);")
    if m in ('roundps', 'roundpd') and di is not None and len(ops) >= 3:
        imm = ops[2].imm & 255
        if m == 'roundps':
            return one(f"{{ xmm_t _s = {X(s)}; for (int _k = 0; _k < 4; _k++) "
                       f"_xmm[{di}].f32[_k] = sse_round_f(_s.f32[_k], {imm}u); }}")
        return one(f"{{ xmm_t _s = {X(s)}; _xmm[{di}].f64[0] = sse_round_d(_s.f64[0], {imm}u); "
                   f"_xmm[{di}].f64[1] = sse_round_d(_s.f64[1], {imm}u); }}")
    # Anything else with an xmm operand is counted, never handed back: lift32's
    # MMX forms share these mnemonics (psrlq, pcmpeqd) and would lift the xmm
    # register as "unknown reg", a silent wrong value instead of a counted gap.
    if getattr(L, 'trap_unimpl', False):
        esc = m.replace("\\", "\\\\").replace('"', '\\"')
        return [f'RECOMP_UNIMPL_TRAP(0x{insn_addr:08X}u, "{esc}"); {comment}']
    return [f"; /* UNIMPLEMENTED: {m} */ {comment}"]


def _bitwise(fmt, di, src, comment):
    expr = fmt.format(a=f"_xmm[{di}].u32[_k]", b="_s.u32[_k]")
    return [f"{{ xmm_t _s = {src}; for (int _k = 0; _k < 4; _k++) _xmm[{di}].u32[_k] = {expr}; }} {comment}"]
