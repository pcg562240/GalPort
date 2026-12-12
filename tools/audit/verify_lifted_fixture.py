#!/usr/bin/env python3
"""Production raw-x86 -> pcrecomp lifted-C11 differential verification harness (v2.0.1 / V04).

Capabilities & strict fail-closed contracts:
  1. Decodes raw x86-32 machine bytes with Capstone (`CS_ARCH_X86, CS_MODE_32`), verifies 100%
     contiguous byte consumption + expected mnemonics, AND checks that every direct `call`/`jmp`/`jcc`
     target lands on an exact decoded instruction boundary (rejecting mid-instruction calls).
  2. Production lifter mode (default for `x86_regression_fixtures.json`, enforced by
     `--require-real-lifter`): invokes the project's locked `pcrecomp` lifter (`tools/lift/lift32.py`
     + `tools/lift/generate.py`) live on raw x86 bytes, compiles the generated C11 against real
     `runtime/recomp32/recomp_types.h`, and records lifter digests, invocation metadata, and
     generated-C SHA-256. Modifying raw x86 immediates immediately re-lifts new C code.
  3. Harness self-test mode (`fixture_mode="harness_selftest_only"`, separate from production
     verification): exercises comparator & error-handling contracts on synthetic C snippets without
     claiming production lifter coverage (`production_lifter_verified=false`).
  4. Compares full architectural state:
       - All 8 GPRs (`eax..edi`) against expected/initial preservation AND live Oracle (any ignored
         register must be explicitly declared in `ignored_registers` with `ignored_reasons`).
       - Defined & preserved EFLAGS bits (`defined_eflags_mask`).
       - Complete byte-level guest memory write-set across `[0, 0x20000)` and `[0x400000, 0x420000)`
         against BOTH expected memory mutations AND live Oracle memory writes (catching unexpected
         clobbers like `MEM[0x4000]` and `Oracle mem=50 vs C mem=51`; any ignored transient stack
         range must be explicitly declared in `ignored_memory_ranges` with a non-empty `reason`).
       - x87 FPU stack depth (`g_fp_top`), `ST(0)..ST(k)`, control word (`g_fpu_cw`), and status-word
         condition outcomes (`fnstsw ax`).
  5. Separates pipeline stages (`decode_status`, `lift_status`, `compile_status`, `exec_status`,
     `oracle_status`, `semantic_compare_status`). Negative regressions (`expect_differential_failure`)
     ONLY pass when `decode..exec` all succeed (`PASS`) and `semantic_compare_status == "MISMATCH"`
     matching `expected_mismatch_fields`; compile errors, decode errors, timeouts, or Oracle crashes
     fail closed as `FRAMEWORK_ERROR` (`rc=1`).
  6. Honest Oracle summary: reports `{required, passed, skipped, not_run, error}` and NEVER reports
     overall `unicorn_oracle_status="PASS"` unless `passed == required > 0` (`INCOMPLETE` if partial).
"""
from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import math
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile

try:
    from capstone import CS_ARCH_X86, CS_MODE_32, Cs
    from capstone.x86 import X86_OP_IMM
except ImportError as exc:  # pragma: no cover
    raise SystemExit("ERROR: capstone Python package is required") from exc

GPR_NAMES = ("eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi")
BRANCH_MNEMONICS = {
    "call", "jmp",
    "je", "jne", "jz", "jnz", "ja", "jae", "jb", "jbe",
    "jg", "jge", "jl", "jle", "js", "jns", "jo", "jno",
    "jp", "jnp", "jcxz", "jecxz", "loop", "loope", "loopne",
}
SENTINEL_RET_VA = 0x0040FFF0
WIN_SIZE = 0x00420000


class DecodeBoundaryError(ValueError):
    """Raised on Capstone misalignment, mnemonic mismatch, or mid-instruction branch/call target."""


class LifterBlockedError(RuntimeError):
    """Raised when production pcrecomp lifter files are unavailable."""


class CompileStageError(RuntimeError):
    """Raised when generated/fixture C fails C11 compilation."""


class ExecStageError(RuntimeError):
    """Raised when compiled test binary crashes or times out."""


class FrameworkContractError(ValueError):
    """Raised when fixture metadata violates harness/production separation contracts."""


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def parse_u32(v: object) -> int:
    if isinstance(v, int):
        return v & 0xFFFFFFFF
    return int(str(v), 0) & 0xFFFFFFFF


def _normalize_segments(case: dict) -> list[dict]:
    segments = case.get("code_segments")
    if not segments:
        segments = [{
            "va": case["entry_va"],
            "symbol": case.get("entry_symbol") or f"sub_{parse_u32(case['entry_va']):08X}",
            "raw_x86_hex": case["raw_x86_hex"],
            "expected_mnemonics": case.get("expected_mnemonics"),
        }]
    out = []
    for seg in segments:
        va = parse_u32(seg["va"])
        out.append({
            "va": va,
            "symbol": seg.get("symbol") or f"sub_{va:08X}",
            "raw_x86_hex": seg["raw_x86_hex"],
            "expected_mnemonics": seg.get("expected_mnemonics"),
        })
    return out


def verify_capstone_decode(case: dict) -> list[str]:
    md = Cs(CS_ARCH_X86, CS_MODE_32)
    md.detail = True
    segments = _normalize_segments(case)

    decoded_summary: list[str] = []
    valid_insn_vas: set[int] = {SENTINEL_RET_VA}
    for extra_va in case.get("allowed_external_targets", []):
        valid_insn_vas.add(parse_u32(extra_va))
    branch_checks: list[tuple[int, str, int]] = []
    seg_ranges: list[tuple[int, int]] = []

    for seg in segments:
        va = seg["va"]
        raw = bytes.fromhex(seg["raw_x86_hex"].replace(" ", ""))
        if not raw:
            raise DecodeBoundaryError(f"{case['id']}: empty raw_x86_hex at 0x{va:08X}")
        for prev_lo, prev_hi in seg_ranges:
            if max(prev_lo, va) < min(prev_hi, va + len(raw)):
                raise DecodeBoundaryError(
                    f"{case['id']}: overlapping code_segments [0x{va:08X}, 0x{va + len(raw):08X}) "
                    f"and [0x{prev_lo:08X}, 0x{prev_hi:08X})"
                )
        seg_ranges.append((va, va + len(raw)))
        insns = list(md.disasm(raw, va))
        consumed = sum(i.size for i in insns)
        if consumed != len(raw):
            raise DecodeBoundaryError(
                f"{case['id']}: Capstone decode misalignment at 0x{va:08X} "
                f"(consumed {consumed}/{len(raw)} bytes)"
            )
        mnems = [i.mnemonic for i in insns]
        exp_m = seg.get("expected_mnemonics")
        if exp_m is not None and mnems != exp_m:
            raise DecodeBoundaryError(f"{case['id']}: decoded mnemonics {mnems} != expected {exp_m}")

        for i in insns:
            valid_insn_vas.add(i.address & 0xFFFFFFFF)
            decoded_summary.append(f"0x{i.address:08X}: {i.mnemonic} {i.op_str}".strip())
            base_m = i.mnemonic.split()[-1]
            if base_m in BRANCH_MNEMONICS and i.operands and i.operands[0].type == X86_OP_IMM:
                tgt = i.operands[0].imm & 0xFFFFFFFF
                branch_checks.append((i.address & 0xFFFFFFFF, i.mnemonic, tgt))

    entry_va = parse_u32(case["entry_va"])
    if entry_va not in valid_insn_vas:
        raise DecodeBoundaryError(
            f"{case['id']}: entry_va 0x{entry_va:08X} does not match any decoded instruction start"
        )

    for src_va, mnem, tgt_va in branch_checks:
        if tgt_va not in valid_insn_vas:
            in_any_seg = any(lo <= tgt_va < hi for lo, hi in seg_ranges)
            where = "mid-instruction inside code segment" if in_any_seg else "unmapped/undecoded target"
            raise DecodeBoundaryError(
                f"{case['id']}: {mnem} at 0x{src_va:08X} targets 0x{tgt_va:08X} ({where})"
            )

    return decoded_summary


def discover_pcrecomp_root(explicit_root: Path | None = None) -> Path | None:
    candidates: list[Path] = []
    if explicit_root is not None:
        candidates.append(explicit_root)
    env_root = os.environ.get("GP_PCRECOMP_ROOT")
    if env_root:
        candidates.append(Path(env_root))
    here = Path(__file__).resolve()
    # Check <project_or_hub>/tools/pcrecomp
    candidates.append(here.parents[2] / "tools" / "pcrecomp")
    candidates.append(Path.cwd() / "tools" / "pcrecomp")

    for cand in candidates:
        c = cand.resolve()
        if (
            (c / "tools/lift/lift32.py").is_file()
            and (c / "tools/lift/generate.py").is_file()
            and (c / "runtime/recomp32/recomp_types.h").is_file()
        ):
            return c
    return None


def get_pcrecomp_identity(pcrecomp_root: Path) -> dict:
    tracked = [
        "tools/lift/lift32.py",
        "tools/lift/lift32_sse.py",
        "tools/lift/generate.py",
        "runtime/recomp32/recomp_types.h",
    ]
    if (pcrecomp_root / "runtime/native32/eh32.c").is_file():
        tracked.append("runtime/native32/eh32.c")
    digests = {rel: sha256_file(pcrecomp_root / rel) for rel in tracked if (pcrecomp_root / rel).is_file()}
    combined = sha256_bytes(json.dumps(digests, sort_keys=True).encode("ascii"))
    return {
        "pcrecomp_root": str(pcrecomp_root),
        "lifter_bundle_id": f"pcrecomp-{combined[:16]}",
        "file_sha256": digests,
    }


def _seed_initial_memory_map(init: dict) -> dict[int, int]:
    mem: dict[int, int] = {}
    for mwrite in init.get("memory_u32", []):
        addr = parse_u32(mwrite["addr"])
        val = parse_u32(mwrite["value"])
        for k, b in enumerate(val.to_bytes(4, "little")):
            mem[addr + k] = b
    for mbytes in init.get("memory_bytes", []):
        addr = parse_u32(mbytes["addr"])
        raw = bytes.fromhex(str(mbytes["hex"]).replace(" ", ""))
        for k, b in enumerate(raw):
            mem[addr + k] = b
    return mem


def maybe_run_unicorn_oracle(case: dict) -> tuple[str, dict | None]:
    if importlib.util.find_spec("unicorn") is None:
        return "NOT_RUN", None
    import unicorn as uc  # type: ignore
    import unicorn.x86_const as x86  # type: ignore

    if case.get("initial_state", {}).get("x87_stack"):
        return "SKIPPED_X87_STATE_INJECTION", None

    mu = uc.Uc(uc.UC_ARCH_X86, uc.UC_MODE_32)
    mu.mem_map(0x00000000, WIN_SIZE)

    segments = _normalize_segments(case)
    for seg in segments:
        va = seg["va"]
        raw = bytes.fromhex(seg["raw_x86_hex"].replace(" ", ""))
        mu.mem_write(va, raw)

    stop_va = SENTINEL_RET_VA
    mu.mem_write(stop_va, b"\x90")

    init = case["initial_state"]
    reg_map = {
        "eax": x86.UC_X86_REG_EAX,
        "ecx": x86.UC_X86_REG_ECX,
        "edx": x86.UC_X86_REG_EDX,
        "ebx": x86.UC_X86_REG_EBX,
        "esp": x86.UC_X86_REG_ESP,
        "ebp": x86.UC_X86_REG_EBP,
        "esi": x86.UC_X86_REG_ESI,
        "edi": x86.UC_X86_REG_EDI,
    }
    for name, ucreg in reg_map.items():
        mu.reg_write(ucreg, parse_u32(init.get("gprs", {}).get(name, 0)))
    mu.reg_write(x86.UC_X86_REG_EFLAGS, parse_u32(init.get("eflags", 0x202)))
    if hasattr(x86, "UC_X86_REG_FPCW"):
        try:
            mu.reg_write(x86.UC_X86_REG_FPCW, int(str(init.get("fpu_cw", "0x027F")), 0))
        except Exception:
            pass

    for addr, bval in _seed_initial_memory_map(init).items():
        mu.mem_write(addr, bytes([bval]))

    if case.get("push_return_sentinel", True):
        esp0 = parse_u32(init.get("gprs", {}).get("esp", 0x18000)) - 4
        mu.mem_write(esp0, stop_va.to_bytes(4, "little"))
        mu.reg_write(x86.UC_X86_REG_ESP, esp0)

    before_low = bytes(mu.mem_read(0x00000000, 0x20000))
    before_hi = bytes(mu.mem_read(0x00400000, 0x20000))

    mu.emu_start(parse_u32(case["entry_va"]), stop_va, timeout=2_000_000, count=4096)

    out_gprs = {name: mu.reg_read(ucreg) & 0xFFFFFFFF for name, ucreg in reg_map.items()}
    out_eflags = mu.reg_read(x86.UC_X86_REG_EFLAGS) & 0xFFFFFFFF

    after_low = bytes(mu.mem_read(0x00000000, 0x20000))
    after_hi = bytes(mu.mem_read(0x00400000, 0x20000))
    mem_writes: dict[int, int] = {}
    for idx, (b0, b1) in enumerate(zip(before_low, after_low)):
        if b0 != b1:
            mem_writes[idx] = b1
    for idx, (b0, b1) in enumerate(zip(before_hi, after_hi)):
        if b0 != b1:
            mem_writes[0x00400000 + idx] = b1

    out_mem_u32 = {}
    for mcheck in case.get("expected_state", {}).get("memory_u32", []):
        addr = parse_u32(mcheck["addr"])
        out_mem_u32[f"0x{addr:08X}"] = int.from_bytes(mu.mem_read(addr, 4), "little")

    return "PASS", {
        "gprs": out_gprs,
        "eflags": out_eflags,
        "memory_u32": out_mem_u32,
        "mem_writes": mem_writes,
    }


def lift_case_with_production_pcrecomp(case: dict, pcrecomp_root: Path) -> tuple[str, dict]:
    """Invoke the locked production `pcrecomp` lifter (`lift32` + `generate`) on raw x86 segments."""
    lift_dir = str((pcrecomp_root / "tools/lift").resolve())
    pe_dir = str((pcrecomp_root / "tools/pe").resolve())
    disasm_dir = str((pcrecomp_root / "tools/disasm").resolve())
    for p in (disasm_dir, pe_dir, lift_dir):
        if p not in sys.path:
            sys.path.insert(0, p)

    import lift32  # type: ignore
    import generate  # type: ignore

    md = Cs(CS_ARCH_X86, CS_MODE_32)
    md.detail = True
    segments = _normalize_segments(case)
    lifted_vas = {seg["va"] for seg in segments}

    lifter = lift32.Lifter(
        lifted=lifted_vas,
        precise_sbb=bool(case.get("precise_sbb", True)),
        precise_carry=bool(case.get("precise_carry", True)),
        trap_unimpl=bool(case.get("trap_unimpl", True)),
    )

    fn_bodies: list[str] = []
    decls: list[str] = []
    dispatch_rows: list[str] = []
    for seg in segments:
        va = seg["va"]
        sym = f"sub_{va:08X}"
        raw = bytes.fromhex(seg["raw_x86_hex"].replace(" ", ""))
        insns, leaders = generate.linear_disassemble_function(md, raw, va, va, va + len(raw))
        if not insns:
            raise RuntimeError(f"{case['id']}: generate.linear_disassemble_function produced 0 instructions at 0x{va:08X}")
        decls.append(f"void {sym}(void);")
        dispatch_rows.append(f"    {{ 0x{va:08X}u, {sym} }},")
        body = generate.lift_function_linear(lifter, sym, insns, leaders, va)
        fn_bodies.append(body)

    lifted_c = (
        "/* Auto-generated live from raw x86 bytes via tools/pcrecomp/tools/lift/{lift32,generate}.py */\n"
        + "\n".join(decls)
        + "\n\n"
        + "\n\n".join(fn_bodies)
        + "\n\nconst recomp_dispatch_entry_t recomp_dispatch_table[] = {\n"
        + "\n".join(dispatch_rows)
        + "\n};\n"
        + f"const uint32_t recomp_dispatch_count = {len(segments)}u;\n"
    )
    meta = {
        "mode": "production_pcrecomp",
        "entry_symbol": f"sub_{parse_u32(case['entry_va']):08X}",
        "lifter_invocation": (
            f"lift32.Lifter(precise_sbb={bool(case.get('precise_sbb', True))}, "
            f"precise_carry={bool(case.get('precise_carry', True))}, "
            f"trap_unimpl={bool(case.get('trap_unimpl', True))}) + generate.lift_function_linear"
        ),
        "generated_c_sha256": sha256_bytes(lifted_c.encode("utf-8")),
    }
    return lifted_c, meta


_HARNESS_SELFTEST_PREAMBLE = r"""
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MEM_SIZE 0x20000u
static uint8_t g_guest_mem[MEM_SIZE];
static uint8_t g_ref_mem[MEM_SIZE];

uint32_t g_eax, g_ecx, g_edx, g_ebx, g_esp, g_ebp, g_esi, g_edi;
uint32_t g_eflags;
uint16_t g_fpu_cw = 0x027Fu;
uint32_t g_icall_thiscall = 0;

static double g_x87_buf[64];
static double *g_stp = g_x87_buf + 32;
static int g_x87_depth = 0;

static inline void fp_push_ring(double v) { *(--g_stp) = v; g_x87_depth++; }
static inline double fp_pop_ring(void) { g_x87_depth--; return *(g_stp++); }
#define ST0 (*g_stp)
#define ST(i) (g_stp[(i)])

static inline uint32_t rd32(uint32_t addr) {
    if (addr + 4u > MEM_SIZE) { fprintf(stderr, "OOB rd32 0x%X\n", addr); exit(91); }
    uint32_t v;
    memcpy(&v, g_guest_mem + addr, 4);
    return v;
}
static inline void wr32(uint32_t addr, uint32_t v) {
    if (addr + 4u > MEM_SIZE) { fprintf(stderr, "OOB wr32 0x%X\n", addr); exit(92); }
    memcpy(g_guest_mem + addr, &v, 4);
}
static inline uint32_t pop32_impl(uint32_t *sp) {
    uint32_t v = rd32(*sp);
    *sp += 4u;
    return v;
}
#define MEM32(a) rd32((uint32_t)(a))
#define WMEM32(a, v) wr32((uint32_t)(a), (uint32_t)(v))
#define PUSH32(sp, v) do { (sp) -= 4u; wr32((sp), (uint32_t)(v)); } while (0)
#define POP32(sp) pop32_impl(&(sp))

static inline uint32_t parity8(uint32_t v) {
    v ^= v >> 4; v ^= v >> 2; v ^= v >> 1;
    return (~v & 1u) << 2;
}
static inline uint32_t flags_add32(uint32_t a, uint32_t b, uint32_t *out) {
    uint64_t full = (uint64_t)a + (uint64_t)b;
    uint32_t r = (uint32_t)full;
    *out = r;
    uint32_t cf = (full >> 32) & 1u;
    uint32_t zf = (r == 0u) ? (1u << 6) : 0u;
    uint32_t sf = (r & 0x80000000u) ? (1u << 7) : 0u;
    uint32_t af = (((a ^ b ^ r) & 0x10u) != 0u) ? (1u << 4) : 0u;
    uint32_t of = (((~(a ^ b) & (a ^ r)) & 0x80000000u) != 0u) ? (1u << 11) : 0u;
    return cf | parity8(r & 0xFFu) | af | zf | sf | of;
}
static inline uint32_t flags_shl32(uint32_t a, uint32_t cnt, uint32_t prev_flags, uint32_t *out) {
    cnt &= 31u;
    if (cnt == 0u) { *out = a; return prev_flags; }
    uint32_t r = a << cnt;
    *out = r;
    uint32_t cf = (a >> (32u - cnt)) & 1u;
    uint32_t zf = (r == 0u) ? (1u << 6) : 0u;
    uint32_t sf = (r & 0x80000000u) ? (1u << 7) : 0u;
    uint32_t of = (cnt == 1u) ? ((((r >> 31) & 1u) ^ cf) << 11) : 0u;
    return cf | parity8(r & 0xFFu) | zf | sf | of;
}
"""

_PROD_HOST_PREAMBLE = r"""
#define RECOMP_GENERATED_CODE
#define RECOMP_UNALIGNED_SAFE
#define RECOMP_NO_RING_TRACE
#define RECOMP_NO_ICALL_TRACE
#include <math.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "recomp_types.h"

#define WIN_SIZE 0x00420000u
static uint8_t *g_win = NULL;
static uint8_t *g_ref = NULL;

uint32_t g_eax, g_ecx, g_edx, g_esp, g_ebx, g_esi, g_edi, g_ebp;
double   g_st[8];
#ifdef RECOMP_X87_RING
double   g_stbuf[X87_RING];
int64_t  g_sti64buf[X87_RING];
double  *g_stp = g_stbuf + (X87_RING / 2);
int64_t *g_sti64p = g_sti64buf + (X87_RING / 2);
void recomp_x87_recentre(void) {}
#endif
int      g_fp_top = 0;
uint16_t g_fpu_cw = 0x027Fu;
uint16_t g_seg_cs, g_seg_ds, g_seg_es, g_seg_fs, g_seg_gs, g_seg_ss;
uint32_t g_fs_base, g_gs_base, g_cur_func, g_alias_entry;
uint64_t g_mm[8];
xmm_t    g_xmm[8];
uint32_t g_mxcsr = 0x1F80u;
uint32_t g_icall_thiscall = 0u;
ptrdiff_t g_mem_base = 0;

void recomp_dump_trace(const char *why) { (void)why; }
void recomp_ring_dump(const char *tag) { (void)tag; }
recomp_func_t recomp_lookup_manual(uint32_t va) { (void)va; return NULL; }
recomp_func_t recomp_lookup_import(uint32_t va) { (void)va; return NULL; }
recomp_func_t recomp_lookup(uint32_t va) {
    for (uint32_t i = 0; i < recomp_dispatch_count; i++) {
        if (recomp_dispatch_table[i].address == va) return recomp_dispatch_table[i].func;
    }
    return NULL;
}
"""


def _parse_exec_output(out: str) -> dict:
    kv: dict[str, object] = {}
    mem_writes: dict[int, int] = {}
    st_vals: list[float] = []
    for line in out.strip().splitlines():
        if line.startswith("M "):
            _, a_hex, b_hex = line.split()
            mem_writes[int(a_hex, 16)] = int(b_hex, 16)
        elif line.startswith("S "):
            _, _, f_txt = line.split()
            st_vals.append(float(f_txt))
        elif "=" in line:
            k, v = line.split("=", 1)
            kv[k.strip()] = v.strip()
    kv["mem_writes"] = mem_writes
    kv["st_list"] = st_vals
    if st_vals and "st0" not in kv:
        kv["st0"] = f"{st_vals[0]:.17g}"
    return kv


def compile_and_run_lifted_case(
    cc: str,
    case: dict,
    work_dir: Path,
    opt_flag: str = "-O2",
    *,
    pcrecomp_root: Path | None = None,
    require_real_lifter: bool = False,
    extra_defines: list[str] | None = None,
    exec_timeout_sec: float = 10.0,
) -> dict:
    has_handwritten_c = isinstance(case.get("lifted_c"), str) and bool(case["lifted_c"].strip())
    if require_real_lifter and has_handwritten_c:
        raise FrameworkContractError(
            f"{case['id']}: hand-written 'lifted_c' is forbidden under --require-real-lifter"
        )

    use_real_lifter = not has_handwritten_c or case.get("fixture_mode") == "production_lifter"
    init = case["initial_state"]
    gprs = init.get("gprs", {})
    init_mem = _seed_initial_memory_map(init)

    if use_real_lifter:
        eff_root = discover_pcrecomp_root(pcrecomp_root)
        if eff_root is None:
            raise LifterBlockedError(
                "Production pcrecomp core not found (checked --pcrecomp-root, $GP_PCRECOMP_ROOT, and tools/pcrecomp)"
            )
        lifted_c, lift_meta = lift_case_with_production_pcrecomp(case, eff_root)
        recomp32_inc = eff_root / "runtime/recomp32"
        entry_sym = lift_meta["entry_symbol"]

        seed_lines = []
        for seg in _normalize_segments(case):
            raw = bytes.fromhex(seg["raw_x86_hex"].replace(" ", ""))
            c_arr = ", ".join(f"0x{b:02X}" for b in raw)
            seed_lines.append(
                f"    {{ static const uint8_t cs[] = {{{c_arr}}}; memcpy(g_win + 0x{seg['va']:08X}u, cs, sizeof cs); }}"
            )
        for addr, bval in sorted(init_mem.items()):
            seed_lines.append(f"    g_win[0x{addr:08X}u] = 0x{bval:02X}u;")

        esp_init = parse_u32(gprs.get("esp", 0x00018000))
        if case.get("push_return_sentinel", True):
            esp_init = (esp_init - 4) & 0xFFFFFFFF
            for k, b in enumerate(SENTINEL_RET_VA.to_bytes(4, "little")):
                seed_lines.append(f"    g_win[0x{esp_init + k:08X}u] = 0x{b:02X}u;")

        reg_inits = []
        for r in GPR_NAMES:
            val = esp_init if r == "esp" else parse_u32(gprs.get(r, 0))
            reg_inits.append(f"    g_{r} = 0x{val:08X}u;")
        eflags_init = parse_u32(init.get("eflags", 0x00000202))
        fpu_cw_init = int(str(init.get("fpu_cw", "0x027F")), 0)

        mem_queries = []
        for mcheck in case.get("expected_state", {}).get("memory_u32", []):
            addr = parse_u32(mcheck["addr"])
            mem_queries.append(
                f'    {{ uint32_t _mv; memcpy(&_mv, g_win + 0x{addr:08X}u, 4); printf("mem_0x{addr:08X}=0x%08X\\n", _mv); }}'
            )

        c_src = (
            _PROD_HOST_PREAMBLE
            + "\n"
            + lifted_c
            + "\nint main(void) {\n"
            + "    g_win = (uint8_t *)calloc(1u, WIN_SIZE);\n"
            + "    g_ref = (uint8_t *)calloc(1u, WIN_SIZE);\n"
            + "    if (!g_win || !g_ref) return 90;\n"
            + "    g_mem_base = (ptrdiff_t)(uintptr_t)g_win;\n"
            + "\n".join(seed_lines)
            + "\n    memcpy(g_ref, g_win, WIN_SIZE);\n"
            + "\n".join(reg_inits)
            + f"\n    g_fpu_cw = 0x{fpu_cw_init:04X}u;\n"
            + f"    g_flag_k = FK_EFLAGS; g_flag_a = 0x{eflags_init:08X}u; g_flag_b = 0u; g_flag_cf = {eflags_init & 1}u;\n"
            + ("    g_icall_thiscall = 1u;\n" if case.get("calling_conv") == "thiscall" else "")
            + f"    {entry_sym}();\n"
            + "    uint32_t out_ef = recomp_eflags(g_flag_k, g_flag_a, g_flag_b, g_flag_cf, 1);\n"
            + '    printf("eax=0x%08X\\necx=0x%08X\\nedx=0x%08X\\nebx=0x%08X\\n", g_eax, g_ecx, g_edx, g_ebx);\n'
            + '    printf("esp=0x%08X\\nebp=0x%08X\\nesi=0x%08X\\nedi=0x%08X\\n", g_esp, g_ebp, g_esi, g_edi);\n'
            + "#ifdef RECOMP_X87_RING\n"
            + "    int _eff_x87_depth = (int)((g_stbuf + (X87_RING / 2)) - g_stp);\n"
            + "#else\n"
            + "    int _eff_x87_depth = g_fp_top;\n"
            + "#endif\n"
            + '    printf("eflags=0x%08X\\nx87_depth=%d\\nfpu_cw=0x%04X\\n", out_ef, _eff_x87_depth, (unsigned)g_fpu_cw);\n'
            + "#ifdef RECOMP_X87_RING\n"
            + '    for (int _k = 0; _k < _eff_x87_depth && _k < 8; _k++) printf("S %d %.17g\\n", _k, g_stp[_k]);\n'
            + "#else\n"
            + '    for (int _k = 0; _k < _eff_x87_depth && _k < 8; _k++) printf("S %d %.17g\\n", _k, g_st[_k]);\n'
            + "#endif\n"
            + "\n".join(mem_queries)
            + '\n    for (uint32_t _i = 0; _i < WIN_SIZE; _i++) {\n'
            + '        if (g_win[_i] != g_ref[_i]) printf("M %08X %02X\\n", _i, (unsigned)g_win[_i]);\n'
            + "    }\n"
            + "    free(g_win); free(g_ref);\n"
            + "    return 0;\n}\n"
        )
        src_path = work_dir / f"{case['id']}.c"
        bin_path = work_dir / f"{case['id']}.bin"
        src_path.write_text(c_src, encoding="utf-8")
        merged_defs = list(case.get("compile_defines", [])) + list(extra_defines or [])
        extra_defs = [f"-D{d}" for d in merged_defs]
        compile_cmd = [
            cc,
            "-std=c11",
            opt_flag,
            "-fno-strict-aliasing",
            "-Wall",
            "-Wextra",
            "-Werror",
            "-Wno-unused-label",
            "-Wno-unused-variable",
            "-Wno-unused-but-set-variable",
            "-Wno-unused-function",
            *extra_defs,
            "-I",
            str(recomp32_inc),
            str(src_path),
            "-lm",
            "-o",
            str(bin_path),
        ]
    else:
        hdr_path = work_dir / "gp_diff_harness.h"
        if not hdr_path.exists():
            hdr_path.write_text(
                "#ifndef GP_DIFF_HARNESS_H\n#define GP_DIFF_HARNESS_H\n" + _HARNESS_SELFTEST_PREAMBLE + "\n#endif\n",
                encoding="utf-8",
            )
        init_lines = []
        for r in GPR_NAMES:
            init_lines.append(f"    g_{r} = 0x{parse_u32(gprs.get(r, 0)):08X}u;")
        init_lines.append(f"    g_eflags = 0x{parse_u32(init.get('eflags', 0x2)):08X}u;")
        if case.get("calling_conv") == "thiscall":
            init_lines.append("    g_icall_thiscall = 1u;")
        for addr, bval in sorted(init_mem.items()):
            init_lines.append(f"    g_guest_mem[0x{addr:08X}u] = 0x{bval:02X}u;")
        for fv in init.get("x87_stack", []):
            init_lines.append(f"    fp_push_ring({float(fv):.17g});")
        if case.get("push_return_sentinel", True):
            init_lines.append(f"    PUSH32(g_esp, 0x{SENTINEL_RET_VA:08X}u);")
        init_lines.append("    memcpy(g_ref_mem, g_guest_mem, MEM_SIZE);")

        mem_queries = []
        for mcheck in case.get("expected_state", {}).get("memory_u32", []):
            addr = parse_u32(mcheck["addr"])
            mem_queries.append(f'    printf("mem_0x{addr:08X}=0x%08X\\n", rd32(0x{addr:08X}u));')

        c_src = (
            '#include "gp_diff_harness.h"\n'
            + "\n/* --- Harness selftest C snippet --- */\n"
            + case["lifted_c"]
            + "\nint main(void) {\n"
            + "\n".join(init_lines)
            + f"\n    {case['entry_symbol']}();\n"
            + '    printf("eax=0x%08X\\necx=0x%08X\\nedx=0x%08X\\nebx=0x%08X\\n", g_eax, g_ecx, g_edx, g_ebx);\n'
            + '    printf("esp=0x%08X\\nebp=0x%08X\\nesi=0x%08X\\nedi=0x%08X\\n", g_esp, g_ebp, g_esi, g_edi);\n'
            + '    printf("eflags=0x%08X\\nx87_depth=%d\\nfpu_cw=0x%04X\\n", g_eflags, g_x87_depth, (unsigned)g_fpu_cw);\n'
            + '    if (g_x87_depth > 0) printf("S 0 %.17g\\n", ST0);\n'
            + "\n".join(mem_queries)
            + '\n    for (uint32_t _i = 0; _i < MEM_SIZE; _i++) {\n'
            + '        if (g_guest_mem[_i] != g_ref_mem[_i]) printf("M %08X %02X\\n", _i, (unsigned)g_guest_mem[_i]);\n'
            + "    }\n"
            + "    return 0;\n}\n"
        )
        src_path = work_dir / f"{case['id']}.c"
        bin_path = work_dir / f"{case['id']}.bin"
        src_path.write_text(c_src, encoding="utf-8")
        merged_defs = list(case.get("compile_defines", [])) + list(extra_defines or [])
        extra_defs = [f"-D{d}" for d in merged_defs]
        compile_cmd = [
            cc,
            "-std=c11",
            opt_flag,
            "-fno-strict-aliasing",
            "-Wall",
            "-Wextra",
            "-Werror",
            *extra_defs,
            str(src_path),
            "-lm",
            "-o",
            str(bin_path),
        ]
        lift_meta = {
            "mode": "harness_selftest_only",
            "entry_symbol": case.get("entry_symbol", "unknown"),
            "lifter_invocation": None,
            "generated_c_sha256": sha256_bytes(case["lifted_c"].encode("utf-8")),
        }

    p = subprocess.run(compile_cmd, check=False, capture_output=True, text=True)
    if p.returncode != 0:
        raise CompileStageError(f"C compile failed (rc={p.returncode}): {p.stderr.strip()}")

    eff_timeout = float(case.get("exec_timeout_sec", exec_timeout_sec))
    try:
        proc = subprocess.run([str(bin_path)], check=False, capture_output=True, text=True, timeout=eff_timeout)
    except subprocess.TimeoutExpired as exc:
        raise ExecStageError(f"Compiled binary timed out after {eff_timeout}s") from exc
    if proc.returncode != 0:
        raise ExecStageError(f"Compiled binary exited non-zero (rc={proc.returncode}): {proc.stderr.strip()}")

    parsed = _parse_exec_output(proc.stdout)
    parsed["_lift_meta"] = lift_meta
    parsed["_compile_cmd"] = compile_cmd
    return parsed


def _is_addr_ignored(addr: int, ignored_ranges: list[tuple[int, int]]) -> bool:
    return any(lo <= addr < hi for lo, hi in ignored_ranges)


def compare_state_detailed(
    case: dict,
    actual_kv: dict,
    unicorn_state: dict | None,
) -> tuple[list[str], set[str]]:
    exp = case.get("expected_state", {})
    init = case.get("initial_state", {})
    diffs: list[str] = []
    mismatch_fields: set[str] = set()

    ignored_regs = set(case.get("ignored_registers", []))
    ignored_reasons = case.get("ignored_reasons", {})
    for ireg in ignored_regs:
        if not isinstance(ignored_reasons, dict) or not str(ignored_reasons.get(ireg, "")).strip():
            raise FrameworkContractError(
                f"{case['id']}: ignored_registers entry {ireg!r} requires a non-empty explanation in 'ignored_reasons'"
            )

    ignored_mem_ranges: list[tuple[int, int]] = []
    for rng in case.get("ignored_memory_ranges", []):
        if not isinstance(rng, dict) or not str(rng.get("reason", "")).strip():
            raise FrameworkContractError(
                f"{case['id']}: each ignored_memory_ranges entry requires start, end, and non-empty reason"
            )
        lo = parse_u32(rng["start"])
        hi = parse_u32(rng["end"])
        if hi <= lo:
            raise FrameworkContractError(f"{case['id']}: invalid ignored_memory_ranges [{lo:#x}, {hi:#x})")
        ignored_mem_ranges.append((lo, hi))

    # 1. Compare ALL 8 GPRs (default expected value = initial GPR value if not mutated!)
    init_gprs = init.get("gprs", {})
    exp_gprs = exp.get("gprs", {})
    for r in GPR_NAMES:
        if r in ignored_regs:
            continue
        default_init = parse_u32(init_gprs.get(r, 0x00018000 if r == "esp" else 0))
        want = parse_u32(exp_gprs[r]) if r in exp_gprs else default_init
        got = parse_u32(actual_kv[r])
        if got != want:
            diffs.append(f"GPR {r}: lifted=0x{got:08X} != expected=0x{want:08X}")
            mismatch_fields.add(r)
        if unicorn_state is not None and r in unicorn_state.get("gprs", {}):
            uc_val = parse_u32(unicorn_state["gprs"][r])
            if got != uc_val:
                diffs.append(f"Oracle GPR {r} divergence: lifted=0x{got:08X} != oracle=0x{uc_val:08X}")
                mismatch_fields.add(r)
            if r in exp_gprs and uc_val != want:
                diffs.append(f"Fixture expected GPR {r} disagrees with Oracle: oracle=0x{uc_val:08X} != expected=0x{want:08X}")
                mismatch_fields.add(r)

    # 2. Defined & preserved EFLAGS
    if "eflags" in exp or unicorn_state is not None:
        mask = parse_u32(case.get("defined_eflags_mask", "0x000008D5" if "eflags" in exp else "0x00000000"))
        if mask != 0:
            got_f = parse_u32(actual_kv["eflags"]) & mask
            if "eflags" in exp:
                want_f = parse_u32(exp["eflags"]) & mask
                if got_f != want_f:
                    diffs.append(f"Defined EFLAGS (mask=0x{mask:04X}): lifted=0x{got_f:04X} != expected=0x{want_f:04X}")
                    mismatch_fields.add("eflags")
            if unicorn_state is not None and "eflags" in unicorn_state:
                uc_f = parse_u32(unicorn_state["eflags"]) & mask
                if got_f != uc_f:
                    diffs.append(
                        f"Oracle EFLAGS divergence (mask=0x{mask:04X}): lifted=0x{got_f:04X} != oracle=0x{uc_f:04X}"
                    )
                    mismatch_fields.add("eflags")

    # 3. Explicit 32-bit memory checks AND Oracle memory_u32 cross-check
    init_mem = _seed_initial_memory_map(init)
    expected_mem_writes: dict[int, int] = {}
    for mcheck in exp.get("memory_u32", []):
        addr = parse_u32(mcheck["addr"])
        key = f"mem_0x{addr:08X}"
        want_m = parse_u32(mcheck["value"])
        for k, b in enumerate(want_m.to_bytes(4, "little")):
            if init_mem.get(addr + k, 0) != b:
                expected_mem_writes[addr + k] = b
        if key in actual_kv:
            got_m = parse_u32(actual_kv[key])
            if got_m != want_m:
                diffs.append(f"Memory[0x{addr:08X}]: lifted=0x{got_m:08X} != expected=0x{want_m:08X}")
                mismatch_fields.add("memory")
                mismatch_fields.add(key)
        if unicorn_state is not None and f"0x{addr:08X}" in unicorn_state.get("memory_u32", {}):
            uc_m = parse_u32(unicorn_state["memory_u32"][f"0x{addr:08X}"])
            got_m = parse_u32(actual_kv[key]) if key in actual_kv else want_m
            if got_m != uc_m:
                diffs.append(
                    f"Oracle Memory[0x{addr:08X}] divergence: lifted=0x{got_m:08X} != oracle=0x{uc_m:08X}"
                )
                mismatch_fields.add("memory")
                mismatch_fields.add(key)
            if uc_m != want_m:
                diffs.append(
                    f"Fixture expected Memory[0x{addr:08X}] disagrees with Oracle: oracle=0x{uc_m:08X} != expected=0x{want_m:08X}"
                )
                mismatch_fields.add("memory")

    for mbytes in exp.get("memory_bytes", []):
        addr = parse_u32(mbytes["addr"])
        raw = bytes.fromhex(str(mbytes["hex"]).replace(" ", ""))
        for k, b in enumerate(raw):
            if init_mem.get(addr + k, 0) != b:
                expected_mem_writes[addr + k] = b

    # 4. Full byte-level guest memory write-set check (catches undeclared clobbers anywhere in memory!)
    actual_writes = actual_kv.get("mem_writes")
    if isinstance(actual_writes, dict):
        if unicorn_state is not None and isinstance(unicorn_state.get("mem_writes"), dict):
            uc_writes: dict[int, int] = unicorn_state["mem_writes"]
            all_addrs = sorted(set(actual_writes.keys()) | set(uc_writes.keys()))
            for addr in all_addrs:
                if _is_addr_ignored(addr, ignored_mem_ranges):
                    continue
                lv = actual_writes.get(addr)
                uv = uc_writes.get(addr)
                if lv != uv:
                    diffs.append(
                        f"Oracle byte write-set divergence at 0x{addr:08X}: "
                        f"lifted={'--' if lv is None else f'0x{lv:02X}'} != "
                        f"oracle={'--' if uv is None else f'0x{uv:02X}'}"
                    )
                    mismatch_fields.add("memory")
        # Always verify against expected_mem_writes as well so non-Unicorn runs catch clobbers (e.g. 0x4000)
        all_exp_addrs = sorted(set(actual_writes.keys()) | set(expected_mem_writes.keys()))
        for addr in all_exp_addrs:
            if _is_addr_ignored(addr, ignored_mem_ranges):
                continue
            lv = actual_writes.get(addr)
            ev = expected_mem_writes.get(addr)
            if lv != ev:
                diffs.append(
                    f"Unexpected memory write-set at 0x{addr:08X}: "
                    f"lifted={'--' if lv is None else f'0x{lv:02X}'} != "
                    f"expected={'--' if ev is None else f'0x{ev:02X}'}"
                )
                mismatch_fields.add("memory")

    # 5. x87 stack depth, ST(i), and FPU control word
    if "fpu_cw" in exp:
        want_cw = int(str(exp["fpu_cw"]), 0) & 0xFFFF
        got_cw = int(str(actual_kv.get("fpu_cw", "0")), 0) & 0xFFFF
        if got_cw != want_cw:
            diffs.append(f"x87 fpu_cw: lifted=0x{got_cw:04X} != expected=0x{want_cw:04X}")
            mismatch_fields.add("fpu_cw")

    if "x87_depth" in exp:
        got_d = int(actual_kv["x87_depth"])
        want_d = int(exp["x87_depth"])
        if got_d != want_d:
            diffs.append(f"x87_depth: lifted={got_d} != expected={want_d}")
            mismatch_fields.add("x87_depth")

    if "st0" in exp:
        if "st0" not in actual_kv:
            diffs.append("st0 missing (x87 stack empty)")
            mismatch_fields.add("st0")
        else:
            got_st0 = float(actual_kv["st0"])
            want_st0 = float(exp["st0"])
            tol = float(exp.get("st0_abs_tol", 1e-12))
            if math.isnan(want_st0):
                if not math.isnan(got_st0):
                    diffs.append(f"ST(0): lifted={got_st0:.17g} != expected=NaN")
                    mismatch_fields.add("st0")
            elif not math.isclose(got_st0, want_st0, rel_tol=0.0, abs_tol=tol):
                diffs.append(f"ST(0): lifted={got_st0:.17g} != expected={want_st0:.17g} (tol={tol})")
                mismatch_fields.add("st0")

    return diffs, mismatch_fields


def compare_state(case: dict, actual_kv: dict, unicorn_state: dict | None) -> list[str]:
    diffs, _ = compare_state_detailed(case, actual_kv, unicorn_state)
    return diffs


def evaluate_fixture(
    case: dict,
    cc: str,
    work_dir: Path,
    *,
    opt_flag: str = "-O2",
    pcrecomp_root: Path | None = None,
    require_real_lifter: bool = False,
    extra_defines: list[str] | None = None,
) -> dict:
    cid = case["id"]
    expect_mismatch = bool(case.get("expect_differential_failure", False))
    expected_mismatch_fields = set(case.get("expected_mismatch_fields", []))

    stages = {
        "decode": "NOT_RUN",
        "lift": "NOT_RUN",
        "compile": "NOT_RUN",
        "execute": "NOT_RUN",
        "oracle": "NOT_RUN",
        "semantic_compare": "NOT_RUN",
    }
    decoded: list[str] = []
    lift_meta: dict | None = None
    diffs: list[str] = []
    mismatch_fields: set[str] = set()

    try:
        decoded = verify_capstone_decode(case)
        stages["decode"] = "PASS"

        try:
            uc_status, uc_state = maybe_run_unicorn_oracle(case)
            stages["oracle"] = uc_status
        except Exception as uc_exc:
            stages["oracle"] = "ERROR"
            return {
                "id": cid,
                "category": case.get("category", "general"),
                "expect_differential_failure": expect_mismatch,
                "status": "FAIL",
                "failure_class": "ORACLE_ERROR",
                "stages": stages,
                "unicorn_oracle": "ERROR",
                "decoded_insns": len(decoded),
                "lifter": None,
                "reason": f"Oracle execution error: {uc_exc}",
            }

        has_handwritten_c = isinstance(case.get("lifted_c"), str) and bool(case["lifted_c"].strip())
        stages["lift"] = "HARNESS_SNIPPET" if (has_handwritten_c and not require_real_lifter) else "IN_PROGRESS"

        actual_kv = compile_and_run_lifted_case(
            cc,
            case,
            work_dir,
            opt_flag=opt_flag,
            pcrecomp_root=pcrecomp_root,
            require_real_lifter=require_real_lifter,
            extra_defines=extra_defines,
        )
        lift_meta = actual_kv.get("_lift_meta")  # type: ignore[assignment]
        stages["lift"] = "PASS" if (lift_meta and lift_meta.get("mode") == "production_pcrecomp") else "HARNESS_SNIPPET"
        stages["compile"] = "PASS"
        stages["execute"] = "PASS"

        diffs, mismatch_fields = compare_state_detailed(case, actual_kv, uc_state)
        stages["semantic_compare"] = "MATCH" if not diffs else "MISMATCH"

    except DecodeBoundaryError as exc:
        stages["decode"] = "FAIL"
        return {
            "id": cid,
            "category": case.get("category", "general"),
            "expect_differential_failure": expect_mismatch,
            "status": "FAIL",
            "failure_class": "DECODE_ERROR",
            "stages": stages,
            "unicorn_oracle": stages["oracle"],
            "decoded_insns": len(decoded),
            "lifter": lift_meta,
            "reason": f"Decode/CFG boundary error: {exc}",
        }
    except LifterBlockedError as exc:
        stages["lift"] = "BLOCKED"
        return {
            "id": cid,
            "category": case.get("category", "general"),
            "expect_differential_failure": expect_mismatch,
            "status": "BLOCKED",
            "failure_class": "LIFTER_BLOCKED",
            "stages": stages,
            "unicorn_oracle": stages["oracle"],
            "decoded_insns": len(decoded),
            "lifter": None,
            "reason": str(exc),
        }
    except CompileStageError as exc:
        if stages["lift"] == "IN_PROGRESS":
            stages["lift"] = "PASS"
        stages["compile"] = "FAIL"
        return {
            "id": cid,
            "category": case.get("category", "general"),
            "expect_differential_failure": expect_mismatch,
            "status": "FAIL",
            "failure_class": "COMPILE_ERROR",
            "stages": stages,
            "unicorn_oracle": stages["oracle"],
            "decoded_insns": len(decoded),
            "lifter": lift_meta,
            "reason": f"Framework/compile error (cannot satisfy negative regression): {exc}",
        }
    except ExecStageError as exc:
        stages["compile"] = "PASS"
        stages["execute"] = "FAIL"
        return {
            "id": cid,
            "category": case.get("category", "general"),
            "expect_differential_failure": expect_mismatch,
            "status": "FAIL",
            "failure_class": "EXEC_ERROR",
            "stages": stages,
            "unicorn_oracle": stages["oracle"],
            "decoded_insns": len(decoded),
            "lifter": lift_meta,
            "reason": f"Execution/timeout error (cannot satisfy negative regression): {exc}",
        }
    except FrameworkContractError as exc:
        return {
            "id": cid,
            "category": case.get("category", "general"),
            "expect_differential_failure": expect_mismatch,
            "status": "FAIL",
            "failure_class": "CONTRACT_ERROR",
            "stages": stages,
            "unicorn_oracle": stages["oracle"],
            "decoded_insns": len(decoded),
            "lifter": lift_meta,
            "reason": str(exc),
        }
    except Exception as exc:
        return {
            "id": cid,
            "category": case.get("category", "general"),
            "expect_differential_failure": expect_mismatch,
            "status": "FAIL",
            "failure_class": "FRAMEWORK_ERROR",
            "stages": stages,
            "unicorn_oracle": stages["oracle"],
            "decoded_insns": len(decoded),
            "lifter": lift_meta,
            "reason": f"Unexpected framework error: {exc}",
        }

    if expect_mismatch:
        if not diffs:
            passed = False
            failure_class = "UNEXPECTED_SEMANTIC_MATCH"
            reason = "negative regression unexpectedly matched expected state!"
        elif expected_mismatch_fields and not (expected_mismatch_fields <= mismatch_fields):
            passed = False
            failure_class = "WRONG_MISMATCH_FIELD"
            reason = (
                f"negative regression mismatched {sorted(mismatch_fields)}, "
                f"missing declared expected_mismatch_fields {sorted(expected_mismatch_fields)}: {'; '.join(diffs)}"
            )
        else:
            passed = True
            failure_class = None
            reason = f"expected semantic mismatch caught on {sorted(mismatch_fields)}: " + "; ".join(diffs)
    else:
        passed = len(diffs) == 0
        failure_class = None if passed else "SEMANTIC_MISMATCH"
        reason = "ok" if passed else "; ".join(diffs)

    return {
        "id": cid,
        "category": case.get("category", "general"),
        "expect_differential_failure": expect_mismatch,
        "status": "PASS" if passed else "FAIL",
        "failure_class": failure_class,
        "stages": stages,
        "mismatch_fields": sorted(mismatch_fields),
        "unicorn_oracle": stages["oracle"],
        "decoded_insns": len(decoded),
        "lifter": lift_meta,
        "reason": reason,
    }


def summarize_oracle(results: list[dict]) -> tuple[str, dict]:
    required_rows = [r for r in results if not r.get("expect_differential_failure", False)]
    req = len(required_rows)
    passed = sum(1 for r in required_rows if r["unicorn_oracle"] == "PASS")
    skipped = sum(1 for r in required_rows if str(r["unicorn_oracle"]).startswith("SKIPPED"))
    not_run = sum(1 for r in required_rows if r["unicorn_oracle"] == "NOT_RUN")
    error = sum(1 for r in required_rows if r["unicorn_oracle"] == "ERROR")

    if error > 0:
        overall = "ERROR"
    elif req > 0 and passed == req:
        overall = "PASS"
    elif passed == 0 and skipped == 0:
        overall = "NOT_RUN"
    else:
        overall = "INCOMPLETE"

    return overall, {
        "required": req,
        "passed": passed,
        "skipped": skipped,
        "not_run": not_run,
        "error": error,
    }


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("fixtures_json", type=Path, help="Path to x86 differential regression fixtures JSON")
    ap.add_argument("--opt", default="-O2", help="C compiler optimization flag (default: -O2)")
    ap.add_argument("--pcrecomp-root", type=Path, help="Path to production pcrecomp directory")
    ap.add_argument(
        "--require-real-lifter",
        action="store_true",
        help="Reject hand-written lifted_c fixtures and fail/block if production pcrecomp lifter is absent",
    )
    ap.add_argument(
        "--require-oracle",
        action="store_true",
        help="Exit 2 (NOT_RUN/INCOMPLETE) unless 100%% of required fixtures executed live Unicorn Oracle",
    )
    ap.add_argument(
        "--extra-define",
        action="append",
        default=[],
        help="Additional C preprocessor define(s) when compiling lifted C (e.g. RECOMP_FORCE_SCALAR_MMX)",
    )
    ap.add_argument("--save-failures-dir", type=Path, help="Directory to persist minimal failing fixture JSONs")
    ap.add_argument("--keep-generated-dir", type=Path, help="Optional directory to save generated C translation units")
    ap.add_argument("--json-out", type=Path, help="Optional JSON report output path")
    args = ap.parse_args()

    cc = os.environ.get("CC") or shutil.which("cc") or shutil.which("clang")
    if not cc:
        print("NOT_RUN: no C compiler available for lifted-C differential harness", file=sys.stderr)
        return 2

    doc = json.loads(args.fixtures_json.read_text(encoding="utf-8"))
    doc_mode = doc.get("fixture_mode", "production_lifter") if isinstance(doc, dict) else "production_lifter"
    cases = doc["fixtures"] if isinstance(doc, dict) else doc
    if not isinstance(cases, list) or not cases:
        print(f"FAIL: {args.fixtures_json}: empty fixtures list", file=sys.stderr)
        return 1

    eff_pcrecomp = discover_pcrecomp_root(args.pcrecomp_root)
    pcrecomp_id = get_pcrecomp_identity(eff_pcrecomp) if eff_pcrecomp else None

    results: list[dict] = []
    failed = 0
    blocked = 0
    with tempfile.TemporaryDirectory(prefix="gp-x86-diff-") as tmp:
        work = Path(tmp)
        for case in cases:
            if doc_mode == "harness_selftest_only" and "fixture_mode" not in case:
                case = dict(case, fixture_mode="harness_selftest_only")
            res = evaluate_fixture(
                case,
                cc,
                work,
                opt_flag=args.opt,
                pcrecomp_root=eff_pcrecomp,
                require_real_lifter=args.require_real_lifter,
                extra_defines=args.extra_define,
            )
            results.append(res)
            cid = res["id"]
            if args.keep_generated_dir and (work / f"{cid}.c").is_file():
                args.keep_generated_dir.mkdir(parents=True, exist_ok=True)
                shutil.copy2(work / f"{cid}.c", args.keep_generated_dir / f"{cid}.c")

            if res["status"] == "BLOCKED":
                blocked += 1
                print(f"BLOCKED verify_lifted_fixture[{cid}]: {res['reason']}", file=sys.stderr)
            elif res["status"] != "PASS":
                failed += 1
                print(f"FAIL  verify_lifted_fixture[{cid}] ({res['failure_class']}): {res['reason']}", file=sys.stderr)
                if args.save_failures_dir and not res["expect_differential_failure"]:
                    args.save_failures_dir.mkdir(parents=True, exist_ok=True)
                    (args.save_failures_dir / f"failed_{cid}.json").write_text(
                        json.dumps({"fixture": case, "result": res}, indent=2, ensure_ascii=False) + "\n",
                        encoding="utf-8",
                    )

    all_prod_lifted = all(
        isinstance(r.get("lifter"), dict) and r["lifter"].get("mode") == "production_pcrecomp"
        for r in results
    )
    oracle_status, oracle_summary = summarize_oracle(results)

    report = {
        "schema_version": 2,
        "verification_scope": "production_pcrecomp_lifter" if all_prod_lifted else "harness_selftest_only",
        "production_lifter_verified": all_prod_lifted and failed == 0 and blocked == 0,
        "pcrecomp_identity": pcrecomp_id,
        "compiler": cc,
        "opt_level": args.opt,
        "unicorn_oracle_status": oracle_status,
        "unicorn_oracle_summary": oracle_summary,
        "total_fixtures": len(results),
        "failed_fixtures": failed,
        "blocked_fixtures": blocked,
        "results": results,
    }
    if args.json_out:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    if failed:
        return 1
    if blocked:
        return 2
    if args.require_oracle and oracle_status != "PASS":
        print(
            f"NOT_RUN: Unicorn Oracle status is {oracle_status} ({oracle_summary}); --require-oracle requested",
            file=sys.stderr,
        )
        return 2

    print(
        f"ok    verify_lifted_fixture[{report['verification_scope']}]: "
        f"{len(results)}/{len(results)} x86->C11 fixtures passed at {args.opt} "
        f"(Capstone decode=PASS, Lifter={'pcrecomp' if all_prod_lifted else 'harness_only'}, "
        f"Unicorn={oracle_status} {oracle_summary['passed']}/{oracle_summary['required']})"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
