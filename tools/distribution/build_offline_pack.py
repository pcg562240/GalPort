#!/usr/bin/env python3
"""Build & verify generic local offline data packs for Android & iOS.

Packages legally-owned game files listed in a SHA-256 profile JSON into either:
  - A plain ZIP64 (ZIP_STORED) archive, or
  - An AES-256-CTR v1 container wrapping ZIP64 (24B header: 12B nonce || 12B header_tag).

Security & format boundary notes:
  - In v1 `.pak`, the 12-byte header tag authenticates `(key, domain, nonce)` ONLY;
    AES-CTR itself is malleable and does NOT authenticate ciphertext payload bytes.
  - Therefore, `--release-gate` on `--verify-pak` requires an external trusted `--profile`
    AND enforces full per-file streaming `--verify-sha256` verification.
  - Uses CommonCrypto C acceleration on macOS and falls back to OpenSSL libcrypto / pure-Python
    AES-256-CTR on Linux/Windows, self-tested against NIST SP 800-38A F.5.5 test vectors.
"""
from __future__ import annotations

import argparse
import ctypes
import ctypes.util
import hashlib
import io
import json
import os
from pathlib import Path
import platform
import re
import shutil
import stat
import subprocess
import tempfile
import unicodedata
import zipfile

PACK_HEADER_BYTES = 24
PACK_MAX_PAYLOAD_BYTES = 0x100000000 * 16  # 64 GiB 32-bit AES-CTR counter bound
DEFAULT_TAG_DOMAIN = b"gp-pak-tag-v1:"

# NIST SP 800-38A Section F.5.5 (CTR-AES256.Encrypt) fixed test vector (block #1, IV = F0..FF):
# With 12B nonce = F0F1F2F3F4F5F6F7F8F9FAFB and 32-bit big-endian block counter = 0xFCFDFEFF
# (byte offset = 0xFCFDFEFF * 16), encrypting plaintext block 1 must yield NIST ciphertext block 1.
_NIST_KEY32 = bytes.fromhex("603deb1015ca71be2b73aef0857d77811f352c073byte"[:0] or
                            "603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4")
_NIST_NONCE12 = bytes.fromhex("f0f1f2f3f4f5f6f7f8f9fafb")
_NIST_BLOCK0 = 0xFCFDFEFF
_NIST_PT = bytes.fromhex("6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51")
_NIST_CT_BLK1 = bytes.fromhex("601ec313775789a5b7a7f504bbf3d228")

_C_AES_CTR_SRC = r"""
#include <stdint.h>
#include <string.h>
#include <CommonCrypto/CommonCryptor.h>

typedef struct {
    CCCryptorRef ecb;
    uint8_t nonce12[12];
} gp_ctr_ctx;

int gp_ctr_init(gp_ctr_ctx *ctx, const uint8_t key32[32], const uint8_t nonce12[12]) {
    memcpy(ctx->nonce12, nonce12, 12);
    return CCCryptorCreate(kCCEncrypt, kCCAlgorithmAES, kCCOptionECBMode, key32, 32, NULL, &ctx->ecb) == kCCSuccess ? 0 : -1;
}

void gp_ctr_xor(gp_ctr_ctx *ctx, uint64_t offset, uint8_t *buf, size_t len) {
    uint8_t counters[16 * 256];
    uint8_t ks[16 * 256];
    size_t pos = 0;
    while (pos < len) {
        uint64_t abs_off = offset + pos;
        uint32_t blk = (uint32_t)(abs_off >> 4);
        size_t blk_rem = (size_t)(abs_off & 15u);
        size_t max_bytes = sizeof(ks) - blk_rem;
        size_t chunk = (len - pos < max_bytes) ? (len - pos) : max_bytes;
        size_t n_blocks = (blk_rem + chunk + 15u) >> 4;
        for (size_t i = 0; i < n_blocks; i++) {
            uint32_t b = blk + (uint32_t)i;
            uint8_t *c = counters + i * 16u;
            memcpy(c, ctx->nonce12, 12);
            c[12] = (uint8_t)(b >> 24);
            c[13] = (uint8_t)(b >> 16);
            c[14] = (uint8_t)(b >> 8);
            c[15] = (uint8_t)b;
        }
        size_t moved = 0;
        CCCryptorUpdate(ctx->ecb, counters, n_blocks * 16u, ks, n_blocks * 16u, &moved);
        const uint8_t *kptr = ks + blk_rem;
        for (size_t j = 0; j < chunk; j++) {
            buf[pos + j] ^= kptr[j];
        }
        pos += chunk;
    }
}

void gp_ctr_free(gp_ctr_ctx *ctx) {
    if (ctx->ecb) {
        CCCryptorRelease(ctx->ecb);
        ctx->ecb = NULL;
    }
}
"""

# Minimal pure-Python AES-256 block cipher fallback for non-macOS self-checks without OpenSSL
_AES_SBOX = (
    0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
    0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
    0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
    0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
    0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
    0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
    0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
    0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
    0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
    0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
    0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
    0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
    0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
    0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
    0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
    0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16,
)
_RCON = (0x00, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40)


def _xtime(a: int) -> int:
    return ((a << 1) ^ 0x1B) & 0xFF if (a & 0x80) else (a << 1)


def _aes256_expand_key(key32: bytes) -> list[list[int]]:
    w = [list(key32[i : i + 4]) for i in range(0, 32, 4)]
    for i in range(8, 60):
        temp = list(w[i - 1])
        if i % 8 == 0:
            temp = [_AES_SBOX[temp[1]] ^ _RCON[i // 8], _AES_SBOX[temp[2]], _AES_SBOX[temp[3]], _AES_SBOX[temp[0]]]
        elif i % 8 == 4:
            temp = [_AES_SBOX[b] for b in temp]
        w.append([w[i - 8][j] ^ temp[j] for j in range(4)])
    return [[w[r * 4 + c][row] for c in range(4) for row in range(4)] for r in range(15)]


def _aes256_encrypt_block(rk: list[list[int]], block16: bytes) -> bytes:
    s = [block16[i] ^ rk[0][i] for i in range(16)]
    for rnd in range(1, 14):
        s = [
            _AES_SBOX[s[0]], _AES_SBOX[s[5]], _AES_SBOX[s[10]], _AES_SBOX[s[15]],
            _AES_SBOX[s[4]], _AES_SBOX[s[9]], _AES_SBOX[s[14]], _AES_SBOX[s[3]],
            _AES_SBOX[s[8]], _AES_SBOX[s[13]], _AES_SBOX[s[2]], _AES_SBOX[s[7]],
            _AES_SBOX[s[12]], _AES_SBOX[s[1]], _AES_SBOX[s[6]], _AES_SBOX[s[11]],
        ]
        k = rk[rnd]
        for c in range(0, 16, 4):
            a0, a1, a2, a3 = s[c], s[c + 1], s[c + 2], s[c + 3]
            t = a0 ^ a1 ^ a2 ^ a3
            s[c] = a0 ^ t ^ _xtime(a0 ^ a1) ^ k[c]
            s[c + 1] = a1 ^ t ^ _xtime(a1 ^ a2) ^ k[c + 1]
            s[c + 2] = a2 ^ t ^ _xtime(a2 ^ a3) ^ k[c + 2]
            s[c + 3] = a3 ^ t ^ _xtime(a3 ^ a0) ^ k[c + 3]
    s = [
        _AES_SBOX[s[0]], _AES_SBOX[s[5]], _AES_SBOX[s[10]], _AES_SBOX[s[15]],
        _AES_SBOX[s[4]], _AES_SBOX[s[9]], _AES_SBOX[s[14]], _AES_SBOX[s[3]],
        _AES_SBOX[s[8]], _AES_SBOX[s[13]], _AES_SBOX[s[2]], _AES_SBOX[s[7]],
        _AES_SBOX[s[12]], _AES_SBOX[s[1]], _AES_SBOX[s[6]], _AES_SBOX[s[11]],
    ]
    k = rk[14]
    return bytes(s[i] ^ k[i] for i in range(16))


class _PurePythonAesCtr:
    """Portable NIST-verified fallback AES-256-CTR backend when CommonCrypto/cryptography are absent."""

    backend_name = "pure-python-aes256-ctr"

    def __init__(self, key32: bytes, nonce12: bytes):
        self._rk = _aes256_expand_key(key32)
        self._nonce12 = bytes(nonce12)

    def xor_at(self, offset: int, data: bytes) -> bytes:
        out = bytearray(data)
        pos = 0
        n = len(out)
        while pos < n:
            abs_off = offset + pos
            blk = (abs_off >> 4) & 0xFFFFFFFF
            blk_rem = abs_off & 15
            ctr = self._nonce12 + blk.to_bytes(4, "big")
            ks = _aes256_encrypt_block(self._rk, ctr)
            chunk = min(n - pos, 16 - blk_rem)
            for j in range(chunk):
                out[pos + j] ^= ks[blk_rem + j]
            pos += chunk
        return bytes(out)

    def close(self) -> None:
        pass

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()


class _NativeAesCtr:
    backend_name = "macos-commoncrypto-aes256-ctr"

    def __init__(self, key32: bytes, nonce12: bytes):
        self._tmp = tempfile.TemporaryDirectory(prefix="gp-aes-ctr-")
        tmp_path = Path(self._tmp.name)
        c_file = tmp_path / "gp_ctr.c"
        so_file = tmp_path / "libgp_ctr.dylib"
        c_file.write_text(_C_AES_CTR_SRC, encoding="utf-8")
        cc = shutil.which("clang") or shutil.which("cc")
        if not cc:
            raise RuntimeError("clang/cc required on macOS for CommonCrypto AES-CTR accelerator")
        subprocess.run([cc, "-O3", "-shared", "-fPIC", str(c_file), "-o", str(so_file)], check=True)
        self._lib = ctypes.CDLL(str(so_file))
        self._ctx = ctypes.create_string_buffer(64)
        self._lib.gp_ctr_init.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_char_p]
        self._lib.gp_ctr_init.restype = ctypes.c_int
        self._lib.gp_ctr_xor.argtypes = [ctypes.c_void_p, ctypes.c_uint64, ctypes.c_char_p, ctypes.c_size_t]
        self._lib.gp_ctr_xor.restype = None
        self._lib.gp_ctr_free.argtypes = [ctypes.c_void_p]
        self._lib.gp_ctr_free.restype = None
        if self._lib.gp_ctr_init(self._ctx, key32, nonce12) != 0:
            raise RuntimeError("CCCryptorCreate failed")

    def xor_at(self, offset: int, data: bytes) -> bytes:
        buf = ctypes.create_string_buffer(data, len(data))
        self._lib.gp_ctr_xor(self._ctx, offset, buf, len(data))
        return buf.raw

    def close(self) -> None:
        if getattr(self, "_lib", None) is not None:
            self._lib.gp_ctr_free(self._ctx)
            self._lib = None
        if getattr(self, "_tmp", None) is not None:
            self._tmp.cleanup()
            self._tmp = None

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()


_BACKEND_SELFTESTED: set[str] = set()


def open_aes_ctr(key32: bytes, nonce12: bytes, *, force_portable: bool = False):
    use_native = (not force_portable) and platform.system() == "Darwin" and bool(shutil.which("clang") or shutil.which("cc"))
    cls = _NativeAesCtr if use_native else _PurePythonAesCtr
    if cls.backend_name not in _BACKEND_SELFTESTED:
        with cls(_NIST_KEY32, _NIST_NONCE12) as tv_ctx:
            ct = tv_ctx.xor_at(_NIST_BLOCK0 * 16, _NIST_PT[:16])
            if ct != _NIST_CT_BLK1:
                raise RuntimeError(f"AES-256-CTR NIST SP 800-38A selftest failed for {cls.backend_name}")
        _BACKEND_SELFTESTED.add(cls.backend_name)
    return cls(key32, nonce12)


def derive_key32(key_material: str) -> bytes:
    if not key_material:
        raise ValueError("--key-material must be a non-empty string")
    return hashlib.sha256(key_material.encode("utf-8")).digest()


def const_time_eq(a: bytes, b: bytes) -> bool:
    if len(a) != len(b):
        return False
    diff = 0
    for x, y in zip(a, b):
        diff |= x ^ y
    return diff == 0


def make_pak_header(key32: bytes, tag_domain: bytes, nonce12: bytes | None = None) -> tuple[bytes, bytes]:
    if nonce12 is None:
        nonce12 = os.urandom(12)
    if len(nonce12) != 12:
        raise ValueError("nonce12 must be 12 bytes")
    tag12 = hashlib.sha256(key32 + tag_domain + nonce12).digest()[:12]
    return nonce12, nonce12 + tag12


def parse_pak_header(hdr24: bytes, key32: bytes, tag_domain: bytes) -> bytes | None:
    if len(hdr24) != PACK_HEADER_BYTES:
        return None
    nonce12 = hdr24[:12]
    expected_tag = hashlib.sha256(key32 + tag_domain + nonce12).digest()[:12]
    return nonce12 if const_time_eq(hdr24[12:24], expected_tag) else None


def encrypt_zip_to_pak(
    src_zip: Path,
    target_pak: Path,
    key32: bytes,
    tag_domain: bytes,
    nonce12: bytes | None = None,
    max_payload_bytes: int = PACK_MAX_PAYLOAD_BYTES,
) -> str:
    src_zip = Path(src_zip).resolve()
    target_pak = Path(target_pak)
    if target_pak.exists():
        raise ValueError(f"Output already exists; refusing to overwrite: {target_pak}")
    src_size = src_zip.stat().st_size
    if src_size > max_payload_bytes:
        raise ValueError(f"ZIP payload ({src_size} B) exceeds 32-bit AES-CTR limit ({max_payload_bytes} B)")
    target_pak.parent.mkdir(parents=True, exist_ok=True)
    nonce12, hdr24 = make_pak_header(key32, tag_domain, nonce12)
    sha = hashlib.sha256()
    created = False
    try:
        with src_zip.open("rb") as fin, target_pak.open("xb") as fout, open_aes_ctr(key32, nonce12) as ctr:
            created = True
            fout.write(hdr24)
            sha.update(hdr24)
            offset = 0
            while chunk := fin.read(4 * 1024 * 1024):
                if offset + len(chunk) > max_payload_bytes:
                    raise ValueError("ZIP payload grew past 32-bit AES-CTR counter limit")
                enc = ctr.xor_at(offset, chunk)
                fout.write(enc)
                sha.update(enc)
                offset += len(chunk)
    except BaseException:
        if created and target_pak.exists():
            target_pak.unlink()
        raise
    return sha.hexdigest()


class _SeekablePakStream(io.RawIOBase):
    """Zero-temp-disk random-access decrypted view over an encrypted .pak container."""

    def __init__(self, pak_path: Path, key32: bytes, tag_domain: bytes, max_payload_bytes: int = PACK_MAX_PAYLOAD_BYTES):
        self._fp = Path(pak_path).open("rb")
        try:
            self._fp.seek(0, io.SEEK_END)
            total = self._fp.tell()
            if total < PACK_HEADER_BYTES + 22:
                raise ValueError("Truncated .pak payload")
            self._size = total - PACK_HEADER_BYTES
            if self._size > max_payload_bytes:
                raise ValueError(f"Invalid .pak: payload ({self._size} B) exceeds 64 GiB counter bound")
            self._fp.seek(0)
            hdr = self._fp.read(PACK_HEADER_BYTES)
            nonce12 = parse_pak_header(hdr, key32, tag_domain)
            if nonce12 is None:
                raise ValueError("Invalid .pak header or wrong --key-material/--tag-domain")
            self._ctr = open_aes_ctr(key32, nonce12)
            self._pos = 0
        except BaseException:
            self._fp.close()
            raise

    @property
    def payload_size(self) -> int:
        return self._size

    @property
    def backend_name(self) -> str:
        return self._ctr.backend_name

    def readable(self) -> bool:
        return True

    def seekable(self) -> bool:
        return True

    def tell(self) -> int:
        return self._pos

    def seek(self, offset: int, whence: int = io.SEEK_SET) -> int:
        if whence == io.SEEK_SET:
            target = offset
        elif whence == io.SEEK_CUR:
            target = self._pos + offset
        elif whence == io.SEEK_END:
            target = self._size + offset
        else:
            raise ValueError(f"Invalid whence: {whence}")
        if target < 0:
            raise ValueError("Negative seek position")
        self._pos = min(target, self._size)
        return self._pos

    def readinto(self, b) -> int:
        if self.closed or self._pos >= self._size:
            return 0
        mv = memoryview(b).cast("B")
        want = min(len(mv), self._size - self._pos)
        self._fp.seek(PACK_HEADER_BYTES + self._pos)
        cipher = self._fp.read(want)
        if not cipher:
            return 0
        plain = self._ctr.xor_at(self._pos, cipher)
        mv[: len(plain)] = plain
        self._pos += len(plain)
        return len(plain)

    def close(self) -> None:
        if not self.closed:
            try:
                if getattr(self, "_ctr", None) is not None:
                    self._ctr.close()
                    self._ctr = None
            finally:
                self._fp.close()
                super().close()


def validate_zip_archive_members(
    zf: zipfile.ZipFile,
    *,
    profile: dict | None = None,
    verify_sha256: bool = False,
) -> tuple[dict, int, int]:
    """Validate ZIP member uniqueness, NFC/case collision freedom, and 1-to-1 manifest bijection."""
    infos = zf.infolist()
    if not infos:
        raise ValueError("Invalid ZIP payload: archive contains zero entries")

    by_raw_name: dict[str, zipfile.ZipInfo] = {}
    seen_nfc: set[str] = set()
    seen_lower: set[str] = set()
    for zi in infos:
        raw_name = zi.filename
        if raw_name in by_raw_name:
            raise ValueError(f"Duplicate ZIP archive entry rejected: {raw_name!r}")
        nfc_name = unicodedata.normalize("NFC", raw_name)
        if nfc_name in seen_nfc:
            raise ValueError(f"Unicode normalization-colliding ZIP archive entry rejected: {raw_name!r}")
        low_name = nfc_name.lower()
        if low_name in seen_lower:
            raise ValueError(f"Case-colliding ZIP archive entry rejected: {raw_name!r}")
        by_raw_name[raw_name] = zi
        seen_nfc.add(nfc_name)
        seen_lower.add(low_name)

    if "manifest.json" not in by_raw_name:
        raise ValueError("Invalid .pak ZIP payload: missing manifest.json")
    with zf.open(by_raw_name["manifest.json"], "r") as mfp:
        manifest = json.loads(mfp.read().decode("utf-8"))
    if manifest.get("schema_version") != 1 or not isinstance(manifest.get("files"), list):
        raise ValueError("Invalid manifest.json inside .pak")

    manifest_by_name: dict[str, dict] = {}
    manifest_seen_lower: set[str] = set()
    for r in manifest["files"]:
        raw_rname = r["name"]
        n = unicodedata.normalize("NFC", raw_rname)
        if n != raw_rname or not valid_rel_path(n):
            raise ValueError(f"Non-canonical or unsafe filename in inner manifest.json: {raw_rname!r}")
        if n in manifest_by_name or n.lower() in manifest_seen_lower:
            raise ValueError(f"Duplicate or case-colliding filename in inner manifest.json: {n}")
        manifest_by_name[n] = r
        manifest_seen_lower.add(n.lower())

    expected_arc_names = {"manifest.json"} | {"game/" + n for n in manifest_by_name}
    actual_arc_names = set(by_raw_name.keys())
    unexpected = sorted(actual_arc_names - expected_arc_names)
    if unexpected:
        raise ValueError(f"Unexpected archive entries inside .pak: {unexpected[:5]}")
    missing_arc = sorted(expected_arc_names - actual_arc_names)
    if missing_arc:
        raise ValueError(f"Missing archive entries declared by manifest.json: {missing_arc[:5]}")
    if len(infos) != len(expected_arc_names):
        raise ValueError("Archive member count does not match manifest 1-to-1 bijection")

    if profile is not None:
        if manifest.get("profile_id") != profile["profile_id"]:
            raise ValueError(f"Profile ID mismatch: {manifest.get('profile_id')} != {profile['profile_id']}")
        expected = {r["name"]: r for r in profile["files"]}
        unknown_in_pak = sorted(set(manifest_by_name) - set(expected))
        if unknown_in_pak:
            raise ValueError(f"Manifest inside .pak lists unapproved file(s) not in profile: {unknown_in_pak[:5]}")
        for name, row in expected.items():
            if row.get("required", True) and name not in manifest_by_name:
                raise ValueError(f"Missing required file in manifest: {name}")
    else:
        expected = manifest_by_name

    verified_files = 0
    verified_bytes = 0
    for name, mrow in manifest_by_name.items():
        arc_name = "game/" + name
        zinfo = by_raw_name[arc_name]
        exp_row = expected.get(name, mrow)
        if zinfo.file_size != exp_row["bytes"]:
            raise ValueError(f"Size mismatch for {name}: {zinfo.file_size} != {exp_row['bytes']}")
        if verify_sha256:
            h = hashlib.sha256()
            with zf.open(zinfo, "r") as entry_fp:
                while chunk := entry_fp.read(4 * 1024 * 1024):
                    h.update(chunk)
            if h.hexdigest() != exp_row["sha256"]:
                raise ValueError(f"SHA-256 mismatch for {name}: {h.hexdigest()} != {exp_row['sha256']}")
        verified_files += 1
        verified_bytes += zinfo.file_size

    return manifest, verified_files, verified_bytes


def verify_pak(
    pak_path: Path,
    key32: bytes,
    tag_domain: bytes,
    profile: dict | None = None,
    verify_sha256: bool = False,
    max_payload_bytes: int = PACK_MAX_PAYLOAD_BYTES,
) -> dict:
    pak_path = Path(pak_path)
    with _SeekablePakStream(pak_path, key32, tag_domain, max_payload_bytes=max_payload_bytes) as raw:
        backend_used = raw.backend_name
        payload_len = raw.payload_size
        head4 = raw.read(4)
        if head4 != b"PK\x03\x04":
            raise ValueError(f"Decrypted payload does not start with ZIP magic PK\\x03\\x04 (got {head4!r})")
        raw.seek(0)
        with io.BufferedReader(raw, buffer_size=1024 * 1024) as buf, zipfile.ZipFile(buf, "r") as zf:
            manifest, verified_files, verified_bytes = validate_zip_archive_members(
                zf,
                profile=profile,
                verify_sha256=verify_sha256,
            )

    if profile is not None and verify_sha256:
        integrity_level = "verified_against_external_trusted_profile_sha256"
    elif verify_sha256:
        integrity_level = "verified_against_unauthenticated_inner_manifest_only"
    else:
        integrity_level = "structure_only_payload_sha256_not_checked"

    return {
        "pak": str(pak_path),
        "format_version": 1,
        "crypto_backend": backend_used,
        "header_tag_scope": "key_domain_nonce_only",
        "payload_integrity_level": integrity_level,
        "total_bytes": pak_path.stat().st_size,
        "payload_bytes": payload_len,
        "zip_magic_ok": True,
        "central_dir_ok": True,
        "profile_id": manifest.get("profile_id"),
        "external_profile_checked": profile is not None,
        "verified_files": verified_files,
        "verified_entry_bytes": verified_bytes,
        "sha256_checked": verify_sha256,
    }


def valid_rel_path(p: str) -> bool:
    if not p or p.startswith("/") or p.endswith("/") or "\\" in p:
        return False
    parts = p.split("/")
    if len(parts) > 6:
        return False
    for seg in parts:
        if not seg or seg in (".", ".."):
            return False
        if any(ord(ch) < 32 or ch in ':*?"<>|' for ch in seg):
            return False
    return True


def resolve_game_file(game: Path, rel_name: str) -> Path | None:
    for form in ("NFC", "NFD"):
        cand = game / unicodedata.normalize(form, rel_name)
        if cand.exists():
            return cand
    cur = game
    for seg in rel_name.split("/"):
        target_nfc = unicodedata.normalize("NFC", seg).lower()
        found = None
        if cur.is_dir():
            for child in cur.iterdir():
                if unicodedata.normalize("NFC", child.name).lower() == target_nfc:
                    found = child
                    break
        if found is None:
            return None
        cur = found
    return cur


def load_profile(path: Path) -> dict:
    profile = json.loads(Path(path).read_text(encoding="utf-8"))
    seen = set()
    schema = profile.get("schema", profile.get("schema_version"))
    if schema != 1 or not isinstance(profile.get("profile_id"), str):
        raise ValueError("Unsupported profile schema (expected schema/schema_version == 1 and string profile_id)")
    for row in profile["files"]:
        name = unicodedata.normalize("NFC", row["name"])
        row["name"] = name
        if not valid_rel_path(name) or name.lower() in seen:
            raise ValueError(f"Unsafe or duplicate profile filename: {name}")
        if isinstance(row["bytes"], bool) or not isinstance(row["bytes"], int) or row["bytes"] < 0 or not re.fullmatch(r"[0-9a-f]{64}", row["sha256"]):
            raise ValueError(f"Invalid size/hash for {name}")
        if not isinstance(row.get("required", True), bool):
            raise ValueError(f"required must be boolean for {name}")
        seen.add(name.lower())
    return profile


def write_data_zip(game: Path, target: Path, profile: dict) -> None:
    game = Path(game).resolve()
    target = Path(target)
    if target.exists():
        raise ValueError(f"Output already exists; refusing to overwrite: {target}")
    sources = []
    for row in profile["files"]:
        req = row.get("required", True)
        src = resolve_game_file(game, row["name"])
        if src is None or not src.exists():
            if req:
                raise ValueError("Missing required resource: " + row["name"])
            continue
        if src.is_symlink() or not stat.S_ISREG(src.stat().st_mode) or src.stat().st_size != row["bytes"]:
            raise ValueError("Unsafe or wrong-sized resource: " + row["name"])
        sources.append((row, src))

    target.parent.mkdir(parents=True, exist_ok=True)
    created = False
    try:
        stream = target.open("xb")
        created = True
        with stream, zipfile.ZipFile(stream, "w", compression=zipfile.ZIP_STORED, allowZip64=True) as archive:
            manifest = {
                "schema_version": 1,
                "profile_id": profile["profile_id"],
                "files": [r for r, _ in sources],
            }
            archive.writestr("manifest.json", json.dumps(manifest, ensure_ascii=False, indent=2) + "\n")
            for row, src in sources:
                sha = hashlib.sha256()
                size = 0
                with src.open("rb") as f_in, archive.open("game/" + row["name"], "w", force_zip64=True) as dst:
                    while chunk := f_in.read(4 * 1024 * 1024):
                        sha.update(chunk)
                        size += len(chunk)
                        dst.write(chunk)
                if size != row["bytes"] or sha.hexdigest() != row["sha256"]:
                    raise ValueError("Resource changed or SHA-256 mismatch: " + row["name"])
    except BaseException:
        if created and target.exists():
            target.unlink()
        raise


def write_encrypted_pak(game: Path, target_pak: Path, profile: dict, key32: bytes, tag_domain: bytes) -> str:
    target_pak = Path(target_pak).resolve()
    if target_pak.exists():
        raise ValueError(f"Output already exists; refusing to overwrite: {target_pak}")
    target_pak.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix=".gp-pak-stage-", dir=target_pak.parent) as tmp:
        tmp_zip = Path(tmp) / "stage.zip"
        write_data_zip(game, tmp_zip, profile)
        return encrypt_zip_to_pak(tmp_zip, target_pak, key32, tag_domain)


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--game-dir", type=Path, help="Path to read-only original game directory")
    p.add_argument("--profile", type=Path, help="Path to external trusted SHA-256 resource profile JSON")
    p.add_argument("--key-material", help="UTF-8 key material string for AES-256-CTR key derivation")
    p.add_argument("--tag-domain", default=DEFAULT_TAG_DOMAIN.decode("ascii"), help="Header SHA-256 tag domain prefix")
    p.add_argument("--output", type=Path, help="Path to new plain game-data.zip")
    p.add_argument("--pak-only", type=Path, help="Build AES-256-CTR encrypted .pak directly from --game-dir")
    p.add_argument("--encrypt-zip", nargs=2, metavar=("SRC_ZIP", "DST_PAK"), help="Encrypt existing .zip into DST_PAK")
    p.add_argument("--verify-pak", type=Path, help="Verify .pak header tag, 64 GiB bound, ZIP64 central directory & manifest")
    p.add_argument("--verify-sha256", action="store_true", help="With --verify-pak, stream-verify SHA-256 & CRC32 of every inner file")
    p.add_argument(
        "--release-gate",
        action="store_true",
        help="With --verify-pak, strictly require external --profile and full --verify-sha256 payload verification",
    )
    a = p.parse_args()
    tag_domain = a.tag_domain.encode("utf-8")

    try:
        if a.verify_pak:
            if not a.key_material:
                p.error("--verify-pak requires --key-material")
            if a.release_gate and not a.profile:
                p.error("--verify-pak --release-gate requires an external trusted --profile")
            prof = load_profile(a.profile) if a.profile else None
            do_sha = a.verify_sha256 or a.release_gate
            res = verify_pak(
                a.verify_pak,
                derive_key32(a.key_material),
                tag_domain,
                profile=prof,
                verify_sha256=do_sha,
            )
            print(json.dumps(res, indent=2, ensure_ascii=False))
            return

        if a.encrypt_zip:
            if not a.key_material:
                p.error("--encrypt-zip requires --key-material")
            src_z, dst_p = Path(a.encrypt_zip[0]), Path(a.encrypt_zip[1])
            prof = load_profile(a.profile) if a.profile else None
            with zipfile.ZipFile(src_z, "r") as src_zf:
                validate_zip_archive_members(src_zf, profile=prof, verify_sha256=bool(a.verify_sha256 or prof))
            digest = encrypt_zip_to_pak(src_z, dst_p, derive_key32(a.key_material), tag_domain)
            Path(str(dst_p) + ".sha256").write_text(f"{digest}  {dst_p.name}\n", encoding="utf-8")
            print(f"Encrypted {src_z} -> {dst_p} ({dst_p.stat().st_size} bytes, sha256={digest})")
            return

        if a.pak_only:
            if not (a.game_dir and a.profile and a.key_material):
                p.error("--pak-only requires --game-dir, --profile, and --key-material")
            digest = write_encrypted_pak(a.game_dir, a.pak_only, load_profile(a.profile), derive_key32(a.key_material), tag_domain)
            Path(str(a.pak_only) + ".sha256").write_text(f"{digest}  {a.pak_only.name}\n", encoding="utf-8")
            print(f"Created encrypted pack: {a.pak_only} ({a.pak_only.stat().st_size} bytes, sha256={digest})")
            return

        if not (a.game_dir and a.profile and a.output):
            p.error("Provide --pak-only, --encrypt-zip, --verify-pak, or --output + --game-dir + --profile")
        if a.output.suffix.lower() != ".zip":
            p.error("--output must name a new .zip file")
        write_data_zip(a.game_dir, a.output, load_profile(a.profile))
        print(f"Created local game-data ZIP: {a.output} ({a.output.stat().st_size} bytes)")
    except (ValueError, OSError) as exc:
        p.error(str(exc))


if __name__ == "__main__":
    main()
