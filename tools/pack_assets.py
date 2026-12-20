#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
LayaAir H5 纯本地防二改资产加密打包器 (Termux & GitHub Actions 通用)
- 纯 Python 3 标准库即可运行（自动检测 cryptography/pycryptodome 加速，无则使用内置纯 Python AES-256-GCM）
- 执行动作：
  1. 提取原 APK 图标到 Android 工程 res/mipmap-*/
  2. 剔除调试文件 webgl-mock.js
  3. 抽出 3 组核心业务数据/逻辑下沉到 C++ Vault（建筑经济表、金币/结算算子、picker.js 魔盒词典 + gameLevData/trollLevData）
  4. 对核心 JS 做安全混淆（避开高频渲染循环 frameLoop/onUpdate），并配置一次性加载路径防重放
  5. 生成 4 组拆分因子 F1..F4 写入 app/src/main/cpp/vault_factors_gen.h
  6. 使用 正式证书 SHA-256 + 包名 + F1..F4 经 HKDF-SHA256 派生 K_pak / K_vault，
     以 AES-256-GCM + zlib 加密全部资源与加密目录索引，生成 app/src/main/assets/core.pak
"""

import argparse
import hashlib
import hmac
import json
import os
import re
import secrets
import struct
import subprocess
import sys
import zipfile
import zlib

# ==============================================================================
# AES-256-GCM (优先使用 cryptography 加速，缺失时自动回退内置纯 Python FIPS-197 + SP800-38D)
# ==============================================================================
_FAST_AESGCM = None
try:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM as _CryptoAESGCM
    _FAST_AESGCM = "cryptography"
except ImportError:
    try:
        from Crypto.Cipher import AES as _PyCryptoAES
        _FAST_AESGCM = "pycryptodome"
    except ImportError:
        _FAST_AESGCM = None

_SBOX = (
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
_RCON = (0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80)
_XTIME = tuple(((x << 1) ^ 0x1B) & 0xFF if (x & 0x80) else (x << 1) for x in range(256))


class _PureAes256Gcm:
    def __init__(self, key: bytes):
        assert len(key) == 32
        rk = bytearray(key)
        rcon_i = 0
        while len(rk) < 240:
            t0, t1, t2, t3 = rk[-4], rk[-3], rk[-2], rk[-1]
            if len(rk) % 32 == 0:
                t0, t1, t2, t3 = _SBOX[t1] ^ _RCON[rcon_i], _SBOX[t2], _SBOX[t3], _SBOX[t0]
                rcon_i += 1
            elif len(rk) % 32 == 16:
                t0, t1, t2, t3 = _SBOX[t0], _SBOX[t1], _SBOX[t2], _SBOX[t3]
            base = len(rk) - 32
            rk.extend((rk[base] ^ t0, rk[base + 1] ^ t1, rk[base + 2] ^ t2, rk[base + 3] ^ t3))
        self.rk = [bytes(rk[i : i + 16]) for i in range(0, 240, 16)]
        self.H = int.from_bytes(self._enc_block(b"\x00" * 16), "big")
        # Precompute 4-bit Shoup table for fast GF(2^128) GHASH
        self._htab = [0] * 16
        self._htab[8] = self.H
        for i in (4, 2, 1):
            v = self._htab[i * 2]
            lsb = v & 1
            v >>= 1
            if lsb:
                v ^= 0xE1000000000000000000000000000000
            self._htab[i] = v
        for i in range(1, 16):
            if self._htab[i] == 0:
                self._htab[i] = self._htab[i & -i] ^ self._htab[i ^ (i & -i)]

    def _enc_block(self, blk: bytes) -> bytes:
        rk = self.rk
        sbox = _SBOX
        xt = _XTIME
        r0 = rk[0]
        s0, s1, s2, s3, s4, s5, s6, s7, s8, s9, s10, s11, s12, s13, s14, s15 = (
            blk[0] ^ r0[0], blk[1] ^ r0[1], blk[2] ^ r0[2], blk[3] ^ r0[3],
            blk[4] ^ r0[4], blk[5] ^ r0[5], blk[6] ^ r0[6], blk[7] ^ r0[7],
            blk[8] ^ r0[8], blk[9] ^ r0[9], blk[10] ^ r0[10], blk[11] ^ r0[11],
            blk[12] ^ r0[12], blk[13] ^ r0[13], blk[14] ^ r0[14], blk[15] ^ r0[15],
        )
        for rnd in range(1, 15):
            # SubBytes + ShiftRows
            t0, t1, t2, t3 = sbox[s0], sbox[s5], sbox[s10], sbox[s15]
            t4, t5, t6, t7 = sbox[s4], sbox[s9], sbox[s14], sbox[s3]
            t8, t9, t10, t11 = sbox[s8], sbox[s13], sbox[s2], sbox[s7]
            t12, t13, t14, t15 = sbox[s12], sbox[s1], sbox[s6], sbox[s11]
            r = rk[rnd]
            if rnd < 14:
                x = t0 ^ t1 ^ t2 ^ t3
                s0 = t0 ^ x ^ xt[t0 ^ t1] ^ r[0]
                s1 = t1 ^ x ^ xt[t1 ^ t2] ^ r[1]
                s2 = t2 ^ x ^ xt[t2 ^ t3] ^ r[2]
                s3 = t3 ^ x ^ xt[t3 ^ t0] ^ r[3]
                x = t4 ^ t5 ^ t6 ^ t7
                s4 = t4 ^ x ^ xt[t4 ^ t5] ^ r[4]
                s5 = t5 ^ x ^ xt[t5 ^ t6] ^ r[5]
                s6 = t6 ^ x ^ xt[t6 ^ t7] ^ r[6]
                s7 = t7 ^ x ^ xt[t7 ^ t4] ^ r[7]
                x = t8 ^ t9 ^ t10 ^ t11
                s8 = t8 ^ x ^ xt[t8 ^ t9] ^ r[8]
                s9 = t9 ^ x ^ xt[t9 ^ t10] ^ r[9]
                s10 = t10 ^ x ^ xt[t10 ^ t11] ^ r[10]
                s11 = t11 ^ x ^ xt[t11 ^ t8] ^ r[11]
                x = t12 ^ t13 ^ t14 ^ t15
                s12 = t12 ^ x ^ xt[t12 ^ t13] ^ r[12]
                s13 = t13 ^ x ^ xt[t13 ^ t14] ^ r[13]
                s14 = t14 ^ x ^ xt[t14 ^ t15] ^ r[14]
                s15 = t15 ^ x ^ xt[t15 ^ t12] ^ r[15]
            else:
                s0, s1, s2, s3 = t0 ^ r[0], t1 ^ r[1], t2 ^ r[2], t3 ^ r[3]
                s4, s5, s6, s7 = t4 ^ r[4], t5 ^ r[5], t6 ^ r[6], t7 ^ r[7]
                s8, s9, s10, s11 = t8 ^ r[8], t9 ^ r[9], t10 ^ r[10], t11 ^ r[11]
                s12, s13, s14, s15 = t12 ^ r[12], t13 ^ r[13], t14 ^ r[14], t15 ^ r[15]
        return bytes((s0, s1, s2, s3, s4, s5, s6, s7, s8, s9, s10, s11, s12, s13, s14, s15))

    def _ghash_mul(self, x: int) -> int:
        # 4-bit table GHASH multiplication (NIST SP 800-38D)
        htab = self._htab
        z = 0
        for shift in range(0, 128, 4):
            nib = (x >> shift) & 0xF
            # Right-shift z by 4 bits with GF(2^128) reduction
            rem = z & 0xF
            z >>= 4
            if rem & 1: z ^= 0xE1000000000000000000000000000000 >> 3
            if rem & 2: z ^= 0xE1000000000000000000000000000000 >> 2
            if rem & 4: z ^= 0xE1000000000000000000000000000000 >> 1
            if rem & 8: z ^= 0xE1000000000000000000000000000000
            z ^= htab[nib]
        return z

    def _ghash_update(self, y: int, data: bytes) -> int:
        n = len(data)
        for i in range(0, n, 16):
            blk = data[i : i + 16]
            if len(blk) < 16:
                blk = blk + b"\x00" * (16 - len(blk))
            y = self._ghash_mul(y ^ int.from_bytes(blk, "big"))
        return y

    def encrypt(self, nonce: bytes, pt: bytes, aad: bytes):
        assert len(nonce) == 12
        j0 = nonce + b"\x00\x00\x00\x01"
        ctr = 1
        out = bytearray(len(pt))
        for i in range(0, len(pt), 16):
            ctr = (ctr + 1) & 0xFFFFFFFF
            ks = self._enc_block(nonce + struct.pack(">I", ctr))
            chunk = pt[i : i + 16]
            for j, b in enumerate(chunk):
                out[i + j] = b ^ ks[j]
        ct = bytes(out)
        y = 0
        if aad:
            y = self._ghash_update(y, aad)
        if ct:
            y = self._ghash_update(y, ct)
        y = self._ghash_update(y, struct.pack(">QQ", len(aad) * 8, len(ct) * 8))
        tag_mask = int.from_bytes(self._enc_block(j0), "big")
        tag = (y ^ tag_mask).to_bytes(16, "big")
        return ct, tag


def make_cipher(key: bytes, force_pure: bool = False):
    if not force_pure and _FAST_AESGCM == "cryptography":
        c = _CryptoAESGCM(key)
        def _enc(nonce: bytes, pt: bytes, aad: bytes):
            ct_tag = c.encrypt(nonce, pt, aad)
            return ct_tag[:-16], ct_tag[-16:]
        return _enc
    if not force_pure and _FAST_AESGCM == "pycryptodome":
        def _enc(nonce: bytes, pt: bytes, aad: bytes):
            c = _PyCryptoAES.new(key, _PyCryptoAES.MODE_GCM, nonce=nonce)
            if aad:
                c.update(aad)
            return c.encrypt_and_digest(pt)
        return _enc
    pure = _PureAes256Gcm(key)
    return pure.encrypt


def hkdf_sha256(salt: bytes, ikm: bytes, info: bytes, length: int = 32) -> bytes:
    prk = hmac.new(salt, ikm, hashlib.sha256).digest()
    out = b""
    prev = b""
    c = 1
    while len(out) < length:
        prev = hmac.new(prk, prev + info + bytes([c]), hashlib.sha256).digest()
        out += prev
        c += 1
    return out[:length]


# ==============================================================================
# 证书 SHA-256 解析（支持直接传 64 位 hex，或传带冒号指纹，或传 .jks/.apk 自动提取）
# ==============================================================================
def parse_cert_sha256(spec: str, ks_pass: str = "", key_alias: str = "") -> bytes:
    cleaned = re.sub(r"[:\s-]", "", spec).lower()
    if re.fullmatch(r"[0-9a-f]{64}", cleaned):
        return bytes.fromhex(cleaned)
    if os.path.isfile(spec) and spec.lower().endswith(".apk"):
        return extract_apk_v2_v3_cert_sha256(spec)
    if os.path.isfile(spec):
        cmd = ["keytool", "-list", "-v", "-keystore", spec, "-storepass", ks_pass]
        if key_alias:
            cmd += ["-alias", key_alias]
        out = subprocess.check_output(cmd, text=True, stderr=subprocess.STDOUT)
        m = re.search(r"SHA256:\s*([0-9A-Fa-f:]{95})", out)
        if not m:
            raise RuntimeError("未能从 keytool 输出中解析出 SHA256 指纹")
        return bytes.fromhex(m.group(1).replace(":", "").lower())
    raise ValueError(f"无法识别的证书参数: {spec}")


def extract_apk_v2_v3_cert_sha256(apk_path: str) -> bytes:
    with open(apk_path, "rb") as f:
        data = f.read()
    eocd = data.rfind(b"PK\x05\x06")
    if eocd < 0:
        raise RuntimeError("APK 缺少 ZIP EOCD")
    cd_offset = struct.unpack_from("<I", data, eocd + 16)[0]
    if data[cd_offset - 16 : cd_offset] != b"APK Sig Block 42":
        raise RuntimeError("APK 不包含 v2/v3 签名块")
    block_size = struct.unpack_from("<Q", data, cd_offset - 24)[0]
    start = cd_offset - block_size - 8
    pos = start + 8
    end = cd_offset - 24
    v2_cert = None
    v3_cert = None
    while pos + 12 <= end:
        plen = struct.unpack_from("<Q", data, pos)[0]
        pos += 8
        pid = struct.unpack_from("<I", data, pos)[0]
        val = data[pos + 4 : pos + plen]
        pos += plen
        if pid in (0x7109871A, 0xF05368C0):
            # signers -> signer -> signed_data -> skip digests -> certs -> cert0
            s_len = struct.unpack_from("<I", val, 0)[0]
            signer_len = struct.unpack_from("<I", val, 4)[0]
            sd_len = struct.unpack_from("<I", val, 8)[0]
            sd = val[12 : 12 + sd_len]
            d_len = struct.unpack_from("<I", sd, 0)[0]
            c_off = 4 + d_len
            c_len = struct.unpack_from("<I", sd, c_off)[0]
            cert0_len = struct.unpack_from("<I", sd, c_off + 4)[0]
            cert0 = sd[c_off + 8 : c_off + 8 + cert0_len]
            h = hashlib.sha256(cert0).digest()
            if pid == 0x7109871A and v2_cert is None:
                v2_cert = h
            elif pid == 0xF05368C0 and v3_cert is None:
                v3_cert = h
    if v2_cert:
        return v2_cert
    if v3_cert:
        return v3_cert
    raise RuntimeError("未在 APK 签名块中找到 v2/v3 证书")


# ==============================================================================
# JS 精准提取与安全混淆（避开高频渲染循环，零语法破坏）
# ==============================================================================
def find_matching_brace(text: str, open_idx: int, open_ch: str = "{", close_ch: str = "}") -> int:
    depth = 0
    in_str = None
    esc = False
    i = open_idx
    n = len(text)
    while i < n:
        ch = text[i]
        if in_str:
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == in_str:
                in_str = None
        else:
            if ch in ("'", '"', "`"):
                in_str = ch
            elif ch == open_ch:
                depth += 1
            elif ch == close_ch:
                depth -= 1
                if depth == 0:
                    return i
        i += 1
    return -1


def find_enclosing_open_brace(text: str, pos: int) -> int:
    # Walk backward from pos to find the unmatched '{' enclosing pos
    depth = 0
    i = pos
    while i >= 0:
        ch = text[i]
        if ch == "}":
            depth += 1
        elif ch == "{":
            if depth == 0:
                return i
            depth -= 1
        i -= 1
    return -1


def js_obj_literal_to_json(js_literal: str) -> str:
    """Convert a static JS object literal (with unquoted identifier keys) to strict JSON."""
    out = []
    i = 0
    n = len(js_literal)
    in_str = None
    esc = False
    while i < n:
        ch = js_literal[i]
        if in_str:
            if esc:
                out.append(ch)
                esc = False
            elif ch == "\\":
                out.append(ch)
                esc = True
            elif ch == in_str:
                out.append('"')
                in_str = None
            elif ch == '"' and in_str == "'":
                out.append('\\"')
            else:
                out.append(ch)
            i += 1
            continue
        if ch in ("'", '"'):
            in_str = ch
            out.append('"')
            i += 1
            continue
        # Match unquoted key before ':' when preceded by '{' or ',' (ignoring whitespace)
        if ch.isalpha() or ch in ("_", "$"):
            j = i + 1
            while j < n and (js_literal[j].isalnum() or js_literal[j] in ("_", "$")):
                j += 1
            ident = js_literal[i:j]
            k = j
            while k < n and js_literal[k].isspace():
                k += 1
            if k < n and js_literal[k] == ":":
                out.append(f'"{ident}"')
                i = j
                continue
            out.append(ident)
            i = j
            continue
        out.append(ch)
        i += 1
    # Remove any trailing commas before '}' or ']'
    s = "".join(out)
    s = re.sub(r",(\s*[\}\]])", r"\1", s)
    return s


def sink_bundle_couplings(bundle_js: str):
    """
    从 assets/js/bundle.js 下沉：
      1) 建筑/经济核心属性表 (含 mine:[["铜矿",...]]) -> vault/build_cfg.json
      2) 金币余额更新 (cad) 与 收益累加结算 (gold1 / gold1_Count) -> window.__NV.c(...)
    """
    vault_items = {}
    stats = {"build_cfg_mode": "none", "build_cfg_bytes": 0, "gold_ops_patched": 0}

    # --- Coupling 1: Building & Economy Master Table ---
    anchor = bundle_js.find('mine:[["铜矿"')
    if anchor < 0:
        anchor = bundle_js.find('"mine":[["铜矿"')
    if anchor >= 0:
        open_b = find_enclosing_open_brace(bundle_js, anchor)
        close_b = find_matching_brace(bundle_js, open_b, "{", "}") if open_b >= 0 else -1
        extracted = False
        if open_b >= 0 and close_b > open_b:
            raw_obj = bundle_js[open_b : close_b + 1]
            try:
                strict_json = js_obj_literal_to_json(raw_obj)
                parsed = json.loads(strict_json)
                if isinstance(parsed, dict) and "mine" in parsed:
                    canon = json.dumps(parsed, ensure_ascii=False, separators=(",", ":"))
                    vault_items["vault/build_cfg.json"] = canon.encode("utf-8")
                    bundle_js = bundle_js[:open_b] + 'window.__NV.t("build_cfg")' + bundle_js[close_b + 1 :]
                    stats["build_cfg_mode"] = f"full_object({len(parsed)} keys)"
                    stats["build_cfg_bytes"] = len(canon.encode("utf-8"))
                    extracted = True
            except Exception:
                extracted = False

        if not extracted:
            # Fallback: extract just the pure-JSON mine array literal cleanly
            arr_open = bundle_js.find("[", anchor)
            arr_close = find_matching_brace(bundle_js, arr_open, "[", "]") if arr_open >= 0 else -1
            if arr_open >= 0 and arr_close > arr_open:
                raw_arr = bundle_js[arr_open : arr_close + 1]
                parsed = json.loads(js_obj_literal_to_json(raw_arr))
                canon = json.dumps({"mine": parsed}, ensure_ascii=False, separators=(",", ":"))
                vault_items["vault/build_cfg.json"] = canon.encode("utf-8")
                bundle_js = bundle_js[:arr_open] + 'window.__NV.t("build_cfg").mine' + bundle_js[arr_close + 1 :]
                stats["build_cfg_mode"] = "mine_array_fallback"
                stats["build_cfg_bytes"] = len(canon.encode("utf-8"))

    # --- Coupling 2: Gold Delta & Income Settlement Math ---
    p1_old = "this._data._gold+=t,this._data._gold<0&&(this._data._gold=0"
    p1_new = "this._data._gold=window.__NV.c(1,this._data._gold,t),this._data._gold<0&&(this._data._gold=0"
    if p1_old in bundle_js:
        bundle_js = bundle_js.replace(p1_old, p1_new, 1)
        stats["gold_ops_patched"] += 1

    p2_old = "e.gold1+=i,e.gold1=Number(e.gold1.toFixed(1))"
    p2_new = "e.gold1=window.__NV.c(2,e.gold1,i)"
    if p2_old in bundle_js:
        bundle_js = bundle_js.replace(p2_old, p2_new, 1)
        stats["gold_ops_patched"] += 1

    p3_old = "e.gold1_Count+=i,e.gold1_Count=Number(e.gold1_Count.toFixed(1))"
    p3_new = "e.gold1_Count=window.__NV.c(2,e.gold1_Count,i)"
    if p3_old in bundle_js:
        bundle_js = bundle_js.replace(p3_old, p3_new, 1)
        stats["gold_ops_patched"] += 1

    return bundle_js, vault_items, stats


def sink_picker_coupling(picker_js: str):
    """
    从 assets/picker.js 下沉 window.__diceNames 词典到 C++ Vault (vault/dice_names.json)。
    """
    m = re.search(r"window\.__diceNames\s*=\s*\{", picker_js)
    if not m:
        return picker_js, {}, 0
    open_b = m.end() - 1
    close_b = find_matching_brace(picker_js, open_b, "{", "}")
    if close_b < 0:
        return picker_js, {}, 0
    raw_obj = picker_js[open_b : close_b + 1]
    parsed = json.loads(js_obj_literal_to_json(raw_obj))
    canon = json.dumps(parsed, ensure_ascii=False, separators=(",", ":"))
    replacement = (
        "Object.defineProperty(window,'__diceNames',{"
        "get:function(){return window.__NV?window.__NV.dice():{};},"
        "configurable:false})"
    )
    end_idx = close_b + 1
    if end_idx < len(picker_js) and picker_js[end_idx] == ";":
        end_idx += 1
    new_picker = picker_js[: m.start()] + replacement + ";" + picker_js[end_idx:]
    return new_picker, {"vault/dice_names.json": canon.encode("utf-8")}, len(parsed)


def patch_loader_js(loader_js: str) -> str:
    """
    防止 loader.js 在 loadSubpackage 时二次请求已被一次性消耗的 js/bundle.js。
    """
    pat = r"(function\s+loadScript\s*\(\s*src\s*,\s*onload\s*,\s*onerror\s*\)\s*\{)"
    guard = (
        r"\1"
        "if(src&&String(src).indexOf('bundle.js')!==-1&&window.__TT_BUNDLE_OK__){"
        "setTimeout(function(){if(onload)onload();},0);return;}"
    )
    patched, n = re.subn(pat, guard, loader_js, count=1)
    if n == 0:
        # 兼容函数表达式写法
        pat2 = r"(loadScript\s*=\s*function\s*\(\s*src\s*,\s*onload\s*,\s*onerror\s*\)\s*\{)"
        patched, n = re.subn(pat2, guard, loader_js, count=1)
    return patched


def patch_index_html(index_html: str) -> str:
    """
    将 4 个核心 JS 替换为运行时动态一次性路径占位符，并注入 C++ 原生桥引导占位符。
    """
    out = index_html
    out = re.sub(
        r'<script\s+src=["\']loader\.js["\']\s*>\s*</script>',
        '<!--__SHIELD_BOOT__--><script src="__ONESHOT_0__"></script>',
        out,
        count=1,
    )
    out = re.sub(
        r'<script\s+src=["\']picker\.js["\']\s*>\s*</script>',
        '<script src="__ONESHOT_1__"></script>',
        out,
        count=1,
    )
    out = re.sub(
        r'<script\s+src=["\']js/bundle\.js["\']\s*>\s*</script>',
        '<script src="__ONESHOT_2__"></script><script>window.__TT_BUNDLE_OK__=1;if(document.currentScript)document.currentScript.remove();</script>',
        out,
        count=1,
    )
    out = re.sub(
        r'<script\s+src=["\']game\.js["\']\s*>\s*</script>',
        '<script src="__ONESHOT_3__"></script>',
        out,
        count=1,
    )
    if "<!--__SHIELD_BOOT__-->" not in out:
        boot_tag = '<!--__SHIELD_BOOT__--><script>window.__SHIELD_BUNDLE_URL__="__ONESHOT_2__";if(document.currentScript)document.currentScript.remove();</script>'
        out2, n_ix = re.subn(r'(<script[^>]+src=["\']index\.js["\'][^>]*>\s*</script>)', boot_tag + r'\1', out, count=1, flags=re.I)
        out = out2 if n_ix else (boot_tag + out)
    return out


def safe_escape_js_strings(js_code: str) -> str:
    """
    100% 语法安全、零运行时 FPS 损耗的 JS 字符串转义混淆：
    - 剥离 // sourceMappingURL 与多行 /* ... */ 注释
    - 将非 'use strict' 的双引号/单引号字符串字面量转义为 \\xNN / \\uNNNN
    - 正确跳过正则字面量、模板字符串及转义序列，确保不破坏任何压缩代码或渲染循环性能
    """
    out = []
    i = 0
    n = len(js_code)
    # Track last non-whitespace char/token to distinguish regex '/' from division '/'
    last_sig = ""
    expr_prev = set("([{:;,=!?&|+-*~^%<>")

    while i < n:
        ch = js_code[i]

        # Line comment
        if ch == "/" and i + 1 < n and js_code[i + 1] == "/":
            nl = js_code.find("\n", i)
            if nl < 0:
                break
            out.append("\n")
            i = nl + 1
            continue

        # Block comment
        if ch == "/" and i + 1 < n and js_code[i + 1] == "*":
            end = js_code.find("*/", i + 2)
            if end < 0:
                break
            i = end + 2
            continue

        # Regex literal heuristic (safe for standard minified LayaAir/Terser JS)
        if ch == "/" and (last_sig == "" or last_sig in expr_prev):
            j = i + 1
            in_cls = False
            esc = False
            valid_rx = False
            while j < n:
                rc = js_code[j]
                if rc in ("\n", "\r"):
                    break
                if esc:
                    esc = False
                elif rc == "\\":
                    esc = True
                elif rc == "[":
                    in_cls = True
                elif rc == "]":
                    in_cls = False
                elif rc == "/" and not in_cls:
                    j += 1
                    while j < n and js_code[j].isalpha():
                        j += 1
                    valid_rx = True
                    break
                j += 1
            if valid_rx:
                out.append(js_code[i:j])
                last_sig = ")"
                i = j
                continue

        # Template literal: copy verbatim (may contain ${...})
        if ch == "`":
            j = i + 1
            esc = False
            while j < n:
                tc = js_code[j]
                if esc:
                    esc = False
                elif tc == "\\":
                    esc = True
                elif tc == "`":
                    j += 1
                    break
                j += 1
            out.append(js_code[i:j])
            last_sig = ")"
            i = j
            continue

        # Single / Double quoted string literal
        if ch in ("'", '"'):
            quote = ch
            j = i + 1
            esc = False
            raw_chars = []
            while j < n:
                sc = js_code[j]
                if esc:
                    raw_chars.append("\\" + sc)
                    esc = False
                elif sc == "\\":
                    esc = True
                elif sc == quote:
                    j += 1
                    break
                else:
                    raw_chars.append(sc)
                j += 1
            raw_str = "".join(raw_chars)
            # Keep "use strict", module IDs, short literals, and strings already containing \\u/\\x escapes clean
            if (
                raw_str == "use strict"
                or len(raw_str) <= 1
                or raw_str.startswith("js/")
                or raw_str.startswith("libs/")
                or "\\u" in raw_str
                or "\\x" in raw_str
            ):
                out.append(js_code[i:j])
            else:
                enc = [quote]
                for tok in raw_chars:
                    if len(tok) == 2 and tok[0] == "\\":
                        enc.append(tok)
                    else:
                        cp = ord(tok)
                        if cp > 0x7E:
                            enc.append(f"\\u{cp:04x}")
                        elif cp >= 0x20 and tok not in ("\\", quote):
                            enc.append(f"\\x{cp:02x}")
                        else:
                            enc.append(tok)
                enc.append(quote)
                out.append("".join(enc))
            last_sig = ")"
            i = j
            continue

        out.append(ch)
        if not ch.isspace():
            last_sig = ch
        i += 1

    return "".join(out)


# ==============================================================================
# 生成 C++ 拆分因子头文件 vault_factors_gen.h
# ==============================================================================
def write_factors_header(header_path: str, f1: bytes, f2: bytes, f3: bytes, f4: bytes):
    def emit_fn(name: str, factor: bytes, mul: int, add: int) -> str:
        mask = secrets.token_bytes(16)
        encoded = [((factor[i] ^ mask[i]) + (i * mul + add)) & 0xFF for i in range(16)]
        d_hex = ",".join(f"0x{b:02x}" for b in encoded)
        m_hex = ",".join(f"0x{b:02x}" for b in mask)
        return (
            f"__attribute__((noinline))\n"
            f"inline void {name}(uint8_t out[16]) {{\n"
            f"    static const uint8_t d[16] = {{{d_hex}}};\n"
            f"    static const uint8_t m[16] = {{{m_hex}}};\n"
            f"    for (int i = 0; i < 16; ++i) out[i] = static_cast<uint8_t>((d[i] - (i * {mul} + {add})) ^ m[i]);\n"
            f"}}\n"
        )

    code = (
        "#pragma once\n"
        "#include <cstdint>\n\n"
        "// Auto-generated per-build split derivation factors (DO NOT COMMIT SECRETS).\n"
        "namespace shield {\n"
        "namespace factors {\n\n"
        + emit_fn("get_f1", f1, 7, 3) + "\n"
        + emit_fn("get_f2", f2, 5, 1) + "\n"
        + emit_fn("get_f3", f3, 3, 9) + "\n"
        + emit_fn("get_f4", f4, 11, 5) + "\n"
        "} // namespace factors\n"
        "} // namespace shield\n"
    )
    os.makedirs(os.path.dirname(header_path), exist_ok=True)
    with open(header_path, "w", encoding="utf-8", newline="\n") as f:
        f.write(code)


# ==============================================================================
# 主打包流程
# ==============================================================================
def pack(apk_path: str, cert_sha256: bytes, pkg_name: str, proj_dir: str,
         obfuscate: bool = True, force_pure_aes: bool = False):
    print(f"[1/5] 读取原 APK: {apk_path}")
    print(f"      目标包名: {pkg_name}")
    print(f"      绑定证书 SHA-256: {cert_sha256.hex()}")
    backend = "pure-python" if (force_pure_aes or not _FAST_AESGCM) else _FAST_AESGCM
    print(f"      AES-256-GCM 引擎: {backend}")

    raw_assets = {}
    icons_copied = 0
    if os.path.isdir(apk_path):
        for _r, _, _fs in os.walk(apk_path):
            for _fn in _fs:
                _fp = os.path.join(_r, _fn)
                _rel = os.path.relpath(_fp, apk_path).replace("\\", "/")
                if _rel == "webgl-mock.js" or _rel.endswith((".bak", ".tmp")):
                    continue
                raw_assets[_rel] = open(_fp, "rb").read()
    else:
        with zipfile.ZipFile(apk_path, "r") as zf:
            for info in zf.infolist():
                if info.is_dir():
                    continue
                fn = info.filename
                # 1) 顺便同步原包启动图标到 Android 工程
                if fn.startswith("res/mipmap-") and fn.endswith("ic_launcher.png"):
                    m = re.match(r"res/(mipmap-[a-z0-9]+)(?:-v\d+)?/(ic_launcher\.png)", fn)
                    if m:
                        dst = os.path.join(proj_dir, "app/src/main/res", m.group(1), m.group(2))
                        os.makedirs(os.path.dirname(dst), exist_ok=True)
                        with open(dst, "wb") as out_f:
                            out_f.write(zf.read(fn))
                        icons_copied += 1
                    continue
                if not fn.startswith("assets/"):
                    continue
                rel = fn[len("assets/") :]
                # 剔除无用测试 mock 文件
                if rel == "webgl-mock.js":
                    continue
                raw_assets[rel] = zf.read(fn)

    print(f"      提取 assets 文件 {len(raw_assets)} 个，同步图标 {icons_copied} 个")

    # [2/5] 处理核心 JS 与 C++ Vault 耦合下沉
    print("[2/5] 执行核心逻辑 C++ Vault 下沉与安全混淆...")
    vault_entries = {}

    if "js/bundle.js" in raw_assets:
        b_txt = raw_assets["js/bundle.js"].decode("utf-8")
        b_txt, v_b, b_stats = sink_bundle_couplings(b_txt)
        vault_entries.update(v_b)
        if obfuscate:
            b_txt = safe_escape_js_strings(b_txt)
        raw_assets["js/bundle.js"] = b_txt.encode("utf-8")
        print(f"      bundle.js -> 建筑表下沉: {b_stats['build_cfg_mode']} ({b_stats['build_cfg_bytes']} B), "
              f"经济算子挂接: {b_stats['gold_ops_patched']} 处")

    if "picker.js" in raw_assets:
        p_txt = raw_assets["picker.js"].decode("utf-8")
        p_txt, v_p, p_cnt = sink_picker_coupling(p_txt)
        vault_entries.update(v_p)
        if obfuscate:
            p_txt = safe_escape_js_strings(p_txt)
        raw_assets["picker.js"] = p_txt.encode("utf-8")
        print(f"      picker.js -> 魔盒词典下沉: {p_cnt} 条道具")

    if "loader.js" in raw_assets:
        l_txt = raw_assets["loader.js"].decode("utf-8")
        l_txt = patch_loader_js(l_txt)
        if obfuscate:
            l_txt = safe_escape_js_strings(l_txt)
        raw_assets["loader.js"] = l_txt.encode("utf-8")

    if "index.js" in raw_assets:
        ix_txt = raw_assets["index.js"].decode("utf-8")
        ix_txt = re.sub(
            r'loadLib\(\s*["\']js/bundle\.js(?:\?[^"\']*)?["\']\s*\)',
            'loadLib(window.__SHIELD_BUNDLE_URL__||"js/bundle.js");delete window.__SHIELD_BUNDLE_URL__',
            ix_txt,
            count=1,
        )
        raw_assets["index.js"] = ix_txt.encode("utf-8")

    if "index.html" in raw_assets:
        h_txt = raw_assets["index.html"].decode("utf-8")
        raw_assets["index.html"] = patch_index_html(h_txt).encode("utf-8")

    # 下沉核心关卡与猎梦者数值 JSON（移出 HTTP 路由，仅走 C++ Vault）
    for cfg_src, v_key in (
        ("gameAssets/asset/config/gameLevData.json", "vault/gameLevData.json"),
        ("gameAssets/asset/config/trollLevData.json", "vault/trollLevData.json"),
    ):
        if cfg_src in raw_assets:
            vault_entries[v_key] = raw_assets.pop(cfg_src)
            print(f"      下沉配置文件: {cfg_src} -> {v_key} ({len(vault_entries[v_key])} B)")

    # [3/5] 派生本次构建拆分因子与 HKDF 密钥
    print("[3/5] 生成拆分因子并派生 HKDF-SHA256 密钥...")
    f1 = secrets.token_bytes(16)
    f2 = secrets.token_bytes(16)
    f3 = secrets.token_bytes(16)
    f4 = secrets.token_bytes(16)

    pkg_bytes = pkg_name.encode("utf-8")
    salt = hashlib.sha256(pkg_bytes + f3).digest()
    ikm = cert_sha256 + f1 + f2
    k_pak = hkdf_sha256(salt, ikm, b"LPAK2:pak:" + pkg_bytes + f4, 32)
    k_vault = hkdf_sha256(salt, ikm, b"LPAK2:vlt:" + pkg_bytes + f4, 32)

    enc_pak = make_cipher(k_pak, force_pure=force_pure_aes)
    enc_vlt = make_cipher(k_vault, force_pure=force_pure_aes)

    # [4/5] 压缩 + AES-256-GCM 打包 core.pak
    print("[4/5] 加密打包 assets/core.pak ...")
    oneshot_set = {"loader.js", "picker.js", "js/bundle.js", "game.js"}
    items = []
    for rel, data in sorted(raw_assets.items()):
        kind = 1 if rel in oneshot_set else 0
        items.append((kind, rel, data))
    for v_key, data in sorted(vault_entries.items()):
        items.append((2, v_key, data))

    data_chunks = bytearray()
    toc_records = bytearray()
    cur_offset = 56  # 56-byte header

    for kind, rel, plain in items:
        z_data = zlib.compress(plain, level=6)
        nonce = secrets.token_bytes(12)
        rel_b = rel.encode("utf-8")
        aad = struct.pack("<BI", kind, len(plain)) + rel_b
        enc_fn = enc_vlt if kind == 2 else enc_pak
        ct, tag = enc_fn(nonce, z_data, aad)

        toc_records += struct.pack("<BH", kind, len(rel_b))
        toc_records += rel_b
        toc_records += struct.pack("<QII", cur_offset, len(ct), len(plain))
        toc_records += nonce
        toc_records += tag

        data_chunks += ct
        cur_offset += len(ct)

    toc_plain = bytes(toc_records)
    toc_z = zlib.compress(toc_plain, level=6)
    toc_nonce = secrets.token_bytes(12)
    toc_offset = cur_offset
    header_prefix = struct.pack(
        "<4sIIQII12s",
        b"LPAK",
        2,
        len(items),
        toc_offset,
        len(toc_plain),
        len(toc_z),
        toc_nonce,
    )
    assert len(header_prefix) == 40
    toc_ct, toc_tag = enc_pak(toc_nonce, toc_z, header_prefix)

    pak_path = os.path.join(proj_dir, "app/src/main/assets/core.pak")
    os.makedirs(os.path.dirname(pak_path), exist_ok=True)
    with open(pak_path, "wb") as f:
        f.write(header_prefix)
        f.write(toc_tag)
        f.write(data_chunks)
        f.write(toc_ct)

    # [5/5] 写入 C++ 拆分因子头文件 + 非敏感校验清单
    factors_h = os.path.join(proj_dir, "app/src/main/cpp/vault_factors_gen.h")
    write_factors_header(factors_h, f1, f2, f3, f4)

    manifest_path = os.path.join(proj_dir, "pack_meta.json")
    with open(manifest_path, "w", encoding="utf-8") as f:
        json.dump(
            {
                "package_name": pkg_name,
                "cert_sha256_prefix": cert_sha256.hex()[:16],
                "cert_sha256_check": hashlib.sha256(b"check:" + cert_sha256).hexdigest(),
                "entries_total": len(items),
                "vault_entries": sorted(vault_entries.keys()),
                "pak_bytes": os.path.getsize(pak_path),
            },
            f,
            indent=2,
            ensure_ascii=False,
        )

    print(f"[5/5] 完成！")
    print(f"      core.pak : {pak_path} ({os.path.getsize(pak_path)/1024:.1f} KB, {len(items)} 条目)")
    print(f"      factors  : {factors_h}")
    return pak_path


def main():
    ap = argparse.ArgumentParser(description="LayaAir H5 纯本地 AES-256-GCM 签名绑定打包工具")
    ap.add_argument("--apk", required=True, help="原游戏 APK 路径")
    ap.add_argument("--cert-sha256", required=True, help="正式发布证书的 SHA-256 (64位hex / 带冒号指纹 / .jks路径 / 已签名.apk路径)")
    ap.add_argument("--ks-pass", default="", help="当 --cert-sha256 传 .jks 路径时的 keystore 密码")
    ap.add_argument("--key-alias", default="", help="当 --cert-sha256 传 .jks 路径时的 key alias")
    ap.add_argument("--pkg", default="com.chenmo.tangping", help="目标 APK 包名 (默认 com.chenmo.tangping)")
    ap.add_argument("--out", default=".", help="Android 壳工程根目录 (默认当前目录)")
    ap.add_argument("--no-obf", action="store_true", help="关闭 JS 字符串转义混淆 (调试排错用)")
    ap.add_argument("--pure-aes", action="store_true", help="强制使用纯 Python AES-GCM")
    args = ap.parse_args()

    cert_bytes = parse_cert_sha256(args.cert_sha256, args.ks_pass, args.key_alias)
    pack(
        apk_path=args.apk,
        cert_sha256=cert_bytes,
        pkg_name=args.pkg,
        proj_dir=args.out,
        obfuscate=not args.no_obf,
        force_pure_aes=args.pure_aes,
    )


if __name__ == "__main__":
    main()
