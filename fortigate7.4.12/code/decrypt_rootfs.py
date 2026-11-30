#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
rootfs.gz 解密脚本 (FortiGate 7.4.12)

通过逆向 initrd_start 的交叉引用，定位到隐藏校验/解密函数 sub_FFFFFFFF8170F2B0
(0xffffffff8170f2b0)，并完整还原其解密算法。

rootfs.gz 文件格式:
    [ AES-256-CTR 加密数据 ][ RSA 签名 256 字节 ]
    file[:-256]           file[-256:]

解密链路:
  1. 内嵌 32 字节 blob 经 SHA-256 派生 key1/key2
  2. ChaCha20(key1, nonce=key2[:16]) 解密 270 字节配置 -> RSA 公钥 (DER)
  3. RSA 公钥运算 m = sig^e mod n -> 256 字节块
  4. PKCS#1 v1.5: 00 01 FF..FF 00 | IV(16) | key(32) | digest(32)
        IV      = block[176:192]
        AES key = block[192:224]
        digest  = block[224:256]
  5. AES-256-CTR (自定义计数器递增) 解密数据

依赖: pycryptodome (pip install pycryptodome)
"""
import sys
import struct
import hashlib

try:
    from Crypto.Cipher import AES
except ImportError:
    print("[!] 需要 pycryptodome 库: pip install pycryptodome")
    sys.exit(1)


# 32 字节密钥材料 blob @ 0xffffffff817992c0
BLOB = bytes.fromhex(
    "05e38ba0e118046dfabfda2b8a799c4993ecb8b0ae0c1260a6e560eb5f93f879"
)

# 270 字节 RSA 公钥 (ChaCha20 解密后的 ASN.1 DER 编码 PKCS#1)
RSA_DER = bytes.fromhex(
    "3082010a0282010100a7d0f4be1d74bb6fa554a2f0bcd0a476f0c173a6116d0744"
    "f80b3a9a4002e42065e2dc8ffacd7b99bf4e88352deb427fb69af94ffd339dd130"
    "3dea9155635dfb21e440284f16ae3dd29a216f2821a8bc6e40cda7e9ec6d1d3bf6"
    "a225be209d9f6fa1646eb85bad93916e1ad81857e8dfe118075287d276816debaa"
    "8c907bea51ed0b4fb0efa1451fa4cd529fdfd22d570a36aa2df0494163f116fca5"
    "262e2a19a4f296450f4b5f52c1286a6a1637ac0fea7a865615f7530e3e067beea3"
    "1b6d873d4a434b866d420f8112879b2d3956a96f7dbc502150ab5791b3783b2d57"
    "016a54761e8e9f73983f6c7177a651a01f31edb3e163ae6eeacfb3436a1d4afdb6"
    "4b0203010001"
)


def chacha20_block(key: bytes, counter: int, nonce: bytes) -> bytes:
    """生成一个 64 字节 ChaCha20 密钥流块。key=32B, nonce=12B。"""
    const = [0x61707865, 0x3320646e, 0x79622d32, 0x6b206574]
    kw = [struct.unpack("<I", key[i:i + 4])[0] for i in range(0, 32, 4)]
    nw = [struct.unpack("<I", nonce[i:i + 4])[0] for i in range(0, 12, 4)]
    state = const + kw + [counter & 0xffffffff] + nw
    x = state[:]

    def rol(v, n):
        return ((v << n) | (v >> (32 - n))) & 0xffffffff

    for _ in range(10):
        for a, b, c, d in [(0, 4, 8, 12), (1, 5, 9, 13), (2, 6, 10, 14), (3, 7, 11, 15),
                           (0, 5, 10, 15), (1, 6, 11, 12), (2, 7, 8, 13), (3, 4, 9, 14)]:
            x[a] = (x[a] + x[b]) & 0xffffffff
            x[d] = rol(x[d] ^ x[a], 16)
            x[c] = (x[c] + x[d]) & 0xffffffff
            x[b] = rol(x[b] ^ x[c], 12)
            x[a] = (x[a] + x[b]) & 0xffffffff
            x[d] = rol(x[d] ^ x[a], 8)
            x[c] = (x[c] + x[d]) & 0xffffffff
            x[b] = rol(x[b] ^ x[c], 7)

    return b"".join(struct.pack("<I", (x[i] + state[i]) & 0xffffffff) for i in range(16))


def chacha20_xor(key: bytes, counter: int, nonce: bytes, data: bytes) -> bytes:
    out = bytearray(data)
    c = counter
    for i in range(0, len(data), 64):
        ks = chacha20_block(key, c, nonce)
        for j in range(min(64, len(data) - i)):
            out[i + j] ^= ks[j]
        c += 1
    return bytes(out)


def derive_keys():
    key1 = hashlib.sha256(BLOB[5:] + BLOB[:5]).digest()
    key2 = hashlib.sha256(BLOB[2:] + BLOB[:2]).digest()
    return key1, key2


def parse_der_rsa(der: bytes):
    """极简 ASN.1 DER 解析, 仅针对 SEQUENCE{ INTEGER n, INTEGER e } 结构。"""
    assert der[0] == 0x30, "不是 SEQUENCE"
    i = 2
    if der[1] & 0x80:
        i = 2 + (der[1] & 0x7f)
    assert der[i] == 0x02, "缺少 INTEGER (modulus)"
    i += 1
    if der[i] & 0x80:
        llen = der[i] & 0x7f
        nlen = int.from_bytes(der[i + 1:i + 1 + llen], "big")
        i += 1 + llen
    else:
        nlen = der[i]
        i += 1
    modulus = der[i:i + nlen]
    i += nlen
    assert der[i] == 0x02, "缺少 INTEGER (exponent)"
    i += 1
    elen = der[i]
    i += 1
    exponent = der[i:i + elen]
    return int.from_bytes(modulus, "big"), int.from_bytes(exponent, "big")


def decrypt_rootfs(data: bytes) -> bytes:
    if len(data) <= 256:
        raise ValueError("文件太小, 缺少 256 字节签名")

    ciphertext = data[:-256]          # AES 加密的数据
    signature = data[-256:]           # RSA 签名

    # RSA 公钥运算: m = signature^e mod n
    n, e = parse_der_rsa(RSA_DER)
    m = pow(int.from_bytes(signature, "big"), e, n)
    block = m.to_bytes(256, "big")

    # 提取 IV 与 AES 密钥 (PKCS#1 v1.5: 00 01 FF..FF 00 | IV | key | digest)
    iv = block[176:192]               # 16 字节
    aes_key = block[192:224]          # 32 字节 (AES-256)

    # 完整性校验: block[224:256] 应为 SHA256(ciphertext)
    if block[224:256] != hashlib.sha256(ciphertext).digest():
        print("[!] 警告: SHA256 校验失败, 密钥可能不正确")

    # AES-256-CTR (自定义计数器递增)
    # 计数器 = IV; 每块后 counter[8:16] += step (小端 64 位)
    step = 0
    for b in iv:
        step ^= (b & 0x0F) ^ (b >> 4)
    if step == 0:
        step = 1

    cipher = AES.new(aes_key, AES.MODE_ECB)
    counter = bytearray(iv)
    plain = bytearray(ciphertext)
    for off in range(0, len(ciphertext), 16):
        ks = cipher.encrypt(bytes(counter))
        for j in range(min(16, len(ciphertext) - off)):
            plain[off + j] ^= ks[j]
        high = int.from_bytes(counter[8:16], "little") + step
        counter[8:16] = (high & 0xFFFFFFFFFFFFFFFF).to_bytes(8, "little")

    return bytes(plain)


def main():
    if len(sys.argv) < 2:
        print("用法: python decrypt_rootfs.py <rootfs.gz> [输出文件]")
        print("      [输出文件] 默认与输入同名, 追加 .decrypted 后缀")
        sys.exit(1)

    in_path = sys.argv[1]
    out_path = sys.argv[2] if len(sys.argv) > 2 else in_path + ".decrypted"

    with open(in_path, "rb") as f:
        data = f.read()

    print(f"[*] 输入文件: {in_path} ({len(data)} 字节)")
    print(f"[*] 数据部分: {len(data) - 256} 字节, 签名: 256 字节")

    plain = decrypt_rootfs(data)

    with open(out_path, "wb") as f:
        f.write(plain)

    magic = plain[:8]
    print(f"[*] 输出文件: {out_path} ({len(plain)} 字节)")
    print(f"[*] 解密后头部: {magic.hex()}")
    if magic[:2] == b"\x1f\x8b":
        print("[+] 成功: 这是 gzip 压缩数据, 可 gunzip 解压")
    elif magic[:6] == b"070701":
        print("[+] 成功: 这是 initramfs (cpio) 数据")
    else:
        print("[?] 未知格式, 请核对密钥/IV 是否正确")


if __name__ == "__main__":
    main()
