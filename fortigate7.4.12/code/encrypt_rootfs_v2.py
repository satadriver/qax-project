#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
FortiGate rootfs.gz 加密脚本 V2.1 - 与 decrypt_rootfs.py 严格互逆

根据 decrypt_rootfs.py（已对真实固件 rootfs0.gz 验证）修正 V2 版的以下问题:
1. 数据加密算法由 RC4 变种改为 AES-256-CTR（自定义计数器递增），与内核一致
2. 签名消息布局修正为真实固件格式:
     00 || 01 || FF*173 || 00 || IV(16) || AES_key(32) || SHA256(密文)(32)
3. ChaCha20 密钥派生修正为与 decrypt_rootfs.py.derive_keys 一致:
     key1  = SHA256(blob[5:] + blob[:5])
     key2  = SHA256(blob[2:] + blob[:2]), nonce = key2[:16]
4. KEY_TABLE_A1A0 改为 ChaCha20 加密的 DER 公钥（270 字节），
   可直接替换内核中 270 字节配置:
     vmlinux0          文件偏移 0x19991A0
     fortigate_kernel  文件偏移 0x12911A0

加密流程（decrypt_rootfs.py 的逆过程）:
1. 生成或导入 RSA 密钥对（需 2048 位）
2. 生成随机 IV (16 字节) 与 AES-256 密钥 (32 字节)
3. AES-256-CTR（自定义计数器递增）加密 rootfs.gz
4. 计算密文的 SHA256（内核对密文做哈希）
5. 构造 256 字节签名消息: 00 || 01 || FF*173 || 00 || IV || AES_key || digest
6. 使用 RSA 私钥签名 s = m^d mod n，并用公钥自检（验签 + AES-CTR 解密还原）
7. 导出 RSA 公钥为 270 字节 DER (RSAPublicKey)
8. ChaCha20(key1, nonce=key2[:16]) 加密 DER -> KEY_TABLE_A1A0 (270 字节)
9. 将加密数据和签名拼接: ciphertext || signature(256)
"""

import sys
import hashlib
import os
import argparse
from chacha20_custom import chacha20_encrypt, chacha20_decrypt
from Crypto.Cipher import AES
from Crypto.PublicKey import RSA
from Crypto.Util.number import bytes_to_long, long_to_bytes


def sha256_hash(data):
    """计算SHA256哈希"""
    return hashlib.sha256(data).digest()


def derive_chacha20_key_nonce(initial_key_hex):
    """
    从内核内嵌的 32 字节密钥材料 blob 派生 ChaCha20 的 key 和 nonce

    与 decrypt_rootfs.py.derive_keys 完全一致:
      key1  = SHA256(blob[5:] + blob[:5])
      key2  = SHA256(blob[2:] + blob[:2]), nonce = key2[:16]
    """
    initial_key = bytes.fromhex(initial_key_hex)
    assert len(initial_key) == 32, "密钥材料 blob 必须为 32 字节"

    derived_key = sha256_hash(initial_key[5:] + initial_key[:5])
    derived_nonce = sha256_hash(initial_key[2:] + initial_key[:2])[:16]

    return derived_key, derived_nonce


def load_rsa_private_key(key_file):
    """
    从文件加载 RSA 私钥

    支持的格式：
    - PEM 格式（PKCS#1 或 PKCS#8）
    - DER 格式
    """
    print(f"[*] 从文件加载 RSA 私钥: {key_file}")

    if not os.path.exists(key_file):
        raise FileNotFoundError(f"私钥文件不存在: {key_file}")

    with open(key_file, 'rb') as f:
        key_data = f.read()

    try:
        # 尝试导入私钥
        rsa_key = RSA.import_key(key_data)

        # 验证是否包含私钥
        if not rsa_key.has_private():
            raise ValueError("加载的密钥不包含私钥部分")

        print(f"[+] RSA 私钥加载成功")
        print(f"[+] 密钥大小: {rsa_key.size_in_bits()} 位")
        print(f"[+] 模数 n: {hex(rsa_key.n)[:66]}...")
        print(f"[+] 公钥指数 e: {hex(rsa_key.e)}")

        return rsa_key

    except Exception as e:
        raise ValueError(f"无法加载 RSA 私钥: {e}")


def load_rsa_public_key(key_file):
    """
    从文件加载 RSA 公钥

    支持的格式：
    - PEM 格式
    - DER/BER 格式（270字节）
    """
    print(f"[*] 从文件加载 RSA 公钥: {key_file}")

    if not os.path.exists(key_file):
        raise FileNotFoundError(f"公钥文件不存在: {key_file}")

    with open(key_file, 'rb') as f:
        key_data = f.read()

    try:
        # 尝试作为 PEM 格式导入
        if key_data.startswith(b'-----BEGIN'):
            rsa_key = RSA.import_key(key_data)
            print(f"[+] RSA 公钥加载成功（PEM 格式）")
        else:
            # 尝试作为 BER 格式导入
            from Crypto.Util.asn1 import DerSequence, DerInteger

            # 去除填充的零字节
            key_data = key_data.rstrip(b'\x00')

            # 解析 BER 编码的 RSAPublicKey
            seq = DerSequence()
            seq.decode(key_data)

            if len(seq) != 2:
                raise ValueError("BER 格式公钥结构错误")

            n = DerInteger().decode(seq[0]).value
            e = DerInteger().decode(seq[1]).value

            rsa_key = RSA.construct((n, e))
            print(f"[+] RSA 公钥加载成功（BER 格式）")

        print(f"[+] 密钥大小: {rsa_key.size_in_bits()} 位")
        print(f"[+] 模数 n: {hex(rsa_key.n)[:66]}...")
        print(f"[+] 公钥指数 e: {hex(rsa_key.e)}")

        return rsa_key

    except Exception as e:
        raise ValueError(f"无法加载 RSA 公钥: {e}")


def generate_rsa_keypair(key_size=2048):
    """生成RSA密钥对"""
    print(f"[*] 生成 {key_size} 位 RSA 密钥对...")
    key = RSA.generate(key_size)
    print(f"[+] RSA密钥生成完成")
    print(f"[+] 模数 n: {hex(key.n)[:66]}...")
    print(f"[+] 公钥指数 e: {hex(key.e)}")
    return key


def export_rsa_pubkey_ber(rsa_key):
    """
    导出RSA公钥为BER格式 (270字节)

    需要的格式是 RSAPublicKey (SEQUENCE { n INTEGER, e INTEGER })
    不是 SubjectPublicKeyInfo 格式
    """
    from Crypto.Util.asn1 import DerSequence, DerInteger

    # 手动构造 RSAPublicKey 结构
    # SEQUENCE { modulus INTEGER, publicExponent INTEGER }
    seq = DerSequence()
    seq.append(DerInteger(rsa_key.n).encode())
    seq.append(DerInteger(rsa_key.e).encode())
    pubkey_der = seq.encode()

    # 验证长度
    print(f"[*] RSA公钥编码长度: {len(pubkey_der)} 字节")

    if len(pubkey_der) > 270:
        raise ValueError(f"RSA公钥太大 ({len(pubkey_der)} 字节)，无法填充到270字节")

    # 填充到270字节
    if len(pubkey_der) < 270:
        padding_len = 270 - len(pubkey_der)
        pubkey_der = pubkey_der + (b'\x00' * padding_len)
        print(f"[*] 填充 {padding_len} 字节到270字节")

    return pubkey_der


def aes256_ctr_crypt(data, aes_key, iv):
    """
    AES-256-CTR 加解密（自定义计数器递增，加解密同一函数）

    与 decrypt_rootfs.py 的 AES-256-CTR 完全一致:
      - 计数器初始值 = IV (16 字节)
      - 每加密一个 16 字节块后 counter[8:16] += step (小端 64 位)
      - step = IV 各字节高低半字节异或之和
    """
    assert len(aes_key) == 32, "AES 密钥必须为 32 字节"
    assert len(iv) == 16, "IV 必须为 16 字节"

    step = 0
    for b in iv:
        step ^= (b & 0x0F) ^ (b >> 4)
    if step == 0:
        step = 1

    cipher = AES.new(aes_key, AES.MODE_ECB)
    counter = bytearray(iv)
    out = bytearray(data)
    for off in range(0, len(data), 16):
        ks = cipher.encrypt(bytes(counter))
        for j in range(min(16, len(data) - off)):
            out[off + j] ^= ks[j]
        high = int.from_bytes(counter[8:16], "little") + step
        counter[8:16] = (high & 0xFFFFFFFFFFFFFFFF).to_bytes(8, "little")

    return bytes(out)


def build_sign_message(encrypted_data, iv, aes_key):
    """
    构造 256 字节 PKCS#1 v1.5 签名消息（对应内核 verify_and_decrypt_rootfs）

    格式（与真实固件签名块核对一致）:
      00 || 01 || FF*173 || 00 || IV(16) || AES_key(32) || SHA256(密文)(32)
      [0:176]         padding/分隔符
      [176:192]       IV
      [192:224]       AES-256 密钥
      [224:256]       SHA256(密文)   <- 内核对加密后的数据计算 SHA-256
    """
    assert len(iv) == 16, "IV 必须为 16 字节"
    assert len(aes_key) == 32, "AES 密钥必须为 32 字节"
    digest = sha256_hash(encrypted_data)
    m = b'\x00\x01' + (b'\xff' * 173) + b'\x00' + iv + aes_key + digest
    assert len(m) == 256, "签名消息长度必须为 256 字节"
    return m


def rsa_private_sign(padded_message, rsa_key):
    """
    使用RSA私钥签名: s = m^d mod n

    输入为已按 PKCS#1 v1.5 填充好的 256 字节消息
    （仅支持 2048 位密钥，与内核签名格式一致）
    """
    n = rsa_key.n
    d = rsa_key.d
    key_size = (rsa_key.size_in_bits() + 7) // 8  # 256 bytes for 2048-bit key

    if key_size != 256:
        raise ValueError(f"内核签名格式需要 2048 位 RSA 密钥, 当前为 {rsa_key.size_in_bits()} 位")

    m = bytes_to_long(padded_message)
    if m >= n:
        raise ValueError("消息过大, 无法签名")

    # RSA签名: s = m^d mod n
    s = pow(m, d, n)

    # 转换回256字节
    signature = long_to_bytes(s, key_size)

    return signature


def self_verify(signature, encrypted_data, plaintext_data, rsa_key, iv, aes_key):
    """
    用公钥自检（与内核 verify_signature / decrypt_rootfs.py 逻辑一致）:
    验签（校验 padding 与密文哈希）+ 提取 IV/AES 密钥解密后是否还原明文
    """
    n = rsa_key.n
    e = rsa_key.e

    # m = sig^e mod n
    m = pow(bytes_to_long(signature), e, n)
    m_bytes = long_to_bytes(m, 256)

    # PKCS#1 v1.5: 00 01 FF*173 00
    if m_bytes[0] != 0x00 or m_bytes[1] != 0x01:
        return False
    if m_bytes[2:175] != b'\xff' * 173 or m_bytes[175] != 0x00:
        return False

    # digest = SHA256(密文)
    if m_bytes[224:256] != sha256_hash(encrypted_data):
        return False

    # 提取 IV 与 AES 密钥
    iv_chk = m_bytes[176:192]
    key_chk = m_bytes[192:224]
    if iv_chk != iv or key_chk != aes_key:
        return False

    # AES-256-CTR 解密还原明文
    return aes256_ctr_crypt(encrypted_data, key_chk, iv_chk) == plaintext_data


def build_key_table_a1a0(pubkey_ber, chacha_key, chacha_nonce):
    """
    生成 KEY_TABLE_A1A0 替换表 (270 字节)

    内核机制（真实固件验证）: 内核用 ChaCha20 解密 270 字节配置得到 DER 公钥
    故:  KEY_TABLE_A1A0 = ChaCha20_encrypt(key1, nonce=key2[:16], DER)

    该表可直接替换内核中的 270 字节配置:
      vmlinux0          文件偏移 0x19991A0
      fortigate_kernel  文件偏移 0x12911A0
    """
    assert len(pubkey_ber) == 270, "DER 公钥必须为 270 字节"
    assert pubkey_ber[0] == 0x30, "DER 公钥必须以 SEQUENCE (0x30) 开头"

    table = chacha20_encrypt(chacha_key, chacha_nonce, pubkey_ber)

    # 自检: 按内核方式 ChaCha20 解密应还原出原 DER
    check = chacha20_decrypt(chacha_key, chacha_nonce, table)
    assert check == pubkey_ber, "KEY_TABLE_A1A0 自检失败"
    return table


def encrypt_rootfs(input_file, initial_key_hex, output_file,
                    rsa_private_key_file=None,
                    rsa_public_key_file=None,
                    import_private_key=None,
                    import_public_key=None,
                    encrypted_rsa_pubkey_file=None,
                    encrypted_rsa_pubkey_hex_file=None,
                    key_table_file=None):
    """
    加密FortiGate rootfs.gz文件

    参数:
        input_file: 未加密的rootfs.gz
        initial_key_hex: 内核内嵌的 32 字节密钥材料 blob（十六进制）
        output_file: 加密后的输出文件
        rsa_private_key_file: RSA私钥输出文件（当生成新密钥时）
        rsa_public_key_file: RSA公钥输出文件（当生成新密钥时）
        import_private_key: 要导入的RSA私钥文件路径
        import_public_key: 要导入的RSA公钥文件路径
        encrypted_rsa_pubkey_file: 加密的RSA公钥输出文件（二进制格式）
        encrypted_rsa_pubkey_hex_file: 加密的RSA公钥输出文件（十六进制文本格式）
        key_table_file: 可替换内核 270 字节配置的 KEY_TABLE_A1A0 输出文件（十六进制文本格式）
    """
    print(f"[*] 读取未加密文件: {input_file}")
    with open(input_file, 'rb') as f:
        plaintext_data = f.read()

    print(f"[*] 文件大小: {len(plaintext_data)} 字节")

    # 验证gzip魔数
    if plaintext_data[:2] != b'\x1f\x8b':
        print("[!] 警告: 输入文件不是有效的GZIP格式")

    # 1. 获取或生成RSA密钥对
    print("\n[*] 步骤1: 准备RSA密钥对")

    if import_private_key:
        # 从文件导入私钥
        rsa_key = load_rsa_private_key(import_private_key)

        # 如果同时提供了公钥文件，验证它们是否匹配
        if import_public_key:
            pubkey = load_rsa_public_key(import_public_key)
            if pubkey.n != rsa_key.n or pubkey.e != rsa_key.e:
                raise ValueError("提供的公钥和私钥不匹配")
            print("[+] 公钥和私钥匹配验证通过")

    elif import_public_key:
        raise ValueError("如果只提供公钥，无法进行签名操作。请同时提供私钥。")

    else:
        # 生成新的RSA密钥对
        rsa_key = generate_rsa_keypair(2048)

    # 内核签名格式要求 2048 位 RSA 密钥（256 字节消息/签名）
    if rsa_key.size_in_bits() != 2048:
        raise ValueError(f"内核签名格式需要 2048 位 RSA 密钥, 当前为 {rsa_key.size_in_bits()} 位")

    # 2. 生成随机 IV 与 AES-256 密钥
    print("\n[*] 步骤2: 生成随机 IV 与 AES-256 密钥")
    iv = os.urandom(16)
    aes_key = os.urandom(32)
    print(f"[+] IV: {iv.hex()}")
    print(f"[+] AES Key: {aes_key.hex()}")

    # 3. 使用AES-256-CTR（自定义计数器递增）加密
    print("\n[*] 步骤3: 使用AES-256-CTR加密数据")
    encrypted_data = aes256_ctr_crypt(plaintext_data, aes_key, iv)
    print(f"[+] 加密完成: {len(encrypted_data)} 字节")

    # 4. 计算密文SHA256（内核对密文做哈希）
    print("\n[*] 步骤4: 计算密文SHA256哈希")
    data_hash = sha256_hash(encrypted_data)
    print(f"[+] Hash: {data_hash.hex()}")

    # 5. 构造签名消息
    print("\n[*] 步骤5: 构造签名消息 (00||01||FF*173||00||IV||AES_key||hash)")
    signature_data = build_sign_message(encrypted_data, iv, aes_key)
    print(f"[+] 签名消息长度: {len(signature_data)} 字节")

    # 6. RSA签名 + 公钥自检
    print("\n[*] 步骤6: 使用RSA私钥签名")
    signature = rsa_private_sign(signature_data, rsa_key)
    print(f"[+] 签名长度: {len(signature)} 字节")
    print(f"[+] 签名: {signature.hex()[:128]}...")

    print("[*] 公钥自检 (验签 + AES-CTR解密还原)")
    if not self_verify(signature, encrypted_data, plaintext_data, rsa_key, iv, aes_key):
        raise ValueError("自检失败: 签名无效或解密结果与明文不一致")
    print("[+] 自检通过")

    # 7. 导出RSA公钥
    print("\n[*] 步骤7: 导出RSA公钥(DER)")
    rsa_pubkey_ber = export_rsa_pubkey_ber(rsa_key)
    print(f"[+] RSA公钥(BER格式): {len(rsa_pubkey_ber)} 字节")
    print(f"[+] 公钥: {rsa_pubkey_ber.hex()[:128]}...")

    # 8. 派生 ChaCha20 密钥并生成可替换内核 270 字节配置的 KEY_TABLE_A1A0
    print("\n[*] 步骤8: 生成 KEY_TABLE_A1A0 替换表 (ChaCha20 加密的 DER)")
    chacha_key, chacha_nonce = derive_chacha20_key_nonce(initial_key_hex)
    key_table = build_key_table_a1a0(rsa_pubkey_ber, chacha_key, chacha_nonce)
    print("[+] KEY_TABLE_A1A0 替换表 (270 字节, 可直接覆盖内核配置区):")
    print("     vmlinux0          文件偏移 0x19991A0")
    print("     fortigate_kernel  文件偏移 0x12911A0")
    key_table_hex = key_table.hex()
    for i in range(0, len(key_table_hex), 64):
        print('    "%s"' % key_table_hex[i:i + 64])

    # 加密的RSA公钥与 KEY_TABLE_A1A0 是同一份数据
    encrypted_rsa_pubkey = key_table
    print(f"[+] 加密的RSA公钥: {encrypted_rsa_pubkey.hex()[:128]}...")

    # 9. 拼接最终文件: ciphertext || signature(256)
    print("\n[*] 步骤9: 拼接最终加密文件")
    final_data = encrypted_data + signature
    print(f"[+] 最终文件大小: {len(final_data)} 字节")

    # 10. 保存文件
    print(f"\n[*] 保存加密文件到: {output_file}")
    with open(output_file, 'wb') as f:
        f.write(final_data)

    # 11. 保存RSA私钥（仅当生成新密钥时）
    if not import_private_key and rsa_private_key_file:
        print(f"[*] 保存RSA私钥到: {rsa_private_key_file}")
        with open(rsa_private_key_file, 'w') as f:
            f.write(rsa_key.export_key(format='PEM').decode())

    # 12. 保存RSA公钥（仅当生成新密钥时）
    if not import_private_key and not import_public_key and rsa_public_key_file:
        print(f"[*] 保存RSA公钥到: {rsa_public_key_file}")
        with open(rsa_public_key_file, 'w') as f:
            f.write(rsa_key.publickey().export_key(format='PEM').decode())

    # 13. 保存加密的RSA公钥（二进制格式, 与 KEY_TABLE_A1A0 相同）
    if encrypted_rsa_pubkey_file:
        print(f"[*] 保存加密的RSA公钥到: {encrypted_rsa_pubkey_file}")
        with open(encrypted_rsa_pubkey_file, 'wb') as f:
            f.write(encrypted_rsa_pubkey)

    # 14. 保存加密的RSA公钥（十六进制文本格式）
    if encrypted_rsa_pubkey_hex_file:
        print(f"[*] 保存加密的RSA公钥（十六进制）到: {encrypted_rsa_pubkey_hex_file}")
        with open(encrypted_rsa_pubkey_hex_file, 'w') as f:
            f.write(encrypted_rsa_pubkey.hex())

    # 15. 保存 KEY_TABLE_A1A0 替换表（十六进制文本格式）
    if key_table_file:
        print(f"[*] 保存 KEY_TABLE_A1A0 替换表到: {key_table_file}")
        with open(key_table_file, 'w') as f:
            f.write(key_table.hex())

    print("\n[+] 加密完成！")
    print(f"\n[*] 输出文件:")
    print(f"    加密文件: {output_file}")
    if not import_private_key and rsa_private_key_file:
        print(f"    RSA私钥: {rsa_private_key_file}")
    if not import_private_key and not import_public_key and rsa_public_key_file:
        print(f"    RSA公钥: {rsa_public_key_file}")
    if encrypted_rsa_pubkey_file:
        print(f"    加密RSA公钥（二进制）: {encrypted_rsa_pubkey_file}")
    if encrypted_rsa_pubkey_hex_file:
        print(f"    加密RSA公钥（十六进制）: {encrypted_rsa_pubkey_hex_file}")
    if key_table_file:
        print(f"    KEY_TABLE_A1A0 替换表: {key_table_file}")
        print(f"      -> 覆盖 vmlinux0 偏移 0x19991A0 (270 字节)")
        print(f"      -> 或覆盖 fortigate_kernel 偏移 0x12911A0 (270 字节)")

    return True


def main():
    parser = argparse.ArgumentParser(
        description='FortiGate rootfs.gz 加密工具 V2.1 - 与 decrypt_rootfs.py 严格互逆',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
示例:
  # 使用自动生成的密钥加密（blob 为内核 0xffffffff817992c0 处的 32 字节密钥材料）
  python encrypt_rootfs_v2.py input.gz 05e38ba0e118046dfabfda2b8a799c4993ecb8b0ae0c1260a6e560eb5f93f879 output.gz -o priv.pem -t key_table_a1a0.txt

  # 使用外部私钥加密
  python encrypt_rootfs_v2.py input.gz 05e38ba0e118046dfabfda2b8a799c4993ecb8b0ae0c1260a6e560eb5f93f879 output.gz --import-private-key my_private.pem

  # 同时保存加密的公钥（二进制格式）
  python encrypt_rootfs_v2.py input.gz 05e38ba0... output.gz -o priv.pem -e encrypted_pubkey.bin

说明:
  -t/--key-table 输出的 KEY_TABLE_A1A0 (270 字节) 可直接覆盖内核中的 270 字节配置:
      vmlinux0          文件偏移 0x19991A0
      fortigate_kernel  文件偏移 0x12911A0
  （内核以 ChaCha20(key1, nonce=key2[:16]) 解密该配置得到 RSA 公钥 DER）
        """
    )

    # 必需参数
    parser.add_argument('input_file',
                        help='未加密的 rootfs.gz 文件路径')
    parser.add_argument('chacha20_key',
                        help='内核内嵌的 32 字节密钥材料 blob（十六进制, 内核 0xffffffff817992c0 处）')
    parser.add_argument('output_file',
                        help='加密后的输出文件路径')

    # 密钥导入选项
    key_group = parser.add_argument_group('密钥导入选项')
    key_group.add_argument('--import-private-key', '-i',
                          metavar='FILE',
                          help='导入已有的 RSA 私钥文件（PEM 格式）')
    key_group.add_argument('--import-public-key', '-I',
                          metavar='FILE',
                          help='导入已有的 RSA 公钥文件（PEM 或 BER 格式）')

    # 密钥输出选项
    output_group = parser.add_argument_group('密钥输出选项（生成新密钥时）')
    output_group.add_argument('--output-private-key', '-o',
                             metavar='FILE',
                             help='保存生成的 RSA 私钥文件路径')
    output_group.add_argument('--output-public-key', '-O',
                             metavar='FILE',
                             help='保存生成的 RSA 公钥文件路径（PEM 格式）')

    # 其他选项
    other_group = parser.add_argument_group('其他选项')
    other_group.add_argument('--encrypted-pubkey', '-e',
                            metavar='FILE',
                            help='保存加密的 RSA 公钥文件路径（二进制格式, 与 KEY_TABLE_A1A0 相同）')
    other_group.add_argument('--encrypted-pubkey-hex', '-E',
                            metavar='FILE',
                            help='保存加密的 RSA 公钥文件路径（十六进制文本格式）')
    other_group.add_argument('--key-table', '-t',
                            metavar='FILE',
                            help='保存可替换内核 270 字节配置的 KEY_TABLE_A1A0（十六进制文本格式）')

    args = parser.parse_args()

    # 验证密钥参数的逻辑
    if args.import_public_key and not args.import_private_key:
        parser.error("如果使用 --import-public-key，必须同时提供 --import-private-key")

    if args.import_private_key and (args.output_private_key or args.output_public_key):
        print("[!] 警告: 使用外部密钥时，密钥输出选项将被忽略")

    try:
        success = encrypt_rootfs(
            input_file=args.input_file,
            initial_key_hex=args.chacha20_key,
            output_file=args.output_file,
            rsa_private_key_file=args.output_private_key,
            rsa_public_key_file=args.output_public_key,
            import_private_key=args.import_private_key,
            import_public_key=args.import_public_key,
            encrypted_rsa_pubkey_file=args.encrypted_pubkey,
            encrypted_rsa_pubkey_hex_file=args.encrypted_pubkey_hex,
            key_table_file=args.key_table
        )
        sys.exit(0 if success else 1)
    except Exception as e:
        print(f"\n[!] 错误: {e}")
        import traceback
        traceback.print_exc()
        sys.exit(1)


if __name__ == '__main__':
    main()
