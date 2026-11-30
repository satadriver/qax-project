"""
Custom ChaCha20 implementation matching the C code in chacha20.c/chacha20.h
This is a non-standard variant used in Fortigate firmware.
"""

import struct


class ChaCha20Context:
    """ChaCha20 context matching the C struct"""

    def __init__(self):
        self.keystream32 = [0] * 16  # uint32_t[16]
        self.position = 0            # size_t
        self.key = bytearray(32)     # uint8_t[32]
        self.nonce = bytearray(12)   # uint8_t[12]
        self.counter = 0             # uint64_t (not used in this implementation)
        self.state = [0] * 16        # uint32_t[16]


def rotl32(x, n):
    """32-bit left rotation"""
    return ((x << n) | (x >> (32 - n))) & 0xFFFFFFFF


def pack4(data):
    """Pack 4 bytes into uint32 (little-endian)"""
    return struct.unpack('<I', bytes(data[:4]))[0]


def unpack4(src):
    """Unpack uint32 into 4 bytes (little-endian)"""
    return struct.pack('<I', src & 0xFFFFFFFF)


def chacha20_quarterround(x, a, b, c, d):
    """ChaCha20 quarter round operation"""
    x[a] = (x[a] + x[b]) & 0xFFFFFFFF
    x[d] = rotl32(x[d] ^ x[a], 16)

    x[c] = (x[c] + x[d]) & 0xFFFFFFFF
    x[b] = rotl32(x[b] ^ x[c], 12)

    x[a] = (x[a] + x[b]) & 0xFFFFFFFF
    x[d] = rotl32(x[d] ^ x[a], 8)

    x[c] = (x[c] + x[d]) & 0xFFFFFFFF
    x[b] = rotl32(x[b] ^ x[c], 7)


def chacha20_init_block(ctx, key, nonce):
    """Initialize the ChaCha20 state block"""
    ctx.key = bytearray(key[:32])

    # Nonce需要是16字节，如果只有12字节则填充到16字节
    if len(nonce) == 12:
        ctx.nonce = bytearray(nonce) + bytearray(4)  # 填充4字节0
    else:
        ctx.nonce = bytearray(nonce[:16])

    # Magic constant: "expand 32-byte k"
    magic_constant = b"expand 32-byte k"

    ctx.state[0] = pack4(magic_constant[0:4])
    ctx.state[1] = pack4(magic_constant[4:8])
    ctx.state[2] = pack4(magic_constant[8:12])
    ctx.state[3] = pack4(magic_constant[12:16])

    ctx.state[4] = pack4(key[0:4])
    ctx.state[5] = pack4(key[4:8])
    ctx.state[6] = pack4(key[8:12])
    ctx.state[7] = pack4(key[12:16])
    ctx.state[8] = pack4(key[16:20])
    ctx.state[9] = pack4(key[20:24])
    ctx.state[10] = pack4(key[24:28])
    ctx.state[11] = pack4(key[28:32])

    # 根据C代码: state[12-15] 从 nonce 的16字节填充
    # ctx->state[12] = pack4(nonce + 0 * 4);
    # ctx->state[13] = pack4(nonce + 1 * 4);
    # ctx->state[14] = pack4(nonce + 2 * 4);
    # ctx->state[15] = pack4(nonce + 3 * 4);
    ctx.state[12] = pack4(ctx.nonce[0:4])
    ctx.state[13] = pack4(ctx.nonce[4:8])
    ctx.state[14] = pack4(ctx.nonce[8:12])
    ctx.state[15] = pack4(ctx.nonce[12:16])  # 如果nonce只有12字节，这里将是0


def chacha20_block_next(ctx):
    """Generate the next 64-byte keystream block"""
    # Copy state to keystream
    ctx.keystream32 = ctx.state[:]

    # 20 rounds (10 double rounds)
    for i in range(10):
        # Column rounds
        chacha20_quarterround(ctx.keystream32, 0, 4, 8, 12)
        chacha20_quarterround(ctx.keystream32, 1, 5, 9, 13)
        chacha20_quarterround(ctx.keystream32, 2, 6, 10, 14)
        chacha20_quarterround(ctx.keystream32, 3, 7, 11, 15)

        # Diagonal rounds
        chacha20_quarterround(ctx.keystream32, 0, 5, 10, 15)
        chacha20_quarterround(ctx.keystream32, 1, 6, 11, 12)
        chacha20_quarterround(ctx.keystream32, 2, 7, 8, 13)
        chacha20_quarterround(ctx.keystream32, 3, 4, 9, 14)

    # Add original state
    for i in range(16):
        ctx.keystream32[i] = (ctx.keystream32[i] + ctx.state[i]) & 0xFFFFFFFF

    # Increment counter (state[12-13] as 64-bit counter)
    ctx.state[12] = (ctx.state[12] + 1) & 0xFFFFFFFF
    if ctx.state[12] == 0:
        ctx.state[13] = (ctx.state[13] + 1) & 0xFFFFFFFF
        assert ctx.state[13] != 0, "Counter overflow"


def chacha20_init_context(key, nonce):
    """Initialize ChaCha20 context with key and nonce"""
    ctx = ChaCha20Context()
    chacha20_init_block(ctx, key, nonce)
    ctx.position = 64  # Force generation of first block on first xor
    return ctx


def chacha20_xor(ctx, data):
    """
    XOR data with ChaCha20 keystream

    Args:
        ctx: ChaCha20Context
        data: bytes to encrypt/decrypt

    Returns:
        bytes: encrypted/decrypted data
    """
    result = bytearray(len(data))

    # Convert keystream32 to bytes
    for i, byte in enumerate(data):
        if ctx.position >= 64:
            chacha20_block_next(ctx)
            ctx.position = 0

        # Get keystream byte from keystream32
        keystream_word_idx = ctx.position // 4
        keystream_byte_idx = ctx.position % 4
        keystream_word = ctx.keystream32[keystream_word_idx]
        keystream_byte = (keystream_word >> (keystream_byte_idx * 8)) & 0xFF

        result[i] = byte ^ keystream_byte
        ctx.position += 1

    return bytes(result)


def chacha20_encrypt(key, nonce, plaintext):
    """
    Encrypt data using custom ChaCha20

    Args:
        key: 32-byte key
        nonce: 12-byte nonce
        plaintext: data to encrypt

    Returns:
        bytes: ciphertext
    """
    ctx = chacha20_init_context(key, nonce)
    return chacha20_xor(ctx, plaintext)


def chacha20_decrypt(key, nonce, ciphertext):
    """
    Decrypt data using custom ChaCha20

    Args:
        key: 32-byte key
        nonce: 12-byte nonce
        ciphertext: data to decrypt

    Returns:
        bytes: plaintext
    """
    ctx = chacha20_init_context(key, nonce)
    return chacha20_xor(ctx, ciphertext)


if __name__ == "__main__":
    # Test the implementation
    key = b'\x00' * 32
    nonce = b'\x00' * 12
    plaintext = b"Hello, World! This is a test message."

    print("Key:", key.hex())
    print("Nonce:", nonce.hex())
    print("Plaintext:", plaintext)

    # Encrypt
    ciphertext = chacha20_encrypt(key, nonce, plaintext)
    print("Ciphertext:", ciphertext.hex())

    # Decrypt
    decrypted = chacha20_decrypt(key, nonce, ciphertext)
    print("Decrypted:", decrypted)

    assert plaintext == decrypted, "Decryption failed!"
    print("\nTest passed!")
