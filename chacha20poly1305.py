import struct
import binascii
from chacha20 import chacha20_block, chacha20_encrypt
from poly1305 import poly1305_mac
from utils.hexdump import hexdump

# Poly1305용 1회용 키(OTK) 생성 (ChaCha20 블록 함수의 첫 32바이트)
def poly1305_key_gen(key: bytes, nonce: bytes) -> bytes:
    counter = 0
    block = chacha20_block(key, counter, nonce)
    return block[0:32]

# 입력 바이트열을 16의 배수로 맞추기 위한 0x00 패딩 반환
def pad16(x: bytes) -> bytes:
    if len(x) % 16 == 0: return b''
    return b'\x00' * (16 - (len(x) % 16))

# 8바이트 리틀엔디언 바이트열로 정수 변환
def num_to_8_le_bytes(num: int) -> bytes:
    return struct.pack('<Q', num)

# ChaCha20-Poly1305 AEAD 암호화 및 MAC 태그 생성
def chacha20_aead_encrypt(aad: bytes, key: bytes, nonce: bytes, plaintext: bytes):
    otk = poly1305_key_gen(key, nonce)
    ciphertext = chacha20_encrypt(key, 1, nonce, plaintext)
    mac_data = aad + pad16(aad)
    mac_data += ciphertext + pad16(ciphertext)
    mac_data += num_to_8_le_bytes(len(aad))
    mac_data += num_to_8_le_bytes(len(ciphertext))
    tag = poly1305_mac(mac_data, otk)
    return (ciphertext, tag)

# ChaCha20-Poly1305 AEAD 복호화 및 MAC 태그 재계산
def chacha20_aead_decrypt(aad: bytes, key: bytes, nonce: bytes, ciphertext: bytes, tag: bytes):
    otk = poly1305_key_gen(key, nonce)
    plaintext = chacha20_encrypt(key, 1, nonce, ciphertext)
    mac_data = aad + pad16(aad)
    mac_data += ciphertext + pad16(ciphertext)
    mac_data += num_to_8_le_bytes(len(aad))
    mac_data += num_to_8_le_bytes(len(ciphertext))
    computed_tag = poly1305_mac(mac_data, otk)
    return (plaintext, computed_tag)

# 두 바이트열을 상수 시간(타이밍 공격 방지)으로 비교
def compare_const_time(a, b):
    if len(a) != len(b): return False
    result = 0
    for x, y in zip(a, b):
        result |= x ^ y
    return result == 0

# chacha20_aead_encrypt의 래퍼 함수 (인자 순서만 다름)
def encrypt_and_tag(key, nonce, plaintext, aad):
    return chacha20_aead_encrypt(key=key, nonce=nonce, plaintext=plaintext, aad=aad)

# chacha20_aead_decrypt로 복호화 및 태그 검증, 실패시 Exception 반환
def decrypt_and_verify(key, nonce, ciphertext, mac, aad):
    plaintext, tag = \
        chacha20_aead_decrypt(key=key, nonce=nonce, ciphertext=ciphertext, aad=aad)

    if not compare_const_time(tag, mac):
        return Exception('bad tag!')

    return plaintext
