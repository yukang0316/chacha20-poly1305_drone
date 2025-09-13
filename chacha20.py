import struct
import binascii
from typing import List

# Finite field 2^32
class F2_32:
    # 32비트 정수 연산을 위한 클래스 (modulo 2^32)
    def __init__(self, val: int):
        assert isinstance(val, int)
        self.val = val
    def __add__(self, other):
        # 32비트 덧셈 (modulo 2^32)
        return F2_32((self.val + other.val) & 0xffffffff)
    def __xor__(self, other):
        # 32비트 XOR 연산
        return F2_32(self.val ^ other.val)
    def __lshift__(self, nbit: int):
        # 32비트 좌측 순환 시프트
        left  = (self.val << nbit%32) & 0xffffffff
        right = (self.val & 0xffffffff) >> (32-(nbit%32))
        return F2_32(left | right)
    def __repr__(self):
        # 16진수 문자열로 출력
        return hex(self.val)
    def __int__(self):
        # int로 변환
        return int(self.val)

# ChaCha20의 쿼터 라운드(Quarter Round) 연산
def quarter_round(a: F2_32, b: F2_32, c: F2_32, d: F2_32):
    a += b; d ^= a; d <<= 16;
    c += d; b ^= c; b <<= 12;
    a += b; d ^= a; d <<= 8;
    c += d; b ^= c; b <<= 7;
    return a, b, c, d

# 상태 배열에서 4개 인덱스를 골라 quarter_round 적용
def Qround(state: List[F2_32], idx1, idx2, idx3, idx4):
    state[idx1], state[idx2], state[idx3], state[idx4] = \
        quarter_round(state[idx1], state[idx2], state[idx3], state[idx4])

# ChaCha20의 한 라운드(컬럼+대각선 라운드) 수행
def inner_block(state: List[F2_32]):
    Qround(state, 0, 4, 8, 12)
    Qround(state, 1, 5, 9, 13)
    Qround(state, 2, 6, 10, 14)
    Qround(state, 3, 7, 11, 15)
    Qround(state, 0, 5, 10, 15)
    Qround(state, 1, 6, 11, 12)
    Qround(state, 2, 7, 8, 13)
    Qround(state, 3, 4, 9, 14)
    return state

# F2_32 객체 리스트를 32비트 리틀엔디언 바이트열로 직렬화
def serialize(state: List[F2_32]) -> List[bytes]:
    return b''.join([ struct.pack('<I', int(s)) for s in state ])

# ChaCha20의 64바이트 키스트림 블록 생성
def chacha20_block(key: bytes, counter: int, nonce: bytes) -> bytes:
    # make a state matrix
    constants = [F2_32(x) for x in struct.unpack('<IIII', b'expand 32-byte k')]
    key       = [F2_32(x) for x in struct.unpack('<IIIIIIII', key)]
    counter   = [F2_32(counter)]
    nonce     = [F2_32(x) for x in struct.unpack('<III', nonce)]
    state = constants + key + counter + nonce
    initial_state = state[:]
    for i in range(10):
        state = inner_block(state)
    state = [ s + init_s for s, init_s in zip(state, initial_state) ]
    return serialize(state)

# 두 바이트열을 XOR 연산
def xor(x: bytes, y: bytes):
    return bytes(a ^ b for a, b in zip(x, y))

# ChaCha20 스트림 암호로 평문을 암호화(또는 복호화)
def chacha20_encrypt(key: bytes, counter: int, nonce: bytes, plaintext: bytes):
    encrypted_message = bytearray(0)

    for j in range(len(plaintext) // 64):
        key_stream = chacha20_block(key, counter + j, nonce)
        block = plaintext[j*64 : (j+1)*64]
        encrypted_message += xor(block, key_stream)

    if len(plaintext) % 64 != 0:
        j = len(plaintext) // 64
        key_stream = chacha20_block(key, counter + j, nonce)
        block = plaintext[j*64 : ]
        encrypted_message += xor(block, key_stream)

    return encrypted_message
