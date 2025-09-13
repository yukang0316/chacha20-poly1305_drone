import os
import struct
from chacha20poly1305 import chacha20_aead_encrypt, chacha20_aead_decrypt
from fec import generate_fec_shares, recover_fec_data
from poly1305 import poly1305_mac
from utils.hexdump import hexdump

# --- 시나리오 실행 ---

def main():
    print("--- 1. 정상적인 OCC 통신 시뮬레이션 ---")
    used_nonces = set()  # 논스 재사용 감지용 집합 (여기서 한 번만 선언)

    # 1. 무인기 간 사전 공유된 비밀키와 논스
    # 실제 환경에서는 매번 새로운 논스를 사용해야 함
    secret_key = b'0123456789abcdef0123456789abcdef'
    # 실행시마다 랜덤 12바이트 논스 생성
    initial_nonce = os.urandom(12)
    
    # 2. 무인기1에서 무인기2에게 보낼 평문 데이터
    mission_data = b'Mission success! Target acquired at coordinates 37.5665, 126.9780.'
    
    # 3. 부가 데이터 (Additional Data)
    # 패킷 번호, 타임스탬프 등 인증만 필요한 정보
    aad_data = b'Packet_ID:001,Timestamp:1726051200'
    
    # 송신 ( 무인기1 역할)
    print("\n[무인기1 송신]")
    print(f"송신 평문: {mission_data.decode()}")
    ciphertext, tag = chacha20_aead_encrypt(aad_data, secret_key, initial_nonce, mission_data)
    
    print(f"생성된 암호문(hex): {hexdump(ciphertext)}")
    print(f"생성된 MAC 태그(hex): {hexdump(tag)}")

    # 사용한 논스를 기록
    used_nonces.add(initial_nonce)
    
    # 수신 및 복호화 (무인기2 역할)
    print("\n[무인기2 수신]")
    try:
        decrypted_plaintext = chacha20_aead_decrypt(aad_data, secret_key, initial_nonce, ciphertext, tag)
        print(f"복호화된 평문: {decrypted_plaintext.decode()}")
        print("\n--> 결과: 데이터 복호화 및 인증 성공!")
    except Exception as e:
        print(f"\n--> 결과: 복호화 실패 - {e}")

    print("\n" + "="*50 + "\n")
    print("--- 2. 데이터 위변조 공격 시뮬레이션 ---")

    # 공격자가 암호문을 변조
    # 실제로는 무작위 바이트로 변조될 가능성이 높음
    attacked_ciphertext = ciphertext[:-1] + b'\x00'
    
    print("\n[공격자의 위변조]")
    print(f"위변조된 암호문(hex): {hexdump(attacked_ciphertext)}")
    
    # 위변조된 패킷을 받은 무인기
    print("\n[무인기 수신]")
    try:
        decrypted_plaintext = chacha20_aead_decrypt(aad_data, secret_key, initial_nonce, attacked_ciphertext, tag)
        print(f"복호화된 평문: {decrypted_plaintext.decode()}")
    except Exception as e:
        print(f"\n--> 결과: 데이터 위변조 감지! 복호화 실패 - {e}")
        print("MAC 태그 검증을 통해 위변조된 패킷이 자동으로 폐기됩니다.")

    print("\n" + "="*50 + "\n")
    print("--- 3. zfec 기반 패킷 손실 대응 시뮬레이션 ---")

    # k: 원본 패킷의 수, m: 총 패킷의 수 (원본 + 복구)
    # 3개 중 2개만 받으면 복구 가능 (k=2, m=3)
    k = 2
    m = 3

    # 송신자: 2개의 원본 패킷과 1개의 복구 패리티 패킷을 생성
    packet_1 = b"Hello, drone! This is packet 1.       "
    packet_2 = b"Hello, drone! This is packet 2.       "

    original_packets = [packet_1, packet_2]

    # zfec 인코딩
    encoded_shares = generate_fec_shares(original_packets, k, m)
    
    print("\n[송신자: 패킷 및 FEC 패리티 전송]")
    print(f"원본 패킷 수 (k): {k}, 총 전송 패킷 수 (m): {m}")
    print(f"원본 패킷 1: {encoded_shares[0]}")
    print(f"원본 패킷 2: {encoded_shares[1]}")
    print(f"FEC 패리티 패킷: {encoded_shares[2]}")

    # 수신자: 2번 패킷이 손실되었다고 가정
    received_shares = [encoded_shares[0], None, encoded_shares[2]]
    
    print("\n[수신자: 패킷 손실 감지]")
    print(f"수신된 패킷: {[f'패킷 {i+1}' if p else '손실된 패킷' for i, p in enumerate(received_shares)]}")
    
    try:
        # 손실된 패킷을 복구
        recovered_packets_list = recover_fec_data(received_shares, k, m)

        print("\n[수신자: FEC를 통한 패킷 복구]")
        print(f"복구된 패킷 1: {recovered_packets_list[0]}")
        print(f"복구된 패킷 2: {recovered_packets_list[1]}")

        # 복구된 패킷이 원래의 패킷과 동일한지 확인
        if recovered_packets_list[0] == original_packets[0] and recovered_packets_list[1] == original_packets[1]:
            print("\n--> 결과: FEC를 통해 손실된 패킷(2번)을 성공적으로 복구했습니다!")
        else:
            print("\n--> 결과: 패킷 복구 실패.")

    except Exception as e:
        print(f"\n--> 결과: 패킷 복구 실패 - {e}")

    # === 논스 재사용 공격 시뮬레이션 ===
    print("\n" + "="*50 + "\n")
    print("--- 4. 논스 재사용 공격 시뮬레이션 ---")
    # 정상 통신에서 사용한 논스를 그대로 재사용
    nonce = initial_nonce
    aad = b'Packet_ID:001,Timestamp:1726051200'
    plaintext1 = b'Attack at dawn!'
    plaintext2 = b'Defend at dusk!'

    ciphertext1, tag1 = chacha20_aead_encrypt(aad, secret_key, nonce, plaintext1)
    ciphertext2, tag2 = chacha20_aead_encrypt(aad, secret_key, nonce, plaintext2)

    xor_result = bytes([a ^ b for a, b in zip(ciphertext1, ciphertext2)])
    print("암호문 XOR 결과(평문 XOR와 동일):", xor_result)

    # 논스 재사용 탐지 및 패킷 폐기 시뮬레이션
    if nonce in used_nonces:
        print("\n--> 결과: 논스 재사용 감지! 패킷을 폐기합니다.")
    else:
        print("\n--> 결과: 논스가 처음 사용됨. 패킷을 처리하고 논스를 기록합니다.")
        used_nonces.add(nonce)

    # === 재전송(Replay) 공격 시뮬레이션 ===
    print("\n" + "="*50 + "\n")
    print("--- 5. 재전송(Replay) 공격 시뮬레이션 ---")

    # 송신자가 1,2,3번 패킷을 보냄 (여기서 3번은 FEC 패리티)
    # 수신자는 2번 패킷이 손실된 것으로 가정하고 FEC로 복구
    # 해커가 2번 패킷(복구된 것과 동일한 데이터)을 스니핑해서 재전송

    # 이미 위에서 FEC로 복구된 패킷 리스트(recovered_packets_list)가 있음
    # 복구된 2번 패킷을 해커가 재전송한다고 가정
    replayed_packet_index = 1  # 0-based index, 2번 패킷
    replayed_packet = recovered_packets_list[replayed_packet_index]

    print("\n[해커: 2번 패킷(복구된 데이터)을 재전송]")
    print(f"재전송 패킷 데이터: {replayed_packet}")

    # 수신 측에서 이미 복구된 패킷 인덱스를 기록했다고 가정
    processed_packet_indices = set([replayed_packet_index])

    print("\n[수신자: 재전송 패킷 감지 및 처리]")
    if replayed_packet_index in processed_packet_indices:
        print(f"\n--> 결과: 패킷 {replayed_packet_index+1}은 이미 복구되어 처리됨. 재전송(Replay) 공격 감지! 패킷을 폐기합니다.")
    else:
        print(f"\n--> 결과: 패킷 {replayed_packet_index+1} 정상 수신 및 처리.")
        processed_packet_indices.add(replayed_packet_index)

if __name__ == "__main__":
    main()
