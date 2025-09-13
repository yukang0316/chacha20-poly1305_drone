import zfec

# --- zfec 기반 FEC 구현 ---

def generate_fec_shares(packets: list[bytes], k: int, m: int) -> list[bytes]:
    """
    원본 패킷을 FEC 공유 패킷으로 인코딩합니다.
    k: 원본 패킷의 수
    m: 총 패킷 수 (원본 + 복구 패킷)
    """
    if k > m:
        raise ValueError("k는 m보다 작거나 같아야 합니다.")
    
    # zfec 라이브러리는 모든 패킷의 길이가 동일해야 합니다.
    # 가장 긴 패킷 길이에 맞춰 패딩합니다.
    max_len = max(len(p) for p in packets)
    padded_packets = [p.ljust(max_len, b'\x00') for p in packets]

    encoder = zfec.Encoder(k, m)
    # zfec는 [block1, block2, ...] 리스트를 받아야 함
    chunks = encoder.encode(padded_packets)
    
    # 인코딩된 공유 패킷 반환
    return chunks

def recover_fec_data(shares: list[bytes], k: int, m: int) -> bytes:
    """
    일부 공유 패킷을 사용하여 원래 데이터를 복구합니다.
    shares: 수신된 공유 패킷 리스트 (손실된 부분은 None)
    k: 원본 패킷의 수
    m: 총 패킷 수
    """
    decoder = zfec.Decoder(k, m)
    # 유효한 공유 패킷만 추출
    valid_shares = [(i, share) for i, share in enumerate(shares) if share]
    
    # 복구에 필요한 최소 개수(k)보다 적은 경우 복구 실패
    if len(valid_shares) < k:
        raise Exception(f"복구에 필요한 최소 패킷 수({k}개)가 충족되지 않았습니다. 현재 {len(valid_shares)}개.")
        
    # 복구에 사용할 공유 패킷과 그 인덱스 추출
    valid_indices = [index for index, share in valid_shares]
    valid_share_data = [share for index, share in valid_shares]
    
    # 데이터 복구
    recovered_data = decoder.decode(valid_share_data, valid_indices)
    return recovered_data