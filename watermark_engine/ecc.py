"""Hamming(7,4) forward error correction and block interleaving for watermark bits."""

from __future__ import annotations

import numpy as np

from watermark_engine.exceptions import InvalidPayloadError
from watermark_engine.payload import PAYLOAD_BYTE_LENGTH

NIBBLE_COUNT = PAYLOAD_BYTE_LENGTH * 2  # 64 nibbles for 32 bytes
CODEWORD_BITS = 7
CODED_BIT_COUNT = NIBBLE_COUNT * CODEWORD_BITS  # 448 coded bits

# Systematic Hamming(7,4): codeword = [d0, d1, d2, d3, p0, p1, p2]
# p0 = d0 ^ d1 ^ d3
# p1 = d0 ^ d2 ^ d3
# p2 = d1 ^ d2 ^ d3
_SYNDROME_TO_BIT_INDEX: dict[tuple[int, int, int], int] = {
    (1, 1, 0): 0,  # d0
    (1, 0, 1): 1,  # d1
    (0, 1, 1): 2,  # d2
    (1, 1, 1): 3,  # d3
    (1, 0, 0): 4,  # p0
    (0, 1, 0): 5,  # p1
    (0, 0, 1): 6,  # p2
}


def encode_payload_bits(payload_bytes: bytes) -> np.ndarray:
    """Encode 32 payload bytes into 448 Hamming(7,4) interleaved bits."""
    if not isinstance(payload_bytes, (bytes, bytearray)) or len(payload_bytes) != PAYLOAD_BYTE_LENGTH:
        raise InvalidPayloadError(
            f"ECC encoder requires exactly {PAYLOAD_BYTE_LENGTH} payload bytes."
        )

    raw_bits = np.unpackbits(np.frombuffer(payload_bytes, dtype=np.uint8))
    nibbles = raw_bits.reshape(NIBBLE_COUNT, 4)

    d0 = nibbles[:, 0]
    d1 = nibbles[:, 1]
    d2 = nibbles[:, 2]
    d3 = nibbles[:, 3]

    p0 = d0 ^ d1 ^ d3
    p1 = d0 ^ d2 ^ d3
    p2 = d1 ^ d2 ^ d3

    codewords = np.column_stack([d0, d1, d2, d3, p0, p1, p2]).astype(np.uint8)
    # Column-major interleaving across all 64 codewords spreads burst errors
    return codewords.T.reshape(-1)


def decode_payload_bits(coded_bits: np.ndarray) -> tuple[bytes, int]:
    """De-interleave 448 coded bits, apply Hamming(7,4) correction, and return (bytes, corrections)."""
    arr = np.asarray(coded_bits, dtype=np.uint8).reshape(-1)
    if arr.size != CODED_BIT_COUNT:
        raise InvalidPayloadError(
            f"ECC decoder requires {CODED_BIT_COUNT} bits, got {arr.size}."
        )

    codewords = arr.reshape(CODEWORD_BITS, NIBBLE_COUNT).T.copy()
    corrected_count = 0

    for idx in range(NIBBLE_COUNT):
        cw = codewords[idx]
        s0 = int(cw[0] ^ cw[1] ^ cw[3] ^ cw[4])
        s1 = int(cw[0] ^ cw[2] ^ cw[3] ^ cw[5])
        s2 = int(cw[1] ^ cw[2] ^ cw[3] ^ cw[6])
        syndrome = (s0, s1, s2)
        if syndrome != (0, 0, 0):
            err_pos = _SYNDROME_TO_BIT_INDEX.get(syndrome)
            if err_pos is not None:
                cw[err_pos] ^= 1
                corrected_count += 1

    data_bits = codewords[:, :4].reshape(-1)
    decoded_bytes = np.packbits(data_bits).tobytes()
    return decoded_bytes, corrected_count
