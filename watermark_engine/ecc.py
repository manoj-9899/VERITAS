"""Hamming(7,4) forward error correction and block interleaving for watermark bits."""

from __future__ import annotations

import numpy as np

from watermark_engine.exceptions import InvalidPayloadError
from watermark_engine.payload import PAYLOAD_BYTE_LENGTH, PAYLOAD_BYTE_LENGTH_V1

CODEWORD_BITS = 7
CODED_BIT_COUNT_V1 = PAYLOAD_BYTE_LENGTH_V1 * 2 * CODEWORD_BITS  # 448 bits (32B v1)
CODED_BIT_COUNT = PAYLOAD_BYTE_LENGTH * 2 * CODEWORD_BITS  # 560 bits (40B v2)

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


def coded_bit_count_for_bytes(byte_len: int) -> int:
    """Return total interleaved Hamming(7,4) coded bits for `byte_len` bytes."""
    return byte_len * 2 * CODEWORD_BITS


def encode_payload_bits(payload_bytes: bytes) -> np.ndarray:
    """Encode 40-byte (v2) or 32-byte (v1) payload into interleaved Hamming(7,4) bits."""
    if not isinstance(payload_bytes, (bytes, bytearray)) or len(payload_bytes) not in (
        PAYLOAD_BYTE_LENGTH,
        PAYLOAD_BYTE_LENGTH_V1,
    ):
        raise InvalidPayloadError(
            f"ECC encoder requires {PAYLOAD_BYTE_LENGTH} bytes (v2) or {PAYLOAD_BYTE_LENGTH_V1} bytes (v1)."
        )

    nibble_count = len(payload_bytes) * 2
    raw_bits = np.unpackbits(np.frombuffer(payload_bytes, dtype=np.uint8))
    nibbles = raw_bits.reshape(nibble_count, 4)

    d0 = nibbles[:, 0]
    d1 = nibbles[:, 1]
    d2 = nibbles[:, 2]
    d3 = nibbles[:, 3]

    p0 = d0 ^ d1 ^ d3
    p1 = d0 ^ d2 ^ d3
    p2 = d1 ^ d2 ^ d3

    codewords = np.column_stack([d0, d1, d2, d3, p0, p1, p2]).astype(np.uint8)
    # Column-major interleaving spreads burst errors across distinct codewords
    return codewords.T.reshape(-1)


def decode_payload_bits(coded_bits: np.ndarray) -> tuple[bytes, int]:
    """De-interleave 560 (v2) or 448 (v1) coded bits and apply Hamming(7,4) correction."""
    arr = np.asarray(coded_bits, dtype=np.uint8).reshape(-1)
    if arr.size not in (CODED_BIT_COUNT, CODED_BIT_COUNT_V1):
        raise InvalidPayloadError(
            f"ECC decoder requires {CODED_BIT_COUNT} (v2) or {CODED_BIT_COUNT_V1} (v1) bits, got {arr.size}."
        )

    nibble_count = arr.size // CODEWORD_BITS
    codewords = arr.reshape(CODEWORD_BITS, nibble_count).T.copy()
    corrected_count = 0

    for idx in range(nibble_count):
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
