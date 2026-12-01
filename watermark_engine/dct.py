"""Vectorized 2D 8x8 DCT mid-band forensic watermark embedding and extraction."""

from __future__ import annotations

import cv2
import numpy as np

from watermark_engine.exceptions import WatermarkEmbedError, WatermarkExtractError

BLOCK_SIZE = 8
DEFAULT_STRENGTH = 12.0
# Symmetric mid-band DCT coefficient pair selected to balance invisibility and JPEG survival
COEFF_A = (3, 2)
COEFF_B = (2, 3)


def _build_dct_matrix(n: int = BLOCK_SIZE) -> np.ndarray:
    """Build the orthonormal 8x8 Type-II DCT transform matrix."""
    k = np.arange(n)[:, None]
    x = np.arange(n)[None, :]
    mat = np.cos(np.pi * (2 * x + 1) * k / (2 * n))
    mat[0, :] *= np.sqrt(1.0 / n)
    mat[1:, :] *= np.sqrt(2.0 / n)
    return mat.astype(np.float32)


_DCT_MAT = _build_dct_matrix(BLOCK_SIZE)
_DCT_MAT_T = _DCT_MAT.T


def _split_blocks(channel: np.ndarray) -> tuple[np.ndarray, int, int]:
    h, w = channel.shape
    bh = (h // BLOCK_SIZE) * BLOCK_SIZE
    bw = (w // BLOCK_SIZE) * BLOCK_SIZE
    if bh < BLOCK_SIZE or bw < BLOCK_SIZE:
        raise WatermarkEmbedError("Page image is smaller than a single 8x8 DCT block.")
    blocks = (
        channel[:bh, :bw]
        .reshape(bh // BLOCK_SIZE, BLOCK_SIZE, bw // BLOCK_SIZE, BLOCK_SIZE)
        .transpose(0, 2, 1, 3)
        .reshape(-1, BLOCK_SIZE, BLOCK_SIZE)
    )
    return blocks, bh, bw


def _merge_blocks(blocks: np.ndarray, bh: int, bw: int) -> np.ndarray:
    rows = bh // BLOCK_SIZE
    cols = bw // BLOCK_SIZE
    return (
        blocks.reshape(rows, cols, BLOCK_SIZE, BLOCK_SIZE)
        .transpose(0, 2, 1, 3)
        .reshape(bh, bw)
    )


def embed_bits_into_image(
    bgr_image: np.ndarray,
    coded_bits: np.ndarray,
    *,
    strength: float = DEFAULT_STRENGTH,
) -> np.ndarray:
    """Embed coded watermark bits invisibly into the luminance channel via 8x8 DCT."""
    if not isinstance(bgr_image, np.ndarray) or bgr_image.ndim != 3 or bgr_image.shape[2] != 3:
        raise WatermarkEmbedError("Input page image must be an HxWx3 BGR NumPy array.")
    if strength <= 0:
        raise WatermarkEmbedError("Watermark strength must be positive.")

    bits = np.asarray(coded_bits, dtype=np.uint8).reshape(-1)
    if bits.size == 0:
        raise WatermarkEmbedError("Coded watermark bit array cannot be empty.")

    ycrcb = cv2.cvtColor(bgr_image, cv2.COLOR_BGR2YCrCb)
    y_chan = ycrcb[:, :, 0].astype(np.float32)

    blocks, bh, bw = _split_blocks(y_chan)
    num_blocks = blocks.shape[0]
    if num_blocks < bits.size:
        raise WatermarkEmbedError(
            f"Page has only {num_blocks} 8x8 blocks; need at least {bits.size} for watermark."
        )

    # Prevent 8-bit clipping from erasing AC perturbations on pure white/black PDF blocks
    working = blocks.copy()
    means = working.mean(axis=(1, 2))
    high_mask = means > 251.0
    low_mask = means < 4.0
    working[high_mask] -= 2.5
    working[low_mask] += 2.5

    # Vectorized 2D DCT: D * block * D^T
    dct_blocks = _DCT_MAT @ working @ _DCT_MAT_T

    block_bits = bits[np.arange(num_blocks) % bits.size]
    c1 = dct_blocks[:, COEFF_A[0], COEFF_A[1]]
    c2 = dct_blocks[:, COEFF_B[0], COEFF_B[1]]
    avg = 0.5 * (c1 + c2)
    half_strength = float(strength) * 0.5

    one_adjust = (block_bits == 1) & ((c1 - c2) < strength)
    zero_adjust = (block_bits == 0) & ((c2 - c1) < strength)

    c1_new = c1.copy()
    c2_new = c2.copy()
    c1_new[one_adjust] = avg[one_adjust] + half_strength
    c2_new[one_adjust] = avg[one_adjust] - half_strength
    c1_new[zero_adjust] = avg[zero_adjust] - half_strength
    c2_new[zero_adjust] = avg[zero_adjust] + half_strength

    dct_blocks[:, COEFF_A[0], COEFF_A[1]] = c1_new
    dct_blocks[:, COEFF_B[0], COEFF_B[1]] = c2_new

    # Vectorized 2D IDCT: D^T * dct * D
    reconstructed = _DCT_MAT_T @ dct_blocks @ _DCT_MAT
    reconstructed = np.clip(reconstructed, 0.0, 255.0)

    y_out = y_chan.copy()
    y_out[:bh, :bw] = _merge_blocks(reconstructed, bh, bw)

    ycrcb_out = ycrcb.copy()
    ycrcb_out[:, :, 0] = np.round(y_out).astype(np.uint8)
    return cv2.cvtColor(ycrcb_out, cv2.COLOR_YCrCb2BGR)


def extract_soft_margins_from_image(
    bgr_image: np.ndarray,
    coded_bit_count: int,
) -> tuple[np.ndarray, np.ndarray, np.ndarray, int]:
    """Extract accumulated soft DCT margins, per-bit votes, and total block count.

    Returns:
        `(margins_sum, positive_votes, total_votes, total_blocks)`.
    """
    if not isinstance(bgr_image, np.ndarray) or bgr_image.ndim != 3 or bgr_image.shape[2] != 3:
        raise WatermarkExtractError("Page image must be an HxWx3 BGR NumPy array.")
    if coded_bit_count <= 0:
        raise WatermarkExtractError("coded_bit_count must be positive.")

    ycrcb = cv2.cvtColor(bgr_image, cv2.COLOR_BGR2YCrCb)
    y_chan = ycrcb[:, :, 0].astype(np.float32)

    try:
        blocks, _, _ = _split_blocks(y_chan)
    except WatermarkEmbedError as exc:
        raise WatermarkExtractError(str(exc)) from exc

    num_blocks = blocks.shape[0]
    dct_blocks = _DCT_MAT @ blocks @ _DCT_MAT_T
    diffs = dct_blocks[:, COEFF_A[0], COEFF_A[1]] - dct_blocks[:, COEFF_B[0], COEFF_B[1]]

    slot_indices = np.arange(num_blocks) % coded_bit_count
    margins_sum = np.bincount(
        slot_indices, weights=diffs.astype(np.float64), minlength=coded_bit_count
    )

    # Count only blocks with non-trivial difference to measure sign consistency accurately
    non_zero = np.abs(diffs) > 1e-3
    pos_votes = np.bincount(
        slot_indices[non_zero],
        weights=(diffs[non_zero] > 0).astype(np.float64),
        minlength=coded_bit_count,
    )
    tot_votes = np.bincount(
        slot_indices[non_zero],
        weights=np.ones(int(np.sum(non_zero)), dtype=np.float64),
        minlength=coded_bit_count,
    )
    return margins_sum, pos_votes, tot_votes, int(num_blocks)
