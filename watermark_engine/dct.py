"""Vectorized 2D 8x8 DCT mid-band forensic watermark embedding, key binding, and geometric sync."""

from __future__ import annotations

import hashlib
import hmac
import math
from typing import Any, Callable

import cv2
import numpy as np

from watermark_engine.exceptions import WatermarkEmbedError, WatermarkExtractError

BLOCK_SIZE = 8
DEFAULT_STRENGTH = 14.0
DEFAULT_SYNC_STRENGTH = 5.0
# Symmetric mid-band DCT coefficient pair for watermark payload bits
COEFF_A = (3, 2)
COEFF_B = (2, 3)
# Orthogonal mid-band DCT coefficient pair for 2D tile synchronization pilot markers
SYNC_A = (4, 1)
SYNC_B = (1, 4)

_DEFAULT_SYNC_SEED = b"veritas-dct-sync-v1"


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


def _tile_shape(coded_bit_count: int) -> tuple[int, int]:
    """Factor coded_bit_count into balanced (tile_rows, tile_cols) for crop-resilient tiling."""
    if coded_bit_count <= 0:
        raise WatermarkExtractError("coded_bit_count must be positive.")
    if coded_bit_count == 560:
        return (20, 28)
    if coded_bit_count == 448:
        return (16, 28)
    root = int(math.isqrt(coded_bit_count))
    for factor in range(root, 0, -1):
        if coded_bit_count % factor == 0:
            return (factor, coded_bit_count // factor)
    return (1, coded_bit_count)


def _prng_bytes(seed_material: bytes, length: int) -> bytes:
    return hashlib.shake_256(seed_material).digest(length)


def derive_key_schedule(
    coded_bit_count: int,
    auth_key: bytes | None = None,
) -> tuple[np.ndarray, np.ndarray, np.ndarray, int, int]:
    """Derive deterministic carrier slot permutation, polarity mask, and 2D sync pilot.

    When `auth_key` is None, returns the backward-compatible unkeyed identity schedule
    and default fixed 2D synchronization pilot so existing callers remain unchanged.
    """
    tile_h, tile_w = _tile_shape(coded_bit_count)

    if auth_key is not None:
        if not isinstance(auth_key, (bytes, bytearray)) or len(auth_key) == 0:
            raise WatermarkEmbedError("Watermark carrier auth_key must be non-empty bytes.")
        key_bytes = bytes(auth_key)
        perm_seed = hmac.new(key_bytes, b"veritas-dct-perm-v1", hashlib.sha256).digest()
        pilot_seed = hmac.new(key_bytes, b"veritas-dct-pilot-v1", hashlib.sha256).digest()

        # Deterministic Fisher-Yates permutation using SHAKE-256 derived indices
        stream = _prng_bytes(perm_seed, coded_bit_count * 4 + coded_bit_count)
        order = np.arange(coded_bit_count, dtype=np.int64)
        for idx in range(coded_bit_count - 1, 0, -1):
            rand_u32 = int.from_bytes(stream[idx * 4 : idx * 4 + 4], "big")
            swap_idx = rand_u32 % (idx + 1)
            order[idx], order[swap_idx] = order[swap_idx], order[idx]

        sign_offset = coded_bit_count * 4
        sign_flips = np.array(
            [1.0 if (stream[sign_offset + i] & 1) == 0 else -1.0 for i in range(coded_bit_count)],
            dtype=np.float32,
        )
    else:
        order = np.arange(coded_bit_count, dtype=np.int64)
        sign_flips = np.ones(coded_bit_count, dtype=np.float32)
        pilot_seed = _DEFAULT_SYNC_SEED

    # Sparse 1/4 subgrid sync pilot minimizes PSNR loss while uniquely resolving 2D crop shifts
    pilot_bytes = _prng_bytes(pilot_seed, tile_h * tile_w)
    pilot_full = np.array(
        [1.0 if (b & 1) == 0 else -1.0 for b in pilot_bytes],
        dtype=np.float32,
    ).reshape(tile_h, tile_w)
    pilot_mask = np.zeros((tile_h, tile_w), dtype=np.float32)
    r_step = 2 if tile_h >= 4 else 1
    c_step = 2 if tile_w >= 4 else 1
    pilot_mask[::r_step, ::c_step] = pilot_full[::r_step, ::c_step]

    return order, sign_flips, pilot_mask, tile_h, tile_w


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


def _compute_watermarked_y(
    bgr_image: np.ndarray,
    coded_bits: np.ndarray,
    *,
    strength: float = DEFAULT_STRENGTH,
    sync_strength: float = DEFAULT_SYNC_STRENGTH,
    auth_key: bytes | None = None,
) -> tuple[np.ndarray, np.ndarray, int, int]:
    """Compute original and watermarked luminance arrays plus active DCT block extent."""
    if not isinstance(bgr_image, np.ndarray) or bgr_image.ndim != 3 or bgr_image.shape[2] != 3:
        raise WatermarkEmbedError("Input page image must be an HxWx3 BGR NumPy array.")
    if strength <= 0:
        raise WatermarkEmbedError("Watermark strength must be positive.")

    bits = np.asarray(coded_bits, dtype=np.uint8).reshape(-1)
    if bits.size == 0:
        raise WatermarkEmbedError("Coded watermark bit array cannot be empty.")

    ycrcb = cv2.cvtColor(bgr_image, cv2.COLOR_BGR2YCrCb)
    y_orig = ycrcb[:, :, 0].astype(np.float32)

    blocks, bh, bw = _split_blocks(y_orig)
    num_blocks = blocks.shape[0]
    if num_blocks < bits.size:
        raise WatermarkEmbedError(
            f"Page has only {num_blocks} 8x8 blocks; need at least {bits.size} for watermark."
        )

    rows = bh // BLOCK_SIZE
    cols = bw // BLOCK_SIZE
    order, sign_flips, pilot_mask, tile_h, tile_w = derive_key_schedule(
        bits.size, auth_key=auth_key
    )

    # Apply key-derived bit polarity and slot permutation onto canonical 2D tile coordinates
    encoded_signs = np.where(bits == 1, 1.0, -1.0).astype(np.float32) * sign_flips
    tile_signs = np.zeros(bits.size, dtype=np.float32)
    tile_signs[order] = encoded_signs

    tile_r = (np.arange(rows)[:, None] % tile_h)
    tile_c = (np.arange(cols)[None, :] % tile_w)
    slot_grid = (tile_r * tile_w + tile_c).reshape(-1)
    block_targets = tile_signs[slot_grid] * float(strength)
    block_pilot = pilot_mask[tile_r, tile_c].reshape(-1)

    dct_orig = _DCT_MAT @ blocks @ _DCT_MAT_T
    diff_orig = dct_orig[:, COEFF_A[0], COEFF_A[1]] - dct_orig[:, COEFF_B[0], COEFF_B[1]]
    sdiff_orig = dct_orig[:, SYNC_A[0], SYNC_A[1]] - dct_orig[:, SYNC_B[0], SYNC_B[1]]

    # Apply adaptive minimal AC delta only up to target margin (preserving PSNR)
    need = np.where(
        block_targets >= 0,
        np.maximum(0.0, block_targets - diff_orig),
        np.minimum(0.0, block_targets - diff_orig),
    )
    need = np.clip(need, -22.0, 22.0)

    s_target = block_pilot * float(sync_strength)
    sneed = np.where(
        block_pilot != 0.0,
        np.clip(
            np.where(
                s_target >= 0,
                np.maximum(0.0, s_target - sdiff_orig),
                np.minimum(0.0, s_target - sdiff_orig),
            ),
            -10.0,
            10.0,
        ),
        0.0,
    )

    delta_dct = np.zeros_like(dct_orig)
    delta_dct[:, COEFF_A[0], COEFF_A[1]] = 0.5 * need
    delta_dct[:, COEFF_B[0], COEFF_B[1]] = -0.5 * need
    delta_dct[:, SYNC_A[0], SYNC_A[1]] = 0.5 * sneed
    delta_dct[:, SYNC_B[0], SYNC_B[1]] = -0.5 * sneed

    delta_spatial = _DCT_MAT_T @ delta_dct @ _DCT_MAT
    y_wm = blocks + delta_spatial

    # Shift per-block DC only by clipped excess/deficit so AC pattern survives white/black PDF paper
    excess = np.maximum(0.0, y_wm.max(axis=(1, 2)) - 255.0)
    y_wm -= excess[:, None, None]
    deficit = np.maximum(0.0, 0.0 - y_wm.min(axis=(1, 2)))
    y_wm += np.where(excess == 0.0, deficit, 0.0)[:, None, None]
    y_wm = np.clip(y_wm, 0.0, 255.0)

    y_out = y_orig.copy()
    y_out[:bh, :bw] = _merge_blocks(y_wm, bh, bw)
    return y_orig, y_out, bh, bw


def embed_bits_into_image(
    bgr_image: np.ndarray,
    coded_bits: np.ndarray,
    *,
    strength: float = DEFAULT_STRENGTH,
    auth_key: bytes | None = None,
) -> np.ndarray:
    """Embed coded watermark bits invisibly into the luminance channel via 8x8 DCT."""
    ycrcb_out = cv2.cvtColor(bgr_image, cv2.COLOR_BGR2YCrCb)
    _, y_out, _, _ = _compute_watermarked_y(
        bgr_image,
        coded_bits,
        strength=strength,
        auth_key=auth_key,
    )
    ycrcb_out[:, :, 0] = np.round(y_out).astype(np.uint8)
    return cv2.cvtColor(ycrcb_out, cv2.COLOR_YCrCb2BGR)


def build_watermark_overlay_rgba(
    bgr_image: np.ndarray,
    coded_bits: np.ndarray,
    *,
    strength: float = DEFAULT_STRENGTH,
    auth_key: bytes | None = None,
    dark_text_threshold: int = 20,
) -> np.ndarray:
    """Build a near-transparent RGBA luminance overlay that preserves PDF vector/text layers."""
    y_orig, y_out, _, _ = _compute_watermarked_y(
        bgr_image,
        coded_bits,
        strength=strength,
        auth_key=auth_key,
    )
    y_delta = y_out - y_orig
    h, w = y_orig.shape
    rgba = np.zeros((h, w, 4), dtype=np.uint8)

    neg = y_delta < 0.0
    pos = y_delta > 0.0
    alpha_neg = np.clip(
        np.round((-y_delta / np.maximum(y_orig, 1.0)) * 255.0), 0, 255
    ).astype(np.uint8)
    alpha_pos = np.clip(
        np.round((y_delta / np.maximum(255.0 - y_orig, 1.0)) * 255.0), 0, 255
    ).astype(np.uint8)

    rgba[neg, :3] = 0
    rgba[neg, 3] = alpha_neg[neg]
    rgba[pos, :3] = 255
    rgba[pos, 3] = alpha_pos[pos]
    # Keep crisp dark glyphs and thin strokes clean without alpha haloing
    rgba[y_orig < float(dark_text_threshold), 3] = 0
    return rgba


def _extract_from_y_channel(
    y_chan: np.ndarray,
    coded_bit_count: int,
    *,
    order: np.ndarray,
    sign_flips: np.ndarray,
    pilot_mask: np.ndarray,
    tile_h: int,
    tile_w: int,
    align_tile: bool = False,
    legacy_linear: bool = False,
) -> tuple[np.ndarray, np.ndarray, np.ndarray, int, float]:
    try:
        blocks, bh, bw = _split_blocks(y_chan)
    except WatermarkEmbedError as exc:
        raise WatermarkExtractError(str(exc)) from exc

    num_blocks = blocks.shape[0]
    rows = bh // BLOCK_SIZE
    cols = bw // BLOCK_SIZE
    dct_blocks = _DCT_MAT @ blocks @ _DCT_MAT_T
    diffs = dct_blocks[:, COEFF_A[0], COEFF_A[1]] - dct_blocks[:, COEFF_B[0], COEFF_B[1]]
    non_zero = np.abs(diffs) > 1e-3

    if legacy_linear:
        slot_indices = np.arange(num_blocks) % coded_bit_count
        margins_sum = np.bincount(
            slot_indices, weights=diffs.astype(np.float64), minlength=coded_bit_count
        )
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
        return margins_sum, pos_votes, tot_votes, int(num_blocks), 0.0

    tile_r = np.arange(rows)[:, None] % tile_h
    tile_c = np.arange(cols)[None, :] % tile_w
    slot_indices = (tile_r * tile_w + tile_c).reshape(-1)

    raw_margins = np.bincount(
        slot_indices, weights=diffs.astype(np.float64), minlength=coded_bit_count
    )
    raw_pos = np.bincount(
        slot_indices[non_zero],
        weights=(diffs[non_zero] > 0).astype(np.float64),
        minlength=coded_bit_count,
    )
    raw_tot = np.bincount(
        slot_indices[non_zero],
        weights=np.ones(int(np.sum(non_zero)), dtype=np.float64),
        minlength=coded_bit_count,
    )

    pilot_score = 0.0
    if align_tile:
        sdiffs = dct_blocks[:, SYNC_A[0], SYNC_A[1]] - dct_blocks[:, SYNC_B[0], SYNC_B[1]]
        s_grid = np.bincount(
            slot_indices, weights=sdiffs.astype(np.float64), minlength=coded_bit_count
        ).reshape(tile_h, tile_w)
        corr = np.fft.ifft2(np.fft.fft2(s_grid) * np.conj(np.fft.fft2(pilot_mask))).real
        r0, c0 = np.unravel_index(np.argmax(corr), corr.shape)
        pilot_denom = float(np.sum(np.abs(pilot_mask))) or 1.0
        pilot_score = float(corr[r0, c0]) / pilot_denom

        raw_margins = np.roll(
            raw_margins.reshape(tile_h, tile_w), shift=(-int(r0), -int(c0)), axis=(0, 1)
        ).reshape(-1)
        raw_pos = np.roll(
            raw_pos.reshape(tile_h, tile_w), shift=(-int(r0), -int(c0)), axis=(0, 1)
        ).reshape(-1)
        raw_tot = np.roll(
            raw_tot.reshape(tile_h, tile_w), shift=(-int(r0), -int(c0)), axis=(0, 1)
        ).reshape(-1)

    # Un-permute key-derived carrier slot order and restore bit polarity
    margins_sum = raw_margins[order] * sign_flips
    unperm_pos = raw_pos[order]
    unperm_tot = raw_tot[order]
    pos_votes = np.where(sign_flips < 0.0, unperm_tot - unperm_pos, unperm_pos)
    return margins_sum, pos_votes, unperm_tot, int(num_blocks), pilot_score


def extract_soft_margins_from_image(
    bgr_image: np.ndarray,
    coded_bit_count: int,
    *,
    auth_key: bytes | None = None,
    legacy_linear: bool = False,
) -> tuple[np.ndarray, np.ndarray, np.ndarray, int]:
    """Extract accumulated soft DCT margins, per-bit votes, and total block count."""
    if not isinstance(bgr_image, np.ndarray) or bgr_image.ndim != 3 or bgr_image.shape[2] != 3:
        raise WatermarkExtractError("Page image must be an HxWx3 BGR NumPy array.")
    if coded_bit_count <= 0:
        raise WatermarkExtractError("coded_bit_count must be positive.")

    order, sign_flips, pilot_mask, tile_h, tile_w = derive_key_schedule(
        coded_bit_count, auth_key=auth_key
    )
    ycrcb = cv2.cvtColor(bgr_image, cv2.COLOR_BGR2YCrCb)
    y_chan = ycrcb[:, :, 0].astype(np.float32)

    margins, pos_votes, tot_votes, num_blocks, _ = _extract_from_y_channel(
        y_chan,
        coded_bit_count,
        order=order,
        sign_flips=sign_flips,
        pilot_mask=pilot_mask,
        tile_h=tile_h,
        tile_w=tile_w,
        align_tile=False,
        legacy_linear=legacy_linear,
    )
    return margins, pos_votes, tot_votes, num_blocks


def _find_best_subblock_offset(
    y_chan: np.ndarray,
    *,
    step: int = 1,
) -> tuple[int, int, float]:
    """Find the (dy, dx) in [0..7]^2 maximizing smooth-block DCT grid energy."""
    ih, iw = y_chan.shape
    win_size = 384
    cy = max(0, ((ih // 2 - win_size // 2) // BLOCK_SIZE) * BLOCK_SIZE)
    cx = max(0, ((iw // 2 - win_size // 2) // BLOCK_SIZE) * BLOCK_SIZE)
    win = y_chan[cy : min(ih, cy + win_size + BLOCK_SIZE), cx : min(iw, cx + win_size + BLOCK_SIZE)]

    best_score = -1.0
    best_off = (0, 0)
    for dy in range(0, BLOCK_SIZE, step):
        for dx in range(0, BLOCK_SIZE, step):
            if win.shape[0] - dy < BLOCK_SIZE or win.shape[1] - dx < BLOCK_SIZE:
                continue
            sb, _, _ = _split_blocks(win[dy:, dx:])
            smooth = sb.std(axis=(1, 2)) < 18.0
            active = sb[smooth] if np.any(smooth) else sb
            d = _DCT_MAT @ active @ _DCT_MAT_T
            score = float(np.mean(np.abs(d[:, COEFF_A[0], COEFF_A[1]] - d[:, COEFF_B[0], COEFF_B[1]])))
            if score > best_score:
                best_score = score
                best_off = (dy, dx)
    return best_off[0], best_off[1], best_score


def extract_soft_margins_with_geometric_recovery(
    bgr_image: np.ndarray,
    coded_bit_count: int,
    *,
    auth_key: bytes | None = None,
    candidate_accept_fn: Callable[[np.ndarray, np.ndarray, np.ndarray, int], bool] | None = None,
) -> tuple[np.ndarray, np.ndarray, np.ndarray, int, dict[str, Any]]:
    """Recover soft DCT margins across crop offsets, quadrant turns, mild rotation, and scaling."""
    if not isinstance(bgr_image, np.ndarray) or bgr_image.ndim != 3 or bgr_image.shape[2] != 3:
        raise WatermarkExtractError("Page image must be an HxWx3 BGR NumPy array.")
    if coded_bit_count <= 0:
        raise WatermarkExtractError("coded_bit_count must be positive.")

    order, sign_flips, pilot_mask, tile_h, tile_w = derive_key_schedule(
        coded_bit_count, auth_key=auth_key
    )
    ycrcb = cv2.cvtColor(bgr_image, cv2.COLOR_BGR2YCrCb)
    y_base = ycrcb[:, :, 0].astype(np.float32)

    def _try_y(
        y_candidate: np.ndarray,
        transform_meta: dict[str, Any],
    ) -> tuple[bool, tuple[np.ndarray, np.ndarray, np.ndarray, int, float, dict[str, Any]]]:
        dy, dx, grid_score = _find_best_subblock_offset(y_candidate, step=1)
        aligned = y_candidate[dy:, dx:]
        if aligned.shape[0] < BLOCK_SIZE or aligned.shape[1] < BLOCK_SIZE:
            return False, (
                np.zeros(coded_bit_count, dtype=np.float64),
                np.zeros(coded_bit_count, dtype=np.float64),
                np.zeros(coded_bit_count, dtype=np.float64),
                0,
                -1.0,
                transform_meta,
            )
        m, pos, tot, n_blk, p_score = _extract_from_y_channel(
            aligned,
            coded_bit_count,
            order=order,
            sign_flips=sign_flips,
            pilot_mask=pilot_mask,
            tile_h=tile_h,
            tile_w=tile_w,
            align_tile=True,
            legacy_linear=False,
        )
        meta = {**transform_meta, "subblock_offset": (dy, dx), "grid_score": round(grid_score, 4), "pilot_score": round(p_score, 4)}
        accepted = bool(candidate_accept_fn and candidate_accept_fn(m, pos, tot, n_blk))
        return accepted, (m, pos, tot, n_blk, p_score + grid_score * 0.1, meta)

    best_bundle: tuple[np.ndarray, np.ndarray, np.ndarray, int, float, dict[str, Any]] | None = None

    # 1. Quadrant orientations (0, 90, 180, 270 deg) + sub-block crop + 2D FFT tile alignment
    for k_rot in (0, 1, 2, 3):
        y_rot = y_base if k_rot == 0 else np.rot90(y_base, -k_rot)
        accepted, bundle = _try_y(y_rot, {"mode": "crop_or_quadrant", "rot90": k_rot})
        if accepted:
            return bundle[0], bundle[1], bundle[2], bundle[3], bundle[5]
        if best_bundle is None or bundle[4] > best_bundle[4]:
            best_bundle = bundle

    # 2. Minor rotation deskew search (-3.5..+3.5 deg) and mild scale search (0.90..1.10)
    # Score candidates on a bounded center ROI first so clean/unwatermarked pages reject in ~50ms
    ih, iw = y_base.shape
    center = (iw / 2.0, ih / 2.0)
    roi_half = min(256, max(64, min(ih, iw) // 2))
    ry0, ry1 = max(0, ih // 2 - roi_half), min(ih, ih // 2 + roi_half)
    rx0, rx1 = max(0, iw // 2 - roi_half), min(iw, iw // 2 + roi_half)
    y_roi = y_base[ry0:ry1, rx0:rx1]
    rh, rw = y_roi.shape
    roi_center = (rw / 2.0, rh / 2.0)

    best_angle = 0.0
    best_angle_peak = -1.0
    for angle in np.linspace(-3.5, 3.5, 15):
        if abs(angle) < 1e-6:
            continue
        mat = cv2.getRotationMatrix2D(roi_center, float(-angle), 1.0)
        y_warped_roi = cv2.warpAffine(
            y_roi, mat, (rw, rh), flags=cv2.INTER_LINEAR, borderValue=255.0
        )
        _, _, peak = _find_best_subblock_offset(y_warped_roi, step=2)
        if peak > best_angle_peak:
            best_angle_peak = peak
            best_angle = float(angle)

    if best_angle_peak > 1.8:
        # Fine refine +-0.25 deg on full page around winning coarse angle
        for delta in (-0.25, 0.0, 0.25):
            ang = best_angle + delta
            mat = cv2.getRotationMatrix2D(center, -ang, 1.0)
            y_warped = cv2.warpAffine(
                y_base, mat, (iw, ih), flags=cv2.INTER_LINEAR, borderValue=255.0
            )
            accepted, bundle = _try_y(y_warped, {"mode": "rotation", "angle_deg": round(ang, 2)})
            if accepted:
                return bundle[0], bundle[1], bundle[2], bundle[3], bundle[5]
            if best_bundle is None or bundle[4] > best_bundle[4]:
                best_bundle = bundle

    best_scale = 1.0
    best_scale_peak = -1.0
    for scale in np.linspace(0.90, 1.10, 21):
        if abs(scale - 1.0) < 1e-6:
            continue
        target_w = max(BLOCK_SIZE * 4, int(round(rw / float(scale))))
        target_h = max(BLOCK_SIZE * 4, int(round(rh / float(scale))))
        y_scaled_roi = cv2.resize(y_roi, (target_w, target_h), interpolation=cv2.INTER_LINEAR)
        _, _, peak = _find_best_subblock_offset(y_scaled_roi, step=2)
        if peak > best_scale_peak:
            best_scale_peak = peak
            best_scale = float(scale)

    if best_scale_peak > 1.8:
        target_w = max(BLOCK_SIZE * 4, int(round(iw / best_scale)))
        target_h = max(BLOCK_SIZE * 4, int(round(ih / best_scale)))
        y_scaled = cv2.resize(y_base, (target_w, target_h), interpolation=cv2.INTER_LINEAR)
        accepted, bundle = _try_y(
            y_scaled, {"mode": "scale", "scale_factor": round(best_scale, 3)}
        )
        if accepted:
            return bundle[0], bundle[1], bundle[2], bundle[3], bundle[5]
        if best_bundle is None or bundle[4] > best_bundle[4]:
            best_bundle = bundle

    assert best_bundle is not None
    return best_bundle[0], best_bundle[1], best_bundle[2], best_bundle[3], best_bundle[5]
