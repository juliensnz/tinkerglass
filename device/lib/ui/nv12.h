/*
 * The canvas as the video plane takes it: NV12 (BT.709, limited range). On its own so that a test can
 * hold the NEON code against the plain one.
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
#ifndef UI_NV12_H
#define UI_NV12_H
#include <stddef.h>
#include <stdint.h>
#ifdef __aarch64__
#include <arm_neon.h>
#endif

/* two rows of w pixels into two rows of luma and one of chroma; w is even */
__attribute__((unused)) static void nv12_rows_plain(const uint32_t *r0, const uint32_t *r1, int w,
                                                    uint8_t *y0, uint8_t *y1, uint8_t *c) {
    for (int x = 0; x < w; x += 2) {
        int rs = 0, gs = 0, bs = 0;
        const uint32_t q[4] = { r0[x], r0[x + 1], r1[x], r1[x + 1] };
        uint8_t *dst[4] = { &y0[x], &y0[x + 1], &y1[x], &y1[x + 1] };
        for (int k = 0; k < 4; k++) {
            int r = (q[k] >> 16) & 255, g = (q[k] >> 8) & 255, b = q[k] & 255;
            *dst[k] = (uint8_t)(16 + ((47 * r + 157 * g + 16 * b + 128) >> 8));
            rs += r; gs += g; bs += b;
        }
        rs >>= 2; gs >>= 2; bs >>= 2;
        c[x] = (uint8_t)(128 + ((-26 * rs - 87 * gs + 112 * bs + 128) >> 8));
        c[x + 1] = (uint8_t)(128 + ((112 * rs - 102 * gs - 10 * bs + 128) >> 8));
    }
}

/* one pixel of a frame back as 0xffRRGGBB, for screenshots */
__attribute__((unused)) static uint32_t nv12_pixel(const uint8_t *luma, const uint8_t *chroma, int stride, int x, int y) {
    const uint8_t *c = chroma + (size_t)(y / 2) * (size_t)stride + (x & ~1);
    const int l = 298 * (luma[(size_t)y * (size_t)stride + (size_t)x] - 16) + 128, u = c[0] - 128, v = c[1] - 128;
    const int rgb[3] = { (l + 459 * v) >> 8, (l - 55 * u - 136 * v) >> 8, (l + 541 * u) >> 8 };
    uint32_t out = 0xff;
    for (int i = 0; i < 3; i++) out = out << 8 | (uint32_t)(rgb[i] < 0 ? 0 : rgb[i] > 255 ? 255 : rgb[i]);
    return out;
}

#ifdef __aarch64__
static inline uint8x16_t nv12_luma(uint8x16x4_t p) {       /* p: b, g, r, a */
    const uint8x8_t kr = vdup_n_u8(47), kg = vdup_n_u8(157), kb = vdup_n_u8(16);
    uint16x8_t lo = vmull_u8(vget_low_u8(p.val[2]), kr), hi = vmull_u8(vget_high_u8(p.val[2]), kr);
    lo = vmlal_u8(vmlal_u8(lo, vget_low_u8(p.val[1]), kg), vget_low_u8(p.val[0]), kb);
    hi = vmlal_u8(vmlal_u8(hi, vget_high_u8(p.val[1]), kg), vget_high_u8(p.val[0]), kb);
    return vaddq_u8(vcombine_u8(vrshrn_n_u16(lo, 8), vrshrn_n_u16(hi, 8)), vdupq_n_u8(16));
}

static inline int16x8_t nv12_mean(uint8x16_t a, uint8x16_t b) {    /* of each 2x2 pixels */
    return vreinterpretq_s16_u16(vshrq_n_u16(vpadalq_u8(vpaddlq_u8(a), b), 2));
}

static inline uint8x8_t nv12_chroma(int16x8_t v) {
    return vmovn_u16(vreinterpretq_u16_s16(vaddq_s16(vrshrq_n_s16(v, 8), vdupq_n_s16(128))));
}

/* the same bytes */
__attribute__((unused)) static void nv12_rows(const uint32_t *r0, const uint32_t *r1, int w, uint8_t *y0, uint8_t *y1, uint8_t *c) {
    int x = 0;
    for (; x + 16 <= w; x += 16) {
        __builtin_prefetch(r0 + x + 128);
        __builtin_prefetch(r1 + x + 128);
        const uint8x16x4_t a = vld4q_u8((const uint8_t *)(r0 + x)), b = vld4q_u8((const uint8_t *)(r1 + x));
        vst1q_u8(y0 + x, nv12_luma(a));
        vst1q_u8(y1 + x, nv12_luma(b));
        const int16x8_t bs = nv12_mean(a.val[0], b.val[0]), gs = nv12_mean(a.val[1], b.val[1]), rs = nv12_mean(a.val[2], b.val[2]);
        uint8x8x2_t uv;
        uv.val[0] = nv12_chroma(vmlaq_n_s16(vmlaq_n_s16(vmulq_n_s16(bs, 112), gs, -87), rs, -26));
        uv.val[1] = nv12_chroma(vmlaq_n_s16(vmlaq_n_s16(vmulq_n_s16(rs, 112), gs, -102), bs, -10));
        vst2_u8(c + x, uv);
    }
    if (x < w) nv12_rows_plain(r0 + x, r1 + x, w - x, y0 + x, y1 + x, c + x);
}
#else
#define nv12_rows nv12_rows_plain
#endif
#endif
