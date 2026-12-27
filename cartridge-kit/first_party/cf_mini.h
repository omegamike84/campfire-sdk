/* SPDX-License-Identifier: Apache-2.0 */
#ifndef CAMPFIRE_FIRST_PARTY_MINI_H
#define CAMPFIRE_FIRST_PARTY_MINI_H

#include "campfire_cart.h"

static inline void cf_memset(void *dst, uint8_t val, int32_t n) {
    uint8_t *p = (uint8_t *)dst;
    for (int32_t i = 0; i < n; ++i) {
        p[i] = val;
    }
}

static inline void cf_memcpy(void *dst, const void *src, int32_t n) {
    uint8_t *d = (uint8_t *)dst;
    const uint8_t *s = (const uint8_t *)src;
    for (int32_t i = 0; i < n; ++i) {
        d[i] = s[i];
    }
}

static inline int32_t cf_strlen(const char *s) {
    int32_t n = 0;
    while (s[n] != '\0') {
        ++n;
    }
    return n;
}

static inline int32_t cf_clamp_i32(int32_t v, int32_t lo, int32_t hi) {
    if (v < lo) return lo;
    if (v > hi) return hi;
    return v;
}

static inline int32_t cf_abs_i32(int32_t v) {
    return v < 0 ? -v : v;
}

static inline void cf_draw_cstr(
    int32_t x,
    int32_t y,
    const char *s,
    int32_t color_slot,
    int32_t size
) {
    cf_draw_text(x, y, (const uint8_t *)s, cf_strlen(s), color_slot, size);
}

static inline int32_t cf_str_append_char(uint8_t *dst, int32_t pos, int32_t cap, char c) {
    if (pos < cap) {
        dst[pos++] = (uint8_t)c;
    }
    return pos;
}

static inline int32_t cf_str_append_cstr(uint8_t *dst, int32_t pos, int32_t cap, const char *s) {
    for (int32_t i = 0; s[i] != '\0' && pos < cap; ++i) {
        dst[pos++] = (uint8_t)s[i];
    }
    return pos;
}

static inline int32_t cf_str_append_u32(uint8_t *dst, int32_t pos, int32_t cap, uint32_t v) {
    uint8_t tmp[12];
    int32_t n = 0;
    if (v == 0) {
        return cf_str_append_char(dst, pos, cap, '0');
    }
    while (v > 0 && n < 12) {
        tmp[n++] = (uint8_t)('0' + (v % 10u));
        v /= 10u;
    }
    while (n > 0 && pos < cap) {
        dst[pos++] = tmp[--n];
    }
    return pos;
}

static inline int32_t cf_str_eq(const char *a, const char *b) {
    int32_t i = 0;
    while (a[i] != '\0' && b[i] != '\0') {
        if (a[i] != b[i]) return 0;
        ++i;
    }
    return a[i] == b[i];
}

static inline int32_t cf_is_ws(uint8_t c) {
    return c == ' ' || c == '\t' || c == '\r' || c == '\n';
}

/* Locate JSON value pointer immediately after `"key" :` (bounds-checked). */
static inline int32_t cf_json_find_value(
    const uint8_t *buf,
    int32_t len,
    const char *key
) {
    int32_t klen = cf_strlen(key);
    if (!buf || len <= klen + 3) return -1;
    for (int32_t i = 0; i + klen + 2 < len; ++i) {
        if (buf[i] != '"') continue;
        int32_t match = 1;
        for (int32_t j = 0; j < klen; ++j) {
            if (buf[i + 1 + j] != (uint8_t)key[j]) {
                match = 0;
                break;
            }
        }
        if (!match || buf[i + 1 + klen] != '"') continue;
        int32_t p = i + 2 + klen;
        while (p < len && cf_is_ws(buf[p])) ++p;
        if (p < len && buf[p] == ':') {
            ++p;
            while (p < len && cf_is_ws(buf[p])) ++p;
            return p < len ? p : -1;
        }
    }
    return -1;
}

/* Extract a JSON integer field `"key": 123` (or `-45`). Returns 1 on success. */
static inline int32_t cf_json_get_int(
    const uint8_t *buf,
    int32_t len,
    const char *key,
    int32_t *out_val
) {
    int32_t p = cf_json_find_value(buf, len, key);
    if (p < 0) return 0;
    int32_t neg = 0;
    if (buf[p] == '-') {
        neg = 1;
        ++p;
    }
    if (p >= len || buf[p] < '0' || buf[p] > '9') return 0;
    int32_t val = 0;
    while (p < len && buf[p] >= '0' && buf[p] <= '9') {
        if (val < 100000000) {
            val = val * 10 + (int32_t)(buf[p] - '0');
        }
        ++p;
    }
    *out_val = neg ? -val : val;
    return 1;
}

/* Extract a JSON string field `"key": "value"` into NUL-terminated out buffer. */
static inline int32_t cf_json_get_str(
    const uint8_t *buf,
    int32_t len,
    const char *key,
    char *out_buf,
    int32_t out_cap
) {
    if (out_cap <= 1) return 0;
    int32_t p = cf_json_find_value(buf, len, key);
    if (p < 0 || buf[p] != '"') return 0;
    ++p;
    int32_t n = 0;
    while (p < len && buf[p] != '"' && n < out_cap - 1) {
        if (buf[p] == '\\' && p + 1 < len) {
            ++p;
        }
        out_buf[n++] = (char)buf[p++];
    }
    out_buf[n] = '\0';
    return 1;
}

#endif /* CAMPFIRE_FIRST_PARTY_MINI_H */
