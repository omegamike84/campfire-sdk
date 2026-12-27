/* SPDX-License-Identifier: Apache-2.0 */
#ifndef CAMPFIRE_CART_H
#define CAMPFIRE_CART_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#if defined(__wasm__) || defined(__wasm32__)
#define CF_IMPORT(name) \
    __attribute__((import_module("campfire"), import_name(name)))
#define CF_EXPORT(name) __attribute__((export_name(name)))
#else
#define CF_IMPORT(name)
#define CF_EXPORT(name)
#endif

/* Semantic theme-aware palette slots (0..15) */
enum {
    CF_COLOR_BG          = 0,
    CF_COLOR_SURFACE_ALT = 1,
    CF_COLOR_BORDER      = 2,
    CF_COLOR_TEXT        = 3,
    CF_COLOR_TEXT_MUTED  = 4,
    CF_COLOR_ACCENT      = 5,
    CF_COLOR_SUCCESS     = 6,
    CF_COLOR_DANGER      = 7,
    CF_COLOR_HIGHLIGHT   = 8,
    CF_COLOR_SUIT_RED    = 9,
    CF_COLOR_SUIT_DARK   = 10,
    CF_COLOR_TOKEN_BLUE  = 11,
    CF_COLOR_TOKEN_GREEN = 12,
    CF_COLOR_TOKEN_AMBER = 13,
    CF_COLOR_TOKEN_VIOLET= 14,
    CF_COLOR_CARD_FACE   = 15,
};

/* Exact 10 host ABI imports from module "campfire" */
CF_IMPORT("clear")
void cf_clear(int32_t color_slot);

CF_IMPORT("draw_rect")
void cf_draw_rect(
    int32_t x,
    int32_t y,
    int32_t w,
    int32_t h,
    int32_t color_slot,
    int32_t filled
);

CF_IMPORT("draw_circle")
void cf_draw_circle(
    int32_t cx,
    int32_t cy,
    int32_t r,
    int32_t color_slot,
    int32_t filled
);

CF_IMPORT("draw_line")
void cf_draw_line(
    int32_t x0,
    int32_t y0,
    int32_t x1,
    int32_t y1,
    int32_t color_slot,
    int32_t thickness
);

CF_IMPORT("draw_text")
void cf_draw_text(
    int32_t x,
    int32_t y,
    const uint8_t *ptr,
    int32_t len,
    int32_t color_slot,
    int32_t size
);

CF_IMPORT("draw_pixel")
void cf_draw_pixel(int32_t x, int32_t y, int32_t color_slot);

CF_IMPORT("play_sfx")
void cf_play_sfx(int32_t sfx_id);

CF_IMPORT("emit_state")
void cf_emit_state(const uint8_t *ptr, int32_t len);

CF_IMPORT("get_private_slice")
int32_t cf_get_private_slice(int32_t seat_index, uint8_t *dst_ptr, int32_t max_len);

CF_IMPORT("get_rng_u32")
uint32_t cf_get_rng_u32(uint32_t index);

/* Required cartridge exports (implement all 6 functions + memory) */
CF_EXPORT("cf_io_buf")
int32_t cf_io_buf(void);

CF_EXPORT("cf_io_cap")
int32_t cf_io_cap(void);

CF_EXPORT("cf_init")
void cf_init(int32_t seat_count, int32_t local_seat);

CF_EXPORT("cf_on_input")
void cf_on_input(const uint8_t *ptr, int32_t len);

CF_EXPORT("cf_on_state_sync")
void cf_on_state_sync(const uint8_t *ptr, int32_t len);

CF_EXPORT("cf_render")
void cf_render(void);

#ifdef __cplusplus
}
#endif

#endif /* CAMPFIRE_CART_H */
