/* SPDX-License-Identifier: Apache-2.0 */
/* First-party Campfire Cartridge: Shared 64x64 Pixel Coaster (256x256, seats 1..8) */
#include "cf_mini.h"

#define IO_BUF_CAP   4096
#define GRID_SIZE    64
#define PACKED_BYTES 2048   /* 64 * 64 = 4096 pixels, 4-bit nibble packed */
#define HEADER_BYTES 8
#define STATE_SIZE   (HEADER_BYTES + PACKED_BYTES)
#define CANVAS_X     32
#define CANVAS_Y     28
#define CELL_PX      3      /* 64 * 3 = 192x192 display area */
#define MAX_RLE_CMDS 1900

static uint8_t g_io_buf[IO_BUF_CAP];
static int32_t g_seat_count = 4;
static int32_t g_local_seat = 0;

static uint8_t g_active_color = CF_COLOR_ACCENT;
static uint8_t g_tool = 0;         /* 0 = brush, 1 = eraser */
static uint8_t g_stroke_count = 0;
static uint8_t g_pixels[PACKED_BYTES];

static uint8_t px_get(int32_t x, int32_t y) {
    int32_t idx = y * GRID_SIZE + x;
    uint8_t b = g_pixels[idx >> 1];
    return (idx & 1) ? (uint8_t)(b & 0x0Fu) : (uint8_t)((b >> 4) & 0x0Fu);
}

static void px_set(int32_t x, int32_t y, uint8_t color_slot) {
    if (x < 0 || x >= GRID_SIZE || y < 0 || y >= GRID_SIZE) return;
    int32_t idx = y * GRID_SIZE + x;
    uint8_t c = (uint8_t)(color_slot & 0x0Fu);
    if (idx & 1) {
        g_pixels[idx >> 1] = (uint8_t)((g_pixels[idx >> 1] & 0xF0u) | c);
    } else {
        g_pixels[idx >> 1] = (uint8_t)((g_pixels[idx >> 1] & 0x0Fu) | (c << 4));
    }
}

static void coaster_clear(void) {
    /* Fill all 4096 pixels with paper/card face slot 15 (0xFF per byte) */
    cf_memset(g_pixels, 0xFF, PACKED_BYTES);
}

static void coaster_seed_motif(void) {
    coaster_clear();
    /* Cozy minimal campfire ember ring in center of coaster */
    for (int32_t x = 22; x <= 41; ++x) {
        px_set(x, 12, CF_COLOR_BORDER);
        px_set(x, 51, CF_COLOR_BORDER);
    }
    for (int32_t y = 22; y <= 41; ++y) {
        px_set(12, y, CF_COLOR_BORDER);
        px_set(51, y, CF_COLOR_BORDER);
    }
    for (int32_t y = 28; y <= 36; ++y) {
        for (int32_t x = 28; x <= 35; ++x) {
            px_set(x, y, CF_COLOR_ACCENT);
        }
    }
    for (int32_t y = 30; y <= 34; ++y) {
        for (int32_t x = 30; x <= 33; ++x) {
            px_set(x, y, CF_COLOR_HIGHLIGHT);
        }
    }
}

static void coaster_emit_state(void) {
    g_io_buf[0] = 'C';
    g_io_buf[1] = 'F';
    g_io_buf[2] = 'P';
    g_io_buf[3] = '1';
    g_io_buf[4] = 1;
    g_io_buf[5] = g_active_color;
    g_io_buf[6] = g_tool;
    g_io_buf[7] = g_stroke_count;
    cf_memcpy(&g_io_buf[HEADER_BYTES], g_pixels, PACKED_BYTES);
    cf_emit_state(g_io_buf, STATE_SIZE);
}

CF_EXPORT("cf_io_buf")
int32_t cf_io_buf(void) {
    return (int32_t)(uintptr_t)g_io_buf;
}

CF_EXPORT("cf_io_cap")
int32_t cf_io_cap(void) {
    return IO_BUF_CAP;
}

CF_EXPORT("cf_init")
void cf_init(int32_t seat_count, int32_t local_seat) {
    g_seat_count = cf_clamp_i32(seat_count, 1, 8);
    g_local_seat = cf_clamp_i32(local_seat, 0, g_seat_count - 1);
    g_active_color = CF_COLOR_ACCENT;
    g_tool = 0;
    g_stroke_count = 0;
    coaster_seed_motif();
}

CF_EXPORT("cf_on_input")
void cf_on_input(const uint8_t *ptr, int32_t len) {
    if (!ptr || len <= 0) return;
    char action[24];
    action[0] = '\0';
    cf_json_get_str(ptr, len, "action", action, (int32_t)sizeof(action));

    if (cf_str_eq(action, "color")) {
        int32_t slot = 0;
        if (cf_json_get_int(ptr, len, "slot", &slot)) {
            g_active_color = (uint8_t)cf_clamp_i32(slot, 0, 15);
            g_tool = 0;
            cf_play_sfx(0);
        }
    } else if (cf_str_eq(action, "tool")) {
        char t[16];
        t[0] = '\0';
        cf_json_get_str(ptr, len, "tool", t, (int32_t)sizeof(t));
        g_tool = cf_str_eq(t, "eraser") ? 1 : 0;
        cf_play_sfx(0);
    } else if (cf_str_eq(action, "clear")) {
        coaster_clear();
        g_stroke_count = (uint8_t)((g_stroke_count + 1u) & 0xFFu);
        cf_play_sfx(1);
        coaster_emit_state();
    } else if (cf_str_eq(action, "paint") || cf_str_eq(action, "dot")) {
        int32_t x = 0, y = 0, col = (int32_t)g_active_color;
        if (cf_json_get_int(ptr, len, "x", &x) && cf_json_get_int(ptr, len, "y", &y)) {
            cf_json_get_int(ptr, len, "color", &col);
            uint8_t c = g_tool ? CF_COLOR_CARD_FACE : (uint8_t)cf_clamp_i32(col, 0, 15);
            px_set(x, y, c);
            g_stroke_count = (uint8_t)((g_stroke_count + 1u) & 0xFFu);
            cf_play_sfx(0);
            coaster_emit_state();
        }
    } else if (cf_str_eq(action, "click")) {
        int32_t x = 0, y = 0;
        if (!cf_json_get_int(ptr, len, "x", &x) || !cf_json_get_int(ptr, len, "y", &y)) return;
        if (y >= 4 && y <= 22) {
            if (x >= 136 && x <= 186) {
                g_tool = g_tool ? 0 : 1;
                cf_play_sfx(0);
            } else if (x >= 194 && x <= 246) {
                coaster_clear();
                g_stroke_count = (uint8_t)((g_stroke_count + 1u) & 0xFFu);
                cf_play_sfx(1);
                coaster_emit_state();
            }
        } else if (x >= CANVAS_X && x < CANVAS_X + GRID_SIZE * CELL_PX &&
                   y >= CANVAS_Y && y < CANVAS_Y + GRID_SIZE * CELL_PX) {
            int32_t gx = (x - CANVAS_X) / CELL_PX;
            int32_t gy = (y - CANVAS_Y) / CELL_PX;
            px_set(gx, gy, g_tool ? CF_COLOR_CARD_FACE : g_active_color);
            g_stroke_count = (uint8_t)((g_stroke_count + 1u) & 0xFFu);
            cf_play_sfx(0);
            coaster_emit_state();
        } else if (y >= 226 && y <= 250 && x >= 8 && x < 248) {
            int32_t slot = (x - 8) / 15;
            if (slot >= 0 && slot <= 15) {
                g_active_color = (uint8_t)slot;
                g_tool = 0;
                cf_play_sfx(0);
            }
        }
    }
}

CF_EXPORT("cf_on_state_sync")
void cf_on_state_sync(const uint8_t *ptr, int32_t len) {
    if (!ptr || len < STATE_SIZE) return;
    if (ptr[0] != 'C' || ptr[1] != 'F' || ptr[2] != 'P' || ptr[3] != '1') return;
    if (ptr[4] != 1) return;
    g_active_color = (uint8_t)(ptr[5] & 0x0Fu);
    g_tool = ptr[6] ? 1 : 0;
    g_stroke_count = ptr[7];
    cf_memcpy(g_pixels, &ptr[HEADER_BYTES], PACKED_BYTES);
}

/* Single-pass RLE scratch buffers so cf_render() scans g_pixels only once */
static uint8_t g_rle_x0[MAX_RLE_CMDS];
static uint8_t g_rle_w[MAX_RLE_CMDS];
static uint8_t g_rle_y[MAX_RLE_CMDS];
static uint8_t g_rle_c[MAX_RLE_CMDS];

CF_EXPORT("cf_render")
void cf_render(void) {
    cf_clear(CF_COLOR_BG);

    /* Top bar */
    cf_draw_cstr(10, 8, "COASTER 64x64", CF_COLOR_TEXT, 10);
    cf_draw_rect(112, 6, 16, 14, g_active_color, 1);
    cf_draw_rect(112, 6, 16, 14, CF_COLOR_BORDER, 0);

    cf_draw_rect(136, 4, 50, 18, g_tool ? CF_COLOR_HIGHLIGHT : CF_COLOR_SURFACE_ALT, 1);
    cf_draw_rect(136, 4, 50, 18, CF_COLOR_BORDER, 0);
    cf_draw_cstr(142, 8, g_tool ? "ERASE" : "BRUSH", g_tool ? CF_COLOR_BG : CF_COLOR_TEXT, 9);

    cf_draw_rect(194, 4, 52, 18, CF_COLOR_DANGER, 1);
    cf_draw_cstr(206, 8, "CLEAR", CF_COLOR_CARD_FACE, 9);

    /* Coaster paper background */
    cf_draw_rect(CANVAS_X - 2, CANVAS_Y - 2, GRID_SIZE * CELL_PX + 4, GRID_SIZE * CELL_PX + 4, CF_COLOR_BORDER, 0);
    cf_draw_rect(CANVAS_X, CANVAS_Y, GRID_SIZE * CELL_PX, GRID_SIZE * CELL_PX, CF_COLOR_CARD_FACE, 1);

    /* Fast byte-level horizontal RLE keeps draw commands <= 2048 and stays
     * well within Godot's 250k tick fuel budget even on a worst-case 4096-run
     * checkerboard. On overflow, downsample the whole coaster to 2x2 blocks. */
    int32_t run_count = 0;
    int32_t overflow = 0;
    for (int32_t y = 0; y < GRID_SIZE && !overflow; ++y) {
        const uint8_t *row = &g_pixels[y << 5];
        int32_t run_c = CF_COLOR_CARD_FACE;
        int32_t run_x0 = 0;
        for (int32_t xb = 0; xb < 32; ++xb) {
            uint8_t b = row[xb];
            if (b == 0xFFu) {
                if (run_c != CF_COLOR_CARD_FACE) {
                    if (run_count >= MAX_RLE_CMDS) { overflow = 1; break; }
                    g_rle_x0[run_count] = (uint8_t)run_x0;
                    g_rle_w[run_count] = (uint8_t)((xb << 1) - run_x0);
                    g_rle_y[run_count] = (uint8_t)y;
                    g_rle_c[run_count] = (uint8_t)run_c;
                    ++run_count;
                    run_c = CF_COLOR_CARD_FACE;
                }
                continue;
            }
            int32_t c0 = (int32_t)(b >> 4);
            int32_t c1 = (int32_t)(b & 0x0Fu);
            if (c0 != run_c) {
                if (run_c != CF_COLOR_CARD_FACE) {
                    if (run_count >= MAX_RLE_CMDS) { overflow = 1; break; }
                    g_rle_x0[run_count] = (uint8_t)run_x0;
                    g_rle_w[run_count] = (uint8_t)((xb << 1) - run_x0);
                    g_rle_y[run_count] = (uint8_t)y;
                    g_rle_c[run_count] = (uint8_t)run_c;
                    ++run_count;
                }
                run_c = c0;
                run_x0 = xb << 1;
            }
            if (c1 != run_c) {
                if (run_c != CF_COLOR_CARD_FACE) {
                    if (run_count >= MAX_RLE_CMDS) { overflow = 1; break; }
                    g_rle_x0[run_count] = (uint8_t)run_x0;
                    g_rle_w[run_count] = (uint8_t)((xb << 1) + 1 - run_x0);
                    g_rle_y[run_count] = (uint8_t)y;
                    g_rle_c[run_count] = (uint8_t)run_c;
                    ++run_count;
                }
                run_c = c1;
                run_x0 = (xb << 1) + 1;
            }
        }
        if (!overflow && run_c != CF_COLOR_CARD_FACE) {
            if (run_count >= MAX_RLE_CMDS) {
                overflow = 1;
            } else {
                g_rle_x0[run_count] = (uint8_t)run_x0;
                g_rle_w[run_count] = (uint8_t)(GRID_SIZE - run_x0);
                g_rle_y[run_count] = (uint8_t)y;
                g_rle_c[run_count] = (uint8_t)run_c;
                ++run_count;
            }
        }
    }

    if (!overflow) {
        for (int32_t i = 0; i < run_count; ++i) {
            cf_draw_rect(
                CANVAS_X + (int32_t)g_rle_x0[i] * CELL_PX,
                CANVAS_Y + (int32_t)g_rle_y[i] * CELL_PX,
                (int32_t)g_rle_w[i] * CELL_PX,
                CELL_PX,
                (int32_t)g_rle_c[i],
                1
            );
        }
    } else {
        /* 2x2 block downsample: at most 32x32 = 1024 draw commands */
        for (int32_t y = 0; y < GRID_SIZE; y += 2) {
            const uint8_t *row = &g_pixels[y << 5];
            int32_t run_c = CF_COLOR_CARD_FACE;
            int32_t run_x0 = 0;
            for (int32_t xb = 0; xb < 32; ++xb) {
                int32_t c = (int32_t)(row[xb] >> 4);
                if (c != run_c) {
                    if (run_c != CF_COLOR_CARD_FACE) {
                        cf_draw_rect(
                            CANVAS_X + run_x0 * (CELL_PX * 2),
                            CANVAS_Y + y * CELL_PX,
                            (xb - run_x0) * (CELL_PX * 2),
                            CELL_PX * 2,
                            run_c,
                            1
                        );
                    }
                    run_c = c;
                    run_x0 = xb;
                }
            }
            if (run_c != CF_COLOR_CARD_FACE) {
                cf_draw_rect(
                    CANVAS_X + run_x0 * (CELL_PX * 2),
                    CANVAS_Y + y * CELL_PX,
                    (32 - run_x0) * (CELL_PX * 2),
                    CELL_PX * 2,
                    run_c,
                    1
                );
            }
        }
    }

    /* Bottom 16-slot semantic palette picker */
    for (int32_t slot = 0; slot < 16; ++slot) {
        int32_t sx = 8 + slot * 15;
        cf_draw_rect(sx, 228, 13, 20, slot, 1);
        cf_draw_rect(
            sx,
            228,
            13,
            20,
            (slot == (int32_t)g_active_color) ? CF_COLOR_HIGHLIGHT : CF_COLOR_BORDER,
            0
        );
    }
}
