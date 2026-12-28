/* SPDX-License-Identifier: Apache-2.0 */
/* First-party Campfire Cartridge: Tactical Hearth Battlemap (320x240, seats 1..8) */
#include "cf_mini.h"

#define IO_BUF_CAP  4096
#define GRID_W      10
#define GRID_H      8
#define CELL_PX     22
#define BOARD_X     12
#define BOARD_Y     26
#define MAX_TOKENS  8
#define FOG_BYTES   10
#define STATE_SIZE  58

#define FLAG_WANTS_DICE_TRAY    1u
#define FLAG_WANTS_TURN_TRACKER 2u

static uint8_t g_io_buf[IO_BUF_CAP];
static int32_t g_seat_count = 4;
static int32_t g_local_seat = 0;

/* Canonical synced state (58 bytes):
 * [0..3]  magic "CFH1"
 * [4]     version (1)
 * [5]     grid_mode (0 = square, 1 = hex)
 * [6]     selected_token (0..7 or 0xFF)
 * [7]     flags (bit0 = wants_dice_tray, bit1 = wants_turn_tracker)
 * [8..11] ruler x0,y0,x1,y1
 * [12]    ruler_active (0/1)
 * [13]    token_count (0..8)
 * [14..15] reserved
 * [16..47] tokens[8] * 4 bytes (x, y, color_slot, label_char)
 * [48..57] public_fog[10] (80-bit mask for 10x8 tiles)
 */
static uint8_t g_grid_mode = 0;
static uint8_t g_selected = 0xFF;
static uint8_t g_flags = 0;
static uint8_t g_rx0 = 0, g_ry0 = 0, g_rx1 = 0, g_ry1 = 0;
static uint8_t g_ruler_active = 0;
static uint8_t g_token_count = 4;
static uint8_t g_tokens[MAX_TOKENS][4];
static uint8_t g_public_fog[FOG_BYTES];

static int32_t fog_get(const uint8_t *mask, int32_t x, int32_t y) {
    if (x < 0 || x >= GRID_W || y < 0 || y >= GRID_H) return 0;
    int32_t bit = y * GRID_W + x;
    return (mask[bit >> 3] >> (bit & 7)) & 1;
}

static void fog_set(uint8_t *mask, int32_t x, int32_t y, int32_t hidden) {
    if (x < 0 || x >= GRID_W || y < 0 || y >= GRID_H) return;
    int32_t bit = y * GRID_W + x;
    if (hidden) mask[bit >> 3] |= (uint8_t)(1u << (bit & 7));
    else mask[bit >> 3] &= (uint8_t)~(1u << (bit & 7));
}

static int32_t cell_center_x(int32_t x, int32_t y) {
    int32_t off = (g_grid_mode && (y & 1)) ? (CELL_PX / 2) : 0;
    return BOARD_X + x * CELL_PX + (CELL_PX / 2) + off;
}

static int32_t cell_center_y(int32_t y) {
    return BOARD_Y + y * CELL_PX + (CELL_PX / 2);
}

static int32_t ruler_feet(void) {
    int32_t dx = cf_abs_i32((int32_t)g_rx1 - (int32_t)g_rx0);
    int32_t dy = cf_abs_i32((int32_t)g_ry1 - (int32_t)g_ry0);
    int32_t tiles = g_grid_mode ? (dx + dy - (dx < dy ? dx / 2 : dy / 2)) : (dx > dy ? dx : dy);
    return tiles * 5;
}

static void hm_emit_state(void) {
    g_io_buf[0] = 'C';
    g_io_buf[1] = 'F';
    g_io_buf[2] = 'H';
    g_io_buf[3] = '1';
    g_io_buf[4] = 1;
    g_io_buf[5] = g_grid_mode;
    g_io_buf[6] = g_selected;
    g_io_buf[7] = g_flags;
    g_io_buf[8] = g_rx0;
    g_io_buf[9] = g_ry0;
    g_io_buf[10] = g_rx1;
    g_io_buf[11] = g_ry1;
    g_io_buf[12] = g_ruler_active;
    g_io_buf[13] = g_token_count;
    g_io_buf[14] = 0;
    g_io_buf[15] = 0;
    cf_memcpy(&g_io_buf[16], g_tokens, MAX_TOKENS * 4);
    cf_memcpy(&g_io_buf[48], g_public_fog, FOG_BYTES);
    cf_emit_state(g_io_buf, STATE_SIZE);
}

static int32_t find_token_at(int32_t x, int32_t y) {
    for (int32_t i = 0; i < (int32_t)g_token_count; ++i) {
        if ((int32_t)g_tokens[i][0] == x && (int32_t)g_tokens[i][1] == y) return i;
    }
    return -1;
}

static void draw_hex_outline(int32_t cx, int32_t cy, int32_t r, int32_t col) {
    int32_t hw = r - 1;
    int32_t qh = r / 2;
    cf_draw_line(cx, cy - r, cx + hw, cy - qh, col, 1);
    cf_draw_line(cx + hw, cy - qh, cx + hw, cy + qh, col, 1);
    cf_draw_line(cx + hw, cy + qh, cx, cy + r, col, 1);
    cf_draw_line(cx, cy + r, cx - hw, cy + qh, col, 1);
    cf_draw_line(cx - hw, cy + qh, cx - hw, cy - qh, col, 1);
    cf_draw_line(cx - hw, cy - qh, cx, cy - r, col, 1);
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
    g_grid_mode = 0;
    g_selected = 0xFF;
    g_flags = 0;
    g_ruler_active = 0;
    g_token_count = 4;
    cf_memset(g_tokens, 0, MAX_TOKENS * 4);
    cf_memset(g_public_fog, 0, FOG_BYTES);

    /* Default tavern encounter tokens */
    g_tokens[0][0] = 1; g_tokens[0][1] = 2; g_tokens[0][2] = CF_COLOR_TOKEN_BLUE;   g_tokens[0][3] = 'W';
    g_tokens[1][0] = 1; g_tokens[1][1] = 4; g_tokens[1][2] = CF_COLOR_TOKEN_GREEN;  g_tokens[1][3] = 'R';
    g_tokens[2][0] = 7; g_tokens[2][1] = 2; g_tokens[2][2] = CF_COLOR_DANGER;       g_tokens[2][3] = 'G';
    g_tokens[3][0] = 7; g_tokens[3][1] = 5; g_tokens[3][2] = CF_COLOR_TOKEN_VIOLET; g_tokens[3][3] = 'O';

    /* Seed eastern room fog tiles */
    for (int32_t y = 0; y < GRID_H; ++y) {
        for (int32_t x = 7; x < GRID_W; ++x) {
            fog_set(g_public_fog, x, y, 1);
        }
    }
}

CF_EXPORT("cf_on_input")
void cf_on_input(const uint8_t *ptr, int32_t len) {
    if (!ptr || len <= 0) return;
    char action[24];
    action[0] = '\0';
    cf_json_get_str(ptr, len, "action", action, (int32_t)sizeof(action));

    if (cf_str_eq(action, "toggle_grid") || cf_str_eq(action, "grid")) {
        g_grid_mode = g_grid_mode ? 0 : 1;
        cf_play_sfx(0);
        hm_emit_state();
    } else if (cf_str_eq(action, "toggle_dice_tray") || cf_str_eq(action, "dice_tray")) {
        g_flags ^= (uint8_t)FLAG_WANTS_DICE_TRAY;
        cf_play_sfx(0);
        hm_emit_state();
    } else if (cf_str_eq(action, "toggle_turn_tracker") || cf_str_eq(action, "turn_tracker")) {
        g_flags ^= (uint8_t)FLAG_WANTS_TURN_TRACKER;
        cf_play_sfx(0);
        hm_emit_state();
    } else if (cf_str_eq(action, "move")) {
        int32_t tok = 0, x = 0, y = 0;
        if (cf_json_get_int(ptr, len, "token", &tok) &&
            cf_json_get_int(ptr, len, "x", &x) &&
            cf_json_get_int(ptr, len, "y", &y)) {
            if (tok >= 0 && tok < (int32_t)g_token_count) {
                g_rx0 = g_tokens[tok][0];
                g_ry0 = g_tokens[tok][1];
                g_tokens[tok][0] = (uint8_t)cf_clamp_i32(x, 0, GRID_W - 1);
                g_tokens[tok][1] = (uint8_t)cf_clamp_i32(y, 0, GRID_H - 1);
                g_rx1 = g_tokens[tok][0];
                g_ry1 = g_tokens[tok][1];
                g_ruler_active = 1;
                g_selected = (uint8_t)tok;
                cf_play_sfx(2);
                hm_emit_state();
            }
        }
    } else if (cf_str_eq(action, "ruler")) {
        int32_t x0 = 0, y0 = 0, x1 = 0, y1 = 0;
        if (cf_json_get_int(ptr, len, "x0", &x0) && cf_json_get_int(ptr, len, "y0", &y0) &&
            cf_json_get_int(ptr, len, "x1", &x1) && cf_json_get_int(ptr, len, "y1", &y1)) {
            g_rx0 = (uint8_t)cf_clamp_i32(x0, 0, GRID_W - 1);
            g_ry0 = (uint8_t)cf_clamp_i32(y0, 0, GRID_H - 1);
            g_rx1 = (uint8_t)cf_clamp_i32(x1, 0, GRID_W - 1);
            g_ry1 = (uint8_t)cf_clamp_i32(y1, 0, GRID_H - 1);
            g_ruler_active = 1;
            cf_play_sfx(0);
            hm_emit_state();
        }
    } else if (cf_str_eq(action, "fog")) {
        if (g_local_seat != 0) return; /* GM only */
        int32_t x = 0, y = 0, hidden = 1;
        if (cf_json_get_int(ptr, len, "x", &x) && cf_json_get_int(ptr, len, "y", &y)) {
            cf_json_get_int(ptr, len, "hidden", &hidden);
            fog_set(g_public_fog, x, y, hidden ? 1 : 0);
            cf_play_sfx(0);
            hm_emit_state();
        }
    } else if (cf_str_eq(action, "click")) {
        int32_t x = 0, y = 0;
        if (!cf_json_get_int(ptr, len, "x", &x) || !cf_json_get_int(ptr, len, "y", &y)) return;
        if (x >= BOARD_X && x < BOARD_X + GRID_W * CELL_PX &&
            y >= BOARD_Y && y < BOARD_Y + GRID_H * CELL_PX) {
            int32_t gx = (x - BOARD_X) / CELL_PX;
            int32_t gy = (y - BOARD_Y) / CELL_PX;
            int32_t hit = find_token_at(gx, gy);
            if (hit >= 0) {
                g_selected = (uint8_t)hit;
                cf_play_sfx(0);
            } else if (g_selected < g_token_count) {
                g_rx0 = g_tokens[g_selected][0];
                g_ry0 = g_tokens[g_selected][1];
                g_tokens[g_selected][0] = (uint8_t)gx;
                g_tokens[g_selected][1] = (uint8_t)gy;
                g_rx1 = (uint8_t)gx;
                g_ry1 = (uint8_t)gy;
                g_ruler_active = 1;
                cf_play_sfx(2);
                hm_emit_state();
            }
        } else if (x >= 242 && x <= 310) {
            if (y >= 46 && y <= 70) {
                g_grid_mode = g_grid_mode ? 0 : 1;
                cf_play_sfx(0);
                hm_emit_state();
            } else if (y >= 78 && y <= 102) {
                g_ruler_active = g_ruler_active ? 0 : 1;
                cf_play_sfx(0);
                hm_emit_state();
            } else if (y >= 110 && y <= 134) {
                g_flags ^= (uint8_t)FLAG_WANTS_DICE_TRAY;
                cf_play_sfx(0);
                hm_emit_state();
            } else if (y >= 142 && y <= 166) {
                g_flags ^= (uint8_t)FLAG_WANTS_TURN_TRACKER;
                cf_play_sfx(0);
                hm_emit_state();
            } else if (y >= 174 && y <= 198 && g_local_seat == 0) {
                cf_memset(g_public_fog, 0, FOG_BYTES);
                cf_play_sfx(1);
                hm_emit_state();
            }
        }
    }
}

CF_EXPORT("cf_on_state_sync")
void cf_on_state_sync(const uint8_t *ptr, int32_t len) {
    if (!ptr || len < STATE_SIZE) return;
    if (ptr[0] != 'C' || ptr[1] != 'F' || ptr[2] != 'H' || ptr[3] != '1') return;
    if (ptr[4] != 1) return;
    g_grid_mode = ptr[5] ? 1 : 0;
    g_selected = ptr[6];
    g_flags = ptr[7];
    g_rx0 = ptr[8];
    g_ry0 = ptr[9];
    g_rx1 = ptr[10];
    g_ry1 = ptr[11];
    g_ruler_active = ptr[12] ? 1 : 0;
    g_token_count = (uint8_t)cf_clamp_i32((int32_t)ptr[13], 0, MAX_TOKENS);
    cf_memcpy(g_tokens, &ptr[16], MAX_TOKENS * 4);
    cf_memcpy(g_public_fog, &ptr[48], FOG_BYTES);
}

CF_EXPORT("cf_render")
void cf_render(void) {
    uint8_t buf[48];
    int32_t p = 0;

    cf_clear(CF_COLOR_BG);
    cf_draw_cstr(12, 8, "HEARTH BATTLEMAP", CF_COLOR_TEXT, 11);
    cf_draw_cstr(244, 8, (g_local_seat == 0) ? "GM VIEW" : "PLAYER",
                 (g_local_seat == 0) ? CF_COLOR_ACCENT : CF_COLOR_TEXT_MUTED, 10);

    /* Read GM-only private fog slice strictly when local_seat == 0 */
    uint8_t gm_fog[FOG_BYTES];
    int32_t has_gm_fog = 0;
    if (g_local_seat == 0) {
        has_gm_fog = (cf_get_private_slice(0, gm_fog, FOG_BYTES) == FOG_BYTES);
    }

    /* Map surface */
    cf_draw_rect(BOARD_X, BOARD_Y, GRID_W * CELL_PX, GRID_H * CELL_PX, CF_COLOR_SURFACE_ALT, 1);
    if (!g_grid_mode) {
        for (int32_t x = 0; x <= GRID_W; ++x) {
            int32_t px = BOARD_X + x * CELL_PX;
            cf_draw_line(px, BOARD_Y, px, BOARD_Y + GRID_H * CELL_PX, CF_COLOR_BORDER, 1);
        }
        for (int32_t y = 0; y <= GRID_H; ++y) {
            int32_t py = BOARD_Y + y * CELL_PX;
            cf_draw_line(BOARD_X, py, BOARD_X + GRID_W * CELL_PX, py, CF_COLOR_BORDER, 1);
        }
    } else {
        for (int32_t y = 0; y < GRID_H; ++y) {
            for (int32_t x = 0; x < GRID_W; ++x) {
                draw_hex_outline(cell_center_x(x, y), cell_center_y(y), 11, CF_COLOR_BORDER);
            }
        }
    }

    /* Fog-of-war tiles */
    for (int32_t y = 0; y < GRID_H; ++y) {
        for (int32_t x = 0; x < GRID_W; ++x) {
            int32_t hidden = fog_get(g_public_fog, x, y);
            if (has_gm_fog && fog_get(gm_fog, x, y)) hidden = 1;
            if (!hidden) continue;
            int32_t tx = BOARD_X + x * CELL_PX;
            int32_t ty = BOARD_Y + y * CELL_PX;
            if (g_local_seat == 0) {
                /* GM sees subtle fog frame */
                cf_draw_rect(tx + 2, ty + 2, CELL_PX - 4, CELL_PX - 4, CF_COLOR_TOKEN_VIOLET, 0);
            } else {
                /* Players see opaque fog hiding underlying tiles & tokens */
                cf_draw_rect(tx + 1, ty + 1, CELL_PX - 2, CELL_PX - 2, CF_COLOR_BG, 1);
                cf_draw_rect(tx + 3, ty + 3, CELL_PX - 6, CELL_PX - 6, CF_COLOR_BORDER, 0);
            }
        }
    }

    /* Tokens (players cannot see tokens hidden under fog!) */
    for (int32_t i = 0; i < (int32_t)g_token_count; ++i) {
        int32_t tx = (int32_t)g_tokens[i][0];
        int32_t ty = (int32_t)g_tokens[i][1];
        if (g_local_seat != 0 && fog_get(g_public_fog, tx, ty)) continue;
        int32_t cx = cell_center_x(tx, ty);
        int32_t cy = cell_center_y(ty);
        if (i == (int32_t)g_selected) {
            cf_draw_circle(cx, cy, 10, CF_COLOR_HIGHLIGHT, 0);
        }
        cf_draw_circle(cx, cy, 8, (int32_t)g_tokens[i][2], 1);
        cf_draw_text(cx - 4, cy - 5, &g_tokens[i][3], 1, CF_COLOR_CARD_FACE, 10);
    }

    /* Measurement ruler */
    if (g_ruler_active) {
        int32_t x0 = cell_center_x(g_rx0, g_ry0);
        int32_t y0 = cell_center_y(g_ry0);
        int32_t x1 = cell_center_x(g_rx1, g_ry1);
        int32_t y1 = cell_center_y(g_ry1);
        cf_draw_line(x0, y0, x1, y1, CF_COLOR_HIGHLIGHT, 2);
        p = cf_str_append_u32(buf, 0, 48, (uint32_t)ruler_feet());
        p = cf_str_append_cstr(buf, p, 48, " ft");
        cf_draw_text(14, 212, buf, p, CF_COLOR_HIGHLIGHT, 10);
    }

    /* Right control panel */
    cf_draw_rect(240, 26, 72, 180, CF_COLOR_SURFACE_ALT, 1);
    cf_draw_rect(240, 26, 72, 180, CF_COLOR_BORDER, 0);

    cf_draw_rect(242, 46, 68, 22, CF_COLOR_BG, 1);
    cf_draw_cstr(248, 52, g_grid_mode ? "HEX" : "SQUARE", CF_COLOR_TEXT, 9);

    cf_draw_rect(242, 78, 68, 22, g_ruler_active ? CF_COLOR_HIGHLIGHT : CF_COLOR_BG, 1);
    cf_draw_cstr(248, 84, "RULER", g_ruler_active ? CF_COLOR_BG : CF_COLOR_TEXT, 9);

    cf_draw_rect(242, 110, 68, 22, (g_flags & FLAG_WANTS_DICE_TRAY) ? CF_COLOR_ACCENT : CF_COLOR_BG, 1);
    cf_draw_cstr(248, 116, "DICE", (g_flags & FLAG_WANTS_DICE_TRAY) ? CF_COLOR_BG : CF_COLOR_TEXT, 9);

    cf_draw_rect(242, 142, 68, 22, (g_flags & FLAG_WANTS_TURN_TRACKER) ? CF_COLOR_ACCENT : CF_COLOR_BG, 1);
    cf_draw_cstr(248, 148, "TURNS", (g_flags & FLAG_WANTS_TURN_TRACKER) ? CF_COLOR_BG : CF_COLOR_TEXT, 9);

    if (g_local_seat == 0) {
        cf_draw_rect(242, 174, 68, 22, CF_COLOR_TOKEN_VIOLET, 1);
        cf_draw_cstr(248, 180, "REVEAL", CF_COLOR_CARD_FACE, 9);
    }
}
