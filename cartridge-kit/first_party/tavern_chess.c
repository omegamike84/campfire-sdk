/* SPDX-License-Identifier: Apache-2.0 */
/* First-party Campfire Cartridge: Tavern Chess & Checkers (320x240, 2 seats + spectator) */
#include "cf_mini.h"

#define IO_BUF_CAP 4096
#define STATE_SIZE 80

/* Pieces:
 * Chess:    0=empty, 1..6=white P,N,B,R,Q,K, 9..14=black p,n,b,r,q,k
 * Checkers: 0=empty, 1=white man, 2=white king, 9=black man, 10=black king
 */
static uint8_t g_io_buf[IO_BUF_CAP];
static int32_t g_seat_count = 2;
static int32_t g_local_seat = 0;

static uint8_t g_mode = 0;      /* 0 = chess, 1 = checkers */
static uint8_t g_turn = 0;      /* 0 = white, 1 = black */
static uint16_t g_moves = 0;
static uint8_t g_sel_x = 0xFF;
static uint8_t g_sel_y = 0xFF;
static uint8_t g_cap_w = 0;
static uint8_t g_cap_b = 0;
static uint8_t g_last_from = 0xFF;
static uint8_t g_last_to = 0xFF;
static uint8_t g_board[64];

static int32_t piece_side(uint8_t p) {
    if (p == 0) return -1;
    return (p & 8u) ? 1 : 0;
}

static int32_t piece_kind(uint8_t p) {
    return (int32_t)(p & 7u);
}

static void tc_reset_board(uint8_t mode) {
    static const uint8_t back_rank[8] = { 4, 2, 3, 5, 6, 3, 2, 4 };
    g_mode = mode ? 1 : 0;
    g_turn = 0;
    g_moves = 0;
    g_sel_x = 0xFF;
    g_sel_y = 0xFF;
    g_cap_w = 0;
    g_cap_b = 0;
    g_last_from = 0xFF;
    g_last_to = 0xFF;
    cf_memset(g_board, 0, 64);

    if (g_mode == 0) {
        /* Chess */
        for (int32_t x = 0; x < 8; ++x) {
            g_board[0 * 8 + x] = (uint8_t)(back_rank[x] | 8u);
            g_board[1 * 8 + x] = (uint8_t)(1u | 8u);
            g_board[6 * 8 + x] = 1u;
            g_board[7 * 8 + x] = back_rank[x];
        }
    } else {
        /* Checkers */
        for (int32_t y = 0; y < 3; ++y) {
            for (int32_t x = 0; x < 8; ++x) {
                if (((x + y) & 1) == 1) g_board[y * 8 + x] = 9u;
            }
        }
        for (int32_t y = 5; y < 8; ++y) {
            for (int32_t x = 0; x < 8; ++x) {
                if (((x + y) & 1) == 1) g_board[y * 8 + x] = 1u;
            }
        }
    }
}

static void tc_emit_state(void) {
    g_io_buf[0] = 'C';
    g_io_buf[1] = 'F';
    g_io_buf[2] = 'T';
    g_io_buf[3] = '1';
    g_io_buf[4] = 1;
    g_io_buf[5] = g_mode;
    g_io_buf[6] = g_turn;
    g_io_buf[7] = (uint8_t)(g_moves & 0xFFu);
    g_io_buf[8] = (uint8_t)((g_moves >> 8) & 0xFFu);
    g_io_buf[9] = g_sel_x;
    g_io_buf[10] = g_sel_y;
    g_io_buf[11] = g_cap_w;
    g_io_buf[12] = g_cap_b;
    g_io_buf[13] = g_last_from;
    g_io_buf[14] = g_last_to;
    g_io_buf[15] = 0;
    cf_memcpy(&g_io_buf[16], g_board, 64);
    cf_emit_state(g_io_buf, STATE_SIZE);
}

static int32_t tc_path_clear(int32_t fx, int32_t fy, int32_t tx, int32_t ty) {
    int32_t dx = (tx > fx) ? 1 : (tx < fx ? -1 : 0);
    int32_t dy = (ty > fy) ? 1 : (ty < fy ? -1 : 0);
    int32_t x = fx + dx, y = fy + dy;
    while (x != tx || y != ty) {
        if (g_board[y * 8 + x] != 0) return 0;
        x += dx;
        y += dy;
    }
    return 1;
}

static int32_t tc_try_move(int32_t fx, int32_t fy, int32_t tx, int32_t ty) {
    if (fx < 0 || fx > 7 || fy < 0 || fy > 7 || tx < 0 || tx > 7 || ty < 0 || ty > 7) return 0;
    if (fx == tx && fy == ty) return 0;
    uint8_t src = g_board[fy * 8 + fx];
    uint8_t dst = g_board[ty * 8 + tx];
    if (src == 0 || piece_side(src) != (int32_t)g_turn) return 0;
    if (dst != 0 && piece_side(dst) == (int32_t)g_turn) return 0;

    int32_t dx = tx - fx;
    int32_t dy = ty - fy;
    int32_t adx = cf_abs_i32(dx);
    int32_t ady = cf_abs_i32(dy);
    int32_t kind = piece_kind(src);
    int32_t side = piece_side(src);
    int32_t captured = (dst != 0);
    int32_t cap_x = tx, cap_y = ty;
    int32_t legal = 0;

    if (g_mode == 0) {
        /* Basic chess movement validation */
        int32_t fwd = (side == 0) ? -1 : 1;
        int32_t start_row = (side == 0) ? 6 : 1;
        if (kind == 1) { /* Pawn */
            if (dx == 0 && dst == 0 && dy == fwd) legal = 1;
            else if (dx == 0 && dst == 0 && fy == start_row && dy == 2 * fwd &&
                     g_board[(fy + fwd) * 8 + fx] == 0) legal = 1;
            else if (adx == 1 && dy == fwd && dst != 0) legal = 1;
        } else if (kind == 2) { /* Knight */
            legal = ((adx == 1 && ady == 2) || (adx == 2 && ady == 1));
        } else if (kind == 3) { /* Bishop */
            legal = (adx == ady && tc_path_clear(fx, fy, tx, ty));
        } else if (kind == 4) { /* Rook */
            legal = ((dx == 0 || dy == 0) && tc_path_clear(fx, fy, tx, ty));
        } else if (kind == 5) { /* Queen */
            legal = ((dx == 0 || dy == 0 || adx == ady) && tc_path_clear(fx, fy, tx, ty));
        } else if (kind == 6) { /* King */
            legal = (adx <= 1 && ady <= 1);
        }
    } else {
        /* Basic checkers movement validation */
        if (dst != 0) return 0;
        int32_t is_king = (kind == 2);
        int32_t fwd = (side == 0) ? -1 : 1;
        if (adx == 1 && ady == 1 && (is_king || dy == fwd)) {
            legal = 1;
        } else if (adx == 2 && ady == 2 && (is_king || dy == 2 * fwd)) {
            int32_t mx = fx + dx / 2;
            int32_t my = fy + dy / 2;
            uint8_t mid = g_board[my * 8 + mx];
            if (mid != 0 && piece_side(mid) != side) {
                legal = 1;
                captured = 1;
                cap_x = mx;
                cap_y = my;
            }
        }
    }

    if (!legal) {
        cf_play_sfx(4);
        return 0;
    }

    if (captured) {
        g_board[cap_y * 8 + cap_x] = 0;
        if (side == 0) g_cap_b++;
        else g_cap_w++;
    }
    g_board[fy * 8 + fx] = 0;
    if (g_mode == 0 && kind == 1 && ((side == 0 && ty == 0) || (side == 1 && ty == 7))) {
        src = (uint8_t)(5u | (side ? 8u : 0u)); /* Promote pawn -> Queen */
    } else if (g_mode == 1 && kind == 1 && ((side == 0 && ty == 0) || (side == 1 && ty == 7))) {
        src = (uint8_t)(2u | (side ? 8u : 0u)); /* Promote checker -> King */
    }
    g_board[ty * 8 + tx] = src;
    g_last_from = (uint8_t)(fy * 8 + fx);
    g_last_to = (uint8_t)(ty * 8 + tx);
    g_sel_x = 0xFF;
    g_sel_y = 0xFF;
    g_turn = g_turn ? 0 : 1;
    g_moves++;
    cf_play_sfx(captured ? 3 : 2);
    tc_emit_state();
    return 1;
}

static void tc_tap_cell(int32_t cx, int32_t cy) {
    if (g_local_seat >= 2) return; /* Spectator read-only */
    if (cx < 0 || cx > 7 || cy < 0 || cy > 7) return;
    if (g_sel_x < 8 && g_sel_y < 8) {
        if (cx == (int32_t)g_sel_x && cy == (int32_t)g_sel_y) {
            g_sel_x = 0xFF;
            g_sel_y = 0xFF;
            return;
        }
        if (tc_try_move(g_sel_x, g_sel_y, cx, cy)) return;
    }
    uint8_t p = g_board[cy * 8 + cx];
    if (p != 0 && piece_side(p) == (int32_t)g_turn) {
        g_sel_x = (uint8_t)cx;
        g_sel_y = (uint8_t)cy;
        cf_play_sfx(0);
    }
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
    g_local_seat = local_seat;
    tc_reset_board(0);
}

CF_EXPORT("cf_on_input")
void cf_on_input(const uint8_t *ptr, int32_t len) {
    if (!ptr || len <= 0) return;
    char action[24];
    action[0] = '\0';
    cf_json_get_str(ptr, len, "action", action, (int32_t)sizeof(action));

    if (g_local_seat >= 2) {
        /* Spectators are strictly read-only */
        return;
    }

    if (cf_str_eq(action, "toggle_mode")) {
        tc_reset_board(g_mode ? 0 : 1);
        cf_play_sfx(1);
        tc_emit_state();
    } else if (cf_str_eq(action, "mode")) {
        char m[16];
        m[0] = '\0';
        cf_json_get_str(ptr, len, "mode", m, (int32_t)sizeof(m));
        tc_reset_board(cf_str_eq(m, "checkers") ? 1 : 0);
        cf_play_sfx(1);
        tc_emit_state();
    } else if (cf_str_eq(action, "reset")) {
        tc_reset_board(g_mode);
        cf_play_sfx(1);
        tc_emit_state();
    } else if (cf_str_eq(action, "move")) {
        int32_t fx = 0, fy = 0, tx = 0, ty = 0;
        if (cf_json_get_int(ptr, len, "fx", &fx) &&
            cf_json_get_int(ptr, len, "fy", &fy) &&
            cf_json_get_int(ptr, len, "tx", &tx) &&
            cf_json_get_int(ptr, len, "ty", &ty)) {
            tc_try_move(fx, fy, tx, ty);
        }
    } else if (cf_str_eq(action, "select")) {
        int32_t x = 0, y = 0;
        if (cf_json_get_int(ptr, len, "x", &x) && cf_json_get_int(ptr, len, "y", &y)) {
            tc_tap_cell(x, y);
        }
    } else if (cf_str_eq(action, "click")) {
        int32_t x = 0, y = 0;
        if (!cf_json_get_int(ptr, len, "x", &x) || !cf_json_get_int(ptr, len, "y", &y)) return;
        if (x >= 16 && x < 208 && y >= 24 && y < 216) {
            tc_tap_cell((x - 16) / 24, (y - 24) / 24);
        } else if (x >= 220 && x <= 306 && y >= 158 && y <= 182) {
            tc_reset_board(g_mode ? 0 : 1);
            cf_play_sfx(1);
            tc_emit_state();
        } else if (x >= 220 && x <= 306 && y >= 190 && y <= 214) {
            tc_reset_board(g_mode);
            cf_play_sfx(1);
            tc_emit_state();
        }
    }
}

CF_EXPORT("cf_on_state_sync")
void cf_on_state_sync(const uint8_t *ptr, int32_t len) {
    if (!ptr || len < STATE_SIZE) return;
    if (ptr[0] != 'C' || ptr[1] != 'F' || ptr[2] != 'T' || ptr[3] != '1') return;
    if (ptr[4] != 1) return;
    g_mode = ptr[5] ? 1 : 0;
    g_turn = ptr[6] ? 1 : 0;
    g_moves = (uint16_t)(ptr[7] | ((uint16_t)ptr[8] << 8));
    g_sel_x = ptr[9];
    g_sel_y = ptr[10];
    g_cap_w = ptr[11];
    g_cap_b = ptr[12];
    g_last_from = ptr[13];
    g_last_to = ptr[14];
    cf_memcpy(g_board, &ptr[16], 64);
}

CF_EXPORT("cf_render")
void cf_render(void) {
    static const char chess_glyphs[7] = { ' ', 'P', 'N', 'B', 'R', 'Q', 'K' };
    uint8_t buf[48];
    int32_t p = 0;

    cf_clear(CF_COLOR_BG);
    cf_draw_cstr(16, 8, g_mode ? "TAVERN CHECKERS" : "TAVERN CHESS", CF_COLOR_TEXT, 11);

    /* 8x8 board at (16, 24), 24x24 px squares */
    cf_draw_rect(14, 22, 196, 196, CF_COLOR_BORDER, 0);
    for (int32_t y = 0; y < 8; ++y) {
        for (int32_t x = 0; x < 8; ++x) {
            int32_t sx = 16 + x * 24;
            int32_t sy = 24 + y * 24;
            int32_t dark = ((x + y) & 1);
            int32_t idx = y * 8 + x;
            int32_t col = dark ? CF_COLOR_SURFACE_ALT : CF_COLOR_CARD_FACE;
            if (idx == (int32_t)g_last_from || idx == (int32_t)g_last_to) {
                col = CF_COLOR_TOKEN_AMBER;
            }
            if (x == (int32_t)g_sel_x && y == (int32_t)g_sel_y) {
                col = CF_COLOR_HIGHLIGHT;
            }
            cf_draw_rect(sx, sy, 24, 24, col, 1);

            uint8_t piece = g_board[idx];
            if (piece != 0) {
                int32_t side = piece_side(piece);
                int32_t kind = piece_kind(piece);
                int32_t fill = side ? CF_COLOR_SUIT_DARK : CF_COLOR_TOKEN_BLUE;
                int32_t ink = CF_COLOR_CARD_FACE;
                cf_draw_circle(sx + 12, sy + 12, 9, fill, 1);
                cf_draw_circle(sx + 12, sy + 12, 9, CF_COLOR_BORDER, 0);
                if (g_mode == 0 && kind >= 1 && kind <= 6) {
                    uint8_t ch = (uint8_t)chess_glyphs[kind];
                    cf_draw_text(sx + 8, sy + 7, &ch, 1, ink, 11);
                } else if (g_mode == 1 && kind == 2) {
                    cf_draw_cstr(sx + 8, sy + 7, "K", CF_COLOR_HIGHLIGHT, 11);
                }
            }
        }
    }

    /* Right status panel */
    cf_draw_rect(218, 24, 92, 192, CF_COLOR_SURFACE_ALT, 1);
    cf_draw_rect(218, 24, 92, 192, CF_COLOR_BORDER, 0);

    cf_draw_cstr(226, 32, "TURN:", CF_COLOR_TEXT_MUTED, 9);
    cf_draw_cstr(226, 44, g_turn ? "DARK" : "LIGHT", g_turn ? CF_COLOR_ACCENT : CF_COLOR_TOKEN_BLUE, 11);

    p = cf_str_append_cstr(buf, 0, 48, "MOVES:");
    p = cf_str_append_u32(buf, p, 48, g_moves);
    cf_draw_text(226, 68, buf, p, CF_COLOR_TEXT, 10);

    p = cf_str_append_cstr(buf, 0, 48, "CAP W:");
    p = cf_str_append_u32(buf, p, 48, g_cap_w);
    cf_draw_text(226, 88, buf, p, CF_COLOR_TEXT_MUTED, 10);

    p = cf_str_append_cstr(buf, 0, 48, "CAP B:");
    p = cf_str_append_u32(buf, p, 48, g_cap_b);
    cf_draw_text(226, 104, buf, p, CF_COLOR_TEXT_MUTED, 10);

    if (g_local_seat >= 2) {
        cf_draw_rect(224, 126, 80, 20, CF_COLOR_TOKEN_VIOLET, 1);
        cf_draw_cstr(228, 131, "SPECTATOR", CF_COLOR_CARD_FACE, 9);
    }

    cf_draw_rect(222, 158, 84, 24, CF_COLOR_BG, 1);
    cf_draw_rect(222, 158, 84, 24, CF_COLOR_BORDER, 0);
    cf_draw_cstr(232, 165, g_mode ? "TO CHESS" : "CHECKERS", CF_COLOR_TEXT, 9);

    cf_draw_rect(222, 188, 84, 24, CF_COLOR_ACCENT, 1);
    cf_draw_rect(222, 188, 84, 24, CF_COLOR_BORDER, 0);
    cf_draw_cstr(242, 195, "RESET", CF_COLOR_BG, 10);
}
