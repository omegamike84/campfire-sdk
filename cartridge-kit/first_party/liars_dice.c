/* SPDX-License-Identifier: Apache-2.0 */
/* First-party Campfire Cartridge: Liar's Dice Tavern Cup (320x240, seats 2..8) */
#include "cf_mini.h"

#define IO_BUF_CAP 4096
#define MAX_SEATS  8
#define DICE_MAX   5
#define STATE_SIZE 64

static uint8_t g_io_buf[IO_BUF_CAP];
static int32_t g_seat_count = 4;
static int32_t g_local_seat = 0;

/* Canonical synced state (64 bytes):
 * [0..3]  magic "CFL1"
 * [4]     version (1)
 * [5]     seat_count (2..8)
 * [6]     phase (0 = bidding, 1 = reveal)
 * [7]     round_num
 * [8]     current_seat
 * [9]     bid_qty (0 = none)
 * [10]    bid_face (1..6)
 * [11]    bid_seat (0xFF = none)
 * [12]    loser_seat (0xFF = none)
 * [13]    match_count
 * [14]    draft_qty (1..40)
 * [15]    draft_face (1..6)
 * [16..23] dice_left[8]
 * [24..63] revealed_dice[8][5] (values 1..6; rendered ONLY in reveal phase!)
 */
static uint8_t g_phase = 0;
static uint8_t g_round_num = 1;
static uint8_t g_current_seat = 0;
static uint8_t g_bid_qty = 0;
static uint8_t g_bid_face = 2;
static uint8_t g_bid_seat = 0xFF;
static uint8_t g_loser_seat = 0xFF;
static uint8_t g_match_count = 0;
static uint8_t g_draft_qty = 1;
static uint8_t g_draft_face = 2;
static uint8_t g_dice_left[MAX_SEATS];
static uint8_t g_all_dice[MAX_SEATS][DICE_MAX];

static void ld_roll_round(void) {
    uint32_t base = (uint32_t)g_round_num * 64u;
    for (int32_t s = 0; s < MAX_SEATS; ++s) {
        for (int32_t d = 0; d < DICE_MAX; ++d) {
            if (s < g_seat_count && d < (int32_t)g_dice_left[s]) {
                uint32_t r = cf_get_rng_u32(base + (uint32_t)(s * 8 + d));
                g_all_dice[s][d] = (uint8_t)((r % 6u) + 1u);
            } else {
                g_all_dice[s][d] = 0;
            }
        }
    }
    g_phase = 0;
    g_bid_qty = 0;
    g_bid_face = 2;
    g_bid_seat = 0xFF;
    g_loser_seat = 0xFF;
    g_match_count = 0;
    g_draft_qty = 1;
    g_draft_face = 2;
}

static void ld_emit_state(void) {
    g_io_buf[0] = 'C';
    g_io_buf[1] = 'F';
    g_io_buf[2] = 'L';
    g_io_buf[3] = '1';
    g_io_buf[4] = 1;
    g_io_buf[5] = (uint8_t)g_seat_count;
    g_io_buf[6] = g_phase;
    g_io_buf[7] = g_round_num;
    g_io_buf[8] = g_current_seat;
    g_io_buf[9] = g_bid_qty;
    g_io_buf[10] = g_bid_face;
    g_io_buf[11] = g_bid_seat;
    g_io_buf[12] = g_loser_seat;
    g_io_buf[13] = g_match_count;
    g_io_buf[14] = g_draft_qty;
    g_io_buf[15] = g_draft_face;
    cf_memcpy(&g_io_buf[16], g_dice_left, MAX_SEATS);
    cf_memcpy(&g_io_buf[24], g_all_dice, MAX_SEATS * DICE_MAX);
    cf_emit_state(g_io_buf, STATE_SIZE);
}

static int32_t ld_total_dice(void) {
    int32_t total = 0;
    for (int32_t s = 0; s < g_seat_count; ++s) {
        total += (int32_t)g_dice_left[s];
    }
    return total;
}

static void ld_action_bid(int32_t actor, int32_t qty, int32_t face) {
    if (g_phase != 0) return;
    int32_t max_q = ld_total_dice();
    if (max_q < 1) max_q = 1;
    qty = cf_clamp_i32(qty, 1, max_q);
    face = cf_clamp_i32(face, 1, 6);
    int32_t higher = (g_bid_qty == 0) ||
                     (qty > (int32_t)g_bid_qty) ||
                     (qty == (int32_t)g_bid_qty && face > (int32_t)g_bid_face);
    if (!higher) {
        cf_play_sfx(4);
        return;
    }
    g_bid_qty = (uint8_t)qty;
    g_bid_face = (uint8_t)face;
    g_bid_seat = (uint8_t)cf_clamp_i32(actor, 0, g_seat_count - 1);
    g_current_seat = (uint8_t)((g_bid_seat + 1u) % (uint32_t)g_seat_count);
    g_draft_qty = (uint8_t)cf_clamp_i32(qty, 1, max_q);
    g_draft_face = (uint8_t)face;
    cf_play_sfx(2);
    ld_emit_state();
}

static void ld_action_liar(int32_t caller) {
    if (g_phase != 0 || g_bid_qty == 0) {
        cf_play_sfx(4);
        return;
    }
    int32_t matches = 0;
    for (int32_t s = 0; s < g_seat_count && s < MAX_SEATS; ++s) {
        int32_t count = (int32_t)g_dice_left[s];
        if (count > DICE_MAX) count = DICE_MAX;
        for (int32_t d = 0; d < count && d < DICE_MAX; ++d) {
            uint8_t v = g_all_dice[s][d];
            if (v == g_bid_face || (g_bid_face != 1 && v == 1)) {
                matches++;
            }
        }
    }
    g_match_count = (uint8_t)matches;
    g_phase = 1;
    if (matches < (int32_t)g_bid_qty) {
        g_loser_seat = g_bid_seat;
    } else {
        g_loser_seat = (uint8_t)cf_clamp_i32(caller, 0, g_seat_count - 1);
    }
    if (g_loser_seat < MAX_SEATS && g_dice_left[g_loser_seat] > 0) {
        g_dice_left[g_loser_seat]--;
    }
    cf_play_sfx(4);
    ld_emit_state();
}

static void ld_action_new_round(void) {
    g_round_num = (uint8_t)((g_round_num + 1u) & 0xFFu);
    ld_roll_round();
    cf_play_sfx(1);
    ld_emit_state();
}

static void draw_die(int32_t x, int32_t y, int32_t face, int32_t highlight) {
    cf_draw_rect(x, y, 22, 22, highlight ? CF_COLOR_HIGHLIGHT : CF_COLOR_CARD_FACE, 1);
    cf_draw_rect(x, y, 22, 22, CF_COLOR_BORDER, 0);
    if (face < 1 || face > 6) {
        cf_draw_cstr(x + 8, y + 6, "?", CF_COLOR_SUIT_DARK, 10);
        return;
    }
    int32_t ink = (face == 1) ? CF_COLOR_SUIT_RED : CF_COLOR_SUIT_DARK;
    int32_t lx = x + 6, cx = x + 11, rx = x + 16;
    int32_t ty = y + 6, my = y + 11, by = y + 16;
    if (face == 1 || face == 3 || face == 5) cf_draw_circle(cx, my, 2, ink, 1);
    if (face >= 2) {
        cf_draw_circle(lx, ty, 2, ink, 1);
        cf_draw_circle(rx, by, 2, ink, 1);
    }
    if (face >= 4) {
        cf_draw_circle(rx, ty, 2, ink, 1);
        cf_draw_circle(lx, by, 2, ink, 1);
    }
    if (face == 6) {
        cf_draw_circle(lx, my, 2, ink, 1);
        cf_draw_circle(rx, my, 2, ink, 1);
    }
}

static void draw_btn(int32_t x, int32_t y, int32_t w, int32_t h, const char *label, int32_t color) {
    cf_draw_rect(x, y, w, h, color, 1);
    cf_draw_rect(x, y, w, h, CF_COLOR_BORDER, 0);
    cf_draw_cstr(x + 6, y + 6, label, (color == CF_COLOR_SURFACE_ALT) ? CF_COLOR_TEXT : CF_COLOR_BG, 10);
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
    g_seat_count = cf_clamp_i32(seat_count, 2, MAX_SEATS);
    g_local_seat = cf_clamp_i32(local_seat, 0, g_seat_count - 1);
    for (int32_t s = 0; s < MAX_SEATS; ++s) {
        g_dice_left[s] = (s < g_seat_count) ? DICE_MAX : 0;
    }
    g_round_num = 1;
    g_current_seat = 0;
    ld_roll_round();
}

CF_EXPORT("cf_on_input")
void cf_on_input(const uint8_t *ptr, int32_t len) {
    if (!ptr || len <= 0) return;
    char action[24];
    action[0] = '\0';
    cf_json_get_str(ptr, len, "action", action, (int32_t)sizeof(action));

    int32_t seat = g_local_seat;
    cf_json_get_int(ptr, len, "seat", &seat);

    int32_t max_q = ld_total_dice();
    if (max_q < 1) max_q = 1;

    if (cf_str_eq(action, "roll") || cf_str_eq(action, "new_round")) {
        ld_action_new_round();
    } else if (cf_str_eq(action, "qty_up")) {
        if (g_draft_qty < max_q) g_draft_qty++;
        cf_play_sfx(0);
    } else if (cf_str_eq(action, "qty_dn")) {
        if (g_draft_qty > 1) g_draft_qty--;
        cf_play_sfx(0);
    } else if (cf_str_eq(action, "face_up")) {
        g_draft_face = (uint8_t)((g_draft_face % 6u) + 1u);
        cf_play_sfx(0);
    } else if (cf_str_eq(action, "face_dn")) {
        g_draft_face = (uint8_t)(g_draft_face > 1 ? g_draft_face - 1 : 6);
        cf_play_sfx(0);
    } else if (cf_str_eq(action, "bid")) {
        int32_t q = g_draft_qty, f = g_draft_face;
        cf_json_get_int(ptr, len, "qty", &q);
        cf_json_get_int(ptr, len, "face", &f);
        ld_action_bid(seat, q, f);
    } else if (cf_str_eq(action, "liar") || cf_str_eq(action, "call_liar")) {
        ld_action_liar(seat);
    } else if (cf_str_eq(action, "click")) {
        int32_t x = 0, y = 0;
        if (!cf_json_get_int(ptr, len, "x", &x) || !cf_json_get_int(ptr, len, "y", &y)) return;
        if (y >= 208 && y <= 232) {
            if (x >= 10 && x <= 42) {
                if (g_draft_qty > 1) g_draft_qty--;
                cf_play_sfx(0);
            } else if (x >= 46 && x <= 78) {
                if (g_draft_qty < max_q) g_draft_qty++;
                cf_play_sfx(0);
            } else if (x >= 84 && x <= 116) {
                g_draft_face = (uint8_t)(g_draft_face > 1 ? g_draft_face - 1 : 6);
                cf_play_sfx(0);
            } else if (x >= 120 && x <= 152) {
                g_draft_face = (uint8_t)((g_draft_face % 6u) + 1u);
                cf_play_sfx(0);
            } else if (x >= 158 && x <= 204) {
                ld_action_bid(seat, g_draft_qty, g_draft_face);
            } else if (x >= 208 && x <= 260) {
                ld_action_liar(seat);
            } else if (x >= 264 && x <= 312) {
                ld_action_new_round();
            }
        }
    }
}

CF_EXPORT("cf_on_state_sync")
void cf_on_state_sync(const uint8_t *ptr, int32_t len) {
    if (!ptr || len < STATE_SIZE) return;
    if (ptr[0] != 'C' || ptr[1] != 'F' || ptr[2] != 'L' || ptr[3] != '1') return;
    if (ptr[4] != 1) return;
    g_seat_count = cf_clamp_i32((int32_t)ptr[5], 2, MAX_SEATS);
    g_phase = ptr[6] ? 1 : 0;
    g_round_num = ptr[7];
    g_current_seat = (uint8_t)cf_clamp_i32((int32_t)ptr[8], 0, g_seat_count - 1);
    g_bid_qty = ptr[9];
    g_bid_face = (uint8_t)cf_clamp_i32((int32_t)ptr[10], 1, 6);
    g_bid_seat = ptr[11];
    g_loser_seat = ptr[12];
    g_match_count = ptr[13];
    g_draft_qty = ptr[14] > 0 ? ptr[14] : 1;
    g_draft_face = (uint8_t)cf_clamp_i32((int32_t)ptr[15], 1, 6);
    for (int32_t s = 0; s < MAX_SEATS; ++s) {
        g_dice_left[s] = ptr[16 + s] <= DICE_MAX ? ptr[16 + s] : DICE_MAX;
    }
    cf_memcpy(g_all_dice, &ptr[24], MAX_SEATS * DICE_MAX);
}

CF_EXPORT("cf_render")
void cf_render(void) {
    uint8_t buf[64];
    int32_t p = 0;

    cf_clear(CF_COLOR_BG);
    cf_draw_rect(8, 8, 304, 194, CF_COLOR_SURFACE_ALT, 1);
    cf_draw_rect(8, 8, 304, 194, CF_COLOR_BORDER, 0);

    cf_draw_cstr(16, 14, "LIAR'S DICE - TAVERN CUP", CF_COLOR_TEXT, 11);
    p = cf_str_append_cstr(buf, 0, 64, "R");
    p = cf_str_append_u32(buf, p, 64, g_round_num);
    p = cf_str_append_cstr(buf, p, 64, " D:");
    p = cf_str_append_u32(buf, p, 64, (uint32_t)ld_total_dice());
    cf_draw_text(238, 14, buf, p, CF_COLOR_TEXT_MUTED, 10);

    /* Current bid banner */
    cf_draw_rect(16, 34, 288, 28, CF_COLOR_BG, 1);
    cf_draw_rect(16, 34, 288, 28, g_phase ? CF_COLOR_DANGER : CF_COLOR_ACCENT, 0);
    p = 0;
    if (g_bid_qty == 0) {
        p = cf_str_append_cstr(buf, p, 64, "NO BID YET - DRAFT: ");
        p = cf_str_append_u32(buf, p, 64, g_draft_qty);
        p = cf_str_append_cstr(buf, p, 64, " x ");
        p = cf_str_append_u32(buf, p, 64, g_draft_face);
    } else if (g_phase == 0) {
        p = cf_str_append_cstr(buf, p, 64, "BID: ");
        p = cf_str_append_u32(buf, p, 64, g_bid_qty);
        p = cf_str_append_cstr(buf, p, 64, "x");
        p = cf_str_append_u32(buf, p, 64, g_bid_face);
        p = cf_str_append_cstr(buf, p, 64, " (S");
        p = cf_str_append_u32(buf, p, 64, g_bid_seat);
        p = cf_str_append_cstr(buf, p, 64, ") | NEXT: ");
        p = cf_str_append_u32(buf, p, 64, g_draft_qty);
        p = cf_str_append_cstr(buf, p, 64, "x");
        p = cf_str_append_u32(buf, p, 64, g_draft_face);
    } else {
        p = cf_str_append_cstr(buf, p, 64, "REVEAL! FOUND ");
        p = cf_str_append_u32(buf, p, 64, g_match_count);
        p = cf_str_append_cstr(buf, p, 64, "x");
        p = cf_str_append_u32(buf, p, 64, g_bid_face);
        p = cf_str_append_cstr(buf, p, 64, " -> LOSER: S");
        p = cf_str_append_u32(buf, p, 64, g_loser_seat);
    }
    cf_draw_text(24, 43, buf, p, g_phase ? CF_COLOR_DANGER : CF_COLOR_TEXT, 10);

    if (g_phase == 0) {
        /* Secret cup peek strictly from get_private_slice(local_seat, ...) */
        uint8_t cup[DICE_MAX];
        int32_t got = cf_get_private_slice(g_local_seat, cup, DICE_MAX);
        cf_draw_cstr(16, 72, "YOUR SECRET CUP:", CF_COLOR_ACCENT, 10);
        int32_t n = (int32_t)g_dice_left[g_local_seat];
        for (int32_t d = 0; d < n && d < DICE_MAX; ++d) {
            int32_t face = (d < got) ? (int32_t)(cup[d] >= 1 && cup[d] <= 6 ? cup[d] : ((cup[d] % 6u) + 1u)) : 0;
            draw_die(16 + d * 28, 88, face, 0);
        }

        /* Seat counts */
        cf_draw_cstr(16, 122, "TABLE SEATS:", CF_COLOR_TEXT_MUTED, 9);
        for (int32_t s = 0; s < g_seat_count; ++s) {
            int32_t sx = 16 + (s % 4) * 72;
            int32_t sy = 136 + (s / 4) * 28;
            int32_t turn = (s == (int32_t)g_current_seat);
            cf_draw_rect(sx, sy, 66, 22, turn ? CF_COLOR_HIGHLIGHT : CF_COLOR_BG, 1);
            cf_draw_rect(sx, sy, 66, 22, (s == g_local_seat) ? CF_COLOR_ACCENT : CF_COLOR_BORDER, 0);
            p = 0;
            p = cf_str_append_cstr(buf, p, 64, "S");
            p = cf_str_append_u32(buf, p, 64, (uint32_t)s);
            p = cf_str_append_cstr(buf, p, 64, ":");
            p = cf_str_append_u32(buf, p, 64, (uint32_t)g_dice_left[s]);
            p = cf_str_append_cstr(buf, p, 64, "d");
            cf_draw_text(sx + 8, sy + 6, buf, p, turn ? CF_COLOR_BG : CF_COLOR_TEXT, 10);
        }
    } else {
        /* Reveal phase: show all seats' dice & highlight matching / loser */
        for (int32_t s = 0; s < g_seat_count && s < 6; ++s) {
            int32_t ry = 68 + s * 22;
            int32_t is_loser = (s == (int32_t)g_loser_seat);
            p = cf_str_append_cstr(buf, 0, 64, "S");
            p = cf_str_append_u32(buf, p, 64, (uint32_t)s);
            if (is_loser) p = cf_str_append_cstr(buf, p, 64, "!");
            cf_draw_text(16, ry + 5, buf, p, is_loser ? CF_COLOR_DANGER : CF_COLOR_TEXT, 10);
            for (int32_t d = 0; d < DICE_MAX; ++d) {
                uint8_t v = g_all_dice[s][d];
                if (v == 0) continue;
                int32_t hit = (v == g_bid_face || (g_bid_face != 1 && v == 1));
                draw_die(46 + d * 24, ry, (int32_t)v, hit);
            }
        }
    }

    /* Controls bar */
    draw_btn(10, 208, 32, 24, "Q-", CF_COLOR_SURFACE_ALT);
    draw_btn(46, 208, 32, 24, "Q+", CF_COLOR_SURFACE_ALT);
    draw_btn(84, 208, 32, 24, "F-", CF_COLOR_SURFACE_ALT);
    draw_btn(120, 208, 32, 24, "F+", CF_COLOR_SURFACE_ALT);
    draw_btn(158, 208, 46, 24, "BID", CF_COLOR_ACCENT);
    draw_btn(208, 208, 52, 24, "LIAR!", CF_COLOR_DANGER);
    draw_btn(264, 208, 48, 24, "ROLL", CF_COLOR_SUCCESS);
}
