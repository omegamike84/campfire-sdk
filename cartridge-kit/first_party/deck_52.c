/* SPDX-License-Identifier: Apache-2.0 */
/* First-party Campfire Cartridge: 52-Card Deck Sandbox (320x240, seats 1..8) */
#include "cf_mini.h"

#define IO_BUF_CAP 4096
#define STATE_SIZE 72
#define MAX_SEATS  8
#define DECK_SIZE  52

static uint8_t g_io_buf[IO_BUF_CAP];
static int32_t g_seat_count = 4;
static int32_t g_local_seat = 0;

/* Canonical synced state (72 bytes):
 * [0..3]  magic "CFD1"
 * [4]     version (1)
 * [5]     seat_count (1..8)
 * [6]     deck_top (0..52)
 * [7]     discard_top (0..52)
 * [8]     last_card (0..51 or 0xFF)
 * [9]     last_face_up (0/1)
 * [10]    last_actor (0..7)
 * [11]    round_num (0..255)
 * [12..19] seat_counts[8]
 * [20..71] deck[52]
 */
static uint8_t g_deck[DECK_SIZE];
static uint8_t g_seat_counts[MAX_SEATS];
static uint8_t g_deck_top = 0;
static uint8_t g_discard_top = 0;
static uint8_t g_last_card = 0xFF;
static uint8_t g_last_face_up = 1;
static uint8_t g_last_actor = 0;
static uint8_t g_round_num = 1;

static void deck_shuffle(uint32_t round_seed_offset) {
    for (int32_t i = 0; i < DECK_SIZE; ++i) {
        g_deck[i] = (uint8_t)i;
    }
    for (int32_t i = DECK_SIZE - 1; i > 0; --i) {
        uint32_t r = cf_get_rng_u32(round_seed_offset + (uint32_t)(DECK_SIZE - 1 - i));
        int32_t j = (int32_t)(r % (uint32_t)(i + 1));
        uint8_t tmp = g_deck[i];
        g_deck[i] = g_deck[j];
        g_deck[j] = tmp;
    }
    g_deck_top = 0;
    g_discard_top = 0;
    g_last_card = 0xFF;
    g_last_face_up = 1;
    cf_memset(g_seat_counts, 0, MAX_SEATS);
}

static void deck_emit_state(void) {
    g_io_buf[0] = 'C';
    g_io_buf[1] = 'F';
    g_io_buf[2] = 'D';
    g_io_buf[3] = '1';
    g_io_buf[4] = 1;
    g_io_buf[5] = (uint8_t)g_seat_count;
    g_io_buf[6] = g_deck_top;
    g_io_buf[7] = g_discard_top;
    g_io_buf[8] = g_last_card;
    g_io_buf[9] = g_last_face_up;
    g_io_buf[10] = g_last_actor;
    g_io_buf[11] = g_round_num;
    cf_memcpy(&g_io_buf[12], g_seat_counts, MAX_SEATS);
    cf_memcpy(&g_io_buf[20], g_deck, DECK_SIZE);
    cf_emit_state(g_io_buf, STATE_SIZE);
}

static void action_shuffle(void) {
    g_round_num = (uint8_t)((g_round_num + 1u) & 0xFFu);
    deck_shuffle((uint32_t)g_round_num * 64u);
    g_last_actor = (uint8_t)g_local_seat;
    cf_play_sfx(1);
    deck_emit_state();
}

static void action_deal(int32_t target_seat, int32_t deal_all) {
    int32_t dealt = 0;
    if (deal_all) {
        for (int32_t s = 0; s < g_seat_count && g_deck_top < DECK_SIZE; ++s) {
            g_deck_top++;
            if (g_seat_counts[s] < 52) g_seat_counts[s]++;
            dealt = 1;
        }
    } else if (g_deck_top < DECK_SIZE) {
        int32_t s = cf_clamp_i32(target_seat, 0, g_seat_count - 1);
        g_deck_top++;
        if (g_seat_counts[s] < 52) g_seat_counts[s]++;
        dealt = 1;
    }
    if (dealt) {
        g_last_actor = (uint8_t)g_local_seat;
        cf_play_sfx(2);
        deck_emit_state();
    }
}

static void action_draw(int32_t seat) {
    if (g_deck_top >= DECK_SIZE) {
        cf_play_sfx(4);
        return;
    }
    uint8_t c = g_deck[g_deck_top++];
    g_last_card = c;
    g_last_face_up = 1;
    g_discard_top++;
    int32_t s = cf_clamp_i32(seat, 0, g_seat_count - 1);
    if (g_seat_counts[s] < 52) g_seat_counts[s]++;
    g_last_actor = (uint8_t)s;
    cf_play_sfx(2);
    deck_emit_state();
}

static void action_flip(void) {
    if (g_last_card < DECK_SIZE) {
        g_last_face_up = g_last_face_up ? 0 : 1;
        g_last_actor = (uint8_t)g_local_seat;
        cf_play_sfx(0);
        deck_emit_state();
    }
}

static void action_pass(int32_t from_seat, int32_t to_seat) {
    int32_t f = cf_clamp_i32(from_seat, 0, g_seat_count - 1);
    int32_t t = cf_clamp_i32(to_seat, 0, g_seat_count - 1);
    if (f == t && g_seat_count > 1) {
        t = (f + 1) % g_seat_count;
    }
    if (g_seat_counts[f] > 0 && f != t) {
        g_seat_counts[f]--;
        if (g_seat_counts[t] < 52) g_seat_counts[t]++;
        g_last_actor = (uint8_t)f;
        cf_play_sfx(3);
        deck_emit_state();
    }
}

static void draw_card_face(int32_t x, int32_t y, int32_t w, int32_t h, uint8_t card, int32_t face_up) {
    static const char ranks[13] = {
        'A', '2', '3', '4', '5', '6', '7', '8', '9', 'T', 'J', 'Q', 'K'
    };
    static const char suits[4] = { 'S', 'H', 'D', 'C' };

    if (!face_up || card >= DECK_SIZE) {
        cf_draw_rect(x, y, w, h, CF_COLOR_ACCENT, 1);
        cf_draw_rect(x + 3, y + 3, w - 6, h - 6, CF_COLOR_BORDER, 0);
        cf_draw_cstr(x + (w / 2) - 4, y + (h / 2) - 5, "?", CF_COLOR_TEXT, 12);
        return;
    }
    int32_t suit = (int32_t)(card / 13u);
    int32_t rank = (int32_t)(card % 13u);
    int32_t ink = (suit == 1 || suit == 2) ? CF_COLOR_SUIT_RED : CF_COLOR_SUIT_DARK;
    uint8_t txt[3];
    txt[0] = (uint8_t)ranks[rank];
    txt[1] = (uint8_t)suits[suit];
    cf_draw_rect(x, y, w, h, CF_COLOR_CARD_FACE, 1);
    cf_draw_rect(x, y, w, h, CF_COLOR_BORDER, 0);
    cf_draw_text(x + 4, y + 4, txt, 2, ink, 10);
    cf_draw_text(x + (w / 2) - 6, y + (h / 2) - 4, txt, 2, ink, 12);
}

static void draw_button(int32_t x, int32_t y, int32_t w, int32_t h, const char *label, int32_t active) {
    cf_draw_rect(x, y, w, h, active ? CF_COLOR_ACCENT : CF_COLOR_SURFACE_ALT, 1);
    cf_draw_rect(x, y, w, h, CF_COLOR_BORDER, 0);
    cf_draw_cstr(x + 7, y + 6, label, active ? CF_COLOR_BG : CF_COLOR_TEXT, 10);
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
    g_seat_count = cf_clamp_i32(seat_count, 1, MAX_SEATS);
    g_local_seat = cf_clamp_i32(local_seat, 0, g_seat_count - 1);
    g_round_num = 1;
    deck_shuffle(0);
}

CF_EXPORT("cf_on_input")
void cf_on_input(const uint8_t *ptr, int32_t len) {
    if (!ptr || len <= 0) return;
    char action[24];
    action[0] = '\0';
    cf_json_get_str(ptr, len, "action", action, (int32_t)sizeof(action));

    int32_t seat = g_local_seat;
    cf_json_get_int(ptr, len, "seat", &seat);

    if (cf_str_eq(action, "shuffle")) {
        action_shuffle();
    } else if (cf_str_eq(action, "deal")) {
        int32_t all = 0;
        cf_json_get_int(ptr, len, "all", &all);
        action_deal(seat, all);
    } else if (cf_str_eq(action, "draw")) {
        action_draw(seat);
    } else if (cf_str_eq(action, "flip")) {
        action_flip();
    } else if (cf_str_eq(action, "pass")) {
        int32_t from = seat;
        int32_t to = (seat + 1) % g_seat_count;
        cf_json_get_int(ptr, len, "from", &from);
        cf_json_get_int(ptr, len, "to", &to);
        action_pass(from, to);
    } else if (cf_str_eq(action, "click")) {
        int32_t x = 0, y = 0;
        if (!cf_json_get_int(ptr, len, "x", &x) || !cf_json_get_int(ptr, len, "y", &y)) {
            return;
        }
        if (y >= 210 && y <= 234) {
            if (x >= 10 && x <= 68) action_shuffle();
            else if (x >= 72 && x <= 126) action_deal(seat, 1);
            else if (x >= 130 && x <= 186) action_draw(seat);
            else if (x >= 190 && x <= 246) action_flip();
            else if (x >= 250 && x <= 310) action_pass(g_local_seat, (g_local_seat + 1) % g_seat_count);
        } else if (x >= 96 && x <= 148 && y >= 54 && y <= 126) {
            action_draw(g_local_seat);
        } else if (x >= 172 && x <= 224 && y >= 54 && y <= 126) {
            action_flip();
        }
    }
}

CF_EXPORT("cf_on_state_sync")
void cf_on_state_sync(const uint8_t *ptr, int32_t len) {
    if (!ptr || len < STATE_SIZE) return;
    if (ptr[0] != 'C' || ptr[1] != 'F' || ptr[2] != 'D' || ptr[3] != '1') return;
    if (ptr[4] != 1) return;
    g_seat_count = cf_clamp_i32((int32_t)ptr[5], 1, MAX_SEATS);
    g_deck_top = ptr[6] <= DECK_SIZE ? ptr[6] : DECK_SIZE;
    g_discard_top = ptr[7] <= DECK_SIZE ? ptr[7] : DECK_SIZE;
    g_last_card = ptr[8];
    g_last_face_up = ptr[9] ? 1 : 0;
    g_last_actor = (uint8_t)cf_clamp_i32((int32_t)ptr[10], 0, MAX_SEATS - 1);
    g_round_num = ptr[11];
    cf_memcpy(g_seat_counts, &ptr[12], MAX_SEATS);
    cf_memcpy(g_deck, &ptr[20], DECK_SIZE);
}

CF_EXPORT("cf_render")
void cf_render(void) {
    uint8_t buf[64];
    int32_t p = 0;

    cf_clear(CF_COLOR_BG);
    cf_draw_rect(8, 8, 304, 198, CF_COLOR_SURFACE_ALT, 1);
    cf_draw_rect(8, 8, 304, 198, CF_COLOR_BORDER, 0);

    /* Top header */
    cf_draw_cstr(16, 14, "52-CARD DECK SANDBOX", CF_COLOR_TEXT, 11);
    p = 0;
    p = cf_str_append_cstr(buf, p, 64, "R");
    p = cf_str_append_u32(buf, p, 64, g_round_num);
    p = cf_str_append_cstr(buf, p, 64, "  DECK:");
    p = cf_str_append_u32(buf, p, 64, (uint32_t)(DECK_SIZE - g_deck_top));
    cf_draw_text(210, 14, buf, p, CF_COLOR_TEXT_MUTED, 10);

    /* Center deck pile */
    int32_t remaining = DECK_SIZE - (int32_t)g_deck_top;
    if (remaining > 0) {
        if (remaining > 2) {
            cf_draw_rect(100, 58, 52, 72, CF_COLOR_BORDER, 1);
        }
        draw_card_face(96, 54, 52, 72, 0, 0);
        p = cf_str_append_u32(buf, 0, 64, (uint32_t)remaining);
        cf_draw_text(114, 130, buf, p, CF_COLOR_TEXT_MUTED, 10);
    } else {
        cf_draw_rect(96, 54, 52, 72, CF_COLOR_BG, 1);
        cf_draw_rect(96, 54, 52, 72, CF_COLOR_BORDER, 0);
        cf_draw_cstr(104, 86, "EMPTY", CF_COLOR_TEXT_MUTED, 9);
    }
    cf_draw_cstr(106, 40, "DECK", CF_COLOR_TEXT_MUTED, 9);

    /* Center discard / last card */
    cf_draw_cstr(174, 40, "PLAYED", CF_COLOR_TEXT_MUTED, 9);
    if (g_last_card < DECK_SIZE) {
        draw_card_face(172, 54, 52, 72, g_last_card, g_last_face_up);
    } else {
        cf_draw_rect(172, 54, 52, 72, CF_COLOR_BG, 1);
        cf_draw_rect(172, 54, 52, 72, CF_COLOR_BORDER, 0);
        cf_draw_cstr(182, 86, "NONE", CF_COLOR_TEXT_MUTED, 9);
    }

    /* Seat card counts on left/right margins */
    for (int32_t s = 0; s < g_seat_count; ++s) {
        int32_t sx = (s < 4) ? 16 : 244;
        int32_t sy = 44 + (s % 4) * 26;
        int32_t is_me = (s == g_local_seat);
        cf_draw_rect(sx, sy, 60, 20, is_me ? CF_COLOR_HIGHLIGHT : CF_COLOR_BG, 1);
        cf_draw_rect(sx, sy, 60, 20, is_me ? CF_COLOR_ACCENT : CF_COLOR_BORDER, 0);
        p = 0;
        p = cf_str_append_cstr(buf, p, 64, "S");
        p = cf_str_append_u32(buf, p, 64, (uint32_t)s);
        p = cf_str_append_cstr(buf, p, 64, ":");
        p = cf_str_append_u32(buf, p, 64, (uint32_t)g_seat_counts[s]);
        cf_draw_text(sx + 8, sy + 5, buf, p, is_me ? CF_COLOR_BG : CF_COLOR_TEXT, 10);
    }

    /* Local player's secret hand strictly from get_private_slice(local_seat, ...) */
    uint8_t hand[16];
    int32_t hand_len = cf_get_private_slice(g_local_seat, hand, 16);
    cf_draw_cstr(16, 152, "YOUR HAND:", CF_COLOR_ACCENT, 9);
    if (hand_len > 0) {
        int32_t show = hand_len > 7 ? 7 : hand_len;
        for (int32_t i = 0; i < show; ++i) {
            draw_card_face(84 + i * 32, 148, 28, 48, hand[i] % DECK_SIZE, 1);
        }
    } else {
        cf_draw_cstr(86, 152, "(no private slice)", CF_COLOR_TEXT_MUTED, 9);
    }

    /* Action buttons */
    draw_button(10, 211, 58, 22, "SHUFF", 0);
    draw_button(72, 211, 54, 22, "DEAL", 0);
    draw_button(130, 211, 56, 22, "DRAW", 1);
    draw_button(190, 211, 56, 22, "FLIP", 0);
    draw_button(250, 211, 60, 22, "PASS", 0);
}
