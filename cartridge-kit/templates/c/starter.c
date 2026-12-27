/* SPDX-License-Identifier: Apache-2.0 */
#include "campfire_cart.h"

#define IO_BUF_CAP 4096

static uint8_t g_io_buf[IO_BUF_CAP];
static int32_t g_seat_count = 0;
static int32_t g_local_seat = 0;
static uint32_t g_counter = 0;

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
    g_seat_count = seat_count;
    g_local_seat = local_seat;
    g_counter = cf_get_rng_u32(0) % 6u + 1u;
}

CF_EXPORT("cf_on_input")
void cf_on_input(const uint8_t *ptr, int32_t len) {
    (void)ptr;
    if (len > 0) {
        g_counter = (g_counter % 6u) + 1u;
        g_io_buf[0] = (uint8_t)g_counter;
        cf_play_sfx(1);
        cf_emit_state(g_io_buf, 1);
    }
}

CF_EXPORT("cf_on_state_sync")
void cf_on_state_sync(const uint8_t *ptr, int32_t len) {
    if (len >= 1) {
        g_counter = ptr[0];
    }
}

CF_EXPORT("cf_render")
void cf_render(void) {
    static const uint8_t title[] = "CAMPFIRE";
    cf_clear(CF_COLOR_BG);
    cf_draw_rect(16, 16, 224, 224, CF_COLOR_SURFACE_ALT, 1);
    cf_draw_rect(16, 16, 224, 224, CF_COLOR_BORDER, 0);
    cf_draw_circle(128, 128, 36, CF_COLOR_ACCENT, 1);
    cf_draw_text(88, 36, title, (int32_t)(sizeof(title) - 1), CF_COLOR_TEXT, 16);
}
