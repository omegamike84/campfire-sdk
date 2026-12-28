// SPDX-License-Identifier: Apache-2.0
#![no_std]

use core::panic::PanicInfo;
use core::ptr;

const IO_BUF_CAP: usize = 4096;
static mut IO_BUF: [u8; IO_BUF_CAP] = [0u8; IO_BUF_CAP];
static mut SEAT_COUNT: i32 = 0;
static mut LOCAL_SEAT: i32 = 0;
static mut DIE_VALUE: u32 = 1;

#[link(wasm_import_module = "campfire")]
extern "C" {
    fn clear(color_slot: i32);
    fn draw_rect(x: i32, y: i32, w: i32, h: i32, color_slot: i32, filled: i32);
    fn draw_circle(cx: i32, cy: i32, r: i32, color_slot: i32, filled: i32);
    #[allow(dead_code)]
    fn draw_line(x0: i32, y0: i32, x1: i32, y1: i32, color_slot: i32, thickness: i32);
    fn draw_text(x: i32, y: i32, ptr: *const u8, len: i32, color_slot: i32, size: i32);
    #[allow(dead_code)]
    fn draw_pixel(x: i32, y: i32, color_slot: i32);
    fn play_sfx(sfx_id: i32);
    fn emit_state(ptr: *const u8, len: i32);
    #[allow(dead_code)]
    fn get_private_slice(seat_index: i32, dst_ptr: *mut u8, max_len: i32) -> i32;
    fn get_rng_u32(index: u32) -> u32;
}

#[no_mangle]
pub extern "C" fn cf_io_buf() -> i32 {
    unsafe { ptr::addr_of_mut!(IO_BUF) as i32 }
}

#[no_mangle]
pub extern "C" fn cf_io_cap() -> i32 {
    IO_BUF_CAP as i32
}

#[no_mangle]
pub extern "C" fn cf_init(seat_count: i32, local_seat: i32) {
    unsafe {
        SEAT_COUNT = seat_count;
        LOCAL_SEAT = local_seat;
        DIE_VALUE = (get_rng_u32(0) % 6) + 1;
    }
}

#[no_mangle]
pub extern "C" fn cf_on_input(_ptr: *const u8, len: i32) {
    if len <= 0 {
        return;
    }
    unsafe {
        DIE_VALUE = (DIE_VALUE % 6) + 1;
        IO_BUF[0] = DIE_VALUE as u8;
        play_sfx(1);
        emit_state(ptr::addr_of!(IO_BUF) as *const u8, 1);
    }
}

#[no_mangle]
pub extern "C" fn cf_on_state_sync(ptr: *const u8, len: i32) {
    if len >= 1 && !ptr.is_null() {
        unsafe {
            DIE_VALUE = *ptr as u32;
        }
    }
}

#[no_mangle]
pub extern "C" fn cf_render() {
    let title = b"CAMPFIRE";
    unsafe {
        clear(0);
        draw_rect(16, 16, 224, 224, 1, 1);
        draw_rect(16, 16, 224, 224, 2, 0);
        draw_circle(128, 128, 36, 5, 1);
        draw_text(88, 36, title.as_ptr(), title.len() as i32, 3, 16);
    }
}

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    core::arch::wasm32::unreachable()
}
