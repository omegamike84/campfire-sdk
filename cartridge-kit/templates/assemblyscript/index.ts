// SPDX-License-Identifier: Apache-2.0
// Campfire .cfcart AssemblyScript starter template.

@external("campfire", "clear")
declare function clear(colorSlot: i32): void;

@external("campfire", "draw_rect")
declare function draw_rect(x: i32, y: i32, w: i32, h: i32, colorSlot: i32, filled: i32): void;

@external("campfire", "draw_circle")
declare function draw_circle(cx: i32, cy: i32, r: i32, colorSlot: i32, filled: i32): void;

@external("campfire", "draw_line")
declare function draw_line(x0: i32, y0: i32, x1: i32, y1: i32, colorSlot: i32, thickness: i32): void;

@external("campfire", "draw_text")
declare function draw_text(x: i32, y: i32, ptr: i32, len: i32, colorSlot: i32, size: i32): void;

@external("campfire", "draw_pixel")
declare function draw_pixel(x: i32, y: i32, colorSlot: i32): void;

@external("campfire", "play_sfx")
declare function play_sfx(sfxId: i32): void;

@external("campfire", "emit_state")
declare function emit_state(ptr: i32, len: i32): void;

@external("campfire", "get_private_slice")
declare function get_private_slice(seatIndex: i32, dstPtr: i32, maxLen: i32): i32;

@external("campfire", "get_rng_u32")
declare function get_rng_u32(index: u32): u32;

const IO_BUF_CAP: i32 = 4096;
const IO_BUF_PTR: usize = memory.data(IO_BUF_CAP);
const TITLE_PTR: usize = memory.data<u8>([0x43, 0x41, 0x4d, 0x50, 0x46, 0x49, 0x52, 0x45]); // "CAMPFIRE"

let seatCount: i32 = 0;
let localSeat: i32 = 0;
let dieValue: u32 = 1;

export function cf_io_buf(): i32 {
  return IO_BUF_PTR as i32;
}

export function cf_io_cap(): i32 {
  return IO_BUF_CAP;
}

export function cf_init(seats: i32, seat: i32): void {
  seatCount = seats;
  localSeat = seat;
  dieValue = (get_rng_u32(0) % 6) + 1;
}

export function cf_on_input(_ptr: i32, len: i32): void {
  if (len <= 0) return;
  dieValue = (dieValue % 6) + 1;
  store<u8>(IO_BUF_PTR, dieValue as u8);
  play_sfx(1);
  emit_state(IO_BUF_PTR as i32, 1);
}

export function cf_on_state_sync(ptr: i32, len: i32): void {
  if (len >= 1) {
    dieValue = load<u8>(ptr as usize) as u32;
  }
}

export function cf_render(): void {
  clear(0);
  draw_rect(16, 16, 224, 224, 1, 1);
  draw_rect(16, 16, 224, 224, 2, 0);
  draw_circle(128, 128, 36, 5, 1);
  draw_text(88, 36, TITLE_PTR as i32, 8, 3, 16);
}
