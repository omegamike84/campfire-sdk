// SPDX-License-Identifier: Apache-2.0
package main

import "unsafe"

const ioBufCap = 4096

var (
	ioBuf     [ioBufCap]byte
	seatCount int32
	localSeat int32
	dieValue  uint32 = 1
)

//go:wasmimport campfire clear
func hostClear(colorSlot int32)

//go:wasmimport campfire draw_rect
func hostDrawRect(x, y, w, h, colorSlot, filled int32)

//go:wasmimport campfire draw_circle
func hostDrawCircle(cx, cy, r, colorSlot, filled int32)

//go:wasmimport campfire draw_line
func hostDrawLine(x0, y0, x1, y1, colorSlot, thickness int32)

//go:wasmimport campfire draw_text
func hostDrawText(x, y int32, ptr unsafe.Pointer, length, colorSlot, size int32)

//go:wasmimport campfire draw_pixel
func hostDrawPixel(x, y, colorSlot int32)

//go:wasmimport campfire play_sfx
func hostPlaySfx(sfxID int32)

//go:wasmimport campfire emit_state
func hostEmitState(ptr unsafe.Pointer, length int32)

//go:wasmimport campfire get_private_slice
func hostGetPrivateSlice(seatIndex int32, dstPtr unsafe.Pointer, maxLen int32) int32

//go:wasmimport campfire get_rng_u32
func hostGetRngU32(index uint32) uint32

//export cf_io_buf
func cfIoBuf() int32 {
	return int32(uintptr(unsafe.Pointer(&ioBuf[0])))
}

//export cf_io_cap
func cfIoCap() int32 {
	return ioBufCap
}

//export cf_init
func cfInit(seats, seat int32) {
	seatCount = seats
	localSeat = seat
	dieValue = (hostGetRngU32(0) % 6) + 1
}

//export cf_on_input
func cfOnInput(ptr unsafe.Pointer, length int32) {
	_ = ptr
	if length <= 0 {
		return
	}
	dieValue = (dieValue % 6) + 1
	ioBuf[0] = byte(dieValue)
	hostPlaySfx(1)
	hostEmitState(unsafe.Pointer(&ioBuf[0]), 1)
}

//export cf_on_state_sync
func cfOnStateSync(ptr unsafe.Pointer, length int32) {
	if length >= 1 && ptr != nil {
		b := (*[1]byte)(ptr)
		dieValue = uint32(b[0])
	}
}

//export cf_render
func cfRender() {
	title := []byte("CAMPFIRE")
	hostClear(0)
	hostDrawRect(16, 16, 224, 224, 1, 1)
	hostDrawRect(16, 16, 224, 224, 2, 0)
	hostDrawCircle(128, 128, 36, 5, 1)
	hostDrawText(88, 36, unsafe.Pointer(&title[0]), int32(len(title)), 3, 16)
}

func main() {}
