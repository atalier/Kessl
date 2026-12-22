package app.kessl.core

import android.view.Surface

/**
 * The Rust library (crates/kessl-android). A session is a handle from [start]; use it through
 * [Session], which never calls a stopped session.
 */
object Native {
    init {
        System.loadLibrary("kessl")
        init()
    }

    const val CODEC_H264 = 0
    const val CODEC_HEVC = 1

    const val BUTTON_LEFT = 0
    const val BUTTON_RIGHT = 1
    const val BUTTON_MIDDLE = 2
    const val BUTTON_BACK = 3
    const val BUTTON_FORWARD = 4

    // gamepad buttons and axes: kynput's order
    const val PAD_A = 0
    const val PAD_B = 1
    const val PAD_X = 2
    const val PAD_Y = 3
    const val PAD_BACK = 4
    const val PAD_GUIDE = 5
    const val PAD_START = 6
    const val PAD_LEFT_STICK = 7
    const val PAD_RIGHT_STICK = 8
    const val PAD_LEFT_SHOULDER = 9
    const val PAD_RIGHT_SHOULDER = 10
    const val PAD_DPAD_UP = 11
    const val PAD_DPAD_DOWN = 12
    const val PAD_DPAD_LEFT = 13
    const val PAD_DPAD_RIGHT = 14
    const val PAD_BUTTONS = 15

    const val AXIS_LEFT_X = 0
    const val AXIS_LEFT_Y = 1
    const val AXIS_RIGHT_X = 2
    const val AXIS_RIGHT_Y = 3
    const val AXIS_LEFT_TRIGGER = 4
    const val AXIS_RIGHT_TRIGGER = 5
    const val PAD_AXES = 6

    @JvmStatic private external fun init()

    /**
     * [target]: a share link, or a computer of the account (see [Account.target]).
     * Throws IllegalArgumentException (bad link, no window...).
     */
    @JvmStatic external fun start(
        target: String,
        clientName: String,
        codecs: IntArray,
        bitrateKbps: Int,
        maxFps: Int,
        input: Boolean,
        muted: Boolean,
        surface: Surface,
    ): Long

    @JvmStatic external fun stop(handle: Long)
    @JvmStatic external fun pollEvents(handle: Long): String?
    @JvmStatic external fun stats(handle: Long): String?
    @JvmStatic external fun setBitrate(handle: Long, kbps: Int)
    @JvmStatic external fun setMuted(handle: Long, muted: Boolean)
    @JvmStatic external fun cursorPng(handle: Long): ByteArray?
    @JvmStatic external fun key(handle: Long, scancode: Int, pressed: Boolean)
    @JvmStatic external fun text(handle: Long, text: String)
    @JvmStatic external fun mouseMove(handle: Long, dx: Int, dy: Int)
    @JvmStatic external fun mousePosition(handle: Long, displayId: Int, x: Int, y: Int)
    @JvmStatic external fun mouseButton(handle: Long, button: Int, pressed: Boolean)
    @JvmStatic external fun mouseWheel(handle: Long, dx: Float, dy: Float)
    @JvmStatic external fun releaseAll(handle: Long)
    /** Gamepad [id] (0..15) appeared; vendor/product: USB ids, 0 if unknown. */
    @JvmStatic external fun gamepadPlug(handle: Long, id: Int, vendorId: Int, productId: Int)
    @JvmStatic external fun gamepadUnplug(handle: Long, id: Int)
    @JvmStatic external fun gamepadButton(handle: Long, id: Int, button: Int, pressed: Boolean)
    /** Sticks -32768..32767 (Y down), triggers 0..32767. */
    @JvmStatic external fun gamepadAxis(handle: Long, id: Int, axis: Int, value: Int)
    @JvmStatic external fun linuxKeyToScancode(code: Int): Int
    /** The computers this network shows, as JSON (null: cannot look). Blocks about 1.5 s. */
    @JvmStatic external fun discover(): String?
    /** QR code modules row by row (true: dark), a square; throws IllegalArgumentException if too long. */
    @JvmStatic external fun qrCode(text: String): BooleanArray
}
