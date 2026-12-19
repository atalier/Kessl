package app.kessl.core

import android.view.KeyEvent

/**
 * Set 1 scancodes (what the host injects), 0xE0xx for extended keys, and the Android key
 * codes that have one, for keys from remotes and gamepads (hardware keyboards go through
 * [Native.linuxKeyToScancode] with their own scan codes).
 */
object Keys {
    const val ESC = 0x01
    const val BACKSPACE = 0x0E
    const val TAB = 0x0F
    const val ENTER = 0x1C
    const val LCTRL = 0x1D
    const val LSHIFT = 0x2A
    const val LALT = 0x38
    const val SPACE = 0x39
    const val F4 = 0x3E
    const val HOME = 0xE047
    const val UP = 0xE048
    const val PAGE_UP = 0xE049
    const val LEFT = 0xE04B
    const val RIGHT = 0xE04D
    const val END = 0xE04F
    const val DOWN = 0xE050
    const val PAGE_DOWN = 0xE051
    const val DELETE = 0xE053
    const val LWIN = 0xE05B

    private val digits = intArrayOf(0x0B, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A)

    /** The scancode of an Android key code, for keys that have an obvious one (-1: none). */
    fun fromKeyCode(keyCode: Int): Int = when (keyCode) {
        in KeyEvent.KEYCODE_0..KeyEvent.KEYCODE_9 -> digits[keyCode - KeyEvent.KEYCODE_0]
        KeyEvent.KEYCODE_DPAD_UP -> UP
        KeyEvent.KEYCODE_DPAD_DOWN -> DOWN
        KeyEvent.KEYCODE_DPAD_LEFT -> LEFT
        KeyEvent.KEYCODE_DPAD_RIGHT -> RIGHT
        KeyEvent.KEYCODE_DPAD_CENTER, KeyEvent.KEYCODE_ENTER, KeyEvent.KEYCODE_NUMPAD_ENTER -> ENTER
        KeyEvent.KEYCODE_ESCAPE -> ESC
        KeyEvent.KEYCODE_DEL -> BACKSPACE
        KeyEvent.KEYCODE_FORWARD_DEL -> DELETE
        KeyEvent.KEYCODE_TAB -> TAB
        KeyEvent.KEYCODE_SPACE -> SPACE
        KeyEvent.KEYCODE_PAGE_UP -> PAGE_UP
        KeyEvent.KEYCODE_PAGE_DOWN -> PAGE_DOWN
        KeyEvent.KEYCODE_MOVE_HOME -> HOME
        KeyEvent.KEYCODE_MOVE_END -> END
        else -> -1
    }
}
