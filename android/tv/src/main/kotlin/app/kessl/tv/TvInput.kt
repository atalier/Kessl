package app.kessl.tv

import android.graphics.RectF
import android.os.SystemClock
import android.view.Choreographer
import android.view.InputDevice
import android.view.KeyEvent
import android.view.MotionEvent
import app.kessl.core.Keys
import app.kessl.core.Native
import app.kessl.core.Session
import kotlin.math.abs
import kotlin.math.min
import kotlin.math.sign

/**
 * TV input → host keyboard and mouse.
 *
 * Remote: in [Mode.POINTER] the D-pad moves a pointer (faster the longer it is held), OK
 * clicks (hold it to drag), Menu right-clicks, channel/page keys scroll. In [Mode.KEYS] the
 * D-pad and OK are the arrow keys and Enter. Back opens the session menu (see
 * [StreamActivity]).
 *
 * Gamepad (when gamepads are not sent as controllers, see [app.kessl.core.Gamepads]): left
 * stick moves the pointer, right stick scrolls, A clicks, B right-clicks, X is Enter, Select is
 * Esc, the D-pad gives arrow keys; Y and Start are for [StreamActivity].
 * Hardware keyboards and mice go to the host as they are.
 */
class TvInput(private val listener: Listener) {
    enum class Mode { POINTER, KEYS }

    interface Listener {
        val session: Session?
        /** Where the video is on screen (px), and the host display it shows. */
        val video: RectF
        val hostWidth: Int
        val hostHeight: Int
        val displayId: Int
        /** The pointer moved: redraw it at this screen position. */
        fun pointerMoved(screenX: Float, screenY: Float)
    }

    var mode = Mode.POINTER

    /** Pointer position in host pixels. */
    var hostX = 0f
        private set
    var hostY = 0f
        private set

    private val heldDirections = mutableSetOf<Int>()
    private var heldSince = 0L
    private var stickX = 0f
    private var stickY = 0f
    private var scrollX = 0f
    private var scrollY = 0f
    private var scrollAccX = 0f
    private var scrollAccY = 0f
    private var hatX = 0
    private var hatY = 0
    private var ticking = false

    private val tick = object : Choreographer.FrameCallback {
        override fun doFrame(frameTimeNanos: Long) {
            ticking = false
            step()
            if (heldDirections.isNotEmpty() || stickX != 0f || stickY != 0f || scrollX != 0f || scrollY != 0f) schedule()
        }
    }

    private fun schedule() {
        if (!ticking) {
            ticking = true
            Choreographer.getInstance().postFrameCallback(tick)
        }
    }

    /** Positions this device sent in the last second (uptime ms, x, y): their echoes. */
    private val sent = ArrayDeque<Triple<Long, Int, Int>>()
    /** Someone at the computer moves the pointer: until then (uptime ms), they have it. */
    private var hostWinsUntil = 0L
    private var placed = false

    /** Shows the pointer once the video starts: where the host has it, or in the middle. */
    fun place() {
        if (!placed) {
            hostX = listener.hostWidth / 2f
            hostY = listener.hostHeight / 2f
        }
        drawPointer()
    }

    /**
     * The host pointer moved. Our own moves come back this way, a little late: ignore them.
     * Any other move is someone at the computer (or an application): follow it, and they win,
     * this device does not move the pointer until they have left it alone for half a second.
     */
    fun follow(x: Int, y: Int) {
        val now = SystemClock.uptimeMillis()
        while (sent.isNotEmpty() && now - sent.first().first > 1000) sent.removeFirst()
        if (sent.any { abs(it.second - x) <= 3 && abs(it.third - y) <= 3 }) return
        hostWinsUntil = now + 500
        hostX = x.toFloat().coerceIn(0f, (listener.hostWidth - 1).toFloat().coerceAtLeast(0f))
        hostY = y.toFloat().coerceIn(0f, (listener.hostHeight - 1).toFloat().coerceAtLeast(0f))
        placed = true
        drawPointer()
    }

    /** Host pixels per screen pixel. */
    private fun scale(): Float {
        val v = listener.video
        return if (v.width() > 0) listener.hostWidth / v.width() else 1f
    }

    /** The person at the computer is moving the pointer: this device leaves it alone. */
    private fun hostHasPointer() = SystemClock.uptimeMillis() < hostWinsUntil

    private fun moveBy(screenDx: Float, screenDy: Float) {
        if (hostHasPointer()) return
        val s = scale()
        hostX = (hostX + screenDx * s).coerceIn(0f, (listener.hostWidth - 1).toFloat().coerceAtLeast(0f))
        hostY = (hostY + screenDy * s).coerceIn(0f, (listener.hostHeight - 1).toFloat().coerceAtLeast(0f))
        sendPosition()
    }

    private fun sendPosition() {
        placed = true
        val (x, y) = hostX.toInt() to hostY.toInt()
        sent.addLast(Triple(SystemClock.uptimeMillis(), x, y))
        if (sent.size > 256) sent.removeFirst()
        listener.session?.mousePosition(listener.displayId, x, y)
        drawPointer()
    }

    private fun drawPointer() {
        val v = listener.video
        val s = scale()
        listener.pointerMoved(v.left + hostX / s, v.top + hostY / s)
    }

    /** One frame of held D-pad directions and sticks. */
    private fun step() {
        if (heldDirections.isNotEmpty()) {
            // screen px per frame: precise at first, across the screen in about a second after
            val held = (System.nanoTime() - heldSince) / 1_000_000f
            val speed = min(2f + held / 40f, 40f)
            var dx = 0f
            var dy = 0f
            if (KeyEvent.KEYCODE_DPAD_LEFT in heldDirections) dx -= speed
            if (KeyEvent.KEYCODE_DPAD_RIGHT in heldDirections) dx += speed
            if (KeyEvent.KEYCODE_DPAD_UP in heldDirections) dy -= speed
            if (KeyEvent.KEYCODE_DPAD_DOWN in heldDirections) dy += speed
            moveBy(dx, dy)
        }
        if (stickX != 0f || stickY != 0f) {
            // quadratic response: fine moves near the center
            moveBy(stickX * abs(stickX) * 30f, stickY * abs(stickY) * 30f)
        }
        if (scrollX != 0f || scrollY != 0f) {
            scrollAccX += scrollX * 0.25f
            scrollAccY += scrollY * 0.25f
            val nx = scrollAccX.toInt()
            val ny = scrollAccY.toInt()
            if (nx != 0 || ny != 0) {
                listener.session?.mouseWheel(nx.toFloat(), ny.toFloat())
                scrollAccX -= nx
                scrollAccY -= ny
            }
        }
    }

    private fun isGamepad(event: KeyEvent) =
        event.isFromSource(InputDevice.SOURCE_GAMEPAD) || event.isFromSource(InputDevice.SOURCE_JOYSTICK)

    private fun isFullKeyboard(event: KeyEvent) =
        event.device?.keyboardType == InputDevice.KEYBOARD_TYPE_ALPHABETIC && !event.device.isVirtual

    private fun isDirection(keyCode: Int) = keyCode == KeyEvent.KEYCODE_DPAD_UP || keyCode == KeyEvent.KEYCODE_DPAD_DOWN ||
        keyCode == KeyEvent.KEYCODE_DPAD_LEFT || keyCode == KeyEvent.KEYCODE_DPAD_RIGHT

    /** A key for the host; returns whether it was used. */
    fun onKey(event: KeyEvent): Boolean {
        val session = listener.session ?: return false
        val down = event.action == KeyEvent.ACTION_DOWN
        val code = event.keyCode

        if (isFullKeyboard(event) && !isGamepad(event)) {
            val scancode = Native.linuxKeyToScancode(event.scanCode).takeIf { it > 0 } ?: Keys.fromKeyCode(code)
            if (scancode <= 0) return false
            session.key(scancode, down)
            return true
        }

        if (isGamepad(event)) {
            when (code) {
                KeyEvent.KEYCODE_BUTTON_A -> button(Native.BUTTON_LEFT, event)
                KeyEvent.KEYCODE_BUTTON_B -> button(Native.BUTTON_RIGHT, event)
                KeyEvent.KEYCODE_BUTTON_X -> key(Keys.ENTER, event)
                KeyEvent.KEYCODE_BUTTON_SELECT -> key(Keys.ESC, event)
                KeyEvent.KEYCODE_BUTTON_L1 -> key(Keys.PAGE_UP, event)
                KeyEvent.KEYCODE_BUTTON_R1 -> key(Keys.PAGE_DOWN, event)
                else -> {
                    val scancode = Keys.fromKeyCode(code)
                    if (scancode <= 0) return false
                    key(scancode, event)
                }
            }
            return true
        }

        // the remote
        when {
            mode == Mode.POINTER && isDirection(code) -> {
                if (down) {
                    if (heldDirections.isEmpty()) heldSince = System.nanoTime()
                    if (heldDirections.add(code)) {
                        step()
                        schedule()
                    }
                } else {
                    heldDirections.remove(code)
                }
            }
            mode == Mode.POINTER && (code == KeyEvent.KEYCODE_DPAD_CENTER || code == KeyEvent.KEYCODE_ENTER) ->
                button(Native.BUTTON_LEFT, event)
            code == KeyEvent.KEYCODE_MENU -> button(Native.BUTTON_RIGHT, event)
            code == KeyEvent.KEYCODE_CHANNEL_UP || code == KeyEvent.KEYCODE_PAGE_UP -> {
                if (down) session.mouseWheel(0f, -1f)
            }
            code == KeyEvent.KEYCODE_CHANNEL_DOWN || code == KeyEvent.KEYCODE_PAGE_DOWN -> {
                if (down) session.mouseWheel(0f, 1f)
            }
            else -> {
                val scancode = Keys.fromKeyCode(code)
                if (scancode > 0) {
                    key(scancode, event)
                } else {
                    // letters from keyboards without scan codes (virtual ones, phone remote apps)
                    val char = event.unicodeChar
                    if (char == 0) return false
                    if (down) session.text(String(Character.toChars(char)))
                }
            }
        }
        return true
    }

    private fun key(scancode: Int, event: KeyEvent) {
        listener.session?.key(scancode, event.action == KeyEvent.ACTION_DOWN)
    }

    private fun button(button: Int, event: KeyEvent) {
        if (event.repeatCount > 0) return
        listener.session?.mouseButton(button, event.action == KeyEvent.ACTION_DOWN)
    }

    private fun deadzone(v: Float) = if (abs(v) < 0.15f) 0f else (v - 0.15f * sign(v)) / 0.85f

    /** Sticks, hats and mice; returns whether it was used. */
    fun onMotion(event: MotionEvent): Boolean {
        val session = listener.session ?: return false
        if (event.isFromSource(InputDevice.SOURCE_JOYSTICK) && event.action == MotionEvent.ACTION_MOVE) {
            stickX = deadzone(event.getAxisValue(MotionEvent.AXIS_X))
            stickY = deadzone(event.getAxisValue(MotionEvent.AXIS_Y))
            scrollX = deadzone(event.getAxisValue(MotionEvent.AXIS_Z))
            scrollY = deadzone(event.getAxisValue(MotionEvent.AXIS_RZ))
            // a D-pad reported as a hat: arrow keys
            val hx = event.getAxisValue(MotionEvent.AXIS_HAT_X).toInt()
            val hy = event.getAxisValue(MotionEvent.AXIS_HAT_Y).toInt()
            if (hx != hatX) {
                if (hatX != 0) session.key(if (hatX < 0) Keys.LEFT else Keys.RIGHT, false)
                if (hx != 0) session.key(if (hx < 0) Keys.LEFT else Keys.RIGHT, true)
                hatX = hx
            }
            if (hy != hatY) {
                if (hatY != 0) session.key(if (hatY < 0) Keys.UP else Keys.DOWN, false)
                if (hy != 0) session.key(if (hy < 0) Keys.UP else Keys.DOWN, true)
                hatY = hy
            }
            schedule()
            return true
        }
        if (event.isFromSource(InputDevice.SOURCE_MOUSE)) {
            when (event.actionMasked) {
                MotionEvent.ACTION_HOVER_MOVE, MotionEvent.ACTION_MOVE -> moveTo(event.x, event.y)
                MotionEvent.ACTION_BUTTON_PRESS, MotionEvent.ACTION_BUTTON_RELEASE -> {
                    moveTo(event.x, event.y)
                    mouseButton(event.actionButton)?.let { session.mouseButton(it, event.actionMasked == MotionEvent.ACTION_BUTTON_PRESS) }
                }
                MotionEvent.ACTION_SCROLL -> session.mouseWheel(
                    event.getAxisValue(MotionEvent.AXIS_HSCROLL),
                    -event.getAxisValue(MotionEvent.AXIS_VSCROLL),
                )
                else -> return false
            }
            return true
        }
        return false
    }

    /** A mouse at a screen position. */
    private fun moveTo(screenX: Float, screenY: Float) {
        if (hostHasPointer()) return
        val v = listener.video
        val s = scale()
        hostX = ((screenX - v.left) * s).coerceIn(0f, (listener.hostWidth - 1).toFloat().coerceAtLeast(0f))
        hostY = ((screenY - v.top) * s).coerceIn(0f, (listener.hostHeight - 1).toFloat().coerceAtLeast(0f))
        sendPosition()
    }

    private fun mouseButton(actionButton: Int): Int? = when (actionButton) {
        MotionEvent.BUTTON_PRIMARY -> Native.BUTTON_LEFT
        MotionEvent.BUTTON_SECONDARY -> Native.BUTTON_RIGHT
        MotionEvent.BUTTON_TERTIARY -> Native.BUTTON_MIDDLE
        MotionEvent.BUTTON_BACK -> Native.BUTTON_BACK
        MotionEvent.BUTTON_FORWARD -> Native.BUTTON_FORWARD
        else -> null
    }

    /** The app lost the focus, or the menu opened: nothing stays held. */
    fun releaseAll() {
        heldDirections.clear()
        stickX = 0f
        stickY = 0f
        scrollX = 0f
        scrollY = 0f
        hatX = 0
        hatY = 0
        listener.session?.releaseAll()
    }
}
