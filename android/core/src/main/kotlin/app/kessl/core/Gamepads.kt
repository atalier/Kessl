package app.kessl.core

import android.content.Context
import android.hardware.input.InputManager
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.os.VibrationEffect
import android.os.Vibrator
import android.view.InputDevice
import android.view.KeyEvent
import android.view.MotionEvent
import kotlin.math.max
import kotlin.math.roundToInt

/**
 * Gamepads as gamepads on the host (a virtual Xbox 360 or DualShock 4 pad each, see the host's
 * input.rs): buttons, sticks and triggers as they are, the host game's vibration back.
 *
 * A gamepad here is a device with gamepad buttons and analog sticks: TV remotes, which often
 * declare gamepad keys or a joystick axis, are not. Main thread only.
 *
 * Select and Start pressed together call [onMenu] (the app's menu) instead of reaching the host.
 */
class Gamepads(context: Context, private val session: () -> Session?, private val onMenu: () -> Unit) :
    InputManager.InputDeviceListener {

    private class Pad(val id: Int, val deviceId: Int) {
        val buttons = BooleanArray(Native.PAD_BUTTONS)
        val axes = IntArray(Native.PAD_AXES)
        /** Analog triggers; without them, the L2/R2 keys pull the triggers fully. */
        var analogTriggers = false
        /** Right stick on Z/RZ (most pads), else RX/RY. */
        var rightOnZ = true
    }

    private val input = context.getSystemService(InputManager::class.java)
    private val pads = mutableMapOf<Int, Pad>() // by device id
    private var active = false
    /** Devices already logged as not being gamepads. */
    private val passedOver = mutableSetOf<Int>()

    companion object {
        const val MAX_PADS = 4

        fun isGamepad(device: InputDevice?): Boolean {
            if (device == null || device.isVirtual) return false
            val s = device.sources
            return s and InputDevice.SOURCE_GAMEPAD == InputDevice.SOURCE_GAMEPAD &&
                s and InputDevice.SOURCE_JOYSTICK == InputDevice.SOURCE_JOYSTICK &&
                device.getMotionRange(MotionEvent.AXIS_X, InputDevice.SOURCE_JOYSTICK) != null
        }

        private fun buttonOf(keyCode: Int): Int = when (keyCode) {
            KeyEvent.KEYCODE_BUTTON_A -> Native.PAD_A
            KeyEvent.KEYCODE_BUTTON_B -> Native.PAD_B
            KeyEvent.KEYCODE_BUTTON_X -> Native.PAD_X
            KeyEvent.KEYCODE_BUTTON_Y -> Native.PAD_Y
            KeyEvent.KEYCODE_BUTTON_SELECT, KeyEvent.KEYCODE_BACK -> Native.PAD_BACK
            KeyEvent.KEYCODE_BUTTON_MODE -> Native.PAD_GUIDE
            KeyEvent.KEYCODE_BUTTON_START -> Native.PAD_START
            KeyEvent.KEYCODE_BUTTON_THUMBL -> Native.PAD_LEFT_STICK
            KeyEvent.KEYCODE_BUTTON_THUMBR -> Native.PAD_RIGHT_STICK
            KeyEvent.KEYCODE_BUTTON_L1 -> Native.PAD_LEFT_SHOULDER
            KeyEvent.KEYCODE_BUTTON_R1 -> Native.PAD_RIGHT_SHOULDER
            KeyEvent.KEYCODE_DPAD_UP -> Native.PAD_DPAD_UP
            KeyEvent.KEYCODE_DPAD_DOWN -> Native.PAD_DPAD_DOWN
            KeyEvent.KEYCODE_DPAD_LEFT -> Native.PAD_DPAD_LEFT
            KeyEvent.KEYCODE_DPAD_RIGHT -> Native.PAD_DPAD_RIGHT
            else -> -1
        }
    }

    /** The host's input is ready: plugs the gamepads present (and those that come later). */
    fun start() {
        if (active) return
        active = true
        input.registerInputDeviceListener(this, Handler(Looper.getMainLooper()))
        input.inputDeviceIds.forEach { onInputDeviceAdded(it) }
    }

    /** Unplugs every pad (the session ends, or gamepads drive the mouse again). */
    fun stop() {
        if (!active) return
        active = false
        input.unregisterInputDeviceListener(this)
        for (pad in pads.values) {
            vibrate(pad, 0, 0)
            session()?.gamepadUnplug(pad.id)
        }
        pads.clear()
    }

    override fun onInputDeviceAdded(deviceId: Int) {
        if (!active || deviceId in pads) return
        val device = InputDevice.getDevice(deviceId) ?: return
        if (!isGamepad(device)) {
            // for "my gamepad does nothing": what this device says it is
            if (!device.isVirtual && deviceId !in passedOver) {
                passedOver += deviceId
                val axes = device.motionRanges.joinToString { MotionEvent.axisToString(it.axis) }
                android.util.Log.i("kessl", "not a gamepad: ${device.name} (sources ${"%08x".format(device.sources)}, axes $axes)")
            }
            return
        }
        val id = (0 until MAX_PADS).firstOrNull { free -> pads.values.none { it.id == free } } ?: return
        val pad = Pad(id, deviceId).apply {
            analogTriggers = device.getMotionRange(MotionEvent.AXIS_LTRIGGER) != null ||
                device.getMotionRange(MotionEvent.AXIS_BRAKE) != null
            rightOnZ = device.getMotionRange(MotionEvent.AXIS_Z) != null
        }
        pads[deviceId] = pad
        android.util.Log.i("kessl", "gamepad ${device.name} (${"%04x:%04x".format(device.vendorId, device.productId)}) → pad $id")
        session()?.gamepadPlug(id, device.vendorId, device.productId)
    }

    override fun onInputDeviceRemoved(deviceId: Int) {
        val pad = pads.remove(deviceId) ?: return
        android.util.Log.i("kessl", "gamepad of pad ${pad.id} gone")
        session()?.gamepadUnplug(pad.id)
    }

    override fun onInputDeviceChanged(deviceId: Int) {}

    private fun padOf(device: InputDevice?): Pad? {
        if (!active || device == null) return null
        if (device.id !in pads) onInputDeviceAdded(device.id)
        return pads[device.id]
    }

    private fun setButton(pad: Pad, button: Int, pressed: Boolean) {
        if (pad.buttons[button] == pressed) return
        pad.buttons[button] = pressed
        session()?.gamepadButton(pad.id, button, pressed)
    }

    private fun setAxis(pad: Pad, axis: Int, value: Int) {
        if (pad.axes[axis] == value) return
        pad.axes[axis] = value
        session()?.gamepadAxis(pad.id, axis, value)
    }

    /** A key of a gamepad: returns whether it was one. */
    fun onKey(event: KeyEvent): Boolean {
        val pad = padOf(event.device) ?: return false
        val down = event.action == KeyEvent.ACTION_DOWN
        if (event.repeatCount > 0) return true
        when (event.keyCode) {
            KeyEvent.KEYCODE_BUTTON_L2 -> if (!pad.analogTriggers) setAxis(pad, Native.AXIS_LEFT_TRIGGER, if (down) 32767 else 0)
            KeyEvent.KEYCODE_BUTTON_R2 -> if (!pad.analogTriggers) setAxis(pad, Native.AXIS_RIGHT_TRIGGER, if (down) 32767 else 0)
            else -> {
                val button = buttonOf(event.keyCode)
                if (button < 0) return true // other keys of a gamepad: not for the host, not for the app either
                setButton(pad, button, down)
                if (down && pad.buttons[Native.PAD_BACK] && pad.buttons[Native.PAD_START]) {
                    // the menu chord: the game does not see it
                    setButton(pad, Native.PAD_BACK, false)
                    setButton(pad, Native.PAD_START, false)
                    onMenu()
                }
            }
        }
        return true
    }

    private fun stick(v: Float) = (v * 32767f).roundToInt().coerceIn(-32768, 32767)
    private fun trigger(v: Float) = (v * 32767f).roundToInt().coerceIn(0, 32767)

    /** Sticks, triggers and hat of a gamepad: returns whether it was one. */
    fun onMotion(event: MotionEvent): Boolean {
        if (!event.isFromSource(InputDevice.SOURCE_JOYSTICK) || event.actionMasked != MotionEvent.ACTION_MOVE) return false
        val pad = padOf(event.device) ?: return false
        fun axis(a: Int) = event.getAxisValue(a)
        setAxis(pad, Native.AXIS_LEFT_X, stick(axis(MotionEvent.AXIS_X)))
        setAxis(pad, Native.AXIS_LEFT_Y, stick(axis(MotionEvent.AXIS_Y)))
        val (rx, ry) = if (pad.rightOnZ) MotionEvent.AXIS_Z to MotionEvent.AXIS_RZ else MotionEvent.AXIS_RX to MotionEvent.AXIS_RY
        setAxis(pad, Native.AXIS_RIGHT_X, stick(axis(rx)))
        setAxis(pad, Native.AXIS_RIGHT_Y, stick(axis(ry)))
        if (pad.analogTriggers) {
            setAxis(pad, Native.AXIS_LEFT_TRIGGER, trigger(max(axis(MotionEvent.AXIS_LTRIGGER), axis(MotionEvent.AXIS_BRAKE))))
            setAxis(pad, Native.AXIS_RIGHT_TRIGGER, trigger(max(axis(MotionEvent.AXIS_RTRIGGER), axis(MotionEvent.AXIS_GAS))))
        }
        // a D-pad reported as a hat
        val hx = axis(MotionEvent.AXIS_HAT_X)
        val hy = axis(MotionEvent.AXIS_HAT_Y)
        setButton(pad, Native.PAD_DPAD_LEFT, hx < -0.5f)
        setButton(pad, Native.PAD_DPAD_RIGHT, hx > 0.5f)
        setButton(pad, Native.PAD_DPAD_UP, hy < -0.5f)
        setButton(pad, Native.PAD_DPAD_DOWN, hy > 0.5f)
        return true
    }

    /** The app lost the focus or shows its menu: the pads stay plugged, at rest. */
    fun releaseAll() {
        for (pad in pads.values) {
            for (b in 0 until Native.PAD_BUTTONS) setButton(pad, b, false)
            for (a in 0 until Native.PAD_AXES) setAxis(pad, a, 0)
            vibrate(pad, 0, 0)
        }
    }

    /** The host's game makes pad [id] vibrate (0, 0 stops). */
    fun rumble(id: Int, large: Int, small: Int) {
        pads.values.firstOrNull { it.id == id }?.let { vibrate(it, large, small) }
    }

    private fun vibrate(pad: Pad, large: Int, small: Int) {
        val device = InputDevice.getDevice(pad.deviceId) ?: return
        val vibrator: Vibrator = if (Build.VERSION.SDK_INT >= 31) device.vibratorManager.defaultVibrator else @Suppress("DEPRECATION") device.vibrator
        if (!vibrator.hasVibrator()) return
        if (large == 0 && small == 0) {
            vibrator.cancel()
            return
        }
        // one motor here: the stronger of the two; until the game says otherwise (at most 10 s)
        val amplitude = if (vibrator.hasAmplitudeControl()) (max(large, small) / 257).coerceIn(1, 255) else VibrationEffect.DEFAULT_AMPLITUDE
        vibrator.vibrate(VibrationEffect.createOneShot(10_000, amplitude))
    }
}
