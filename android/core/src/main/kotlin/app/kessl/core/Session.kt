package app.kessl.core

import android.view.Surface
import org.json.JSONArray
import org.json.JSONObject

/** Host display, as the host describes it. */
data class HostDisplay(val id: Int, val name: String, val width: Int, val height: Int, val refreshHz: Int, val primary: Boolean)

/** A video stream from the host. */
data class StreamInfo(val streamId: Int, val displayId: Int, val codec: String, val width: Int, val height: Int, val fps: Int)

/** One second of the stream on screen. */
data class StreamStats(
    val fps: Double,
    val mbps: Double,
    val encodeMs: Double,
    val decodeMs: Double,
    val rttMs: Double,
    val lost: Long,
    val latencyMs: Double,
)

sealed interface SessionEvent {
    data class Connected(val host: String, val relayed: Boolean, val displays: List<HostDisplay>) : SessionEvent
    data class Stream(val info: StreamInfo) : SessionEvent
    data class Decoder(val streamId: Int, val name: String) : SessionEvent
    data class DecoderFailed(val error: String) : SessionEvent
    data class StreamEnded(val streamId: Int) : SessionEvent
    data class DisplayError(val displayId: Int, val reason: String) : SessionEvent
    data class Displays(val displays: List<HostDisplay>) : SessionEvent
    /** The host accepts keyboard and mouse. */
    data object InputReady : SessionEvent
    /** A game on the host makes gamepad [id] vibrate (motor speeds 0..65535; both 0: stop). */
    data class Rumble(val id: Int, val large: Int, val small: Int) : SessionEvent
    /** The host cannot use gamepad [id]: it lacks the driver that makes virtual controllers. */
    data class GamepadRefused(val id: Int) : SessionEvent
    /** The host pointer: hide it, or show it with shape [serial] (fetch it with [Session.cursorPng]). */
    data class Cursor(val visible: Boolean, val serial: Long, val xHot: Int, val yHot: Int) : SessionEvent
    /** The host pointer's hotspot is at ([x], [y]) on host display [displayId], in its pixels. */
    data class CursorPos(val displayId: Int, val x: Int, val y: Int) : SessionEvent
    /** The session is over; [error] says why when it did not end normally. */
    data class Ended(val error: String?) : SessionEvent
}

data class SessionConfig(
    /** A share link, or a computer of the account ([Account.target]). */
    val target: String,
    val clientName: String,
    val codecs: IntArray,
    val bitrateKbps: Int,
    val maxFps: Int = 60,
    val input: Boolean = true,
    /** Starts without the host's sound ([Session.setMuted] changes it). */
    val muted: Boolean = false,
)

/**
 * A connection to a host, shown on [surface]. Every method is safe from any thread, also after
 * [stop]. Stop it before the Surface goes away: [stop] returns once the decoder let go of it.
 */
class Session private constructor(private var handle: Long) {
    companion object {
        /** Throws IllegalArgumentException if it cannot start (a bad link...). */
        fun start(config: SessionConfig, surface: Surface): Session = Session(
            Native.start(config.target, config.clientName, config.codecs, config.bitrateKbps, config.maxFps, config.input, config.muted, surface),
        )
    }

    private val lock = Any()

    private inline fun <T> withHandle(fallback: T, f: (Long) -> T): T = synchronized(lock) {
        if (handle == 0L) fallback else f(handle)
    }

    fun stop() = synchronized(lock) {
        if (handle != 0L) {
            Native.stop(handle)
            handle = 0
        }
    }

    fun pollEvents(): List<SessionEvent> {
        val json = withHandle(null) { Native.pollEvents(it) } ?: return emptyList()
        val array = JSONArray(json)
        return (0 until array.length()).mapNotNull { parseEvent(array.getJSONObject(it)) }
    }

    fun stats(): StreamStats? {
        val json = withHandle(null) { Native.stats(it) } ?: return null
        val o = JSONObject(json)
        return StreamStats(
            o.getDouble("fps"), o.getDouble("mbps"), o.getDouble("encodeMs"), o.getDouble("decodeMs"),
            o.getDouble("rttMs"), o.getLong("lost"), o.getDouble("latencyMs"),
        )
    }

    fun setBitrate(kbps: Int) = withHandle(Unit) { Native.setBitrate(it, kbps) }
    fun setMuted(muted: Boolean) = withHandle(Unit) { Native.setMuted(it, muted) }
    fun cursorPng(): ByteArray? = withHandle(null) { Native.cursorPng(it) }

    /** A key as a set 1 scancode (0xE0xx: extended), see [Keys]. */
    fun key(scancode: Int, pressed: Boolean) = withHandle(Unit) { Native.key(it, scancode, pressed) }

    /** Taps a key (press and release). */
    fun tap(scancode: Int) {
        key(scancode, true)
        key(scancode, false)
    }

    fun text(text: String) = withHandle(Unit) { Native.text(it, text) }
    fun mouseMove(dx: Int, dy: Int) = withHandle(Unit) { Native.mouseMove(it, dx, dy) }

    /** An absolute position on host display [displayId], in its pixels. */
    fun mousePosition(displayId: Int, x: Int, y: Int) = withHandle(Unit) { Native.mousePosition(it, displayId, x, y) }
    fun mouseButton(button: Int, pressed: Boolean) = withHandle(Unit) { Native.mouseButton(it, button, pressed) }

    /** Wheel notches; positive [dy] scrolls down. */
    fun mouseWheel(dx: Float, dy: Float) = withHandle(Unit) { Native.mouseWheel(it, dx, dy) }

    /** Releases every key and button held (the app lost the focus). */
    fun releaseAll() = withHandle(Unit) { Native.releaseAll(it) }

    fun gamepadPlug(id: Int, vendorId: Int, productId: Int) = withHandle(Unit) { Native.gamepadPlug(it, id, vendorId, productId) }
    fun gamepadUnplug(id: Int) = withHandle(Unit) { Native.gamepadUnplug(it, id) }
    fun gamepadButton(id: Int, button: Int, pressed: Boolean) = withHandle(Unit) { Native.gamepadButton(it, id, button, pressed) }
    fun gamepadAxis(id: Int, axis: Int, value: Int) = withHandle(Unit) { Native.gamepadAxis(it, id, axis, value) }
}

private fun displays(array: JSONArray?): List<HostDisplay> = (0 until (array?.length() ?: 0)).map {
    val d = array!!.getJSONObject(it)
    HostDisplay(d.getInt("id"), d.optString("name"), d.getInt("width"), d.getInt("height"), d.optInt("refresh_hz"), d.optBoolean("primary"))
}

private fun parseEvent(o: JSONObject): SessionEvent? = when (o.getString("type")) {
    "connected" -> SessionEvent.Connected(o.getString("host"), o.optBoolean("relayed"), displays(o.optJSONArray("displays")))
    "stream" -> o.getJSONObject("info").let {
        SessionEvent.Stream(
            StreamInfo(it.getInt("stream_id"), it.getInt("display_id"), it.getString("codec"), it.getInt("width"), it.getInt("height"), it.getInt("fps")),
        )
    }
    "decoder" -> SessionEvent.Decoder(o.getInt("stream"), o.getString("name"))
    "decoderFailed" -> SessionEvent.DecoderFailed(o.getString("error"))
    "streamEnded" -> SessionEvent.StreamEnded(o.getInt("stream"))
    "displayError" -> SessionEvent.DisplayError(o.getInt("display"), o.getString("reason"))
    "displays" -> SessionEvent.Displays(displays(o.optJSONArray("displays")))
    "input" -> SessionEvent.InputReady
    "rumble" -> SessionEvent.Rumble(o.getInt("id"), o.getInt("large"), o.getInt("small"))
    "gamepadRefused" -> SessionEvent.GamepadRefused(o.getInt("id"))
    "cursor" -> SessionEvent.Cursor(o.getBoolean("visible"), o.getLong("serial"), o.getInt("xhot"), o.getInt("yhot"))
    "cursorPos" -> SessionEvent.CursorPos(o.getInt("display"), o.getInt("x"), o.getInt("y"))
    "ended" -> SessionEvent.Ended(if (o.isNull("error")) null else o.getString("error"))
    else -> null
}
