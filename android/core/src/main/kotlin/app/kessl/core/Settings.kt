package app.kessl.core

import android.content.Context

/** Stream settings, shared by the TV and phone apps. */
class Settings(context: Context) {
    private val prefs = context.getSharedPreferences("settings", Context.MODE_PRIVATE)

    var bitrateKbps: Int
        get() = prefs.getInt("bitrateKbps", 20_000)
        set(v) = prefs.edit().putInt("bitrateKbps", v).apply()

    var maxFps: Int
        get() = prefs.getInt("maxFps", 60)
        set(v) = prefs.edit().putInt("maxFps", v).apply()

    var codec: Codecs.Preference
        get() = runCatching { Codecs.Preference.valueOf(prefs.getString("codec", null)!!) }.getOrDefault(Codecs.Preference.AUTO)
        set(v) = prefs.edit().putString("codec", v.name).apply()

    var showStats: Boolean
        get() = prefs.getBoolean("showStats", false)
        set(v) = prefs.edit().putBoolean("showStats", v).apply()

    /** Plays the host's sound. */
    var sound: Boolean
        get() = prefs.getBoolean("sound", true)
        set(v) = prefs.edit().putBoolean("sound", v).apply()

    /** Gamepads are gamepads on the host ([Gamepads]); else they drive its mouse and keyboard. */
    var gamepadsAsControllers: Boolean
        get() = prefs.getBoolean("gamepadsAsControllers", true)
        set(v) = prefs.edit().putBoolean("gamepadsAsControllers", v).apply()

    /** The name this device gives itself to hosts. */
    var deviceName: String
        get() = prefs.getString("deviceName", null) ?: defaultName()
        set(v) = prefs.edit().putString("deviceName", v).apply()

    private fun defaultName(): String {
        val model = android.os.Build.MODEL ?: "Android"
        val maker = android.os.Build.MANUFACTURER ?: ""
        return if (model.startsWith(maker, ignoreCase = true) || maker.isEmpty()) model else "$maker $model"
    }
}
