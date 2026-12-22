package app.kessl.core

import org.json.JSONArray

/** A computer that shows itself on this network. [code]: a one-time code waits there. */
data class NearbyComputer(val name: String, val ip: String, val code: Boolean)

object Discovery {
    /** The computers this network shows (those whose user turned it on, or with a code waiting).
     * Blocks about 1.5 s: not on the main thread. */
    fun find(): List<NearbyComputer> {
        val array = JSONArray(Native.discover() ?: return emptyList())
        return (0 until array.length()).map {
            val o = array.getJSONObject(it)
            NearbyComputer(o.getString("name"), o.getString("ip"), o.getBoolean("code"))
        }
    }
}
