package app.kessl.core

import android.content.Context
import org.json.JSONArray
import org.json.JSONObject

/** A computer this device connected to. */
data class SavedHost(val name: String, val link: String, val lastUsed: Long)

/**
 * Computers connected to with a share link, most recent first. A link holds the host's access
 * token: the list is kept encrypted ([Secrets]).
 */
class HostStore(context: Context) {
    private val prefs = context.getSharedPreferences("hosts", Context.MODE_PRIVATE)

    fun list(): List<SavedHost> {
        val stored = prefs.getString(PREF, null) ?: return emptyList()
        return try {
            val array = JSONArray(Secrets.open(stored))
            (0 until array.length()).map {
                val o = array.getJSONObject(it)
                SavedHost(o.getString("name"), o.getString("link"), o.getLong("lastUsed"))
            }.sortedByDescending { it.lastUsed }
        } catch (e: Exception) {
            android.util.Log.w("kessl", "saved computers unreadable, forgetting them", e)
            emptyList()
        }
    }

    private fun save(hosts: List<SavedHost>) {
        val array = JSONArray()
        hosts.forEach { array.put(JSONObject().put("name", it.name).put("link", it.link).put("lastUsed", it.lastUsed)) }
        prefs.edit().putString(PREF, Secrets.seal(array.toString())).apply()
    }

    /** Remembers (or refreshes) a computer once connected. */
    fun remember(name: String, link: String) {
        val others = list().filter { it.link != link }
        save((listOf(SavedHost(name, link, System.currentTimeMillis())) + others).take(MAX))
    }

    fun forget(link: String) = save(list().filter { it.link != link })

    private companion object {
        const val PREF = "list"
        const val MAX = 20
    }
}
