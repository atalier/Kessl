package app.kessl.core

import android.content.Context
import android.net.Uri
import org.json.JSONObject
import java.io.IOException
import java.net.HttpURLConnection
import java.net.URL
import java.util.UUID

/**
 * This device signed in to a kessl server. [info] is the server's `/api/v1/info` answer
 * (rendezvous address, certificate fingerprint), as JSON: sessions need it to reach the
 * account's computers.
 */
data class Account(
    val server: String,
    val token: String,
    val computerId: Long,
    val email: String,
    val userName: String,
    val info: String,
) {
    /** The [Session] target for one of the account's computers. */
    fun target(computerId: Long): String =
        JSONObject().put("server", JSONObject(info)).put("token", token).put("computer", computerId).toString()
}

/** A computer to connect to, as the server lists it. [owner]: the name of its account when it is
 * not this one's (shared with it: the person at that computer accepts each session, unless
 * [coOwner]: this account owns an organisation it is shared with). */
data class RemoteComputer(
    val id: Long,
    val name: String,
    val online: Boolean,
    val lastSeen: Long?,
    val owner: String? = null,
    val coOwner: Boolean = false,
    /** Someone is connected to it now. */
    val inUse: Boolean = false,
)

/** A sign-in waiting for approval in a browser. */
data class LoginPending(
    val server: String,
    val info: String,
    val deviceCode: String,
    /** Shown here and in the browser ("BCDF-GHJK"). */
    val userCode: String,
    /** The approval page for this code (QR code). */
    val url: String,
    /** The page to type the code in. */
    val page: String,
    val expiresAt: Long,
    val intervalMs: Long,
)

sealed interface LoginPoll {
    data object Pending : LoginPoll
    data class Done(val account: Account) : LoginPoll
    /** Expired, or cancelled in the browser. */
    data object Expired : LoginPoll
}

/** The server no longer knows this device (signed out from the web, account disabled). */
class SignedOutException : Exception("This TV was signed out of the server: sign in again")

/**
 * The server's app API (kessl-proto `server.rs`): sign-in by device authorization, the account's
 * computers, sign-out. Blocking: call from a background thread.
 */
object ServerApi {
    private const val API = "/api/v1"
    private const val DEVICE_PAGE = "/device"

    /** What the user typed → the server URL: "kessl.example.org" is `https://kessl.example.org`. */
    fun normalizeUrl(input: String): String {
        var s = input.trim().trimEnd('/')
        if (!s.contains("://")) s = "https://$s"
        val uri = Uri.parse(s)
        require(uri.scheme in setOf("http", "https") && !uri.host.isNullOrEmpty()) { "Not a server address (https://…)" }
        return s
    }

    private class Answer(val status: Int, val body: JSONObject?)

    private fun call(method: String, url: String, body: JSONObject? = null, token: String? = null, timeoutMs: Int = 15_000): Answer {
        val c = URL(url).openConnection() as HttpURLConnection
        try {
            c.requestMethod = method
            c.connectTimeout = timeoutMs
            c.readTimeout = timeoutMs
            c.setRequestProperty("Accept", "application/json")
            c.setRequestProperty("User-Agent", "kessl-tv")
            token?.let { c.setRequestProperty("Authorization", "Bearer $it") }
            if (body != null) {
                c.doOutput = true
                c.setRequestProperty("Content-Type", "application/json")
                c.outputStream.use { it.write(body.toString().toByteArray()) }
            }
            val status = c.responseCode
            val text = (if (status < 400) c.inputStream else c.errorStream)?.use { it.readBytes().decodeToString() }.orEmpty()
            val json = runCatching { JSONObject(text) }.getOrNull()
            return Answer(status, json)
        } catch (e: IOException) {
            throw IOException("Cannot reach ${Uri.parse(url).host}: ${e.message ?: e.javaClass.simpleName}", e)
        } finally {
            c.disconnect()
        }
    }

    private fun Answer.ok(server: String): JSONObject {
        if (status in 200..299 && body != null) return body
        val error = body?.optString("error")?.takeIf { it.isNotEmpty() }
        throw IOException(if (error != null) "Server error: $error" else "$server answered $status: is it a Kessl server?")
    }

    fun info(server: String): JSONObject = call("GET", "$server$API/info").ok(server)

    fun loginStart(server: String, machineId: String, name: String): LoginPending {
        val info = info(server)
        val start = JSONObject().put("machine_id", machineId).put("name", name).put("can_host", false)
        val r = call("POST", "$server$API/login", start).ok(server)
        val url = approvalUrl(server, info, r.getString("verification_url"))
        return LoginPending(
            server = server,
            info = info.toString(),
            deviceCode = r.getString("device_code"),
            userCode = r.getString("user_code"),
            url = url,
            page = url.substringBefore('?'),
            expiresAt = System.currentTimeMillis() + r.getLong("expires_in") * 1000,
            intervalMs = r.getLong("interval").coerceAtLeast(1) * 1000,
        )
    }

    /**
     * The server gives its approval page at its public URL; if that URL does not lead to this
     * server (KESSL_PUBLIC_URL left at another address), use the address this device reached
     * it at (same check as the desktop app).
     */
    private fun approvalUrl(server: String, info: JSONObject, url: String): String {
        val at = url.indexOf(DEVICE_PAGE)
        if (at < 0) return url
        val public = url.substring(0, at)
        fun origin(u: String) = Uri.parse(u).let { "${it.scheme}://${it.host}:${it.port}" }
        if (origin(public) == origin(server)) return url
        val same = runCatching {
            call("GET", "$public$API/info", timeoutMs = 3_000).ok(public).getString("fingerprint") == info.getString("fingerprint")
        }.getOrDefault(false)
        if (same) return url
        android.util.Log.w("kessl", "the server's public URL $public does not lead to it: using $server")
        return server + url.substring(at)
    }

    fun loginPoll(login: LoginPending): LoginPoll {
        val r = call("POST", "${login.server}$API/login/poll", JSONObject().put("device_code", login.deviceCode))
        if (r.status in 200..299 && r.body != null) {
            val user = r.body.getJSONObject("user")
            return LoginPoll.Done(
                Account(
                    server = login.server,
                    token = r.body.getString("token"),
                    computerId = r.body.getLong("computer_id"),
                    email = user.getString("email"),
                    userName = user.getString("name"),
                    info = login.info,
                ),
            )
        }
        return when (r.body?.optString("error")) {
            "authorization_pending" -> LoginPoll.Pending
            "expired_token", "access_denied" -> LoginPoll.Expired
            else -> throw IOException("Sign-in failed: ${r.body?.optString("error") ?: "status ${r.status}"}")
        }
    }

    /** Computers that can be connected to: the account's, then those shared with it, online ones
     * first. Throws [SignedOutException]. */
    fun computers(account: Account): List<RemoteComputer> {
        val r = call("GET", "${account.server}$API/computers", token = account.token)
        if (r.status == 401) throw SignedOutException()
        val body = r.ok(account.server)
        fun parse(list: org.json.JSONArray?): List<RemoteComputer> = (0 until (list?.length() ?: 0)).map {
            val c = list!!.getJSONObject(it)
            RemoteComputer(
                id = c.getLong("id"),
                name = c.getString("name"),
                online = c.getBoolean("online"),
                lastSeen = if (c.isNull("last_seen")) null else c.getLong("last_seen"),
                owner = c.optJSONObject("owner")?.optString("name")?.takeIf { it.isNotEmpty() },
                coOwner = c.optBoolean("co_owner", false),
                inUse = c.optInt("guests", 0) > 0,
            )
        }
        val order = compareBy<RemoteComputer>({ !it.online }, { it.name.lowercase() })
        // older servers have no "shared"
        return parse(body.getJSONArray("computers")).filter { it.id != account.computerId }.sortedWith(order) +
            parse(body.optJSONArray("shared")).sortedWith(order)
    }

    /** Forgets this device's token on the server (best effort). */
    fun logout(account: Account) {
        runCatching { call("POST", "${account.server}$API/logout", JSONObject(), token = account.token) }
    }
}

/** The account this device is signed in to (the token is kept encrypted, see [Secrets]). */
class AccountStore(context: Context) {
    private val prefs = context.getSharedPreferences("account", Context.MODE_PRIVATE)

    /** Random id kept by this device: signing in again replaces its entry on the server. */
    val machineId: String
        get() = prefs.getString("machine_id", null) ?: UUID.randomUUID().toString().also {
            prefs.edit().putString("machine_id", it).apply()
        }

    /** The last server signed in to, offered again at the next sign-in. */
    val lastServer: String? get() = prefs.getString("last_server", null)

    fun get(): Account? {
        val sealed = prefs.getString("account", null) ?: return null
        return try {
            val o = JSONObject(Secrets.open(sealed))
            Account(o.getString("server"), o.getString("token"), o.getLong("computerId"), o.getString("email"), o.getString("userName"), o.getString("info"))
        } catch (e: Exception) {
            android.util.Log.w("kessl", "saved account unreadable, signing out", e)
            null
        }
    }

    fun set(account: Account?) {
        val edit = prefs.edit()
        if (account == null) {
            edit.remove("account")
        } else {
            val o = JSONObject()
                .put("server", account.server).put("token", account.token).put("computerId", account.computerId)
                .put("email", account.email).put("userName", account.userName).put("info", account.info)
            edit.putString("account", Secrets.seal(o.toString())).putString("last_server", account.server)
        }
        edit.apply()
    }
}
