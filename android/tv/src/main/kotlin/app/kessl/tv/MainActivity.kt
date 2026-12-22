package app.kessl.tv

import android.net.Uri
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.BackHandler
import androidx.activity.compose.setContent
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyRow
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.BasicTextField
import androidx.compose.foundation.text.input.TextFieldLineLimits
import androidx.compose.foundation.text.input.rememberTextFieldState
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.focus.FocusRequester
import androidx.compose.ui.focus.focusRequester
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.platform.LocalSoftwareKeyboardController
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.runtime.rememberCoroutineScope
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlin.math.floor
import kotlin.math.sqrt
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import androidx.lifecycle.compose.LocalLifecycleOwner
import androidx.compose.runtime.DisposableEffect
import androidx.tv.material3.Button
import androidx.tv.material3.Card
import androidx.tv.material3.MaterialTheme
import androidx.tv.material3.OutlinedButton
import androidx.tv.material3.Text
import app.kessl.core.Account
import app.kessl.core.AccountStore
import app.kessl.core.Codecs
import app.kessl.core.Discovery
import app.kessl.core.LoginPending
import app.kessl.core.LoginPoll
import app.kessl.core.Native
import app.kessl.core.NearbyComputer
import app.kessl.core.OneTimeCode
import app.kessl.core.RemoteComputer
import app.kessl.core.ServerApi
import app.kessl.core.SignedOutException
import app.kessl.core.HostStore
import app.kessl.core.SavedHost
import app.kessl.core.Settings

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val store = HostStore(this)
        val accounts = AccountStore(this)
        val settings = Settings(this)
        setContent {
            kesslTheme {
                Home(
                    store,
                    accounts,
                    settings,
                    connect = { StreamActivity.start(this, it) },
                    connectComputer = { StreamActivity.startComputer(this, it) },
                    connectCode = { StreamActivity.startCode(this, it) },
                )
            }
        }
    }
}

private enum class Screen { Home, AddLink, Code, SignIn }

/** The account's computers, as last listed by the server. */
private class AccountState(val account: Account) {
    var computers by mutableStateOf<List<RemoteComputer>?>(null)
    var error by mutableStateOf<String?>(null)
}

@Composable
private fun Home(
    store: HostStore,
    accounts: AccountStore,
    settings: Settings,
    connect: (String) -> Unit,
    connectComputer: (String) -> Unit,
    connectCode: (String) -> Unit,
) {
    var screen by remember { mutableStateOf(Screen.Home) }
    var hosts by remember { mutableStateOf(store.list()) }
    var signedIn by remember { mutableStateOf(accounts.get()?.let(::AccountState)) }
    /** Said once on the home screen (signed out by the server...). */
    var notice by remember { mutableStateOf<String?>(null) }
    var resumed by remember { mutableStateOf(true) }
    /** The computers this network shows. */
    var nearby by remember { mutableStateOf<List<NearbyComputer>>(emptyList()) }
    val scope = rememberCoroutineScope()
    // back from a session: it may have added or renamed a computer
    val lifecycle = LocalLifecycleOwner.current.lifecycle
    DisposableEffect(lifecycle) {
        val observer = LifecycleEventObserver { _, e ->
            when (e) {
                Lifecycle.Event.ON_RESUME -> {
                    hosts = store.list()
                    resumed = true
                }
                Lifecycle.Event.ON_PAUSE -> resumed = false
                else -> {}
            }
        }
        lifecycle.addObserver(observer)
        onDispose { lifecycle.removeObserver(observer) }
    }
    // the account's computers, refreshed while the home screen is shown (they come and go)
    LaunchedEffect(signedIn, resumed, screen) {
        val state = signedIn ?: return@LaunchedEffect
        if (!resumed || screen != Screen.Home) return@LaunchedEffect
        while (true) {
            try {
                state.computers = withContext(Dispatchers.IO) { ServerApi.computers(state.account) }
                state.error = null
            } catch (e: CancellationException) {
                throw e
            } catch (e: SignedOutException) {
                accounts.set(null)
                signedIn = null
                notice = e.message
                return@LaunchedEffect
            } catch (e: Exception) {
                state.error = e.message ?: e.toString()
            }
            delay(10_000)
        }
    }
    LaunchedEffect(resumed, screen) {
        if (!resumed || screen != Screen.Home) return@LaunchedEffect
        while (true) {
            nearby = withContext(Dispatchers.IO) { Discovery.find() }
            delay(8_000)
        }
    }
    Box(Modifier.fillMaxSize().background(Color(0xFF101318))) {
        when (screen) {
            Screen.Home -> HomeScreen(
                hosts = hosts,
                nearby = nearby,
                signedIn = signedIn,
                notice = notice,
                settings = settings,
                connect = connect,
                connectComputer = { c -> signedIn?.let { connectComputer(it.account.target(c.id)) } },
                forget = {
                    store.forget(it.link)
                    hosts = store.list()
                },
                add = { screen = Screen.AddLink },
                code = { screen = Screen.Code },
                signIn = {
                    notice = null
                    screen = Screen.SignIn
                },
                signOut = {
                    signedIn?.account?.let { a -> scope.launch(Dispatchers.IO) { ServerApi.logout(a) } }
                    accounts.set(null)
                    signedIn = null
                },
            )
            Screen.SignIn -> {
                BackHandler { screen = Screen.Home }
                SignInScreen(
                    lastServer = accounts.lastServer,
                    machineId = accounts.machineId,
                    deviceName = settings.deviceName,
                    done = {
                        accounts.set(it)
                        signedIn = AccountState(it)
                        screen = Screen.Home
                    },
                    cancel = { screen = Screen.Home },
                )
            }
            Screen.Code -> {
                BackHandler { screen = Screen.Home }
                CodeScreen(
                    connect = {
                        screen = Screen.Home
                        connectCode(it)
                    },
                    cancel = { screen = Screen.Home },
                )
            }
            Screen.AddLink -> {
                BackHandler { screen = Screen.Home }
                AddLinkScreen(
                    connect = {
                        screen = Screen.Home
                        connect(it)
                    },
                    cancel = { screen = Screen.Home },
                )
            }
        }
    }
}

private fun hostOf(link: String): String = runCatching {
    val uri = Uri.parse(link)
    if (uri.port > 0) "${uri.host}:${uri.port}" else uri.host ?: ""
}.getOrDefault("")

private val Muted = Color(0xFFB0B6C0)
private val Dim = Color(0xFF80868F)

@Composable
private fun HomeScreen(
    hosts: List<SavedHost>,
    nearby: List<NearbyComputer>,
    signedIn: AccountState?,
    notice: String?,
    settings: Settings,
    connect: (String) -> Unit,
    connectComputer: (RemoteComputer) -> Unit,
    forget: (SavedHost) -> Unit,
    add: () -> Unit,
    code: () -> Unit,
    signIn: () -> Unit,
    signOut: () -> Unit,
) {
    val firstCard = remember { FocusRequester() }
    val firstComputer = remember { FocusRequester() }
    val computers = signedIn?.computers
    Column(
        Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(horizontal = 58.dp, vertical = 40.dp),
        verticalArrangement = Arrangement.spacedBy(24.dp),
    ) {
        Column {
            Text("Kessl", style = MaterialTheme.typography.displaySmall, color = Color.White)
            val who = signedIn?.account?.let { " · signed in to ${Uri.parse(it.server).host} as ${it.email}" } ?: ""
            Text("This TV is “${settings.deviceName}”$who", style = MaterialTheme.typography.bodyMedium, color = Muted)
            notice?.let { Text(it, style = MaterialTheme.typography.bodyMedium, color = Color(0xFFFFB4A9)) }
        }
        if (signedIn != null) {
            Text("Your computers", style = MaterialTheme.typography.titleLarge, color = Color.White)
            signedIn.error?.let { Text(it, style = MaterialTheme.typography.bodyMedium, color = Color(0xFFFFB4A9)) }
            when {
                computers == null -> Text("Loading…", style = MaterialTheme.typography.bodyMedium, color = Muted)
                computers.isEmpty() -> Text(
                    "No computer yet: on a computer, sign Kessl in to this server, then share it.",
                    style = MaterialTheme.typography.bodyMedium,
                    color = Muted,
                )
                else -> LazyRow(horizontalArrangement = Arrangement.spacedBy(20.dp), contentPadding = PaddingValues(16.dp)) {
                    items(computers, key = { it.id }) { c ->
                        Card(
                            onClick = { if (c.online) connectComputer(c) },
                            modifier = Modifier.size(260.dp, 146.dp).let { if (c == computers.first()) it.focusRequester(firstComputer) else it },
                        ) {
                            Column(Modifier.fillMaxSize().padding(18.dp), verticalArrangement = Arrangement.SpaceBetween) {
                                Column {
                                    Text(c.name, style = MaterialTheme.typography.titleLarge, maxLines = 1)
                                    c.owner?.let { Text("$it's computer", style = MaterialTheme.typography.bodySmall, color = Dim, maxLines = 1) }
                                }
                                Text(
                                    when {
                                        !c.online -> "Not shared right now"
                                        c.inUse -> "Shared: someone is connected"
                                        c.owner != null && !c.coOwner -> "Shared: they accept each session"
                                        else -> "Shared: ready"
                                    },
                                    style = MaterialTheme.typography.bodySmall,
                                    color = if (!c.online) Dim else if (c.inUse) Color(0xFF8AB4FF) else Color(0xFF8FE3A0),
                                )
                            }
                        }
                    }
                }
            }
        }
        Text(if (signedIn != null) "Links" else "Computers", style = MaterialTheme.typography.titleLarge, color = Color.White)
        // room for the focused card, which grows
        LazyRow(horizontalArrangement = Arrangement.spacedBy(20.dp), contentPadding = PaddingValues(16.dp)) {
            items(hosts, key = { it.link }) { host ->
                Card(
                    onClick = { connect(host.link) },
                    onLongClick = { forget(host) },
                    modifier = Modifier.size(260.dp, 146.dp).let { if (host == hosts.first()) it.focusRequester(firstCard) else it },
                ) {
                    Column(Modifier.fillMaxSize().padding(18.dp), verticalArrangement = Arrangement.SpaceBetween) {
                        Text(host.name, style = MaterialTheme.typography.titleLarge, maxLines = 1)
                        Text(hostOf(host.link), style = MaterialTheme.typography.bodySmall, maxLines = 1)
                    }
                }
            }
            item {
                Card(
                    onClick = add,
                    modifier = Modifier.size(260.dp, 146.dp).let { if (hosts.isEmpty()) it.focusRequester(firstCard) else it },
                ) {
                    Box(Modifier.fillMaxSize(), contentAlignment = Alignment.Center) {
                        Text("+  Add a computer", style = MaterialTheme.typography.titleMedium)
                    }
                }
            }
            item {
                Card(onClick = code, modifier = Modifier.size(260.dp, 146.dp)) {
                    Column(Modifier.fillMaxSize().padding(18.dp), verticalArrangement = Arrangement.Center) {
                        Text("Connect with a code", style = MaterialTheme.typography.titleMedium)
                        Text("From a computer on this network", style = MaterialTheme.typography.bodySmall, color = Dim)
                    }
                }
            }
        }
        if (nearby.isNotEmpty()) {
            Text("On this network", style = MaterialTheme.typography.titleLarge, color = Color.White)
            LazyRow(horizontalArrangement = Arrangement.spacedBy(20.dp), contentPadding = PaddingValues(16.dp)) {
                items(nearby, key = { "${it.name} ${it.ip}" }) { n ->
                    Card(onClick = code, modifier = Modifier.size(260.dp, 146.dp)) {
                        Column(Modifier.fillMaxSize().padding(18.dp), verticalArrangement = Arrangement.SpaceBetween) {
                            Text(n.name, style = MaterialTheme.typography.titleLarge, maxLines = 1)
                            Text(
                                if (n.code) "A code is waiting there" else "Connect with its one-time code",
                                style = MaterialTheme.typography.bodySmall,
                                color = Dim,
                            )
                        }
                    }
                }
            }
        }
        if (hosts.isNotEmpty()) {
            Text("Hold OK on a computer to forget it", style = MaterialTheme.typography.bodySmall, color = Dim)
        }
        SettingsRow(settings, signedIn?.account, signIn, signOut)
    }
    LaunchedEffect(Unit) { focus(firstCard) }
    // the account's computers come later: move there once, when they first show
    val shown = !computers.isNullOrEmpty()
    LaunchedEffect(shown) { if (shown) focus(firstComputer) }
}

@Composable
private fun SettingsRow(settings: Settings, account: Account?, signIn: () -> Unit, signOut: () -> Unit) {
    var bitrate by remember { mutableStateOf(settings.bitrateKbps) }
    var codec by remember { mutableStateOf(settings.codec) }
    var fps by remember { mutableStateOf(settings.maxFps) }
    var stats by remember { mutableStateOf(settings.showStats) }
    var pads by remember { mutableStateOf(settings.gamepadsAsControllers) }
    var sound by remember { mutableStateOf(settings.sound) }
    Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
        Text("Settings", style = MaterialTheme.typography.titleLarge, color = Color.White)
        Row(horizontalArrangement = Arrangement.spacedBy(14.dp)) {
            OutlinedButton(onClick = {
                val steps = listOf(5_000, 10_000, 20_000, 30_000, 50_000, 80_000)
                bitrate = steps[(steps.indexOfFirst { it >= bitrate } + 1).mod(steps.size)]
                settings.bitrateKbps = bitrate
            }) { Text("Quality: ${bitrate / 1000} Mbit/s") }
            OutlinedButton(onClick = {
                codec = Codecs.Preference.entries[(codec.ordinal + 1) % Codecs.Preference.entries.size]
                settings.codec = codec
            }) {
                Text(
                    "Codec: " + when (codec) {
                        Codecs.Preference.AUTO -> "automatic"
                        Codecs.Preference.H264 -> "H.264"
                        Codecs.Preference.HEVC -> "HEVC"
                    },
                )
            }
            OutlinedButton(onClick = {
                fps = if (fps == 60) 30 else 60
                settings.maxFps = fps
            }) { Text("$fps fps") }
            OutlinedButton(onClick = {
                stats = !stats
                settings.showStats = stats
            }) { Text(if (stats) "Statistics: shown" else "Statistics: hidden") }
        }
        Row(horizontalArrangement = Arrangement.spacedBy(14.dp)) {
            OutlinedButton(onClick = {
                sound = !sound
                settings.sound = sound
            }) { Text(if (sound) "Sound: on" else "Sound: off") }
            OutlinedButton(onClick = {
                pads = !pads
                settings.gamepadsAsControllers = pads
            }) { Text(if (pads) "Gamepads: controllers" else "Gamepads: mouse") }
            if (account == null) {
                OutlinedButton(onClick = signIn) { Text("Sign in to a server") }
            } else {
                OutlinedButton(onClick = signOut) { Text("Sign out") }
            }
        }
    }
}

@Composable
private fun AddLinkScreen(connect: (String) -> Unit, cancel: () -> Unit) {
    val state = rememberTextFieldState()
    val link = state.text.toString().trim()
    val field = remember { FocusRequester() }
    val valid = link.startsWith("kessl://")
    Column(
        Modifier.fillMaxSize().padding(horizontal = 58.dp, vertical = 40.dp),
        verticalArrangement = Arrangement.spacedBy(20.dp),
    ) {
        Text("Add a computer", style = MaterialTheme.typography.displaySmall, color = Color.White)
        Text(
            "On the computer, open Kessl, then Local network: click \"Enable local hosting\" and copy " +
                "the link (kessl://…). Type or paste it here: the Google TV app on a phone can type on " +
                "this TV. The link works on the computer's network only.",
            style = MaterialTheme.typography.bodyLarge,
            color = Color(0xFFB0B6C0),
        )
        BasicTextField(
            state = state,
            lineLimits = TextFieldLineLimits.SingleLine,
            textStyle = TextStyle(color = Color.White, fontSize = 20.sp),
            cursorBrush = SolidColor(Color.White),
            keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Uri, imeAction = ImeAction.Go, autoCorrectEnabled = false),
            onKeyboardAction = { if (valid) connect(link) },
            modifier = Modifier
                .fillMaxWidth()
                .focusRequester(field)
                .border(2.dp, Color(0xFF4F8CFF), RoundedCornerShape(8.dp))
                .padding(16.dp),
            decorator = { inner ->
                Box {
                    if (link.isEmpty()) Text("kessl://…", color = Color(0xFF80868F), fontSize = 20.sp)
                    inner()
                }
            },
        )
        Row(horizontalArrangement = Arrangement.spacedBy(14.dp)) {
            Button(onClick = { if (valid) connect(link) }, enabled = valid) { Text("Connect") }
            OutlinedButton(onClick = cancel) { Text("Cancel") }
        }
        Box(Modifier.height(8.dp).width(1.dp))
    }
    LaunchedEffect(Unit) { focus(field) }
}

/** A one-time code, which a computer on this network shows: connects to that computer, once. */
@Composable
private fun CodeScreen(connect: (String) -> Unit, cancel: () -> Unit) {
    val state = rememberTextFieldState()
    val typed = state.text.toString()
    val code = OneTimeCode.normalize(typed)
    val field = remember { FocusRequester() }
    Column(
        Modifier.fillMaxSize().padding(horizontal = 58.dp, vertical = 40.dp),
        verticalArrangement = Arrangement.spacedBy(20.dp),
    ) {
        Text("Connect with a code", style = MaterialTheme.typography.displaySmall, color = Color.White)
        Text(
            "On the computer, open Kessl, then Local network: click \"Get a code\" and type the code it " +
                "shows here. The computer must be on the same network as this TV; a code works once, " +
                "within 10 minutes.",
            style = MaterialTheme.typography.bodyLarge,
            color = Color(0xFFB0B6C0),
        )
        BasicTextField(
            state = state,
            lineLimits = TextFieldLineLimits.SingleLine,
            textStyle = TextStyle(color = Color.White, fontSize = 28.sp, letterSpacing = 3.sp),
            cursorBrush = SolidColor(Color.White),
            keyboardOptions = KeyboardOptions(
                keyboardType = KeyboardType.Ascii,
                imeAction = ImeAction.Go,
                autoCorrectEnabled = false,
                capitalization = androidx.compose.ui.text.input.KeyboardCapitalization.Characters,
            ),
            onKeyboardAction = { code?.let(connect) },
            modifier = Modifier
                .width(420.dp)
                .focusRequester(field)
                .border(2.dp, Color(0xFF4F8CFF), RoundedCornerShape(8.dp))
                .padding(16.dp),
            decorator = { inner ->
                Box {
                    if (typed.isEmpty()) Text("XXXX-XXXX-XX", color = Color(0xFF80868F), fontSize = 28.sp, letterSpacing = 3.sp)
                    inner()
                }
            },
        )
        Row(horizontalArrangement = Arrangement.spacedBy(14.dp)) {
            Button(onClick = { code?.let(connect) }, enabled = code != null) { Text("Connect") }
            OutlinedButton(onClick = cancel) { Text("Cancel") }
        }
        Box(Modifier.height(8.dp).width(1.dp))
    }
    LaunchedEffect(Unit) { focus(field) }
}

/**
 * Signing this TV in to a kessl server: the server's address, then a code to approve in a
 * browser (device authorization: QR code for a phone, or the page and the code to type).
 */
@Composable
private fun SignInScreen(
    lastServer: String?,
    machineId: String,
    deviceName: String,
    done: (Account) -> Unit,
    cancel: () -> Unit,
) {
    // kessl's public server (kessl_proto::DEFAULT_SERVER), unless the user types their own
    val state = rememberTextFieldState(lastServer ?: "relay.kessl.app")
    val field = remember { FocusRequester() }
    val cancelButton = remember { FocusRequester() }
    var pending by remember { mutableStateOf<LoginPending?>(null) }
    var busy by remember { mutableStateOf(false) }
    var error by remember { mutableStateOf<String?>(null) }
    val scope = rememberCoroutineScope()
    val keyboard = LocalSoftwareKeyboardController.current
    fun start() {
        if (busy) return
        keyboard?.hide()
        val server = try {
            ServerApi.normalizeUrl(state.text.toString())
        } catch (e: IllegalArgumentException) {
            error = e.message
            return
        }
        busy = true
        error = null
        scope.launch {
            try {
                pending = withContext(Dispatchers.IO) { ServerApi.loginStart(server, machineId, deviceName) }
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                error = e.message ?: e.toString()
            } finally {
                busy = false
            }
        }
    }
    Column(
        Modifier.fillMaxSize().padding(horizontal = 58.dp, vertical = 40.dp),
        verticalArrangement = Arrangement.spacedBy(20.dp),
    ) {
        Text("Sign in to a server", style = MaterialTheme.typography.displaySmall, color = Color.White)
        val login = pending
        if (login == null) {
            Text(
                "The address of your Kessl server (the page you sign in to in a browser). " +
                    "The TV then lists your computers.",
                style = MaterialTheme.typography.bodyLarge,
                color = Muted,
            )
            BasicTextField(
                state = state,
                lineLimits = TextFieldLineLimits.SingleLine,
                textStyle = TextStyle(color = Color.White, fontSize = 20.sp),
                cursorBrush = SolidColor(Color.White),
                keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Uri, imeAction = ImeAction.Go, autoCorrectEnabled = false),
                onKeyboardAction = { start() },
                modifier = Modifier
                    .fillMaxWidth()
                    .focusRequester(field)
                    .border(2.dp, Color(0xFF4F8CFF), RoundedCornerShape(8.dp))
                    .padding(16.dp),
                decorator = { inner ->
                    Box {
                        if (state.text.isEmpty()) Text("kessl.example.org", color = Dim, fontSize = 20.sp)
                        inner()
                    }
                },
            )
            error?.let { Text(it, style = MaterialTheme.typography.bodyLarge, color = Color(0xFFFFB4A9)) }
            Row(horizontalArrangement = Arrangement.spacedBy(14.dp)) {
                Button(onClick = ::start, enabled = !busy && state.text.isNotBlank()) { Text(if (busy) "Contacting the server…" else "Continue") }
                OutlinedButton(onClick = cancel) { Text("Cancel") }
            }
            LaunchedEffect(Unit) { focus(field) }
        } else {
            Row(horizontalArrangement = Arrangement.spacedBy(48.dp), verticalAlignment = Alignment.CenterVertically) {
                QrCode(login.url, Modifier.size(280.dp))
                Column(verticalArrangement = Arrangement.spacedBy(14.dp)) {
                    Text("Scan the code with your phone, or open", style = MaterialTheme.typography.bodyLarge, color = Muted)
                    Text(login.page, style = MaterialTheme.typography.titleLarge, color = Color.White)
                    Text("and enter this code:", style = MaterialTheme.typography.bodyLarge, color = Muted)
                    Text(
                        login.userCode,
                        style = MaterialTheme.typography.displayMedium.copy(letterSpacing = 6.sp),
                        color = Color.White,
                    )
                    Text("Waiting for the approval in the browser…", style = MaterialTheme.typography.bodyMedium, color = Dim)
                    error?.let { Text(it, style = MaterialTheme.typography.bodyMedium, color = Color(0xFFFFB4A9)) }
                    OutlinedButton(onClick = cancel, modifier = Modifier.focusRequester(cancelButton)) { Text("Cancel") }
                }
            }
            LaunchedEffect(login) {
                focus(cancelButton)
                while (System.currentTimeMillis() < login.expiresAt) {
                    delay(login.intervalMs)
                    try {
                        when (val r = withContext(Dispatchers.IO) { ServerApi.loginPoll(login) }) {
                            is LoginPoll.Done -> {
                                done(r.account)
                                return@LaunchedEffect
                            }
                            LoginPoll.Expired -> break
                            LoginPoll.Pending -> error = null
                        }
                    } catch (e: CancellationException) {
                        throw e
                    } catch (e: Exception) {
                        error = e.message ?: e.toString() // a network hiccup: keep trying
                    }
                }
                error = "The sign-in expired or was cancelled in the browser: try again."
                pending = null
            }
        }
    }
}

/** A QR code, black on white with its quiet zone. */
@Composable
private fun QrCode(text: String, modifier: Modifier) {
    val modules = remember(text) { runCatching { Native.qrCode(text) }.getOrNull() } ?: return
    val n = sqrt(modules.size.toDouble()).toInt()
    Canvas(modifier.background(Color.White, RoundedCornerShape(8.dp))) {
        // whole pixels per module (no blurry seams), centered, at least 2 modules of margin
        val cell = floor(size.minDimension / (n + 4))
        val origin = (size.minDimension - cell * n) / 2
        for (y in 0 until n) for (x in 0 until n) {
            if (modules[y * n + x]) drawRect(Color.Black, Offset(origin + x * cell, origin + y * cell), Size(cell, cell))
        }
    }
}

/** Focuses a node, if it is still on screen. */
private fun focus(requester: FocusRequester) {
    try {
        requester.requestFocus()
    } catch (_: IllegalStateException) {
    }
}

@Composable
fun kesslTheme(content: @Composable () -> Unit) {
    MaterialTheme(
        colorScheme = androidx.tv.material3.darkColorScheme(primary = Color(0xFF4F8CFF)),
        content = content,
    )
}
