package app.kessl.tv

import android.content.Context
import android.content.Intent
import android.graphics.BitmapFactory
import android.graphics.RectF
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.util.Log
import android.view.Gravity
import android.view.KeyEvent
import android.view.MotionEvent
import android.view.PointerIcon
import android.view.SurfaceHolder
import android.view.SurfaceView
import android.view.View
import android.view.ViewGroup
import android.view.WindowManager
import android.widget.FrameLayout
import android.widget.ImageView
import androidx.activity.ComponentActivity
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.platform.ComposeView
import androidx.core.view.WindowCompat
import androidx.core.view.WindowInsetsCompat
import androidx.core.view.WindowInsetsControllerCompat
import app.kessl.core.Codecs
import app.kessl.core.Gamepads
import app.kessl.core.HostStore
import app.kessl.core.Keys
import app.kessl.core.Native
import app.kessl.core.Session
import app.kessl.core.SessionConfig
import app.kessl.core.SessionEvent
import app.kessl.core.Settings
import app.kessl.core.StreamInfo

/**
 * One session, full screen. Started with a share link ([EXTRA_LINK], or a kessl:// link
 * opened from elsewhere), a computer of the account or a one-time code ([EXTRA_TARGET]); leaving
 * the screen ends the session.
 */
class StreamActivity : ComponentActivity(), SurfaceHolder.Callback, TvInput.Listener {
    companion object {
        const val EXTRA_LINK = "link"
        /** [app.kessl.core.Account.target], or a one-time code. */
        const val EXTRA_TARGET = "target"
        private const val TAG = "kessl"

        fun start(context: Context, link: String) {
            context.startActivity(Intent(context, StreamActivity::class.java).putExtra(EXTRA_LINK, link))
        }

        fun startComputer(context: Context, target: String) {
            context.startActivity(Intent(context, StreamActivity::class.java).putExtra(EXTRA_TARGET, target))
        }

        /** The computer on this network that gave this one-time code (never saved: it works once). */
        fun startCode(context: Context, code: String) {
            context.startActivity(Intent(context, StreamActivity::class.java).putExtra(EXTRA_TARGET, code))
        }
    }

    /** What the overlay shows (Compose state). */
    class Ui {
        var status by mutableStateOf<String?>("Connecting…")
        /** The session is over: [status] says why, any key goes back. */
        var finished by mutableStateOf(false)
        var host by mutableStateOf("")
        var stats by mutableStateOf<String?>(null)
        var menuOpen by mutableStateOf(false)
        var mode by mutableStateOf(TvInput.Mode.POINTER)
        var showStats by mutableStateOf(false)
        var gamepadsAsControllers by mutableStateOf(true)
        var sound by mutableStateOf(true)
        /** Shown for a few seconds. */
        var notice by mutableStateOf<String?>(null)
    }

    private val ui = Ui()
    private lateinit var settings: Settings
    /** A share link, or an account computer's target. */
    private lateinit var target: String
    private lateinit var root: FrameLayout
    private lateinit var surfaceView: SurfaceView
    private lateinit var cursorView: ImageView
    private lateinit var keyboard: KeyboardSink
    private val input = TvInput(this)
    private lateinit var gamepads: Gamepads
    /** The host takes input (gamepads can be plugged). */
    private var inputReady = false
    private val handler = Handler(Looper.getMainLooper())

    override var session: Session? = null
        private set
    private var stream: StreamInfo? = null
    private var decoderName = ""
    private var cursorSerial = -1L
    private var cursorHot = 0 to 0
    private var cursorVisible = true
    private var lastStats = 0L
    private var statsCount = 0

    override val video = RectF()
    override val hostWidth get() = stream?.width ?: 1920
    override val hostHeight get() = stream?.height ?: 1080
    override val displayId get() = stream?.displayId ?: 0

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        settings = Settings(this)
        ui.showStats = settings.showStats
        ui.gamepadsAsControllers = settings.gamepadsAsControllers
        ui.sound = settings.sound
        gamepads = Gamepads(this, session = { session }, onMenu = { if (!ui.menuOpen && !ui.finished) openMenu() })
        val t = intent.getStringExtra(EXTRA_TARGET) ?: intent.getStringExtra(EXTRA_LINK) ?: intent.dataString
        if (t == null) {
            finish()
            return
        }
        target = t
        window.addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON)
        WindowCompat.getInsetsController(window, window.decorView).apply {
            hide(WindowInsetsCompat.Type.systemBars())
            systemBarsBehavior = WindowInsetsControllerCompat.BEHAVIOR_SHOW_TRANSIENT_BARS_BY_SWIPE
        }

        root = FrameLayout(this).apply { setBackgroundColor(android.graphics.Color.BLACK) }
        surfaceView = SurfaceView(this).apply {
            holder.addCallback(this@StreamActivity)
            // the host pointer is drawn instead of the system one
            pointerIcon = PointerIcon.getSystemIcon(context, PointerIcon.TYPE_NULL)
            isFocusable = true
            isFocusableInTouchMode = true
        }
        root.addView(surfaceView, FrameLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT, Gravity.CENTER))
        cursorView = ImageView(this).apply {
            setImageResource(R.drawable.pointer)
            visibility = View.GONE
            pivotX = 0f
            pivotY = 0f
        }
        root.addView(cursorView, FrameLayout.LayoutParams(ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT))
        keyboard = KeyboardSink(this, onText = { session?.text(it) }, onKey = { session?.tap(it) })
        root.addView(keyboard, FrameLayout.LayoutParams(1, 1))
        root.addView(
            ComposeView(this).apply { setContent { StreamOverlay(ui, ::onMenu) } },
            FrameLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT),
        )
        setContentView(root)
        root.addOnLayoutChangeListener { _, _, _, _, _, _, _, _, _ -> updateVideoRect() }
        surfaceView.requestFocus()
    }

    // --- session ---

    override fun surfaceCreated(holder: SurfaceHolder) {
        if (session != null || ui.finished) return
        val config = SessionConfig(
            target = target,
            clientName = settings.deviceName,
            codecs = Codecs.offer(settings.codec),
            bitrateKbps = settings.bitrateKbps,
            maxFps = settings.maxFps,
            muted = !ui.sound,
        )
        session = try {
            Session.start(config, holder.surface)
        } catch (e: IllegalArgumentException) {
            end("Cannot connect: ${e.message}")
            return
        }
        handler.post(poll)
    }

    override fun surfaceChanged(holder: SurfaceHolder, format: Int, width: Int, height: Int) {}

    override fun surfaceDestroyed(holder: SurfaceHolder) {
        // the decoder must let go of the Surface before it is gone
        stopSession()
    }

    override fun onStop() {
        super.onStop()
        // a TV app in the background shows nothing: end the session (the host stops encoding)
        stopSession()
        finish()
    }

    override fun onWindowFocusChanged(hasFocus: Boolean) {
        super.onWindowFocusChanged(hasFocus)
        if (!hasFocus) {
            input.releaseAll()
            gamepads.releaseAll()
        }
    }

    private fun stopSession() {
        handler.removeCallbacks(poll)
        if (::gamepads.isInitialized) gamepads.stop()
        inputReady = false
        session?.stop()
        session = null
    }

    private fun end(message: String) {
        stopSession()
        ui.status = message
        ui.finished = true
        ui.menuOpen = false
        cursorView.visibility = View.GONE
    }

    private val poll = object : Runnable {
        override fun run() {
            val s = session ?: return
            for (event in s.pollEvents()) onEvent(event)
            if (session == null) return
            val now = System.currentTimeMillis()
            if (now - lastStats >= 1000) {
                lastStats = now
                s.stats()?.let {
                    if (++statsCount % 5 == 0) Log.i(TAG, "stats: $it")
                    ui.stats = "%.0f fps · %.1f Mbit/s · encode %.1f ms · decode %.1f ms · RTT %.1f ms · lost %d\n%s · %s %dx%d"
                        .format(it.fps, it.mbps, it.encodeMs, it.decodeMs, it.rttMs, it.lost, decoderName,
                            stream?.codec ?: "", hostWidth, hostHeight)
                }
            }
            handler.postDelayed(this, 16)
        }
    }

    private fun onEvent(event: SessionEvent) {
        if (event !is SessionEvent.CursorPos) Log.d(TAG, "event $event")
        when (event) {
            is SessionEvent.Connected -> {
                ui.host = event.host
                ui.status = "Connected to ${event.host}${if (event.relayed) " (relayed)" else ""}, waiting for the video…"
                // account computers are listed by the server: only links are kept here
                if (target.startsWith("kessl://")) HostStore(this).remember(event.host, target)
            }
            is SessionEvent.Stream -> {
                stream = event.info
                fitVideo(event.info.width, event.info.height)
            }
            is SessionEvent.Decoder -> {
                decoderName = event.name
                ui.status = null
                input.place()
                cursorView.visibility = if (cursorVisible) View.VISIBLE else View.GONE
            }
            is SessionEvent.DecoderFailed -> end("This TV cannot decode the video: ${event.error}")
            is SessionEvent.StreamEnded -> ui.status = "The host stopped the video"
            is SessionEvent.DisplayError -> ui.status = "Host display ${event.displayId}: ${event.reason}"
            is SessionEvent.Displays -> {}
            SessionEvent.InputReady -> {
                inputReady = true
                if (ui.gamepadsAsControllers) gamepads.start()
            }
            is SessionEvent.Rumble -> gamepads.rumble(event.id, event.large, event.small)
            is SessionEvent.GamepadRefused -> ui.notice = "Gamepad ignored: the host needs the ViGEmBus driver"
            is SessionEvent.CursorPos -> if (event.displayId == displayId) input.follow(event.x, event.y)
            is SessionEvent.Cursor -> onCursor(event)
            is SessionEvent.Ended -> end(event.error?.let { "Disconnected: $it" } ?: "The host ended the session")
        }
    }

    private fun onCursor(event: SessionEvent.Cursor) {
        cursorVisible = event.visible
        if (event.serial != cursorSerial) {
            cursorSerial = event.serial
            session?.cursorPng()?.let { BitmapFactory.decodeByteArray(it, 0, it.size) }?.let {
                cursorView.setImageBitmap(it)
                cursorHot = event.xHot to event.yHot
                scaleCursor()
            }
        }
        cursorView.visibility = if (event.visible && ui.status == null && !ui.finished) View.VISIBLE else View.GONE
    }

    // --- video and pointer placement ---

    /** Letterboxes the video in the screen at the host display's aspect ratio. */
    private fun fitVideo(width: Int, height: Int) {
        val (rw, rh) = root.width.toFloat() to root.height.toFloat()
        if (rw <= 0 || rh <= 0 || width <= 0 || height <= 0) return
        val scale = minOf(rw / width, rh / height)
        surfaceView.layoutParams = (surfaceView.layoutParams as FrameLayout.LayoutParams).apply {
            this.width = (width * scale).toInt()
            this.height = (height * scale).toInt()
            gravity = Gravity.CENTER
        }
    }

    private fun updateVideoRect() {
        video.set(surfaceView.left.toFloat(), surfaceView.top.toFloat(), surfaceView.right.toFloat(), surfaceView.bottom.toFloat())
        stream?.let { if (surfaceView.width > 0) scaleCursor() }
    }

    /** The pointer at the host's size relative to its screen. */
    private fun scaleCursor() {
        val s = if (video.width() > 0) video.width() / hostWidth else 1f
        cursorView.scaleX = s
        cursorView.scaleY = s
    }

    override fun pointerMoved(screenX: Float, screenY: Float) {
        val s = cursorView.scaleX
        cursorView.translationX = screenX - cursorHot.first * s
        cursorView.translationY = screenY - cursorHot.second * s
    }

    // --- input ---

    override fun dispatchKeyEvent(event: KeyEvent): Boolean {
        val code = event.keyCode
        if (ui.finished) {
            if (event.action == KeyEvent.ACTION_UP && (code == KeyEvent.KEYCODE_BACK || code == KeyEvent.KEYCODE_DPAD_CENTER || code == KeyEvent.KEYCODE_ENTER)) finish()
            return true
        }
        // gamepads as controllers: everything of theirs goes to the host (Select+Start: the menu)
        if (!ui.menuOpen && ui.gamepadsAsControllers && gamepads.onKey(event)) return true
        val menuKey = code == KeyEvent.KEYCODE_BACK || code == KeyEvent.KEYCODE_BUTTON_START
        if (ui.menuOpen) {
            if (menuKey) {
                if (event.action == KeyEvent.ACTION_UP) closeMenu()
                return true
            }
            // whatever the menu does not use stops here: Android would look for something else to
            // focus, outside the menu
            super.dispatchKeyEvent(event)
            return code != KeyEvent.KEYCODE_VOLUME_UP && code != KeyEvent.KEYCODE_VOLUME_DOWN && code != KeyEvent.KEYCODE_VOLUME_MUTE
        }
        if (menuKey) {
            if (event.action == KeyEvent.ACTION_UP) openMenu()
            return true
        }
        if (code == KeyEvent.KEYCODE_BUTTON_Y) {
            if (event.action == KeyEvent.ACTION_UP) keyboard.show()
            return true
        }
        // volume, home, power... stay with the TV
        if (code == KeyEvent.KEYCODE_VOLUME_UP || code == KeyEvent.KEYCODE_VOLUME_DOWN || code == KeyEvent.KEYCODE_VOLUME_MUTE) {
            return super.dispatchKeyEvent(event)
        }
        if (event.action == KeyEvent.ACTION_DOWN && event.repeatCount == 0) Log.d(TAG, "key $code scan ${event.scanCode} from ${event.device?.name}")
        return input.onKey(event) || super.dispatchKeyEvent(event)
    }

    override fun dispatchGenericMotionEvent(event: MotionEvent): Boolean {
        if (ui.menuOpen || ui.finished) return super.dispatchGenericMotionEvent(event)
        if (ui.gamepadsAsControllers && gamepads.onMotion(event)) return true
        return input.onMotion(event) || super.dispatchGenericMotionEvent(event)
    }

    override fun dispatchTouchEvent(event: MotionEvent): Boolean =
        (!ui.menuOpen && !ui.finished && input.onMotion(event)) || super.dispatchTouchEvent(event)

    private fun openMenu() {
        input.releaseAll()
        gamepads.releaseAll()
        // the focus stays in the menu: pressing up on its first entry must not land behind it
        setBackgroundFocusable(false)
        ui.menuOpen = true
    }

    private fun setBackgroundFocusable(focusable: Boolean) {
        for (view in listOf(surfaceView, keyboard)) {
            view.isFocusable = focusable
            view.isFocusableInTouchMode = focusable
        }
    }

    private fun closeMenu() {
        ui.menuOpen = false
        setBackgroundFocusable(true)
        surfaceView.requestFocus()
    }

    private fun onMenu(action: MenuAction) {
        val s = session
        when (action) {
            MenuAction.Keyboard -> {
                closeMenu()
                keyboard.show()
            }
            MenuAction.ToggleMode -> {
                input.mode = if (input.mode == TvInput.Mode.POINTER) TvInput.Mode.KEYS else TvInput.Mode.POINTER
                ui.mode = input.mode
                closeMenu()
            }
            MenuAction.ToggleGamepads -> {
                ui.gamepadsAsControllers = !ui.gamepadsAsControllers
                settings.gamepadsAsControllers = ui.gamepadsAsControllers
                if (ui.gamepadsAsControllers && inputReady) gamepads.start() else gamepads.stop()
                closeMenu()
            }
            MenuAction.RightClick -> {
                closeMenu()
                s?.mouseButton(Native.BUTTON_RIGHT, true)
                s?.mouseButton(Native.BUTTON_RIGHT, false)
            }
            MenuAction.Escape -> {
                closeMenu()
                s?.tap(Keys.ESC)
            }
            MenuAction.WindowsKey -> {
                closeMenu()
                s?.tap(Keys.LWIN)
            }
            MenuAction.AltTab -> {
                closeMenu()
                s?.key(Keys.LALT, true)
                s?.tap(Keys.TAB)
                s?.key(Keys.LALT, false)
            }
            MenuAction.CtrlAltDel -> {
                closeMenu()
                listOf(Keys.LCTRL, Keys.LALT, Keys.DELETE).forEach { s?.key(it, true) }
                listOf(Keys.DELETE, Keys.LALT, Keys.LCTRL).forEach { s?.key(it, false) }
            }
            MenuAction.ToggleSound -> {
                ui.sound = !ui.sound
                settings.sound = ui.sound
                s?.setMuted(!ui.sound)
            }
            MenuAction.ToggleStats -> {
                ui.showStats = !ui.showStats
                settings.showStats = ui.showStats
            }
            MenuAction.Disconnect -> {
                stopSession()
                finish()
            }
        }
    }

    override fun onDestroy() {
        stopSession()
        super.onDestroy()
    }
}
