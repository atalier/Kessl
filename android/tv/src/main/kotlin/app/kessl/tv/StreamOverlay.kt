package app.kessl.tv

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.focus.FocusRequester
import androidx.compose.ui.focus.focusRequester
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.tv.material3.Button
import androidx.tv.material3.MaterialTheme
import androidx.tv.material3.Text

enum class MenuAction { Keyboard, ToggleMode, ToggleGamepads, RightClick, Escape, WindowsKey, AltTab, CtrlAltDel, ToggleStats, Disconnect }

@Composable
fun StreamOverlay(ui: StreamActivity.Ui, onAction: (MenuAction) -> Unit) {
    kesslTheme {
        Box(Modifier.fillMaxSize()) {
            ui.status?.let { status ->
                Column(
                    Modifier
                        .align(Alignment.Center)
                        .widthIn(max = 720.dp)
                        .background(Color(0xE0101318), RoundedCornerShape(16.dp))
                        .padding(32.dp),
                    verticalArrangement = Arrangement.spacedBy(12.dp),
                ) {
                    Text(status, style = MaterialTheme.typography.titleLarge, color = Color.White)
                    if (ui.finished) {
                        Text("Press OK or Back to return", style = MaterialTheme.typography.bodyMedium, color = Color(0xFFB0B6C0))
                    }
                }
            }
            if (ui.showStats && ui.status == null) {
                ui.stats?.let {
                    Text(
                        it,
                        Modifier
                            .align(Alignment.TopStart)
                            .padding(16.dp)
                            .background(Color(0xA0000000), RoundedCornerShape(6.dp))
                            .padding(horizontal = 10.dp, vertical = 6.dp),
                        color = Color.White,
                        fontSize = 13.sp,
                        fontFamily = FontFamily.Monospace,
                    )
                }
            }
            if (ui.menuOpen) Menu(ui, onAction, Modifier.align(Alignment.CenterEnd))
        }
    }
}

@Composable
private fun Menu(ui: StreamActivity.Ui, onAction: (MenuAction) -> Unit, modifier: Modifier) {
    val first = remember { FocusRequester() }
    Column(
        modifier
            .fillMaxHeight()
            .width(360.dp)
            .background(Color(0xF0101318))
            .verticalScroll(rememberScrollState())
            .padding(24.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp),
    ) {
        Text(ui.host.ifEmpty { "Kessl" }, style = MaterialTheme.typography.headlineSmall, color = Color.White)
        Text("Back closes this menu", style = MaterialTheme.typography.bodySmall, color = Color(0xFFB0B6C0))
        val items = listOf(
            MenuAction.Keyboard to "Keyboard",
            MenuAction.ToggleMode to if (ui.mode == TvInput.Mode.POINTER) "Remote: pointer → arrow keys" else "Remote: arrow keys → pointer",
            MenuAction.ToggleGamepads to if (ui.gamepadsAsControllers) "Gamepads: controllers → mouse" else "Gamepads: mouse → controllers",
            MenuAction.RightClick to "Right click",
            MenuAction.Escape to "Esc",
            MenuAction.WindowsKey to "Windows key",
            MenuAction.AltTab to "Alt+Tab",
            MenuAction.CtrlAltDel to "Ctrl+Alt+Del",
            MenuAction.ToggleStats to if (ui.showStats) "Hide statistics" else "Show statistics",
            MenuAction.Disconnect to "Disconnect",
        )
        items.forEachIndexed { i, (action, label) ->
            Button(
                onClick = { onAction(action) },
                modifier = Modifier.fillMaxWidth().let { if (i == 0) it.focusRequester(first) else it },
            ) { Text(label) }
        }
    }
    LaunchedEffect(Unit) { first.requestFocus() }
}
