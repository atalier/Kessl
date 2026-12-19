package app.kessl.tv

import android.content.Context
import android.text.InputType
import android.view.KeyEvent
import android.view.View
import android.view.inputmethod.BaseInputConnection
import android.view.inputmethod.EditorInfo
import android.view.inputmethod.InputConnection
import android.view.inputmethod.InputMethodManager
import app.kessl.core.Keys

/**
 * An invisible text editor for the on-screen keyboard: what is typed goes to the host as
 * characters (any language, as the keyboard writes them), deletions as Backspace, the
 * keyboard's action key as Enter. Nothing is kept here.
 */
class KeyboardSink(
    context: Context,
    private val onText: (String) -> Unit,
    private val onKey: (Int) -> Unit,
) : View(context) {
    init {
        isFocusable = true
        isFocusableInTouchMode = true
    }

    override fun onCheckIsTextEditor() = true

    override fun onCreateInputConnection(outAttrs: EditorInfo): InputConnection {
        // "visible password": keyboards commit each character at once, without suggestions
        outAttrs.inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_VISIBLE_PASSWORD or
            InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS
        outAttrs.imeOptions = EditorInfo.IME_FLAG_NO_EXTRACT_UI or EditorInfo.IME_FLAG_NO_FULLSCREEN or
            EditorInfo.IME_ACTION_SEND
        return object : BaseInputConnection(this, false) {
            private var composing = ""

            override fun commitText(text: CharSequence, newCursorPosition: Int): Boolean {
                replaceComposing(text.toString())
                composing = ""
                return true
            }

            // keyboards that compose anyway: type the difference as it changes
            override fun setComposingText(text: CharSequence, newCursorPosition: Int): Boolean {
                replaceComposing(text.toString())
                composing = text.toString()
                return true
            }

            override fun finishComposingText(): Boolean {
                composing = ""
                return true
            }

            private fun replaceComposing(text: String) {
                val common = composing.commonPrefixWith(text).length
                repeat(composing.length - common) { onKey(Keys.BACKSPACE) }
                if (text.length > common) onText(text.substring(common))
            }

            override fun deleteSurroundingText(beforeLength: Int, afterLength: Int): Boolean {
                repeat(beforeLength.coerceAtMost(64)) { onKey(Keys.BACKSPACE) }
                repeat(afterLength.coerceAtMost(64)) { onKey(Keys.DELETE) }
                return true
            }

            override fun sendKeyEvent(event: KeyEvent): Boolean {
                if (event.action == KeyEvent.ACTION_DOWN) {
                    val scancode = Keys.fromKeyCode(event.keyCode)
                    if (scancode > 0) onKey(scancode) else event.unicodeChar.takeIf { it > 0 }?.let { onText(String(Character.toChars(it))) }
                }
                return true
            }

            override fun performEditorAction(actionCode: Int): Boolean {
                onKey(Keys.ENTER)
                return true
            }
        }
    }

    fun show() {
        requestFocus()
        val imm = context.getSystemService(InputMethodManager::class.java)
        imm.restartInput(this)
        imm.showSoftInput(this, 0)
    }

    fun hide() {
        context.getSystemService(InputMethodManager::class.java).hideSoftInputFromWindow(windowToken, 0)
        clearFocus()
    }
}
