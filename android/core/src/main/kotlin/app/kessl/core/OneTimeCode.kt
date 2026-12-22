package app.kessl.core

/**
 * One-time codes (`XXXX-XXXX-XX`), which a computer on the same network shows for one guest:
 * the native library finds that computer by its code (see `kessl_net::lan`).
 */
object OneTimeCode {
    /** Crockford's base 32: no I, L, O, U (read as 1, 1, 0, V). */
    private const val ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
    private const val LENGTH = 10

    /** A code as typed (any case, dashes and spaces, O for 0...): its 10 characters, or null. */
    fun normalize(input: String): String? {
        val code = input
            .filterNot { it == '-' || it == ' ' || it == '\u00a0' }
            .uppercase()
            .map {
                when (it) {
                    'O' -> '0'
                    'I', 'L' -> '1'
                    'U' -> 'V'
                    else -> it
                }
            }
            .joinToString("")
        return code.takeIf { it.length == LENGTH && it.all { c -> c in ALPHABET } }
    }

    /** `XXXXXXXXXX` as `XXXX-XXXX-XX`. */
    fun format(code: String): String = "${code.substring(0, 4)}-${code.substring(4, 8)}-${code.substring(8)}"
}
