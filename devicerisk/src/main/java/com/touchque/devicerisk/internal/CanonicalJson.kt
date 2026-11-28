package com.touchque.devicerisk.internal

import java.math.BigDecimal

/**
 * JSON with the keys of every object in lexicographic order (as JavaScript's
 * Array.prototype.sort orders them; the keys are ASCII), no
 * whitespace and "/" not escaped: the form of the shared vectors. Strings are
 * escaped as JavaScript's JSON.stringify escapes them; integral numbers have
 * no fraction (3, not 3.0) and other numbers use their shortest form (2.625).
 *
 * Values: Map<String, Any?> (null entries are left out), List<*>, String,
 * Boolean, and Int, Long, Float or Double.
 */
internal object CanonicalJson {
    fun write(value: Any?): String = StringBuilder().also { append(it, value) }.toString()

    private fun append(out: StringBuilder, value: Any?) {
        when (value) {
            null -> out.append("null")
            is String -> string(out, value)
            is Boolean -> out.append(if (value) "true" else "false")
            is Int, is Long, is Short, is Byte -> out.append(value.toString())
            is Float -> number(out, value.toString().toDouble())
            is Double -> number(out, value)
            is Map<*, *> -> {
                val keys = value.keys.map { it as String }.filter { value[it] != null }.sorted()
                out.append('{')
                keys.forEachIndexed { i, k ->
                    if (i > 0) out.append(',')
                    string(out, k)
                    out.append(':')
                    append(out, value[k])
                }
                out.append('}')
            }
            is List<*> -> {
                out.append('[')
                value.forEachIndexed { i, v ->
                    if (i > 0) out.append(',')
                    append(out, v)
                }
                out.append(']')
            }
            else -> throw IllegalArgumentException("not a JSON value: ${value::class.java.name}")
        }
    }

    private fun number(out: StringBuilder, value: Double) {
        require(!value.isNaN() && !value.isInfinite()) { "not a finite number" }
        if (value == Math.rint(value) && Math.abs(value) < 1e15) {
            out.append(value.toLong().toString())
            return
        }
        // Double.toString gives the shortest digits that round-trip; JSON wants them without an exponent.
        out.append(BigDecimal(value.toString()).stripTrailingZeros().toPlainString())
    }

    private fun string(out: StringBuilder, s: String) {
        out.append('"')
        var i = 0
        while (i < s.length) {
            val c = s[i]
            when {
                c == '"' -> out.append("\\\"")
                c == '\\' -> out.append("\\\\")
                c == '\n' -> out.append("\\n")
                c == '\r' -> out.append("\\r")
                c == '\t' -> out.append("\\t")
                c == '\b' -> out.append("\\b")
                c == '\u000c' -> out.append("\\f")
                c < ' ' -> out.append(unicodeEscape(c))
                Character.isHighSurrogate(c) && i + 1 < s.length && Character.isLowSurrogate(s[i + 1]) -> {
                    out.append(c).append(s[i + 1])
                    i += 1
                }
                Character.isSurrogate(c) -> out.append(unicodeEscape(c)) // a lone surrogate, as JSON.stringify writes it
                else -> out.append(c)
            }
            i += 1
        }
        out.append('"')
    }

    private fun unicodeEscape(c: Char) = "\\u" + Integer.toHexString(c.code).padStart(4, '0')
}
