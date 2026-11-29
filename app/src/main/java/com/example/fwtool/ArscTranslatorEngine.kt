package com.example.fwtool

import android.content.Context
import org.json.JSONArray
import org.json.JSONObject
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.RandomAccessFile
import java.net.HttpURLConnection
import java.net.URL
import java.net.URLEncoder
import java.nio.charset.StandardCharsets
import java.util.Locale

data class ArscStringItem(
    val index: Int,
    val original: String,
    val translation: String = "",
    val isTechnical: Boolean = false
) {
    val hasCyrillic: Boolean
        get() = original.any { it in '\u0400'..'\u04FF' } ||
            translation.any { it in '\u0400'..'\u04FF' }

    val effectiveText: String
        get() = if (translation.isNotBlank()) translation else original
}

data class ArscTranslateSettings(
    val customEndpointUrl: String = "",
    val apiKey: String = ""
)

data class ArscParsedPool(
    val isUtf8: Boolean,
    val isSorted: Boolean,
    val stringsStartOffsetInFile: Int,
    val poolChunkOffset: Int,
    val poolChunkSize: Int,
    val stringCount: Int,
    val styleCount: Int,
    val entries: List<ArscStringItem>,
    val rawStylesOffsets: IntArray,
    val rawStylesBlock: ByteArray
)

object ArscTranslatorEngine {

    private const val RES_STRING_POOL_TYPE = 0x0001
    private const val RES_TABLE_TYPE = 0x0002
    private const val FLAG_SORTED = 0x0001
    private const val FLAG_UTF8 = 0x0100
    private const val MAX_ARSC_BYTES = 32 * 1024 * 1024

    private val TECH_EXTENSIONS = setOf(
        "png", "webp", "jpg", "jpeg", "gif", "bmp", "svg",
        "xml", "ttf", "otf", "woff", "glsl", "json", "ogg",
        "mp3", "wav", "aac", "mp4", "so", "dex", "arsc", "bin"
    )

    private val TECH_WORDS = setOf(
        "attr", "drawable", "mipmap", "layout", "anim", "animator",
        "color", "dimen", "id", "integer", "string", "style",
        "styleable", "bool", "array", "plurals", "xml", "raw",
        "menu", "font", "interpolator", "transition", "navigation",
        "true", "false", "null", "wrap_content", "match_parent", "fill_parent"
    )

    private val PLACEHOLDER_REGEX = Regex(
        """(%\d+\$[sdfoxegc]|%[sdfoxegc]|%\.\d+f|\\n|\\t|\\r|</?[a-zA-Z][^>]*>)"""
    )

    fun loadStringsFromApk(apkFile: File): ArscParsedPool {
        val entries = ZipSectionReader.listEntriesFromPartFile(apkFile)
        val arscEntry = entries.firstOrNull { it.fileName.equals("resources.arsc", ignoreCase = true) }
            ?: error("Файл resources.arsc не найден внутри APK")
        val bytes = RandomAccessFile(apkFile, "r").use { raf ->
            ZipSectionReader.readEntryBytesLimitedFromRaf(
                raf = raf,
                baseOffset = 0L,
                sectionSize = apkFile.length(),
                entry = arscEntry,
                maxBytes = MAX_ARSC_BYTES
            )
        }
        return parseResourcesArsc(bytes)
    }

    fun parseResourcesArsc(arscBytes: ByteArray): ArscParsedPool {
        require(arscBytes.size >= 40) { "resources.arsc слишком мал (${arscBytes.size} Б)" }
        val tableType = readU16LE(arscBytes, 0)
        require(tableType == RES_TABLE_TYPE) {
            "Некорректный заголовок resources.arsc (type=0x%04X)".format(Locale.US, tableType)
        }
        val tableHeaderSize = readU16LE(arscBytes, 2)
        require(tableHeaderSize in 12..arscBytes.size) {
            "Некорректный размер заголовка таблицы resources.arsc: $tableHeaderSize"
        }

        val poolOffset = tableHeaderSize
        require(poolOffset + 28 <= arscBytes.size) { "Отсутствует ResStringPool" }
        val poolType = readU16LE(arscBytes, poolOffset)
        require(poolType == RES_STRING_POOL_TYPE) {
            "Ожидался RES_STRING_POOL_TYPE (0x0001), получено 0x%04X".format(Locale.US, poolType)
        }
        val poolHeaderSize = readU16LE(arscBytes, poolOffset + 2)
        val poolChunkSize = readU32LE(arscBytes, poolOffset + 4).toInt()
        require(poolHeaderSize >= 28 && poolOffset + poolChunkSize <= arscBytes.size) {
            "Повреждённый размер пула строк в resources.arsc"
        }

        val stringCount = readU32LE(arscBytes, poolOffset + 8).toInt()
        val styleCount = readU32LE(arscBytes, poolOffset + 12).toInt()
        val flags = readU32LE(arscBytes, poolOffset + 16).toInt()
        val stringsStart = readU32LE(arscBytes, poolOffset + 20).toInt()
        val stylesStart = readU32LE(arscBytes, poolOffset + 24).toInt()

        val isUtf8 = (flags and FLAG_UTF8) != 0
        val isSorted = (flags and FLAG_SORTED) != 0

        val offsetsBase = poolOffset + poolHeaderSize
        require(offsetsBase + (stringCount + styleCount) * 4 <= poolOffset + poolChunkSize) {
            "Таблица смещений строк выходит за пределы пула"
        }

        val stringOffsets = IntArray(stringCount) { idx ->
            readU32LE(arscBytes, offsetsBase + idx * 4).toInt()
        }
        val styleOffsets = IntArray(styleCount) { idx ->
            readU32LE(arscBytes, offsetsBase + stringCount * 4 + idx * 4).toInt()
        }

        val absStringsStart = poolOffset + stringsStart
        val absPoolEnd = poolOffset + poolChunkSize
        val absStylesStart = if (styleCount > 0 && stylesStart > 0) poolOffset + stylesStart else absPoolEnd

        val items = ArrayList<ArscStringItem>(stringCount)
        for (i in 0 until stringCount) {
            val strPos = absStringsStart + stringOffsets[i]
            val decoded = if (strPos in absStringsStart until absPoolEnd) {
                if (isUtf8) {
                    decodeUtf8String(arscBytes, strPos, absPoolEnd)
                } else {
                    decodeUtf16String(arscBytes, strPos, absPoolEnd)
                }
            } else {
                ""
            }
            items.add(
                ArscStringItem(
                    index = i,
                    original = decoded,
                    translation = "",
                    isTechnical = isTechnicalString(decoded)
                )
            )
        }

        val rawStylesBlock = if (styleCount > 0 && absStylesStart in absStringsStart..absPoolEnd) {
            arscBytes.copyOfRange(absStylesStart, absPoolEnd)
        } else {
            ByteArray(0)
        }

        return ArscParsedPool(
            isUtf8 = isUtf8,
            isSorted = isSorted,
            stringsStartOffsetInFile = absStringsStart,
            poolChunkOffset = poolOffset,
            poolChunkSize = poolChunkSize,
            stringCount = stringCount,
            styleCount = styleCount,
            entries = items,
            rawStylesOffsets = styleOffsets,
            rawStylesBlock = rawStylesBlock
        )
    }

    fun rebuildResourcesArsc(
        originalArscBytes: ByteArray,
        translationsByIndex: Map<Int, String>
    ): ByteArray {
        val parsed = parseResourcesArsc(originalArscBytes)
        val strings = parsed.entries.map { item ->
            val t = translationsByIndex[item.index]
            if (!t.isNullOrBlank()) t else item.original
        }

        val newStringOffsets = IntArray(strings.size)
        val stringsData = ByteArrayOutputStream(strings.sumOf { it.length * 2 + 6 })

        for (i in strings.indices) {
            newStringOffsets[i] = stringsData.size()
            val s = strings[i]
            if (parsed.isUtf8) {
                encodeUtf8PoolString(stringsData, s)
            } else {
                encodeUtf16PoolString(stringsData, s)
            }
        }

        // Pad strings block to 4-byte boundary
        while (stringsData.size() % 4 != 0) {
            stringsData.write(0)
        }

        val adjustedStylesBlock = if (parsed.styleCount > 0 && parsed.rawStylesBlock.isNotEmpty()) {
            clampStylesBlockIfNeeded(
                rawStylesBlock = parsed.rawStylesBlock,
                styleOffsets = parsed.rawStylesOffsets,
                strings = strings
            )
        } else {
            ByteArray(0)
        }

        val headerSize = 28
        val offsetsBytesSize = (parsed.stringCount + parsed.styleCount) * 4
        val newStringsStart = headerSize + offsetsBytesSize
        val newStylesStart = if (parsed.styleCount > 0 && adjustedStylesBlock.isNotEmpty()) {
            newStringsStart + stringsData.size()
        } else {
            0
        }

        val rawPoolBodySize = newStringsStart + stringsData.size() + adjustedStylesBlock.size
        val poolPad = (4 - (rawPoolBodySize % 4)) % 4
        val newPoolChunkSize = rawPoolBodySize + poolPad

        val newFlags = (if (parsed.isUtf8) FLAG_UTF8 else 0) or (if (parsed.isSorted) FLAG_SORTED else 0)
        val poolOut = ByteArrayOutputStream(newPoolChunkSize)
        writeU16LE(poolOut, RES_STRING_POOL_TYPE)
        writeU16LE(poolOut, headerSize)
        writeU32LE(poolOut, newPoolChunkSize.toLong())
        writeU32LE(poolOut, parsed.stringCount.toLong())
        writeU32LE(poolOut, parsed.styleCount.toLong())
        writeU32LE(poolOut, newFlags.toLong())
        writeU32LE(poolOut, newStringsStart.toLong())
        writeU32LE(poolOut, newStylesStart.toLong())

        for (off in newStringOffsets) {
            writeU32LE(poolOut, off.toLong())
        }
        for (styleOff in parsed.rawStylesOffsets) {
            writeU32LE(poolOut, styleOff.toLong())
        }
        stringsData.writeTo(poolOut)
        if (adjustedStylesBlock.isNotEmpty()) {
            poolOut.write(adjustedStylesBlock)
        }
        repeat(poolPad) { poolOut.write(0) }

        val newPoolBytes = poolOut.toByteArray()
        val tailStart = parsed.poolChunkOffset + parsed.poolChunkSize
        val tailLen = (originalArscBytes.size - tailStart).coerceAtLeast(0)
        val totalNewSize = parsed.poolChunkOffset + newPoolBytes.size + tailLen

        val out = ByteArray(totalNewSize)
        // Copy ResTable_header
        System.arraycopy(originalArscBytes, 0, out, 0, parsed.poolChunkOffset)
        // Update ResTable_header.chunkSize
        putU32LE(out, 4, totalNewSize.toLong())
        // Write new string pool
        System.arraycopy(newPoolBytes, 0, out, parsed.poolChunkOffset, newPoolBytes.size)
        // Copy remaining ResTable_package chunks untouched
        if (tailLen > 0) {
            System.arraycopy(originalArscBytes, tailStart, out, parsed.poolChunkOffset + newPoolBytes.size, tailLen)
        }
        return out
    }

    fun applyTranslationsToApkAndResign(
        context: Context,
        workingApkFile: File,
        translationsByIndex: Map<Int, String>,
        minSdk: Int = 14
    ): ApkSignResult {
        val entries = ZipSectionReader.listEntriesFromPartFile(workingApkFile)
        val arscEntry = entries.firstOrNull { it.fileName.equals("resources.arsc", ignoreCase = true) }
            ?: error("Файл resources.arsc не найден внутри APK")

        val origArsc = RandomAccessFile(workingApkFile, "r").use { raf ->
            ZipSectionReader.readEntryBytesLimitedFromRaf(
                raf = raf,
                baseOffset = 0L,
                sectionSize = workingApkFile.length(),
                entry = arscEntry,
                maxBytes = MAX_ARSC_BYTES
            )
        }
        val rebuiltArsc = rebuildResourcesArsc(origArsc, translationsByIndex)

        // CRITICAL for Android 8.1+: resources.arsc MUST be stored uncompressed (STORE = 0)
        rebuiltArsc.inputStream().use { stream ->
            ZipSectionReader.replaceOrAddEntryFromStream(
                zipFile = workingApkFile,
                entryPath = arscEntry.fileName,
                input = stream,
                compressionMethodCode = 0
            )
        }

        return ApkSigner.signApkFile(
            context = context,
            apkFile = workingApkFile,
            minSdk = minSdk
        )
    }

    fun isTechnicalString(raw: String): Boolean {
        val s = raw.trim()
        if (s.isEmpty() || s.length <= 1) return true
        if (s.all { !it.isLetter() }) return true
        val lower = s.lowercase(Locale.US)
        if (lower.startsWith("res/") ||
            lower.startsWith("http://") ||
            lower.startsWith("https://") ||
            lower.startsWith("file://") ||
            lower.startsWith("content://") ||
            lower.startsWith("android.") ||
            lower.startsWith("androidx.") ||
            lower.startsWith("java.") ||
            lower.startsWith("kotlin.") ||
            lower.startsWith("com.google.") ||
            lower.startsWith("com.android.")
        ) {
            return true
        }
        if (lower in TECH_WORDS) return true
        val ext = lower.substringAfterLast('.', "")
        if (lower.contains('.') && ext in TECH_EXTENSIONS && !lower.contains(' ')) return true
        // Package-like dotted identifiers with no spaces (e.g. a.b.c.ClassName)
        if (!s.contains(' ') && s.count { it == '.' } >= 2 && s.all { it.isLetterOrDigit() || it == '.' || it == '_' || it == '$' }) {
            return true
        }
        // Pure snake_case resource keys without spaces
        if (!s.contains(' ') && s.contains('_') && s.all { it.isLowerCase() || it.isDigit() || it == '_' }) {
            return true
        }
        return false
    }

    fun exportDictionaryJson(items: List<ArscStringItem>): String {
        val exportable = items.filter { !it.isTechnical || it.translation.isNotBlank() }
        return buildString {
            appendLine("{")
            appendLine("  \"format\": \"firmware_bin_tool_arsc_ru_v1\",")
            appendLine("  \"entries\": [")
            exportable.forEachIndexed { idx, item ->
                val comma = if (idx == exportable.lastIndex) "" else ","
                appendLine("    {")
                appendLine("      \"index\": ${item.index},")
                appendLine("      \"original\": \"${escapeJsonString(item.original)}\",")
                appendLine("      \"translation\": \"${escapeJsonString(item.translation)}\"")
                appendLine("    }$comma")
            }
            appendLine("  ]")
            append("}")
        }
    }

    fun importDictionaryJson(
        jsonText: String,
        currentItems: List<ArscStringItem>
    ): Map<Int, String> {
        val result = HashMap<Int, String>()
        val byOriginal = currentItems.groupBy { it.original }
        val parsed = MiniJsonParser(jsonText).parseValue()

        fun handleEntryMap(obj: Map<String, Any?>) {
            val trans = (obj["translation"] as? String)?.trim().orEmpty()
            if (trans.isEmpty()) return
            val orig = (obj["original"] as? String).orEmpty()
            val idx = (obj["index"] as? Number)?.toInt() ?: -1
            if (idx in currentItems.indices && (orig.isEmpty() || currentItems[idx].original == orig)) {
                result[idx] = trans
            } else if (orig.isNotEmpty()) {
                byOriginal[orig]?.forEach { item -> result[item.index] = trans }
            }
        }

        when (parsed) {
            is List<*> -> {
                for (el in parsed) {
                    @Suppress("UNCHECKED_CAST")
                    (el as? Map<String, Any?>)?.let(::handleEntryMap)
                }
            }
            is Map<*, *> -> {
                val entriesList = parsed["entries"] as? List<*>
                if (entriesList != null) {
                    for (el in entriesList) {
                        @Suppress("UNCHECKED_CAST")
                        (el as? Map<String, Any?>)?.let(::handleEntryMap)
                    }
                } else {
                    for ((k, v) in parsed) {
                        val orig = k as? String ?: continue
                        val trans = (v as? String)?.trim().orEmpty()
                        if (trans.isNotEmpty()) {
                            byOriginal[orig]?.forEach { item -> result[item.index] = trans }
                        }
                    }
                }
            }
            else -> error("Неверный формат JSON словаря")
        }
        return result
    }

    private fun escapeJsonString(raw: String): String {
        val sb = StringBuilder(raw.length + 8)
        for (ch in raw) {
            when (ch) {
                '\\' -> sb.append("\\\\")
                '"' -> sb.append("\\\"")
                '\n' -> sb.append("\\n")
                '\r' -> sb.append("\\r")
                '\t' -> sb.append("\\t")
                '\b' -> sb.append("\\b")
                '\u000C' -> sb.append("\\f")
                else -> {
                    if (ch.code < 0x20) {
                        sb.append("\\u%04x".format(Locale.US, ch.code))
                    } else {
                        sb.append(ch)
                    }
                }
            }
        }
        return sb.toString()
    }

    private class MiniJsonParser(private val src: String) {
        private var pos = 0

        fun parseValue(): Any? {
            skipWs()
            if (pos >= src.length) error("Неожиданный конец JSON")
            return when (val ch = src[pos]) {
                '{' -> parseObject()
                '[' -> parseArray()
                '"' -> parseString()
                't', 'f' -> parseBoolean()
                'n' -> parseNull()
                '-', in '0'..'9' -> parseNumber()
                else -> error("Неожиданный символ JSON: '$ch' в позиции $pos")
            }
        }

        private fun parseObject(): Map<String, Any?> {
            pos++ // '{'
            val map = LinkedHashMap<String, Any?>()
            skipWs()
            if (pos < src.length && src[pos] == '}') {
                pos++
                return map
            }
            while (pos < src.length) {
                skipWs()
                val key = parseString()
                skipWs()
                require(pos < src.length && src[pos] == ':') { "Ожидалось ':' в JSON" }
                pos++
                val value = parseValue()
                map[key] = value
                skipWs()
                if (pos < src.length && src[pos] == ',') {
                    pos++
                    continue
                }
                if (pos < src.length && src[pos] == '}') {
                    pos++
                    return map
                }
                error("Ожидалась ',' или '}' в JSON")
            }
            error("Незакрытый объект JSON")
        }

        private fun parseArray(): List<Any?> {
            pos++ // '['
            val list = ArrayList<Any?>()
            skipWs()
            if (pos < src.length && src[pos] == ']') {
                pos++
                return list
            }
            while (pos < src.length) {
                list.add(parseValue())
                skipWs()
                if (pos < src.length && src[pos] == ',') {
                    pos++
                    continue
                }
                if (pos < src.length && src[pos] == ']') {
                    pos++
                    return list
                }
                error("Ожидалась ',' или ']' в JSON")
            }
            error("Незакрытый массив JSON")
        }

        private fun parseString(): String {
            require(pos < src.length && src[pos] == '"') { "Ожидалась строка JSON" }
            pos++
            val sb = StringBuilder()
            while (pos < src.length) {
                val ch = src[pos++]
                when (ch) {
                    '"' -> return sb.toString()
                    '\\' -> {
                        if (pos >= src.length) error("Незавершённая escape-последовательность JSON")
                        when (val esc = src[pos++]) {
                            '"' -> sb.append('"')
                            '\\' -> sb.append('\\')
                            '/' -> sb.append('/')
                            'b' -> sb.append('\b')
                            'f' -> sb.append('\u000C')
                            'n' -> sb.append('\n')
                            'r' -> sb.append('\r')
                            't' -> sb.append('\t')
                            'u' -> {
                                require(pos + 4 <= src.length) { "Некорректный unicode escape в JSON" }
                                val code = src.substring(pos, pos + 4).toInt(16)
                                pos += 4
                                sb.append(code.toChar())
                            }
                            else -> sb.append(esc)
                        }
                    }
                    else -> sb.append(ch)
                }
            }
            error("Незакрытая строка JSON")
        }

        private fun parseNumber(): Number {
            val start = pos
            if (src[pos] == '-') pos++
            while (pos < src.length && (src[pos].isDigit() || src[pos] in ".eE+-")) pos++
            val token = src.substring(start, pos)
            return token.toLongOrNull() ?: token.toDouble()
        }

        private fun parseBoolean(): Boolean {
            return if (src.startsWith("true", pos)) {
                pos += 4; true
            } else if (src.startsWith("false", pos)) {
                pos += 5; false
            } else {
                error("Некорректный boolean JSON")
            }
        }

        private fun parseNull(): Any? {
            require(src.startsWith("null", pos)) { "Некорректный null JSON" }
            pos += 4
            return null
        }

        private fun skipWs() {
            while (pos < src.length && src[pos].isWhitespace()) pos++
        }
    }

    fun autoTranslateBatch(
        items: List<ArscStringItem>,
        settings: ArscTranslateSettings = ArscTranslateSettings(),
        onProgress: (done: Int, total: Int) -> Unit = { _, _ -> }
    ): Map<Int, String> {
        val targets = items.filter { !it.isTechnical && it.original.isNotBlank() && it.translation.isBlank() }
        if (targets.isEmpty()) return emptyMap()

        val translated = HashMap<Int, String>(targets.size)
        val total = targets.size
        var done = 0

        targets.forEach { item ->
            val (masked, tokens) = maskPlaceholders(item.original)
            val rawOut = translateSingleText(masked, settings)
            val restored = restorePlaceholders(rawOut, tokens)
            if (restored.isNotBlank() && restored != item.original) {
                translated[item.index] = restored
            }
            done++
            onProgress(done, total)
        }
        return translated
    }

    fun maskPlaceholders(input: String): Pair<String, List<String>> {
        val tokens = mutableListOf<String>()
        val masked = PLACEHOLDER_REGEX.replace(input) { m ->
            val idx = tokens.size
            tokens.add(m.value)
            "[[PH$idx]]"
        }
        return masked to tokens
    }

    fun restorePlaceholders(translated: String, tokens: List<String>): String {
        var out = translated
        tokens.forEachIndexed { idx, originalToken ->
            out = out.replace("[[PH$idx]]", originalToken)
                .replace("[[ph$idx]]", originalToken)
                .replace("[[ PH$idx ]]", originalToken)
        }
        return out
    }

    private fun translateSingleText(text: String, settings: ArscTranslateSettings): String {
        val customUrl = settings.customEndpointUrl.trim()
        return if (customUrl.isNotEmpty()) {
            translateViaLibreEndpoint(text, customUrl, settings.apiKey.trim())
        } else {
            translateViaFreeGoogleEndpoint(text)
        }
    }

    private fun translateViaFreeGoogleEndpoint(text: String): String {
        val encoded = URLEncoder.encode(text, "UTF-8")
        val urlStr = "https://translate.googleapis.com/translate_a/single?client=gtx&sl=auto&tl=ru&dt=t&q=$encoded"
        val conn = (URL(urlStr).openConnection() as HttpURLConnection).apply {
            requestMethod = "GET"
            connectTimeout = 10_000
            readTimeout = 12_000
            setRequestProperty("User-Agent", "Mozilla/5.0")
        }
        try {
            val code = conn.responseCode
            if (code !in 200..299) {
                error("HTTP $code от сервиса перевода")
            }
            val body = conn.inputStream.bufferedReader(StandardCharsets.UTF_8).use { it.readText() }
            val outer = JSONArray(body)
            val sentences = outer.optJSONArray(0) ?: return text
            val sb = StringBuilder()
            for (i in 0 until sentences.length()) {
                val seg = sentences.optJSONArray(i)?.optString(0).orEmpty()
                sb.append(seg)
            }
            return sb.toString().ifBlank { text }
        } finally {
            conn.disconnect()
        }
    }

    private fun translateViaLibreEndpoint(text: String, endpointUrl: String, apiKey: String): String {
        val conn = (URL(endpointUrl).openConnection() as HttpURLConnection).apply {
            requestMethod = "POST"
            doOutput = true
            connectTimeout = 10_000
            readTimeout = 15_000
            setRequestProperty("Content-Type", "application/json; charset=UTF-8")
        }
        try {
            val payload = JSONObject().apply {
                put("q", text)
                put("source", "auto")
                put("target", "ru")
                put("format", "text")
                if (apiKey.isNotEmpty()) put("api_key", apiKey)
            }.toString()
            conn.outputStream.use { it.write(payload.toByteArray(StandardCharsets.UTF_8)) }
            val code = conn.responseCode
            if (code !in 200..299) {
                error("HTTP $code от сервера перевода")
            }
            val body = conn.inputStream.bufferedReader(StandardCharsets.UTF_8).use { it.readText() }
            val json = JSONObject(body)
            return json.optString("translatedText", text).ifBlank { text }
        } finally {
            conn.disconnect()
        }
    }

    private fun decodeUtf8String(buf: ByteArray, start: Int, limit: Int): String {
        var pos = start
        if (pos >= limit) return ""
        // Skip charLen (1 or 2 bytes)
        val c0 = buf[pos++].toInt() and 0xFF
        if ((c0 and 0x80) != 0 && pos < limit) pos++
        if (pos >= limit) return ""
        // Read byteLen (1 or 2 bytes)
        val b0 = buf[pos++].toInt() and 0xFF
        val byteLen = if ((b0 and 0x80) != 0 && pos < limit) {
            val b1 = buf[pos++].toInt() and 0xFF
            ((b0 and 0x7F) shl 8) or b1
        } else {
            b0
        }
        val safeLen = minOf(byteLen, (limit - pos).coerceAtLeast(0))
        return String(buf, pos, safeLen, StandardCharsets.UTF_8)
    }

    private fun decodeUtf16String(buf: ByteArray, start: Int, limit: Int): String {
        var pos = start
        if (pos + 2 > limit) return ""
        val u0 = readU16LE(buf, pos)
        pos += 2
        val charLen = if ((u0 and 0x8000) != 0 && pos + 2 <= limit) {
            val u1 = readU16LE(buf, pos)
            pos += 2
            ((u0 and 0x7FFF) shl 16) or u1
        } else {
            u0
        }
        val byteLen = minOf(charLen * 2, (limit - pos).coerceAtLeast(0))
        return String(buf, pos, byteLen, StandardCharsets.UTF_16LE)
    }

    private fun encodeUtf8PoolString(out: ByteArrayOutputStream, text: String) {
        val utf16CharLen = text.length
        val utf8Bytes = text.toByteArray(StandardCharsets.UTF_8)
        writeUtf8Len(out, utf16CharLen)
        writeUtf8Len(out, utf8Bytes.size)
        out.write(utf8Bytes)
        out.write(0)
    }

    private fun writeUtf8Len(out: ByteArrayOutputStream, len: Int) {
        if (len >= 0x80) {
            out.write(((len ushr 8) and 0x7F) or 0x80)
            out.write(len and 0xFF)
        } else {
            out.write(len and 0x7F)
        }
    }

    private fun encodeUtf16PoolString(out: ByteArrayOutputStream, text: String) {
        val charLen = text.length
        if (charLen >= 0x8000) {
            writeU16LE(out, ((charLen ushr 16) and 0x7FFF) or 0x8000)
            writeU16LE(out, charLen and 0xFFFF)
        } else {
            writeU16LE(out, charLen)
        }
        val bytes = text.toByteArray(StandardCharsets.UTF_16LE)
        out.write(bytes)
        out.write(0)
        out.write(0)
    }

    private fun clampStylesBlockIfNeeded(
        rawStylesBlock: ByteArray,
        styleOffsets: IntArray,
        strings: List<String>
    ): ByteArray {
        val copy = rawStylesBlock.copyOf()
        for (i in styleOffsets.indices) {
            val maxCharIdx = (strings.getOrNull(i)?.length ?: 0) - 1
            var pos = styleOffsets[i]
            while (pos + 4 <= copy.size) {
                val nameRef = readU32LE(copy, pos)
                if (nameRef == 0xFFFFFFFFL) break
                if (pos + 12 > copy.size) break
                val first = readU32LE(copy, pos + 4).toInt()
                val last = readU32LE(copy, pos + 8).toInt()
                if (maxCharIdx < 0) {
                    putU32LE(copy, pos + 4, 0L)
                    putU32LE(copy, pos + 8, 0L)
                } else {
                    val clampedFirst = first.coerceIn(0, maxCharIdx)
                    val clampedLast = last.coerceIn(clampedFirst, maxCharIdx)
                    putU32LE(copy, pos + 4, clampedFirst.toLong())
                    putU32LE(copy, pos + 8, clampedLast.toLong())
                }
                pos += 12
            }
        }
        return copy
    }

    private fun readU16LE(buf: ByteArray, offset: Int): Int {
        val b0 = buf[offset].toInt() and 0xFF
        val b1 = buf[offset + 1].toInt() and 0xFF
        return b0 or (b1 shl 8)
    }

    private fun readU32LE(buf: ByteArray, offset: Int): Long {
        val b0 = buf[offset].toLong() and 0xFFL
        val b1 = buf[offset + 1].toLong() and 0xFFL
        val b2 = buf[offset + 2].toLong() and 0xFFL
        val b3 = buf[offset + 3].toLong() and 0xFFL
        return b0 or (b1 shl 8) or (b2 shl 16) or (b3 shl 24)
    }

    private fun writeU16LE(out: ByteArrayOutputStream, value: Int) {
        out.write(value and 0xFF)
        out.write((value ushr 8) and 0xFF)
    }

    private fun writeU32LE(out: ByteArrayOutputStream, value: Long) {
        out.write((value and 0xFFL).toInt())
        out.write(((value ushr 8) and 0xFFL).toInt())
        out.write(((value ushr 16) and 0xFFL).toInt())
        out.write(((value ushr 24) and 0xFFL).toInt())
    }

    private fun putU32LE(buf: ByteArray, offset: Int, value: Long) {
        buf[offset] = (value and 0xFFL).toByte()
        buf[offset + 1] = ((value ushr 8) and 0xFFL).toByte()
        buf[offset + 2] = ((value ushr 16) and 0xFFL).toByte()
        buf[offset + 3] = ((value ushr 24) and 0xFFL).toByte()
    }
}
