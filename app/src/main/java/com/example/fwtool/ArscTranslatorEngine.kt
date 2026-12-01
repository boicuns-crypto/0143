package com.example.fwtool

import android.Manifest
import android.content.Context
import android.content.pm.PackageManager
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import androidx.core.content.ContextCompat
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.RandomAccessFile
import java.net.ConnectException
import java.net.HttpURLConnection
import java.net.SocketTimeoutException
import java.net.URL
import java.net.URLEncoder
import java.net.UnknownHostException
import java.nio.charset.StandardCharsets
import java.util.Locale
import javax.net.ssl.SSLException

enum class ArscTranslateEngineMode(val id: String, val label: String) {
    AI_GEMINI("ai_gemini", "ИИ: Gemini API (Рекомендуется)"),
    AI_OPENAI("ai_openai", "ИИ: OpenAI / DeepSeek / Свой API"),
    FALLBACK_FREE("fallback_free", "Резервный без ключа (Google → MyMemory → Lingva)"),
    CUSTOM_LIBRE("custom_libre", "Свой сервер LibreTranslate");

    companion object {
        fun fromId(id: String?): ArscTranslateEngineMode {
            return entries.firstOrNull { it.id == id } ?: FALLBACK_FREE
        }
    }
}

enum class ArscSourceLanguage(val id: String, val label: String, val apiCode: String) {
    ZH_CN("zh-CN", "Китайский (zh-CN)", "zh-CN"),
    EN("en", "Английский (en)", "en"),
    AUTO("auto", "Авто", "auto");

    companion object {
        fun fromId(id: String?): ArscSourceLanguage {
            return entries.firstOrNull { it.id == id } ?: AUTO
        }
    }
}

data class ArscStringItem(
    val index: Int,
    val original: String,
    val translation: String = "",
    val isTechnical: Boolean = false,
    val hasPlaceholderWarning: Boolean = false
) {
    val hasCyrillic: Boolean
        get() = original.any { it in '\u0400'..'\u04FF' } ||
            translation.any { it in '\u0400'..'\u04FF' }

    val hasChinese: Boolean
        get() = ArscTranslatorEngine.containsChinese(original)

    val effectiveText: String
        get() = if (translation.isNotBlank()) translation else original
}

data class ArscTranslateSettings(
    val engineMode: ArscTranslateEngineMode = ArscTranslateEngineMode.FALLBACK_FREE,
    val sourceLanguage: ArscSourceLanguage = ArscSourceLanguage.AUTO,
    val geminiApiKey: String = "",
    val geminiModel: String = "gemini-2.5-flash",
    val openAiBaseUrl: String = "https://api.openai.com/v1",
    val openAiApiKey: String = "",
    val openAiModel: String = "gpt-4o-mini",
    val customEndpointUrl: String = "",
    val apiKey: String = "",
    val batchSize: Int = 50
)

data class ArscBatchResult(
    val translations: Map<Int, String>,
    val warnings: Set<Int>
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

data class ArscRebuildResult(
    val bytes: ByteArray,
    val replacedCount: Int
)

data class ArscApplyApkResult(
    val signResult: ApkSignResult,
    val replacedStringsCount: Int
)

object ArscTranslatorEngine {

    private const val RES_STRING_POOL_TYPE = 0x0001
    private const val RES_TABLE_TYPE = 0x0002
    private const val RES_TABLE_PACKAGE_TYPE = 0x0200
    private const val FLAG_SORTED = 0x0001
    private const val FLAG_UTF8 = 0x0100
    private const val MAX_ARSC_BYTES = 32 * 1024 * 1024

    private const val CONNECT_TIMEOUT_MS = 15_000
    private const val READ_TIMEOUT_MS = 30_000

    const val AI_SYSTEM_PROMPT =
        "Ты переводчик интерфейса автомобильной Android-магнитолы и навигатора. Переведи значения JSON на лаконичный, естественный русский язык для кнопок и меню авто-ГУ (короткие формулировки, чтобы влезали на экран). Строго сохраняй ключи JSON и все спецсимволы (%s, %d, %1\$s, \\n). Верни только валидный JSON."

    const val AI_SYSTEM_PROMPT_ZH_RU =
        "Ты профессиональный локализатор интерфейсов китайских автомагнитол и навигаторов (Android). Переводи с китайского (zh-CN) на естественный, максимально лаконичный русский язык, чтобы текст помещался на кнопки и в меню экрана авто. Сохраняй ключи JSON, цифры и все плейсхолдеры (%s, %d, %1\$s, \\n) без изменений. Не добавляй пояснений, верни только валидный JSON."

    fun systemPromptFor(sourceLanguage: ArscSourceLanguage): String = when (sourceLanguage) {
        ArscSourceLanguage.ZH_CN -> AI_SYSTEM_PROMPT_ZH_RU
        ArscSourceLanguage.EN ->
            "Ты профессиональный локализатор интерфейсов автомобильных Android-магнитол и навигаторов. Переводи с английского (en) на естественный, максимально лаконичный русский язык, чтобы текст помещался на кнопки и в меню экрана авто. Сохраняй ключи JSON, цифры и все плейсхолдеры (%s, %d, %1\$s, \\n) без изменений. Не добавляй пояснений, верни только валидный JSON."
        ArscSourceLanguage.AUTO -> AI_SYSTEM_PROMPT
    }

    fun containsChinese(text: String): Boolean {
        return text.any { ch ->
            ch in '\u4E00'..'\u9FFF' || ch in '\u3400'..'\u4DBF'
        }
    }

    fun normalizeChinesePunctuation(text: String): String {
        if (text.isEmpty()) return text
        return text
            .replace("：", ": ")
            .replace("，", ", ")
            .replace("。", ".")
            .replace("（", "(")
            .replace("）", ")")
            .replace(Regex(": {2,}"), ": ")
            .replace(Regex(", {2,}"), ", ")
            .trim()
    }

    private val TECH_EXTENSIONS = setOf(
        "png", "webp", "jpg", "jpeg", "gif", "bmp", "svg",
        "xml", "ttf", "otf", "woff", "glsl", "json", "ogg",
        "mp3", "wav", "aac", "mp4", "so", "dex", "arsc", "bin",
        "apk", "jar", "zip", "gz", "db", "txt", "cfg", "conf", "prop", "ini", "sh"
    )

    private val TECH_WORDS = setOf(
        "attr", "drawable", "mipmap", "layout", "anim", "animator",
        "color", "dimen", "id", "integer", "string", "style",
        "styleable", "bool", "array", "plurals", "xml", "raw",
        "menu", "font", "interpolator", "transition", "navigation",
        "true", "false", "null", "wrap_content", "match_parent", "fill_parent"
    )

    private val DOMAIN_REGEX = Regex(
        """^[a-z0-9-]+(\.[a-z0-9-]+)*\.(com|net|org|ru|cn|io|dev|app|info|co|me|tv|gov|edu|local)(:\d+)?(/.*)?$"""
    )

    private val PLACEHOLDER_REGEX = Regex(
        """(%\d+\$(?:\.\d+)?[sdfoxegc]|%(?:\.\d+)?[sdfoxegc]|\\n|\\t|\\r|\n|</?[a-zA-Z][^>]*>)"""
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

        var poolOffset = tableHeaderSize
        while (poolOffset + 8 <= arscBytes.size) {
            val chunkType = readU16LE(arscBytes, poolOffset)
            if (chunkType == RES_STRING_POOL_TYPE) break
            if (chunkType == RES_TABLE_PACKAGE_TYPE) {
                error("Глобальный ResStringPool (0x0001) не найден перед ResTable_package")
            }
            val chunkSize = readU32LE(arscBytes, poolOffset + 4).toInt()
            if (chunkSize < 8 || poolOffset + chunkSize > arscBytes.size) break
            poolOffset += chunkSize
        }
        require(poolOffset + 28 <= arscBytes.size) { "Отсутствует глобальный ResStringPool" }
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
    ): ByteArray = rebuildResourcesArscWithStats(originalArscBytes, translationsByIndex).bytes

    fun rebuildResourcesArscWithStats(
        originalArscBytes: ByteArray,
        translationsByIndex: Map<Int, String>
    ): ArscRebuildResult {
        val parsed = parseResourcesArsc(originalArscBytes)
        var replacedCount = 0
        val strings = parsed.entries.map { item ->
            val t = translationsByIndex[item.index]
            if (!t.isNullOrBlank()) {
                replacedCount++
                t
            } else {
                item.original
            }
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

        // После перевода порядок строк не обязан оставаться отсортированным — сбрасываем FLAG_SORTED
        val newFlags = if (parsed.isUtf8) FLAG_UTF8 else 0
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
        return ArscRebuildResult(bytes = out, replacedCount = replacedCount)
    }

    fun applyTranslationsToApkAndResign(
        context: Context,
        workingApkFile: File,
        translationsByIndex: Map<Int, String>,
        minSdk: Int = 14
    ): ApkSignResult {
        return applyTranslationsToApkAndResignWithStats(
            context = context,
            workingApkFile = workingApkFile,
            translationsByIndex = translationsByIndex,
            minSdk = minSdk
        ).signResult
    }

    fun applyTranslationsToApkAndResignWithStats(
        context: Context,
        workingApkFile: File,
        translationsByIndex: Map<Int, String>,
        minSdk: Int = 14
    ): ArscApplyApkResult {
        val keyDir = File(context.filesDir, "apk_signing_keys").apply { mkdirs() }
        return applyTranslationsToApkAndResignWithStats(
            keyDir = keyDir,
            workingApkFile = workingApkFile,
            translationsByIndex = translationsByIndex,
            minSdk = minSdk
        )
    }

    fun applyTranslationsToApkAndResignWithStats(
        keyDir: File,
        workingApkFile: File,
        translationsByIndex: Map<Int, String>,
        minSdk: Int = 14
    ): ArscApplyApkResult {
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
        val rebuilt = rebuildResourcesArscWithStats(origArsc, translationsByIndex)

        // CRITICAL for Android 8.1+: resources.arsc MUST be stored uncompressed (STORE = 0)
        rebuilt.bytes.inputStream().use { stream ->
            ZipSectionReader.replaceOrAddEntryFromStream(
                zipFile = workingApkFile,
                entryPath = arscEntry.fileName,
                input = stream,
                compressionMethodCode = 0
            )
        }

        val signResult = ApkSigner.signApkFile(
            keyDir = keyDir,
            apkFile = workingApkFile,
            minSdk = minSdk
        )
        return ArscApplyApkResult(
            signResult = signResult,
            replacedStringsCount = rebuilt.replacedCount
        )
    }

    fun isTechnicalString(raw: String): Boolean {
        val s = raw.trim()
        if (s.isEmpty() || s.length <= 1) return true
        if (s.all { !it.isLetter() }) return true

        val lower = s.lowercase(Locale.US)

        // Resource refs / hex / UUID
        if (s.startsWith("@") && !s.contains(' ') && s.contains('/')) return true
        if (s.startsWith("?") && !s.contains(' ')) return true
        if (lower.startsWith("0x") && !s.contains(' ') && lower.length > 2 &&
            lower.drop(2).all { it in '0'..'9' || it in 'a'..'f' }
        ) {
            return true
        }
        if (lower.startsWith("#") && !s.contains(' ') && lower.length in setOf(4, 7, 9) &&
            lower.drop(1).all { it in '0'..'9' || it in 'a'..'f' }
        ) {
            return true
        }

        // URLs / schemes / domains
        if (lower.startsWith("http://") ||
            lower.startsWith("https://") ||
            lower.startsWith("ftp://") ||
            lower.startsWith("rtsp://") ||
            lower.startsWith("mailto:") ||
            lower.startsWith("file://") ||
            lower.startsWith("content://") ||
            lower.startsWith("android-app://") ||
            lower.startsWith("market://") ||
            lower.startsWith("www.")
        ) {
            return true
        }
        if (!s.contains(' ') && DOMAIN_REGEX.matches(lower)) return true

        // Copyrights & licenses (check before CJK keep-rule so "有限公司" / "版权所有" are skipped)
        if (s.contains('©') ||
            lower.contains("copyright") ||
            lower.contains("all rights reserved") ||
            lower.contains("apache license") ||
            lower.contains("mit license") ||
            lower.contains("gnu general public") ||
            lower.contains("licensed under") ||
            s.contains("有限公司") ||
            s.contains("版权所有") ||
            lower.endsWith("co., ltd.") ||
            lower.endsWith("co.,ltd.")
        ) {
            return true
        }

        // File paths & Linux/Android directories
        if (lower.startsWith("res/") ||
            lower.startsWith("assets/") ||
            lower.startsWith("/mnt/") ||
            lower.startsWith("/system/") ||
            lower.startsWith("/vendor/") ||
            lower.startsWith("/sdcard/") ||
            lower.startsWith("/storage/") ||
            lower.startsWith("/data/") ||
            lower.startsWith("/proc/") ||
            lower.startsWith("/dev/") ||
            lower.startsWith("/etc/") ||
            lower.startsWith("~/")
        ) {
            return true
        }
        if (!s.contains(' ') && s.startsWith("/") && (s.count { it == '/' } >= 2 || s.contains('.'))) {
            return true
        }
        if (!s.contains(' ') && s.count { it == '/' } >= 2) {
            return true
        }

        // Package names & class identifiers
        if (lower.startsWith("android.") ||
            lower.startsWith("androidx.") ||
            lower.startsWith("java.") ||
            lower.startsWith("javax.") ||
            lower.startsWith("kotlin.") ||
            lower.startsWith("kotlinx.") ||
            lower.startsWith("com.google.") ||
            lower.startsWith("com.android.") ||
            lower.startsWith("org.apache.") ||
            lower.startsWith("org.json.")
        ) {
            return true
        }
        if (lower in TECH_WORDS) return true

        val ext = lower.substringAfterLast('.', "")
        if (!s.contains(' ') && lower.contains('.') && ext in TECH_EXTENSIONS) return true

        // Package-like dotted identifiers with no spaces (e.g. com.xyauto.radio or a.b.ClassName)
        if (!s.contains(' ') &&
            s.count { it == '.' } >= 2 &&
            s.all { it.isLetterOrDigit() || it == '.' || it == '_' || it == '$' }
        ) {
            return true
        }

        // Pure snake_case keys without spaces
        if (!s.contains(' ') && s.contains('_') && s.all { it.isLowerCase() || it.isDigit() || it == '_' }) {
            return true
        }

        // ALL_CAPS_KEY or constant identifiers with '_' or digits
        if (!s.contains(' ') &&
            (s.contains('_') || s.any { it.isDigit() }) &&
            s.all { it.isUpperCase() || it.isDigit() || it == '_' }
        ) {
            return true
        }

        // camelCase code identifiers (e.g. btnConfirm, tvStatusTitle)
        if (!s.contains(' ') &&
            s[0].isLowerCase() &&
            s.any { it.isUpperCase() } &&
            s.all { it.isLetterOrDigit() }
        ) {
            return true
        }

        return false
    }

    private val FONT_FAMILY_NAMES = setOf(
        "sans-serif", "sans-serif-light", "sans-serif-medium", "sans-serif-thin",
        "sans-serif-condensed", "sans-serif-condensed-light", "sans-serif-condensed-medium",
        "sans-serif-black", "sans-serif-smallcaps", "serif", "serif-monospace",
        "monospace", "cursive", "fantasy", "casual"
    )

    private fun isDisallowedForeignScriptChar(ch: Char): Boolean {
        return ch in '\u0400'..'\u052F' || // Кириллица
            ch in '\u0600'..'\u06FF' || // Арабский
            ch in '\u0750'..'\u077F' ||
            ch in '\u08A0'..'\u08FF' ||
            ch in '\uFB50'..'\uFDFF' ||
            ch in '\uFE70'..'\uFEFF' ||
            ch in '\u0590'..'\u05FF' || // Иврит
            ch in '\u0E00'..'\u0E7F' || // Тайский
            ch in '\u0E80'..'\u0EFF' || // Лаосский
            ch in '\u0900'..'\u0DFF' || // Деванагари / хинди и индийские
            ch in '\u1000'..'\u109F' || // Бирманский
            ch in '\u1780'..'\u17FF' || // Кхмерский
            ch in '\uAC00'..'\uD7AF' || // Корейский (Хангыль)
            ch in '\u1100'..'\u11FF' ||
            ch in '\u3130'..'\u318F' ||
            ch in '\u3040'..'\u309F' || // Японский (Хирагана)
            ch in '\u30A0'..'\u30FF' || // Японский (Катакана)
            ch in '\u0370'..'\u03FF' || // Греческий
            ch in '\u0530'..'\u058F' || // Армянский
            ch in '\u10A0'..'\u10FF' || // Грузинский
            ch in '\u1200'..'\u137F' || // Эфиопский
            ch in '\u00C0'..'\u024F' || // Латиница с диакритикой (датский æøå, французский, немецкий и т.д.)
            ch in '\u1E00'..'\u1EFF'
    }

    /**
     * Строгий отбор полезных строк интерфейса (для пакетного аудита и фильтра «Только интерфейс»):
     * пропускает ТОЛЬКО китайские (CJK) строки ИЛИ читаемые английские фразы (латиница с пробелами или с заглавной буквы),
     * отсекая остальные языки Android (кириллица, арабский, тайский, хинди, европейская диакритика)
     * и технические ключи (snake_case, ALL_CAPS, пути /..., URL, имена пакетов com.*, шрифты sans-serif*).
     */
    fun isUsefulBatchUiString(raw: String): Boolean {
        val s = raw.trim()
        if (s.isEmpty() || s.length <= 1) return false
        if (isTechnicalString(s)) return false

        val lower = s.lowercase(Locale.US)
        if (!s.contains(' ')) {
            if (lower.startsWith("sans-serif") || lower in FONT_FAMILY_NAMES) return false
            if (lower.startsWith("com.") || lower.startsWith("org.") ||
                lower.startsWith("net.") || lower.startsWith("cn.") ||
                lower.startsWith("io.") || lower.startsWith("tv.")
            ) {
                return false
            }
        }

        if (s.any(::isDisallowedForeignScriptChar)) return false

        if (containsChinese(s)) {
            return true
        }

        val asciiLetters = s.count { it in 'a'..'z' || it in 'A'..'Z' }
        if (asciiLetters < 2) return false

        val hasWhitespace = s.any { it == ' ' || it == '\t' }
        val firstAsciiLetter = s.firstOrNull { it in 'a'..'z' || it in 'A'..'Z' }
        val startsWithCapital = firstAsciiLetter != null && firstAsciiLetter in 'A'..'Z'

        // Отсеиваем длинные ALL_CAPS константы без пробелов и строчных букв (напр. "SETTINGS", "NAVIGATION")
        if (!hasWhitespace && s.length >= 4 && s.none { it in 'a'..'z' }) {
            return false
        }

        // Английская фраза должна содержать пробелы между словами либо начинаться с заглавной буквы
        return (hasWhitespace && asciiLetters >= 3) || startsWithCapital
    }

    fun filterItemsForDisplayAndExport(
        items: List<ArscStringItem>,
        onlyUiStrings: Boolean,
        onlyChinese: Boolean,
        onlyUntranslated: Boolean,
        searchQuery: String = ""
    ): List<ArscStringItem> {
        val q = searchQuery.trim().lowercase(Locale.US)
        return items.filter { item ->
            if (item.original.isBlank()) return@filter false
            if (onlyUiStrings) {
                if (item.isTechnical) return@filter false
                // Если строка ещё не переведена и не на русском, оставляем только ZH / EN UI-строки
                // (исключаем датский, тайский, арабский, хинди и т.п.)
                if (item.translation.isBlank() && !item.hasCyrillic && !isUsefulBatchUiString(item.original)) {
                    return@filter false
                }
            }
            if (onlyChinese && !item.hasChinese) return@filter false
            if (onlyUntranslated && item.hasCyrillic) return@filter false
            if (q.isEmpty()) {
                true
            } else {
                item.original.lowercase(Locale.US).contains(q) ||
                    item.translation.lowercase(Locale.US).contains(q)
            }
        }
    }

    fun exportDictionaryJson(
        items: List<ArscStringItem>,
        respectPreFiltered: Boolean = false
    ): String {
        val exportable = if (respectPreFiltered) {
            items
        } else {
            items.filter { !it.isTechnical || it.translation.isNotBlank() }
        }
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

    internal fun parseJsonValue(jsonText: String): Any? = MiniJsonParser(jsonText).parseValue()

    internal fun escapeJsonString(raw: String): String {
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

    fun extractPlaceholders(text: String): List<String> {
        return PLACEHOLDER_REGEX.findAll(text).map { it.value }.toList()
    }

    fun hasPlaceholderMismatch(original: String, translation: String): Boolean {
        if (translation.isBlank()) return false
        val expected = extractPlaceholders(original)
        if (expected.isEmpty()) return false
        val actual = extractPlaceholders(translation)
        return expected.groupingBy { it }.eachCount() != actual.groupingBy { it }.eachCount()
    }

    fun repairPlaceholders(original: String, translated: String): Pair<String, Boolean> {
        var out = translated.trim()
        if (out.isEmpty()) return out to false

        val expected = extractPlaceholders(original)
        if (expected.isEmpty()) return out to false

        // Fix accidental spaces inside format tokens: "% s" -> "%s", "%1$ d" -> "%1$d"
        out = out.replace(Regex("""%(\d+\$)?\s+([sdfoxegc])""")) { m ->
            "%${m.groupValues[1]}${m.groupValues[2]}"
        }

        // Fix newline representation mismatches (\n literal vs real newline)
        val origHasLiteralNl = original.contains("\\n")
        val origHasRealNl = original.contains("\n")
        if (origHasLiteralNl && !origHasRealNl && out.contains("\n")) {
            out = out.replace("\n", "\\n")
        } else if (origHasRealNl && !origHasLiteralNl && out.contains("\\n")) {
            out = out.replace("\\n", "\n")
        }

        // Fix uppercase format specifier case mismatch (%1$S -> %1$s) when original uses lowercase
        for (token in expected.distinct()) {
            if (token.startsWith("%")) {
                val upper = token.uppercase(Locale.US)
                if (upper != token && !original.contains(upper) && out.contains(upper)) {
                    out = out.replace(upper, token)
                }
            }
        }

        val mismatch = hasPlaceholderMismatch(original, out)
        return out to mismatch
    }

    fun checkDeviceInternetStatus(context: Context?): String? {
        if (context == null) return null
        val hasInternetPerm = ContextCompat.checkSelfPermission(
            context,
            Manifest.permission.INTERNET
        ) == PackageManager.PERMISSION_GRANTED
        if (!hasInternetPerm) {
            return "Отсутствует разрешение INTERNET в приложении"
        }
        val hasNetStatePerm = ContextCompat.checkSelfPermission(
            context,
            Manifest.permission.ACCESS_NETWORK_STATE
        ) == PackageManager.PERMISSION_GRANTED
        if (!hasNetStatePerm) return null

        val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager ?: return null
        val activeNetwork = cm.activeNetwork
            ?: return "Нет подключения к интернету на устройстве (включите Wi-Fi или мобильную сеть)"
        val caps = cm.getNetworkCapabilities(activeNetwork)
            ?: return "Нет активного сетевого соединения"
        if (!caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)) {
            return "Подключённая сеть не имеет доступа в интернет"
        }
        return null
    }

    fun classifyNetworkError(err: Throwable, host: String, hasDeviceInternet: Boolean = true): String {
        val chain = generateSequence(err) { it.cause }.toList()
        val sec = chain.filterIsInstance<SecurityException>().firstOrNull()
        if (sec != null) {
            return "Система заблокировала доступ к сети (проверьте разрешения INTERNET / ACCESS_NETWORK_STATE)"
        }
        val unknownHost = chain.filterIsInstance<UnknownHostException>().firstOrNull()
        if (unknownHost != null) {
            return if (!hasDeviceInternet) {
                "Нет подключения к интернету (DNS недоступен для $host)"
            } else {
                "Не удалось разрешить адрес хоста $host (Unable to resolve host). Возможна блокировка хоста или сбой DNS — выберите другой движок в настройках ⚙️"
            }
        }
        val timeout = chain.filterIsInstance<SocketTimeoutException>().firstOrNull()
        if (timeout != null) {
            return "Таймаут ожидания ответа от $host (15–30 сек). Проверьте соединение или выберите другой движок"
        }
        val connEx = chain.filterIsInstance<ConnectException>().firstOrNull()
            ?: chain.filterIsInstance<SSLException>().firstOrNull()
        if (connEx != null) {
            return "Ошибка подключения к $host: ${connEx.message ?: "соединение отклонено"}"
        }
        return err.message ?: "Ошибка сети при обращении к $host"
    }

    fun autoTranslateBatch(
        items: List<ArscStringItem>,
        settings: ArscTranslateSettings = ArscTranslateSettings(),
        context: Context? = null,
        isCancelled: () -> Boolean = { false },
        onBatchCompleted: (
            batchTranslations: Map<Int, String>,
            batchWarnings: Set<Int>,
            done: Int,
            total: Int
        ) -> Unit = { _, _, _, _ -> }
    ): ArscBatchResult {
        val targets = items.filter { !it.isTechnical && it.original.isNotBlank() && it.translation.isBlank() }
        if (targets.isEmpty()) return ArscBatchResult(emptyMap(), emptySet())

        val allTranslations = HashMap<Int, String>(targets.size)
        val allWarnings = HashSet<Int>()
        val total = targets.size
        var done = 0

        // 1. Сначала мгновенный офлайн-перевод по словарю автомагнитолы (ZH -> RU)
        val glossaryHits = HashMap<Int, String>()
        val remainingTargets = ArrayList<ArscStringItem>(targets.size)
        for (item in targets) {
            val hit = AutoChineseGlossary.lookup(item.original)
            if (hit != null && hit != item.original) {
                glossaryHits[item.index] = hit
                allTranslations[item.index] = hit
                done++
            } else {
                remainingTargets.add(item)
            }
        }
        if (glossaryHits.isNotEmpty()) {
            onBatchCompleted(glossaryHits, emptySet(), done, total)
        }
        if (remainingTargets.isEmpty() || isCancelled()) {
            return ArscBatchResult(allTranslations, allWarnings)
        }

        val offlineMsg = checkDeviceInternetStatus(context)
        if (offlineMsg != null) {
            error(offlineMsg)
        }

        val effectiveMode = when {
            settings.engineMode == ArscTranslateEngineMode.CUSTOM_LIBRE &&
                settings.customEndpointUrl.trim().isNotEmpty() -> ArscTranslateEngineMode.CUSTOM_LIBRE
            settings.engineMode == ArscTranslateEngineMode.AI_GEMINI -> ArscTranslateEngineMode.AI_GEMINI
            settings.engineMode == ArscTranslateEngineMode.AI_OPENAI -> ArscTranslateEngineMode.AI_OPENAI
            else -> ArscTranslateEngineMode.FALLBACK_FREE
        }

        when (effectiveMode) {
            ArscTranslateEngineMode.AI_GEMINI, ArscTranslateEngineMode.AI_OPENAI -> {
                val batchSize = settings.batchSize.coerceIn(40, 60)
                val chunks = remainingTargets.chunked(batchSize)
                for (chunk in chunks) {
                    if (isCancelled()) break
                    val batchMap = if (effectiveMode == ArscTranslateEngineMode.AI_GEMINI) {
                        translateBatchViaGemini(chunk, settings)
                    } else {
                        translateBatchViaOpenAi(chunk, settings)
                    }
                    if (isCancelled()) break

                    val cleanBatch = HashMap<Int, String>(chunk.size)
                    val batchWarn = HashSet<Int>()
                    for (item in chunk) {
                        val rawTr = batchMap[item.index]?.trim().orEmpty()
                        if (rawTr.isNotEmpty() && rawTr != item.original) {
                            val normalized = normalizeChinesePunctuation(rawTr)
                            val (repaired, warn) = repairPlaceholders(item.original, normalized)
                            cleanBatch[item.index] = repaired
                            if (warn) batchWarn.add(item.index)
                        }
                    }
                    allTranslations.putAll(cleanBatch)
                    allWarnings.addAll(batchWarn)
                    done += chunk.size
                    onBatchCompleted(cleanBatch, batchWarn, done, total)
                }
            }

            ArscTranslateEngineMode.CUSTOM_LIBRE -> {
                val customUrl = settings.customEndpointUrl.trim()
                val customKey = settings.apiKey.trim()
                val pendingTranslations = HashMap<Int, String>()
                val pendingWarnings = HashSet<Int>()

                for ((idx, item) in remainingTargets.withIndex()) {
                    if (isCancelled()) break
                    val (masked, tokens) = maskPlaceholders(item.original)
                    val rawOut = runWithHostDiagnostic(customUrl) {
                        translateViaLibreEndpoint(masked, customUrl, customKey, settings.sourceLanguage)
                    }
                    val restored = normalizeChinesePunctuation(restorePlaceholders(rawOut, tokens))
                    val (repaired, warn) = repairPlaceholders(item.original, restored)
                    if (repaired.isNotBlank() && repaired != item.original) {
                        pendingTranslations[item.index] = repaired
                        allTranslations[item.index] = repaired
                        if (warn) {
                            pendingWarnings.add(item.index)
                            allWarnings.add(item.index)
                        }
                    }
                    done++
                    if (pendingTranslations.size >= 5 || idx == remainingTargets.lastIndex || isCancelled()) {
                        onBatchCompleted(
                            HashMap(pendingTranslations),
                            HashSet(pendingWarnings),
                            done,
                            total
                        )
                        pendingTranslations.clear()
                        pendingWarnings.clear()
                    }
                    if (!isCancelled() && idx < remainingTargets.lastIndex) {
                        Thread.sleep(220L)
                    }
                }
            }

            ArscTranslateEngineMode.FALLBACK_FREE -> {
                val failedProviders = HashSet<String>()
                val pendingTranslations = HashMap<Int, String>()
                val pendingWarnings = HashSet<Int>()

                for ((idx, item) in remainingTargets.withIndex()) {
                    if (isCancelled()) break
                    val (masked, tokens) = maskPlaceholders(item.original)
                    val rawOut = translateWithFallbackChain(
                        text = masked,
                        originalText = item.original,
                        sourceLanguage = settings.sourceLanguage,
                        failedProviders = failedProviders
                    )
                    val restored = normalizeChinesePunctuation(restorePlaceholders(rawOut, tokens))
                    val (repaired, warn) = repairPlaceholders(item.original, restored)
                    if (repaired.isNotBlank() && repaired != item.original) {
                        pendingTranslations[item.index] = repaired
                        allTranslations[item.index] = repaired
                        if (warn) {
                            pendingWarnings.add(item.index)
                            allWarnings.add(item.index)
                        }
                    }
                    done++
                    if (pendingTranslations.size >= 5 || idx == remainingTargets.lastIndex || isCancelled()) {
                        onBatchCompleted(
                            HashMap(pendingTranslations),
                            HashSet(pendingWarnings),
                            done,
                            total
                        )
                        pendingTranslations.clear()
                        pendingWarnings.clear()
                    }
                    if (!isCancelled() && idx < remainingTargets.lastIndex) {
                        Thread.sleep(280L)
                    }
                }
            }
        }

        return ArscBatchResult(allTranslations, allWarnings)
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
                .replace("[PH$idx]", originalToken)
        }
        return out
    }

    // ==================== AI Batch Translators (Gemini & OpenAI-compatible) ====================

    fun buildBatchJsonPayload(items: List<ArscStringItem>): String {
        return buildString {
            append('{')
            items.forEachIndexed { idx, item ->
                if (idx > 0) append(',')
                append('"').append(item.index).append("\":\"")
                append(escapeJsonString(item.original))
                append('"')
            }
            append('}')
        }
    }

    fun stripMarkdownCodeFences(raw: String): String {
        var trimmed = raw.trim()
        if (trimmed.startsWith("```")) {
            trimmed = trimmed.removePrefix("```json")
                .removePrefix("```JSON")
                .removePrefix("```")
                .trim()
            if (trimmed.endsWith("```")) {
                trimmed = trimmed.removeSuffix("```").trim()
            }
        }
        val firstBrace = trimmed.indexOf('{')
        val lastBrace = trimmed.lastIndexOf('}')
        if (firstBrace >= 0 && lastBrace > firstBrace) {
            return trimmed.substring(firstBrace, lastBrace + 1)
        }
        return trimmed
    }

    fun parseAiBatchJsonResponse(rawText: String): Map<Int, String> {
        val clean = stripMarkdownCodeFences(rawText)
        val parsed = MiniJsonParser(clean).parseValue() as? Map<*, *>
            ?: error("ИИ вернул не JSON-объект")
        val out = HashMap<Int, String>(parsed.size)
        for ((k, v) in parsed) {
            val idx = (k as? String)?.trim()?.toIntOrNull() ?: continue
            val text = v as? String ?: continue
            if (text.isNotBlank()) {
                out[idx] = text
            }
        }
        return out
    }

    fun buildGeminiRequestJson(
        batchJsonText: String,
        sourceLanguage: ArscSourceLanguage = ArscSourceLanguage.AUTO
    ): String {
        val escapedSys = escapeJsonString(systemPromptFor(sourceLanguage))
        val escapedBatch = escapeJsonString(batchJsonText)
        return """{"systemInstruction":{"parts":[{"text":"$escapedSys"}]},"contents":[{"role":"user","parts":[{"text":"$escapedBatch"}]}],"generationConfig":{"temperature":0.2,"responseMimeType":"application/json"}}"""
    }

    fun parseGeminiResponseJson(responseBody: String): Map<Int, String> {
        val root = MiniJsonParser(responseBody).parseValue() as? Map<*, *>
            ?: error("Пустой ответ от Gemini API")
        val errObj = root["error"] as? Map<*, *>
        if (errObj != null) {
            val msg = errObj["message"] as? String ?: "Ошибка Gemini API"
            error(msg)
        }
        val candidates = root["candidates"] as? List<*>
        val first = candidates?.firstOrNull() as? Map<*, *>
            ?: error("Gemini API не вернул варианты перевода")
        val content = first["content"] as? Map<*, *>
        val parts = content?.get("parts") as? List<*>
        val text = (parts?.firstOrNull() as? Map<*, *>)?.get("text") as? String
            ?: error("Gemini API вернул пустой текст ответа")
        return parseAiBatchJsonResponse(text)
    }

    fun buildOpenAiRequestJson(
        model: String,
        batchJsonText: String,
        sourceLanguage: ArscSourceLanguage = ArscSourceLanguage.AUTO
    ): String {
        val escapedModel = escapeJsonString(model.ifBlank { "gpt-4o-mini" })
        val escapedSys = escapeJsonString(systemPromptFor(sourceLanguage))
        val escapedBatch = escapeJsonString(batchJsonText)
        return """{"model":"$escapedModel","temperature":0.2,"messages":[{"role":"system","content":"$escapedSys"},{"role":"user","content":"$escapedBatch"}]}"""
    }

    fun resolveOpenAiCompletionsUrl(baseUrlRaw: String): String {
        val clean = baseUrlRaw.trim().trimEnd('/')
        if (clean.isEmpty()) return "https://api.openai.com/v1/chat/completions"
        return when {
            clean.endsWith("/chat/completions", ignoreCase = true) -> clean
            clean.endsWith("/v1", ignoreCase = true) || clean.endsWith("/v1beta", ignoreCase = true) ->
                "$clean/chat/completions"
            else -> "$clean/v1/chat/completions"
        }
    }

    fun parseOpenAiResponseJson(responseBody: String): Map<Int, String> {
        val root = MiniJsonParser(responseBody).parseValue() as? Map<*, *>
            ?: error("Пустой ответ от OpenAI-совместимого API")
        val errObj = root["error"] as? Map<*, *>
        if (errObj != null) {
            val msg = errObj["message"] as? String ?: "Ошибка OpenAI-совместимого API"
            error(msg)
        }
        val choices = root["choices"] as? List<*>
        val first = choices?.firstOrNull() as? Map<*, *>
            ?: error("API не вернул варианты ответа (choices)")
        val message = first["message"] as? Map<*, *>
        val content = message?.get("content") as? String
            ?: error("API вернул пустой ответ (content)")
        return parseAiBatchJsonResponse(content)
    }

    private fun translateBatchViaGemini(
        chunk: List<ArscStringItem>,
        settings: ArscTranslateSettings
    ): Map<Int, String> {
        val apiKey = settings.geminiApiKey.trim()
        require(apiKey.isNotEmpty()) {
            "Не указан API-ключ Gemini. Откройте настройки ⚙️ или выберите «Резервный без ключа»."
        }
        val model = settings.geminiModel.trim().ifEmpty { "gemini-2.5-flash" }
        val urlStr =
            "https://generativelanguage.googleapis.com/v1beta/models/${URLEncoder.encode(model, "UTF-8")}:generateContent?key=${URLEncoder.encode(apiKey, "UTF-8")}"
        val payload = buildGeminiRequestJson(buildBatchJsonPayload(chunk), settings.sourceLanguage)
        return runWithHostDiagnostic(urlStr) {
            val body = postJson(urlStr, payload, bearerToken = null, providerLabel = "Gemini API")
            parseGeminiResponseJson(body)
        }
    }

    private fun translateBatchViaOpenAi(
        chunk: List<ArscStringItem>,
        settings: ArscTranslateSettings
    ): Map<Int, String> {
        val apiKey = settings.openAiApiKey.trim()
        val baseUrl = settings.openAiBaseUrl.trim().ifEmpty { "https://api.openai.com/v1" }
        if (apiKey.isEmpty() && !baseUrl.contains("localhost") && !baseUrl.contains("127.0.0.1")) {
            error("Не указан API-ключ для OpenAI/DeepSeek. Откройте настройки ⚙️ или выберите «Резервный без ключа».")
        }
        val model = settings.openAiModel.trim().ifEmpty { "gpt-4o-mini" }
        val urlStr = resolveOpenAiCompletionsUrl(baseUrl)
        val payload = buildOpenAiRequestJson(model, buildBatchJsonPayload(chunk), settings.sourceLanguage)
        return runWithHostDiagnostic(urlStr) {
            val body = postJson(
                urlStr = urlStr,
                payload = payload,
                bearerToken = apiKey.ifEmpty { null },
                providerLabel = "OpenAI API"
            )
            parseOpenAiResponseJson(body)
        }
    }

    // ==================== Fallback Free Chain (Google -> MyMemory -> Lingva) ====================

    private fun translateWithFallbackChain(
        text: String,
        originalText: String,
        sourceLanguage: ArscSourceLanguage,
        failedProviders: MutableSet<String>
    ): String {
        val providers = listOf("google_gtx", "mymemory", "lingva_ml", "lingva_garuda")
        var lastError: Throwable? = null
        var lastHost = "translate.googleapis.com"

        for (provider in providers) {
            if (provider in failedProviders) continue
            try {
                return when (provider) {
                    "google_gtx" -> {
                        lastHost = "translate.googleapis.com"
                        translateViaFreeGoogleEndpoint(text, sourceLanguage)
                    }
                    "mymemory" -> {
                        lastHost = "api.mymemory.translated.net"
                        translateViaMyMemoryEndpoint(text, originalText, sourceLanguage)
                    }
                    "lingva_ml" -> {
                        lastHost = "lingva.ml"
                        translateViaLingvaEndpoint("https://lingva.ml", text, sourceLanguage)
                    }
                    else -> {
                        lastHost = "lingva.garudalinux.org"
                        translateViaLingvaEndpoint("https://lingva.garudalinux.org", text, sourceLanguage)
                    }
                }
            } catch (err: Throwable) {
                failedProviders.add(provider)
                lastError = err
            }
        }

        if (lastError != null) {
            error(classifyNetworkError(lastError, lastHost))
        }
        error("Все бесплатные серверы перевода недоступны. Укажите ключ Gemini/OpenAI в настройках ⚙️")
    }

    fun parseGoogleGtxResponseJson(body: String, fallback: String): String {
        val outer = MiniJsonParser(body).parseValue() as? List<*> ?: return fallback
        val sentences = outer.firstOrNull() as? List<*> ?: return fallback
        val sb = StringBuilder()
        for (el in sentences) {
            val segList = el as? List<*> ?: continue
            val seg = segList.firstOrNull() as? String ?: continue
            sb.append(seg)
        }
        return sb.toString().ifBlank { fallback }
    }

    fun parseMyMemoryResponseJson(body: String, fallback: String): String {
        val root = MiniJsonParser(body).parseValue() as? Map<*, *> ?: return fallback
        val respData = root["responseData"] as? Map<*, *> ?: return fallback
        val translated = (respData["translatedText"] as? String)?.trim().orEmpty()
        if (translated.isEmpty() || translated.startsWith("INVALID LANGUAGE PAIR", ignoreCase = true)) {
            error(translated.ifEmpty { "MyMemory вернул пустой ответ" })
        }
        return translated
    }

    fun parseLingvaResponseJson(body: String, fallback: String): String {
        val root = MiniJsonParser(body).parseValue() as? Map<*, *> ?: return fallback
        val translated = (root["translation"] as? String)?.trim().orEmpty()
        return translated.ifBlank { fallback }
    }

    fun buildGoogleGtxUrl(text: String, sourceLanguage: ArscSourceLanguage): String {
        val encoded = URLEncoder.encode(text, "UTF-8")
        val sl = sourceLanguage.apiCode
        return "https://translate.googleapis.com/translate_a/single?client=gtx&sl=$sl&tl=ru&dt=t&q=$encoded"
    }

    fun buildMyMemoryUrl(
        text: String,
        originalText: String,
        sourceLanguage: ArscSourceLanguage
    ): String {
        val sourceLang = when (sourceLanguage) {
            ArscSourceLanguage.ZH_CN -> "zh-CN"
            ArscSourceLanguage.EN -> "en"
            ArscSourceLanguage.AUTO -> detectMyMemorySourceLang(originalText)
        }
        val encoded = URLEncoder.encode(text.take(450), "UTF-8")
        val langPair = URLEncoder.encode("$sourceLang|ru", "UTF-8")
        return "https://api.mymemory.translated.net/get?q=$encoded&langpair=$langPair"
    }

    private fun translateViaFreeGoogleEndpoint(
        text: String,
        sourceLanguage: ArscSourceLanguage
    ): String {
        val urlStr = buildGoogleGtxUrl(text, sourceLanguage)
        val body = getText(urlStr, "Google Translate")
        return parseGoogleGtxResponseJson(body, text)
    }

    private fun translateViaMyMemoryEndpoint(
        text: String,
        originalText: String,
        sourceLanguage: ArscSourceLanguage
    ): String {
        val urlStr = buildMyMemoryUrl(text, originalText, sourceLanguage)
        val body = getText(urlStr, "MyMemory")
        return parseMyMemoryResponseJson(body, text)
    }

    private fun translateViaLingvaEndpoint(
        baseUrl: String,
        text: String,
        sourceLanguage: ArscSourceLanguage
    ): String {
        val sl = when (sourceLanguage) {
            ArscSourceLanguage.ZH_CN -> "zh"
            ArscSourceLanguage.EN -> "en"
            ArscSourceLanguage.AUTO -> "auto"
        }
        val encoded = URLEncoder.encode(text, "UTF-8").replace("+", "%20")
        val urlStr = "$baseUrl/api/v1/$sl/ru/$encoded"
        val body = getText(urlStr, "Lingva")
        return parseLingvaResponseJson(body, text)
    }

    private fun translateViaLibreEndpoint(
        text: String,
        endpointUrl: String,
        apiKey: String,
        sourceLanguage: ArscSourceLanguage
    ): String {
        val sl = when (sourceLanguage) {
            ArscSourceLanguage.ZH_CN -> "zh"
            ArscSourceLanguage.EN -> "en"
            ArscSourceLanguage.AUTO -> "auto"
        }
        val payload = buildString {
            append('{')
            append("\"q\":\"").append(escapeJsonString(text)).append("\",")
            append("\"source\":\"").append(sl).append("\",")
            append("\"target\":\"ru\",")
            append("\"format\":\"text\"")
            if (apiKey.isNotEmpty()) {
                append(",\"api_key\":\"").append(escapeJsonString(apiKey)).append('"')
            }
            append('}')
        }
        val body = postJson(endpointUrl, payload, bearerToken = null, providerLabel = "LibreTranslate")
        val root = MiniJsonParser(body).parseValue() as? Map<*, *>
        val translated = (root?.get("translatedText") as? String)?.trim().orEmpty()
        return translated.ifBlank { text }
    }

    private fun detectMyMemorySourceLang(text: String): String {
        val hasCjk = text.any { ch ->
            ch in '\u4E00'..'\u9FFF' || ch in '\u3400'..'\u4DBF'
        }
        val hasJapanese = text.any { ch -> ch in '\u3040'..'\u30FF' }
        val hasKorean = text.any { ch -> ch in '\uAC00'..'\uD7AF' }
        return when {
            hasJapanese -> "ja"
            hasKorean -> "ko"
            hasCjk -> "zh-CN"
            else -> "en"
        }
    }

    private fun getText(urlStr: String, providerLabel: String): String {
        val conn = (URL(urlStr).openConnection() as HttpURLConnection).apply {
            requestMethod = "GET"
            connectTimeout = CONNECT_TIMEOUT_MS
            readTimeout = READ_TIMEOUT_MS
            setRequestProperty("User-Agent", "Mozilla/5.0 (Android)")
            setRequestProperty("Accept", "application/json, text/plain, */*")
        }
        try {
            val code = conn.responseCode
            if (code !in 200..299) {
                val errBody = runCatching {
                    conn.errorStream?.bufferedReader(StandardCharsets.UTF_8)?.use { it.readText() }
                }.getOrNull().orEmpty()
                error(formatHttpError(providerLabel, code, errBody))
            }
            return conn.inputStream.bufferedReader(StandardCharsets.UTF_8).use { it.readText() }
        } finally {
            conn.disconnect()
        }
    }

    private fun postJson(
        urlStr: String,
        payload: String,
        bearerToken: String?,
        providerLabel: String
    ): String {
        val conn = (URL(urlStr).openConnection() as HttpURLConnection).apply {
            requestMethod = "POST"
            doOutput = true
            connectTimeout = CONNECT_TIMEOUT_MS
            readTimeout = READ_TIMEOUT_MS
            setRequestProperty("Content-Type", "application/json; charset=UTF-8")
            setRequestProperty("Accept", "application/json")
            if (!bearerToken.isNullOrBlank()) {
                setRequestProperty("Authorization", "Bearer $bearerToken")
            }
        }
        try {
            conn.outputStream.use { it.write(payload.toByteArray(StandardCharsets.UTF_8)) }
            val code = conn.responseCode
            if (code !in 200..299) {
                val errBody = runCatching {
                    conn.errorStream?.bufferedReader(StandardCharsets.UTF_8)?.use { it.readText() }
                }.getOrNull().orEmpty()
                error(formatHttpError(providerLabel, code, errBody))
            }
            return conn.inputStream.bufferedReader(StandardCharsets.UTF_8).use { it.readText() }
        } finally {
            conn.disconnect()
        }
    }

    private fun formatHttpError(providerLabel: String, code: Int, errBody: String): String {
        val apiMsg = runCatching {
            val parsed = MiniJsonParser(errBody).parseValue() as? Map<*, *>
            val errMap = parsed?.get("error") as? Map<*, *>
            (errMap?.get("message") as? String) ?: (parsed?.get("message") as? String)
        }.getOrNull()?.take(180).orEmpty()

        val hint = when (code) {
            401, 403 -> "неверный API-ключ или доступ запрещён"
            429 -> "превышен лимит запросов (rate limit)"
            404 -> "неверная модель или URL endpoint"
            in 500..599 -> "временный сбой сервера"
            else -> "ошибка HTTP $code"
        }
        return if (apiMsg.isNotBlank()) {
            "$providerLabel ($code — $hint): $apiMsg"
        } else {
            "$providerLabel: $hint (HTTP $code)"
        }
    }

    private inline fun <T> runWithHostDiagnostic(urlStr: String, block: () -> T): T {
        val host = runCatching { URL(urlStr).host }.getOrDefault(urlStr)
        return try {
            block()
        } catch (err: Throwable) {
            error(classifyNetworkError(err, host))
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
        var safeText = if (text.length > 0x7FFF) text.take(0x7FFF) else text
        var utf8Bytes = safeText.toByteArray(StandardCharsets.UTF_8)
        while (utf8Bytes.size > 0x7FFF && safeText.isNotEmpty()) {
            safeText = safeText.dropLast(1)
            utf8Bytes = safeText.toByteArray(StandardCharsets.UTF_8)
        }
        val utf16CharLen = safeText.length
        writeUtf8Len(out, utf16CharLen)
        writeUtf8Len(out, utf8Bytes.size)
        out.write(utf8Bytes)
        out.write(0)
    }

    private fun writeUtf8Len(out: ByteArrayOutputStream, len: Int) {
        val safeLen = len.coerceIn(0, 0x7FFF)
        if (safeLen >= 0x80) {
            out.write(((safeLen ushr 8) and 0x7F) or 0x80)
            out.write(safeLen and 0xFF)
        } else {
            out.write(safeLen and 0x7F)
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
            if (pos < 0) continue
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
