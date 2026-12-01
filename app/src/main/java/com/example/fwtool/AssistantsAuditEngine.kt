package com.example.fwtool

import android.content.Context
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.RandomAccessFile
import java.nio.charset.StandardCharsets
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.TimeZone
import java.util.zip.ZipFile

enum class AssistantCategory(
    val code: String,
    val label: String,
    val shortLabel: String,
    val description: String
) {
    ACC(
        code = "ACC",
        label = "ACC (Адаптивный круиз)",
        shortLabel = "ACC",
        description = "Адаптивный круиз-контроль, удержание дистанции и скорости"
    ),
    AEB(
        code = "AEB",
        label = "AEB / FCW (Экстр. торможение)",
        shortLabel = "AEB",
        description = "Предупреждение о столкновении и автоматическое торможение"
    ),
    BSD_RCTA(
        code = "BSD_RCTA",
        label = "BSD / RCTA (Слепые зоны)",
        shortLabel = "BSD/RCTA",
        description = "Контроль слепых зон и поперечного движения сзади"
    ),
    LANE(
        code = "LANE",
        label = "Lane / LKA / LDW (Полоса)",
        shortLabel = "Lane",
        description = "Удержание в полосе и предупреждение о сходе с полосы"
    ),
    PARKING_360(
        code = "PARKING_360",
        label = "Парковка / 360° / Камеры",
        shortLabel = "Парковка/360°",
        description = "Парктроники (OPS/PLA), камеры RVC/AVM 360°, динамические линии"
    ),
    CLIMATE_DEFROST(
        code = "CLIMATE_DEFROST",
        label = "Климат / Обогрев стёкол",
        shortLabel = "Климат/Обогрев",
        description = "HVAC, кондиционер, обдув/обогрев лобового и заднего стекла, сидений"
    ),
    CAN_MCU(
        code = "CAN_MCU",
        label = "CAN / MCU / Конфиг авто",
        shortLabel = "CAN/MCU",
        description = "Шина CAN, MCU, CarProperty / VehicleProperty, ADAS и CarConfig"
    )
}

enum class AssistantSourceType(
    val jsonValue: String,
    val label: String
) {
    ARSC("arsc", "Интерфейс (ARSC)"),
    DEX("dex", "Код DEX"),
    APK_FILE("apk_file", "Файлы APK"),
    PROP_ETC("prop_etc", "Конфиги (.prop/etc)")
}

data class AssistantMatchEntry(
    val category: AssistantCategory,
    val sourceType: AssistantSourceType,
    val packageOrPath: String,
    val matchedKeyword: String,
    val value: String
)

data class AssistantsAuditSummary(
    val imageName: String,
    val imagePath: String,
    val generatedAtIso: String,
    val scannedApksCount: Int,
    val scannedConfigFilesCount: Int,
    val totalMatches: Int,
    val categoryCounts: Map<AssistantCategory, Int>,
    val findings: List<AssistantMatchEntry>
)

object AssistantsAuditEngine {

    const val MAX_VALUE_LENGTH = 200
    const val MAX_MATCHES_PER_CATEGORY_PER_SOURCE = 150
    private const val MAX_ARSC_READ_BYTES = 24 * 1024 * 1024
    private const val MAX_DEX_FILE_BYTES = 48L * 1024L * 1024L
    private const val MAX_CONFIG_FILE_BYTES = 256 * 1024
    private const val MAX_DEX_STRING_BYTES = 512

    private enum class MatchMode {
        /** Короткие латинские аббревиатуры: границы слова или CamelCase. */
        SHORT_BOUNDARY_OR_CAMEL,

        /** Проверка левой границы/CamelCase (например, lane не сработает на planet/airplane). */
        LEFT_BOUNDARY_OR_CAMEL,

        /** Обычный регистронезависимый поиск подстроки (длинные термины и китайские иероглифы). */
        SUBSTRING
    }

    private data class KeywordRule(
        val keyword: String,
        val keywordLower: String,
        val mode: MatchMode,
        val skipArscLowercaseWord: Boolean = false
    )

    private fun shortRule(kw: String, skipArscLowercaseWord: Boolean = false) = KeywordRule(
        keyword = kw,
        keywordLower = kw.lowercase(Locale.US),
        mode = MatchMode.SHORT_BOUNDARY_OR_CAMEL,
        skipArscLowercaseWord = skipArscLowercaseWord
    )

    private fun leftRule(kw: String) = KeywordRule(
        keyword = kw,
        keywordLower = kw.lowercase(Locale.US),
        mode = MatchMode.LEFT_BOUNDARY_OR_CAMEL
    )

    private fun subRule(kw: String) = KeywordRule(
        keyword = kw,
        keywordLower = kw.lowercase(Locale.US),
        mode = MatchMode.SUBSTRING
    )

    private val CATEGORY_RULES: Map<AssistantCategory, List<KeywordRule>> = mapOf(
        AssistantCategory.ACC to listOf(
            shortRule("acc"),
            subRule("adaptive_cruise"),
            subRule("cruise"),
            subRule("自适应巡航"),
            subRule("巡航")
        ),
        AssistantCategory.AEB to listOf(
            shortRule("aeb"),
            shortRule("fcw"),
            subRule("front_assist"),
            subRule("collision"),
            subRule("主动刹车"),
            subRule("碰撞")
        ),
        AssistantCategory.BSD_RCTA to listOf(
            shortRule("bsd"),
            shortRule("bsm"),
            shortRule("rcta"),
            subRule("blind_spot"),
            subRule("blindspot"),
            subRule("变道辅助"),
            subRule("盲区")
        ),
        AssistantCategory.LANE to listOf(
            leftRule("lane"),
            shortRule("lka"),
            shortRule("ldw"),
            subRule("偏离预警"),
            subRule("车道")
        ),
        AssistantCategory.PARKING_360 to listOf(
            leftRule("park"),
            subRule("radar"),
            shortRule("ops"),
            shortRule("pla"),
            shortRule("mod"),
            shortRule("avm"),
            shortRule("rvc"),
            subRule("topview"),
            subRule("雷达"),
            subRule("泊车"),
            subRule("辅助线"),
            subRule("全景"),
            subRule("环视")
        ),
        AssistantCategory.CLIMATE_DEFROST to listOf(
            shortRule("hvac"),
            subRule("climate"),
            subRule("defrost"),
            subRule("defog"),
            subRule("heated"),
            subRule("windshield"),
            subRule("front_glass"),
            subRule("rear_glass"),
            subRule("空调"),
            subRule("除霜"),
            subRule("除雾"),
            subRule("风挡"),
            subRule("加热"),
            subRule("温度")
        ),
        AssistantCategory.CAN_MCU to listOf(
            subRule("can_id"),
            subRule("canbus"),
            shortRule("mcu"),
            subRule("vehicleproperty"),
            subRule("carproperty"),
            shortRule("adas"),
            subRule("carconfig"),
            subRule("car_type"),
            subRule("config_car"),
            shortRule("can", skipArscLowercaseWord = true)
        )
    )

    private val CONFIG_EXTENSIONS = setOf("prop", "xml", "json", "ini", "cfg", "conf")

    fun scanExt4Image(
        context: Context,
        imgFile: File,
        superblock: Ext4Superblock,
        imageName: String,
        onProgress: (fraction: Float?, message: String, matchesSoFar: Int) -> Unit
    ): AssistantsAuditSummary {
        onProgress(null, "Индексация APK и конфигов в $imageName…", 0)
        val allFiles = Ext4Engine.walkAllFiles(
            imgFile = imgFile,
            superblock = superblock
        ) { dir, count ->
            onProgress(null, "Поиск файлов: $dir ($count)…", 0)
        }

        val apkEntries = allFiles
            .filter { it.isApkOrBak }
            .sortedBy { it.fullPath.lowercase(Locale.US) }

        val configEntries = allFiles
            .filter { !it.isApkOrBak && isTargetConfigFile(it) }
            .sortedBy { it.fullPath.lowercase(Locale.US) }

        val totalSteps = (apkEntries.size + configEntries.size).coerceAtLeast(1)
        var doneSteps = 0
        val allFindings = mutableListOf<AssistantMatchEntry>()

        // 1. Сканирование текстовых конфигов (/system/build.prop, /vendor/build.prop, /system/etc/, /vendor/etc/)
        for (cfg in configEntries) {
            doneSteps++
            if (doneSteps % 3 == 1 || doneSteps == configEntries.size) {
                onProgress(
                    (doneSteps.toFloat() / totalSteps.toFloat()).coerceIn(0f, 1f),
                    "Конфиг (${doneSteps}/${configEntries.size}): ${cfg.fullPath}",
                    allFindings.size
                )
            }
            runCatching {
                val (text, _) = Ext4Engine.readTextLimited(
                    imgFile = imgFile,
                    superblock = superblock,
                    entry = cfg,
                    maxBytes = MAX_CONFIG_FILE_BYTES
                )
                allFindings.addAll(analyzeConfigText(cfg.fullPath, text))
            }
        }

        // 2. Потоковое сканирование ВСЕХ APK (включая CRITICAL и android.uid.system)
        val probeDir = File(context.cacheDir, "assistants_audit_probe").apply { mkdirs() }
        try {
            apkEntries.forEachIndexed { idx, entry ->
                doneSteps++
                onProgress(
                    (doneSteps.toFloat() / totalSteps.toFloat()).coerceIn(0f, 1f),
                    "APK (${idx + 1}/${apkEntries.size}): ${entry.name}",
                    allFindings.size
                )
                val tempApk = File(probeDir, "audit_${idx}_${System.nanoTime()}.apk")
                try {
                    Ext4Engine.extractEntryToTempFile(imgFile, superblock, entry, tempApk)
                    allFindings.addAll(
                        analyzeExtractedApk(
                            context = context,
                            apkFile = tempApk,
                            ext4Entry = entry,
                            scratchDir = probeDir
                        )
                    )
                } catch (_: Throwable) {
                    // Продолжаем на остальных APK
                } finally {
                    if (tempApk.exists()) tempApk.delete()
                }
            }
        } finally {
            runCatching { probeDir.deleteRecursively() }
        }

        val counts = AssistantCategory.entries.associateWith { cat ->
            allFindings.count { it.category == cat }
        }

        val isoNow = SimpleDateFormat("yyyy-MM-dd'T'HH:mm:ss'Z'", Locale.US).apply {
            timeZone = TimeZone.getTimeZone("UTC")
        }.format(Date())

        return AssistantsAuditSummary(
            imageName = imageName,
            imagePath = imgFile.absolutePath,
            generatedAtIso = isoNow,
            scannedApksCount = apkEntries.size,
            scannedConfigFilesCount = configEntries.size,
            totalMatches = allFindings.size,
            categoryCounts = counts,
            findings = allFindings
        )
    }

    internal fun isTargetConfigFile(entry: Ext4Entry): Boolean {
        if (entry.isDir || entry.isSymlink || entry.size <= 0L || entry.size > MAX_CONFIG_FILE_BYTES.toLong()) {
            return false
        }
        val low = entry.fullPath.lowercase(Locale.US)
        if (low == "/system/build.prop" ||
            low == "/vendor/build.prop" ||
            low == "/build.prop" ||
            low == "/system/vendor/build.prop" ||
            low == "/system/system/build.prop"
        ) {
            return true
        }
        val inEtc = low.startsWith("/system/etc/") ||
            low.startsWith("/vendor/etc/") ||
            low.startsWith("/etc/") ||
            low.startsWith("/system/vendor/etc/") ||
            low.startsWith("/system/system/etc/")
        if (!inEtc) return false

        val ext = entry.name.substringAfterLast('.', "").lowercase(Locale.US)
        return ext in CONFIG_EXTENSIONS
    }

    internal fun analyzeConfigText(
        filePath: String,
        content: String
    ): List<AssistantMatchEntry> {
        val collector = PerSourceMatchCollector()
        for (rawLine in content.lineSequence()) {
            val line = rawLine.trim()
            if (line.length < 3 || line.startsWith("#")) continue
            collector.collectMatches(
                text = line,
                sourceType = AssistantSourceType.PROP_ETC,
                packageOrPath = filePath
            )
        }
        return collector.build()
    }

    internal fun analyzeExtractedApk(
        context: Context?,
        apkFile: File,
        ext4Entry: Ext4Entry,
        scratchDir: File
    ): List<AssistantMatchEntry> {
        val zipEntries = runCatching {
            ZipSectionReader.listEntriesFromPartFile(apkFile)
        }.getOrDefault(emptyList())

        val packageLabel = resolvePackageLabel(context, apkFile, ext4Entry, zipEntries)
        val collector = PerSourceMatchCollector()

        // Источник (c): список файлов внутри ZIP-архива APK (res/layout/*, res/xml/*, assets/*)
        for (ze in zipEntries) {
            val path = ze.fileName
            if (path.endsWith("/")) continue
            val low = path.lowercase(Locale.US)
            val isTargetApkAsset = low.startsWith("res/layout/") ||
                low.startsWith("res/layout-") ||
                low.startsWith("res/xml/") ||
                low.startsWith("res/xml-") ||
                low.startsWith("assets/")
            if (!isTargetApkAsset) continue
            collector.collectMatches(
                text = path,
                sourceType = AssistantSourceType.APK_FILE,
                packageOrPath = packageLabel
            )
        }

        // Источники (a) resources.arsc и (b) classes*.dex
        runCatching {
            ZipFile(apkFile).use { zip ->
                // (a) resources.arsc
                val arscEntry = zip.getEntry("resources.arsc")
                if (arscEntry != null && !arscEntry.isDirectory && arscEntry.size in 1L..MAX_ARSC_READ_BYTES.toLong()) {
                    runCatching {
                        val arscBytes = zip.getInputStream(arscEntry).use { input ->
                            readBoundedBytes(input, MAX_ARSC_READ_BYTES)
                        }
                        if (arscBytes != null) {
                            val pool = ArscTranslatorEngine.parseResourcesArsc(arscBytes)
                            for (item in pool.entries) {
                                val text = item.original.trim()
                                if (text.length < 2) continue
                                collector.collectMatches(
                                    text = text,
                                    sourceType = AssistantSourceType.ARSC,
                                    packageOrPath = packageLabel
                                )
                            }
                        }
                    }
                }

                // (b) classes*.dex — прямое чтение DEX заголовка и string_ids без декомпиляции
                val entriesEnum = zip.entries()
                var dexIdx = 0
                while (entriesEnum.hasMoreElements()) {
                    val ze = entriesEnum.nextElement()
                    if (ze.isDirectory) continue
                    val lowName = ze.name.lowercase(Locale.US)
                    if (!lowName.startsWith("classes") || !lowName.endsWith(".dex")) continue
                    if (ze.size > MAX_DEX_FILE_BYTES) continue

                    val tempDex = File(scratchDir, "dex_${dexIdx++}_${System.nanoTime()}.dex")
                    try {
                        zip.getInputStream(ze).use { input ->
                            tempDex.outputStream().use { out ->
                                val buf = ByteArray(FirmwareEngine.STREAM_BUFFER_SIZE)
                                var total = 0L
                                while (true) {
                                    val r = input.read(buf)
                                    if (r <= 0) break
                                    total += r
                                    if (total > MAX_DEX_FILE_BYTES) break
                                    out.write(buf, 0, r)
                                }
                            }
                        }
                        if (tempDex.length() >= 0x70L && tempDex.length() <= MAX_DEX_FILE_BYTES) {
                            scanDexStringIdsTable(tempDex) { dexStr ->
                                collector.collectMatches(
                                    text = dexStr,
                                    sourceType = AssistantSourceType.DEX,
                                    packageOrPath = packageLabel
                                )
                            }
                        }
                    } catch (_: Throwable) {
                        // Не прерываем аудит из-за повреждённого dex
                    } finally {
                        if (tempDex.exists()) tempDex.delete()
                    }
                }
            }
        }

        return collector.build()
    }

    /**
     * Парсит заголовок DEX и таблицу string_ids (смещение 0x38: string_ids_size, 0x3C: string_ids_off)
     * потоково через RandomAccessFile + 64 КБ буфер, без загрузки всего DEX в память и без декомпиляции.
     */
    internal fun scanDexStringIdsTable(
        dexFile: File,
        onString: (String) -> Unit
    ) {
        val fileLen = dexFile.length()
        if (fileLen < 0x70L) return

        RandomAccessFile(dexFile, "r").use { raf ->
            val header = ByteArray(0x70)
            raf.seek(0L)
            raf.readFully(header)

            // Проверка магии DEX: "dex\n03x\0" или "dex\n04x\0"
            if (header[0] != 'd'.code.toByte() ||
                header[1] != 'e'.code.toByte() ||
                header[2] != 'x'.code.toByte() ||
                header[3] != '\n'.code.toByte() ||
                header[7] != 0.toByte()
            ) {
                return
            }

            val stringIdsSize = readU32LE(header, 0x38)
            val stringIdsOff = readU32LE(header, 0x3C)
            if (stringIdsSize <= 0L || stringIdsOff < 0x70L) return
            val tableEnd = stringIdsOff + stringIdsSize * 4L
            if (tableEnd > fileLen) return

            val pagedReader = PagedRafReader(raf, fileLen)
            val idChunkBuf = ByteArray(4096 * 4) // 4096 индексов = 16 КБ
            val strBytesBuf = ByteArray(MAX_DEX_STRING_BYTES)
            var idx = 0L

            while (idx < stringIdsSize) {
                val batchCount = minOf(4096L, stringIdsSize - idx).toInt()
                val batchBytes = batchCount * 4
                raf.seek(stringIdsOff + idx * 4L)
                raf.readFully(idChunkBuf, 0, batchBytes)

                for (i in 0 until batchCount) {
                    val dataOff = readU32LE(idChunkBuf, i * 4)
                    if (dataOff < 0x70L || dataOff >= fileLen) continue

                    // 1. Пропускаем ULEB128 длину utf16_size (1..5 байт)
                    var pos = dataOff
                    var lebShift = 0
                    var lebValid = false
                    while (lebShift < 35 && pos < fileLen) {
                        val b = pagedReader.readUnsignedByte(pos++)
                        if (b < 0) break
                        if ((b and 0x80) == 0) {
                            lebValid = true
                            break
                        }
                        lebShift += 7
                    }
                    if (!lebValid || pos >= fileLen) continue

                    // 2. Читаем MUTF-8 байты до нулевого терминатора 0x00
                    var strLen = 0
                    while (strLen < MAX_DEX_STRING_BYTES && pos < fileLen) {
                        val b = pagedReader.readUnsignedByte(pos++)
                        if (b <= 0) break
                        strBytesBuf[strLen++] = b.toByte()
                    }
                    if (strLen < 3) continue

                    val decoded = decodeMutf8Fast(strBytesBuf, strLen)
                    if (decoded.length >= 3) {
                        onString(decoded)
                    }
                }
                idx += batchCount
            }
        }
    }

    /**
     * Проверяет, подходит ли строка под какое-либо правило, и возвращает список (Категория, Ключевое слово).
     * Публичный internal-метод для юнит-тестов проверки границ слова / CamelCase.
     */
    internal fun matchCategoriesForText(
        text: String,
        sourceType: AssistantSourceType
    ): List<Pair<AssistantCategory, String>> {
        if (text.length < 2) return emptyList()
        val textLower = text.lowercase(Locale.US)
        val matched = mutableListOf<Pair<AssistantCategory, String>>()

        for ((category, rules) in CATEGORY_RULES) {
            for (rule in rules) {
                if (matchesRule(text, textLower, rule, sourceType)) {
                    matched.add(category to rule.keyword)
                    break // Достаточно одного ключевого слова на категорию для одной строки
                }
            }
        }
        return matched
    }

    private fun matchesRule(
        text: String,
        textLower: String,
        rule: KeywordRule,
        sourceType: AssistantSourceType
    ): Boolean {
        val kw = rule.keywordLower
        if (rule.mode == MatchMode.SUBSTRING) {
            return textLower.contains(kw)
        }

        var searchFrom = 0
        while (searchFrom <= textLower.length - kw.length) {
            val idx = textLower.indexOf(kw, searchFrom)
            if (idx < 0) return false
            val end = idx + kw.length

            val leftOk = isLeftBoundary(text, idx)
            val rightOk = when (rule.mode) {
                MatchMode.SHORT_BOUNDARY_OR_CAMEL -> isRightBoundary(text, idx, end)
                MatchMode.LEFT_BOUNDARY_OR_CAMEL -> true
                MatchMode.SUBSTRING -> true
            }

            if (leftOk && rightOk) {
                if (rule.skipArscLowercaseWord && sourceType == AssistantSourceType.ARSC) {
                    // В строках интерфейса (ARSC) игнорируем обычное английское слово "can" в нижнем регистре,
                    // но принимаем "CAN" в верхнем регистре или в технических идентификаторах (can_bus, CanData)
                    val matchedSlice = text.substring(idx, end)
                    val isUpperCan = matchedSlice == "CAN"
                    val isIdentifierStyle = (idx > 0 && (text[idx - 1] == '_' || text[idx - 1] == '.')) ||
                        (end < text.length && (text[end] == '_' || text[end].isUpperCase()))
                    if (!isUpperCan && !isIdentifierStyle) {
                        searchFrom = idx + 1
                        continue
                    }
                }
                return true
            }
            searchFrom = idx + 1
        }
        return false
    }

    private fun isLeftBoundary(text: String, start: Int): Boolean {
        if (start <= 0) return true
        val prev = text[start - 1]
        if (!prev.isAsciiLetter()) return true
        // CamelCase переход: строчная буква перед заглавной (setAccSpeed, getMcuInfo, mHvacTemp)
        val curr = text[start]
        return prev.isLowerCase() && curr.isUpperCase()
    }

    private fun isRightBoundary(text: String, start: Int, end: Int): Boolean {
        if (end >= text.length) return true
        val next = text[end]
        if (!next.isAsciiLetter()) return true
        // CamelCase переход справа:
        // 1) Термин заканчивается на строчную, а дальше заглавная: AccSpeed, HvacManager, mcuVersion
        val lastOfTerm = text[end - 1]
        if (lastOfTerm.isLowerCase() && next.isUpperCase()) return true
        // 2) Термин в ВЕРХНЕМ регистре (ACC, MCU, HVAC), а дальше новое слово в TitleCase: ACCSpeed, MCUMode, HVACTemp
        // При этом ACCESS / ACCOUNT (все заглавные подряд) отклоняются, т.к. text[end + 1] тоже заглавная.
        if (lastOfTerm.isUpperCase() && next.isUpperCase() && end + 1 < text.length && text[end + 1].isLowerCase()) {
            return true
        }
        return false
    }

    private fun Char.isAsciiLetter(): Boolean = (this in 'a'..'z') || (this in 'A'..'Z')

    private class PerSourceMatchCollector {
        private val perCategoryCount = mutableMapOf<AssistantCategory, Int>()
        private val seenKeys = HashSet<String>()
        private val results = mutableListOf<AssistantMatchEntry>()

        fun collectMatches(
            text: String,
            sourceType: AssistantSourceType,
            packageOrPath: String
        ) {
            val cleaned = text
                .replace('\r', ' ')
                .replace('\n', ' ')
                .replace('\t', ' ')
                .trim()
            if (cleaned.length < 2) return

            val hits = matchCategoriesForText(cleaned, sourceType)
            if (hits.isEmpty()) return

            val truncated = if (cleaned.length > MAX_VALUE_LENGTH) {
                cleaned.substring(0, MAX_VALUE_LENGTH - 1) + "…"
            } else {
                cleaned
            }
            val valueKey = truncated.lowercase(Locale.US)

            for ((category, keyword) in hits) {
                val curCount = perCategoryCount[category] ?: 0
                if (curCount >= MAX_MATCHES_PER_CATEGORY_PER_SOURCE) continue

                val dedupeKey = "${category.code}|${sourceType.jsonValue}|$valueKey"
                if (!seenKeys.add(dedupeKey)) continue

                perCategoryCount[category] = curCount + 1
                results.add(
                    AssistantMatchEntry(
                        category = category,
                        sourceType = sourceType,
                        packageOrPath = packageOrPath,
                        matchedKeyword = keyword,
                        value = truncated
                    )
                )
            }
        }

        fun build(): List<AssistantMatchEntry> = results
    }

    private fun resolvePackageLabel(
        context: Context?,
        apkFile: File,
        ext4Entry: Ext4Entry,
        zipEntries: List<ZipSectionEntry>
    ): String {
        val pkgName = if (context != null) {
            runCatching {
                val info = context.packageManager.getPackageArchiveInfo(apkFile.absolutePath, 0)
                info?.packageName?.takeIf { it.isNotBlank() }
            }.getOrNull()
        } else {
            null
        } ?: runCatching {
            val manifestEntry = zipEntries.firstOrNull {
                it.fileName.equals("AndroidManifest.xml", ignoreCase = true)
            } ?: return@runCatching null
            if (manifestEntry.isEncrypted) return@runCatching null
            RandomAccessFile(apkFile, "r").use { raf ->
                val bytes = ZipSectionReader.readEntryBytesLimitedFromRaf(
                    raf = raf,
                    baseOffset = 0L,
                    sectionSize = apkFile.length(),
                    entry = manifestEntry,
                    maxBytes = 512 * 1024
                )
                ApkManifestParser.parse(bytes)?.packageName?.takeIf { it.isNotBlank() }
            }
        }.getOrNull()

        return if (!pkgName.isNullOrBlank()) {
            "$pkgName (${ext4Entry.fullPath})"
        } else {
            ext4Entry.fullPath
        }
    }

    private fun readBoundedBytes(input: java.io.InputStream, maxBytes: Int): ByteArray? {
        val out = ByteArrayOutputStream()
        val buf = ByteArray(16 * 1024)
        var total = 0
        while (true) {
            val read = input.read(buf)
            if (read <= 0) break
            total += read
            if (total > maxBytes) return null
            out.write(buf, 0, read)
        }
        return out.toByteArray()
    }

    private fun readU32LE(buf: ByteArray, offset: Int): Long {
        return (buf[offset].toLong() and 0xFFL) or
            ((buf[offset + 1].toLong() and 0xFFL) shl 8) or
            ((buf[offset + 2].toLong() and 0xFFL) shl 16) or
            ((buf[offset + 3].toLong() and 0xFFL) shl 24)
    }

    private fun decodeMutf8Fast(bytes: ByteArray, len: Int): String {
        // Быстрая проверка на чистый ASCII (98% DEX-идентификаторов)
        var pureAscii = true
        for (i in 0 until len) {
            if ((bytes[i].toInt() and 0x80) != 0) {
                pureAscii = false
                break
            }
        }
        if (pureAscii) {
            return String(bytes, 0, len, StandardCharsets.US_ASCII)
        }
        return String(bytes, 0, len, StandardCharsets.UTF_8)
    }

    private class PagedRafReader(
        private val raf: RandomAccessFile,
        private val fileLen: Long
    ) {
        private val pageSize = 64 * 1024
        private val pageBuf = ByteArray(pageSize)
        private var pageStart = -1L
        private var pageValidLen = 0

        fun readUnsignedByte(pos: Long): Int {
            if (pos < 0L || pos >= fileLen) return -1
            if (pos < pageStart || pos >= pageStart + pageValidLen) {
                pageStart = pos
                raf.seek(pos)
                val toRead = minOf(pageSize.toLong(), fileLen - pos).toInt()
                val read = raf.read(pageBuf, 0, toRead)
                if (read <= 0) {
                    pageValidLen = 0
                    return -1
                }
                pageValidLen = read
            }
            return pageBuf[(pos - pageStart).toInt()].toInt() and 0xFF
        }
    }

    fun reportFile(context: Context): File = File(FirmwareEngine.workDir(context), "assistants_report.json")

    fun saveReportToWorkspace(context: Context, summary: AssistantsAuditSummary): File {
        val outFile = reportFile(context)
        outFile.parentFile?.mkdirs()
        outFile.writeText(serializeReportJson(summary), StandardCharsets.UTF_8)
        return outFile
    }

    fun serializeReportJson(summary: AssistantsAuditSummary): String {
        val sb = StringBuilder(summary.findings.size * 120 + 512)
        sb.append("{\n")
        sb.append("  \"schemaVersion\": 1,\n")
        sb.append("  \"imageName\": \"").append(escapeJson(summary.imageName)).append("\",\n")
        sb.append("  \"generatedAt\": \"").append(escapeJson(summary.generatedAtIso)).append("\",\n")
        sb.append("  \"scannedApksCount\": ").append(summary.scannedApksCount).append(",\n")
        sb.append("  \"scannedConfigFilesCount\": ").append(summary.scannedConfigFilesCount).append(",\n")
        sb.append("  \"totalMatches\": ").append(summary.totalMatches).append(",\n")
        sb.append("  \"categoryCounts\": {\n")
        val cats = AssistantCategory.entries
        cats.forEachIndexed { idx, cat ->
            val comma = if (idx < cats.lastIndex) "," else ""
            sb.append("    \"").append(cat.code).append("\": ")
                .append(summary.categoryCounts[cat] ?: 0)
                .append(comma).append('\n')
        }
        sb.append("  },\n")
        sb.append("  \"findings\": [\n")
        summary.findings.forEachIndexed { idx, item ->
            val comma = if (idx < summary.findings.lastIndex) "," else ""
            sb.append("    {\n")
            sb.append("      \"category\": \"").append(item.category.code).append("\",\n")
            sb.append("      \"sourceType\": \"").append(item.sourceType.jsonValue).append("\",\n")
            sb.append("      \"packageOrPath\": \"").append(escapeJson(item.packageOrPath)).append("\",\n")
            sb.append("      \"matchedKeyword\": \"").append(escapeJson(item.matchedKeyword)).append("\",\n")
            sb.append("      \"value\": \"").append(escapeJson(item.value)).append("\"\n")
            sb.append("    }").append(comma).append('\n')
        }
        sb.append("  ]\n")
        sb.append("}\n")
        return sb.toString()
    }

    private fun escapeJson(s: String): String {
        val sb = StringBuilder(s.length + 8)
        for (ch in s) {
            when (ch) {
                '\\' -> sb.append("\\\\")
                '"' -> sb.append("\\\"")
                '\b' -> sb.append("\\b")
                '\u000C' -> sb.append("\\f")
                '\n' -> sb.append("\\n")
                '\r' -> sb.append("\\r")
                '\t' -> sb.append("\\t")
                else -> if (ch.code < 0x20) {
                    sb.append(String.format(Locale.US, "\\u%04x", ch.code))
                } else {
                    sb.append(ch)
                }
            }
        }
        return sb.toString()
    }
}
