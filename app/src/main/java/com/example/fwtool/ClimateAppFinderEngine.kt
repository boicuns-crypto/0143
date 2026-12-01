package com.example.fwtool

import android.content.Context
import androidx.compose.ui.graphics.ImageBitmap
import java.io.File
import java.nio.charset.StandardCharsets
import java.util.Locale
import java.util.zip.ZipFile

enum class ClimateMatchConfidence {
    HIGH,
    MEDIUM,
    LOW
}

data class ClimateCandidateResult(
    val entry: Ext4Entry,
    val packageName: String,
    val appName: String,
    val displayTitle: String,
    val icon: ImageBitmap? = null,
    val activities: List<String> = emptyList(),
    val score: Int,
    val confidence: ClimateMatchConfidence,
    val reasons: List<String>,
    val matchedStrings: List<String> = emptyList(),
    val matchedResourceFiles: List<String> = emptyList(),
    val matchedCodeMarkers: List<String> = emptyList()
)

data class ClimateScanSummary(
    val imageName: String,
    val scannedApksCount: Int,
    val candidates: List<ClimateCandidateResult>,
    val manualFallbackHints: List<ClimateCandidateResult> = emptyList()
)

object ClimateAppFinderEngine {

    val CLIMATE_SCAN_ROOTS = listOf(
        "/app",
        "/priv-app",
        "/system",
        "/vendor",
        "/product",
        "/system_ext",
        "/oem",
        "/odm",
        "/preinstall"
    )

    private val STRONG_METADATA_KEYWORDS = listOf(
        "hvac",
        "climate",
        "climatronic",
        "aircond",
        "air_cond",
        "aircondition",
        "air_condition",
        "airctrl",
        "air_ctrl",
        "carair",
        "ac_control",
        "acpanel",
        "ac_panel",
        "tempcontrol",
        "defrost",
        "空调",
        "暖风"
    )

    private val RESOURCE_CLIMATE_KEYWORDS = listOf(
        "hvac",
        "climate",
        "climatronic",
        "aircond",
        "air_cond",
        "aircondition",
        "air_condition",
        "air_ctrl",
        "airctrl",
        "car_air",
        "carair",
        "ac_bar",
        "ac_panel",
        "ac_popup",
        "ac_dialog",
        "ac_layout",
        "ac_view",
        "ac_control",
        "ac_bg",
        "ac_wind",
        "ac_temp",
        "ac_fan",
        "ac_auto",
        "ac_sync",
        "ac_dual",
        "ac_max",
        "ac_defrost",
        "ic_ac_",
        "btn_ac_",
        "defrost",
        "defog",
        "blower",
        "recirc",
        "seat_heat",
        "seat_vent",
        "heated_seat",
        "steering_heat",
        "dual_zone",
        "ionizer",
        "compressor",
        "fan_speed",
        "wind_mode",
        "wind_dir",
        "temp_up",
        "temp_down",
        "rear_ac"
    )

    // Точный паттерн для layout_ac.xml / activity_ac.xml / fragment_ac.xml (исключая fragment_activation и т.п.)
    private val RESOURCE_AC_STEM_REGEX = Regex("""^(layout|activity|fragment|dialog|panel|bar|view)_ac([._]|$)""")

    private val STRONG_CHINESE_HVAC_TERMS = listOf(
        "空调",
        "制冷",
        "制热",
        "暖风",
        "除霜",
        "前除霜",
        "后除霜",
        "除雾",
        "内循环",
        "外循环",
        "自动循环",
        "座椅加热",
        "座椅通风",
        "方向盘加热",
        "后视镜加热",
        "双温区",
        "温区",
        "风量",
        "吹面",
        "吹脚",
        "压缩机",
        "空气净化",
        "负离子",
        "主驾温度",
        "副驾温度",
        "后排空调",
        "自动空调",
        "手动空调",
        "最大制冷",
        "最大除霜",
        "同步温度"
    )

    private val STRONG_LATIN_RU_HVAC_PHRASES = listOf(
        "hvac",
        "climatronic",
        "air condition",
        "air-condition",
        "aircond",
        "climate control",
        "cabin climate",
        "defrost",
        "defog",
        "recirculat",
        "blower",
        "seat heat",
        "heated seat",
        "seat vent",
        "ventilated seat",
        "heated steering",
        "dual zone",
        "dual-zone",
        "max a/c",
        "auto a/c",
        "a/c on",
        "a/c off",
        "климат",
        "кондиционер",
        "рециркуляц",
        "обогрев сиден",
        "вентиляция сиден",
        "обогрев руля",
        "обогрев стек",
        "размороз",
        "дефростер",
        "обдув"
    )

    // Короткие/точные токены (чтобы не цеплять случайные подстроки вроде "space", "place", "track")
    private val STRONG_EXACT_TOKENS = setOf(
        "a/c",
        "hvac",
        "climate",
        "defrost",
        "defroster",
        "recirc",
        "recirculation",
        "dual",
        "sync",
        "lo",
        "hi"
    )

    // Слабые/погодные термины: засчитываются ТОЛЬКО если есть хотя бы 1 сильный HVAC-признак,
    // чтобы не давать ложных срабатываний на погодных приложениях (EBOWeather и т.п.)
    private val WEAK_WEATHER_SHARED_TERMS = listOf(
        "温度",
        "风速",
        "风向",
        "℃",
        "℉"
    )

    private val DEX_HVAC_MARKERS = listOf(
        "CarHvacManager",
        "CONTROL_CAR_CLIMATE",
        "HVAC_TEMPERATURE_SET",
        "HVAC_FAN_SPEED",
        "HVAC_AC_ON",
        "HVAC_AUTO_ON",
        "HVAC_DEFROSTER",
        "HVAC_RECIRC_ON",
        "HVAC_SEAT_TEMPERATURE",
        "HVAC_DUAL_ON",
        "android.car.hvac",
        "HvacController",
        "HvacPanel",
        "HvacService",
        "ClimateController",
        "ClimateBar",
        "ClimatePanel",
        "AirCondition",
        "CarAirCondition"
    )

    private val DEX_HVAC_MARKER_BYTES: List<Pair<String, ByteArray>> = DEX_HVAC_MARKERS.map { marker ->
        marker to marker.toByteArray(StandardCharsets.US_ASCII)
    }

    private val MANUAL_FALLBACK_CONTAINER_HINTS = listOf(
        "systemui",
        "generalcarservice",
        "carservice",
        "android.car",
        "canbus",
        "carcontrol",
        "carsetting",
        "mcu",
        "engineerapp"
    )

    private const val MAX_DEX_SCAN_BYTES = 24L * 1024L * 1024L
    private const val DEX_STREAM_CHUNK_BYTES = 64 * 1024

    fun findClimateAppsInExt4(
        context: Context,
        imgFile: File,
        superblock: Ext4Superblock,
        imageName: String,
        onProgress: (fraction: Float?, message: String, foundCountSoFar: Int) -> Unit
    ): ClimateScanSummary {
        onProgress(null, "Поиск всех APK и .bak в образе $imageName…", 0)
        val apkEntries = Ext4Engine.findAllApks(
            imgFile = imgFile,
            superblock = superblock,
            roots = CLIMATE_SCAN_ROOTS,
            includeBak = true
        ) { dir, found ->
            onProgress(null, "Индексация $dir (APK: $found)…", 0)
        }

        if (apkEntries.isEmpty()) {
            return ClimateScanSummary(
                imageName = imageName,
                scannedApksCount = 0,
                candidates = emptyList(),
                manualFallbackHints = emptyList()
            )
        }

        val probeDir = File(context.cacheDir, "climate_probe").apply { mkdirs() }
        val foundCandidates = mutableListOf<ClimateCandidateResult>()
        val fallbackHints = mutableListOf<ClimateCandidateResult>()

        try {
            apkEntries.forEachIndexed { idx, entry ->
                val frac = (idx.toFloat() / apkEntries.size.toFloat()).coerceIn(0f, 1f)
                onProgress(
                    frac,
                    "Проверка (${idx + 1}/${apkEntries.size}): ${entry.name}",
                    foundCandidates.size
                )

                val tempApk = File(probeDir, "probe_${idx}_${System.nanoTime()}.apk")
                try {
                    Ext4Engine.extractEntryToTempFile(imgFile, superblock, entry, tempApk)
                    val evaluated = analyzeExtractedApkFile(
                        context = context,
                        apkFile = tempApk,
                        entry = entry
                    )
                    if (evaluated != null) {
                        if (evaluated.confidence == ClimateMatchConfidence.LOW) {
                            fallbackHints.add(evaluated)
                        } else {
                            foundCandidates.add(evaluated)
                        }
                    }
                } catch (_: Throwable) {
                    // Пропускаем битые или нечитаемые архивы, продолжая сканирование остальных
                } finally {
                    if (tempApk.exists()) {
                        tempApk.delete()
                    }
                }
            }
        } finally {
            runCatching { probeDir.deleteRecursively() }
        }

        val sortedCandidates = foundCandidates.sortedWith(
            compareByDescending<ClimateCandidateResult> { it.score }
                .thenBy { it.entry.fullPath }
        )
        val sortedFallbacks = if (sortedCandidates.isEmpty()) {
            fallbackHints.sortedWith(
                compareByDescending<ClimateCandidateResult> { it.score }
                    .thenBy { it.entry.fullPath }
            ).take(6)
        } else {
            emptyList()
        }

        return ClimateScanSummary(
            imageName = imageName,
            scannedApksCount = apkEntries.size,
            candidates = sortedCandidates,
            manualFallbackHints = sortedFallbacks
        )
    }

    fun analyzeExtractedApkFile(
        context: Context?,
        apkFile: File,
        entry: Ext4Entry
    ): ClimateCandidateResult? {
        val zipEntries = runCatching {
            ZipSectionReader.listEntriesFromPartFile(apkFile)
        }.getOrDefault(emptyList())

        val inspected = if (context != null) {
            runCatching {
                ApkInspector.inspect(
                    context = context,
                    apkFile = apkFile,
                    fallbackName = entry.name,
                    entries = zipEntries,
                    includeUiPreviewGallery = false
                )
            }.getOrNull()
        } else {
            null
        }

        val manifestFallback = if (inspected == null) {
            readManifestFallback(apkFile, zipEntries)
        } else {
            null
        }

        val packageName = inspected?.packageName?.takeIf { it.isNotBlank() && it != "Не определён" }
            ?: manifestFallback?.packageName?.takeIf { it.isNotBlank() }
            ?: entry.name.substringBeforeLast('.')
        val rawAppName = inspected?.rawAppName?.takeIf { it.isNotBlank() }
            ?: manifestFallback?.appLabel?.takeIf { it.isNotBlank() }
            ?: entry.name.substringBeforeLast('.')
        val activities = inspected?.activities.orEmpty()
        val rawPermissions = inspected?.rawPermissions.orEmpty()

        var strongSignalCount = 0
        var score = 0
        val reasons = mutableListOf<String>()

        // 1. Метаданные: путь, имя файла, packageName, appName, Activity
        val metaBlob = buildString {
            append(entry.fullPath).append(' ')
            append(packageName).append(' ')
            append(rawAppName).append(' ')
            activities.forEach { append(it).append(' ') }
        }.lowercase(Locale.US)

        val matchedMetaHits = STRONG_METADATA_KEYWORDS.filter { kw -> metaBlob.contains(kw) }
        val matchedActivities = activities.filter { act ->
            val low = act.lowercase(Locale.US)
            STRONG_METADATA_KEYWORDS.any { kw -> low.contains(kw) }
        }
        if (matchedMetaHits.isNotEmpty() || matchedActivities.isNotEmpty()) {
            strongSignalCount++
            score += (matchedMetaHits.size.coerceAtMost(3) * 16) +
                (matchedActivities.size.coerceAtMost(2) * 12)
            val metaLabel = if (matchedActivities.isNotEmpty()) {
                "Пакет/экраны: ${matchedActivities.take(3).joinToString(", ")}"
            } else {
                "Имя/пакет: ${matchedMetaHits.take(3).joinToString(", ")}"
            }
            reasons.add(metaLabel)
        }

        // 2. Имена файлов разметки и графики внутри APK (res/layout, res/drawable, res/xml, assets)
        val matchedResources = zipEntries
            .asSequence()
            .filter { !it.fileName.endsWith("/") }
            .map { it.fileName }
            .filter { filePath ->
                val low = filePath.lowercase(Locale.US)
                val inResOrAssets = low.startsWith("res/layout") ||
                    low.startsWith("res/drawable") ||
                    low.startsWith("res/mipmap") ||
                    low.startsWith("res/xml") ||
                    low.startsWith("assets/")
                if (!inResOrAssets) return@filter false
                val baseName = low.substringAfterLast('/')
                val stem = baseName.substringBeforeLast('.')
                RESOURCE_CLIMATE_KEYWORDS.any { kw -> baseName.contains(kw) } ||
                    RESOURCE_AC_STEM_REGEX.containsMatchIn(stem)
            }
            .distinct()
            .take(12)
            .toList()

        if (matchedResources.isNotEmpty()) {
            strongSignalCount++
            score += (matchedResources.size.coerceAtMost(5) * 9).coerceAtLeast(14)
            reasons.add("Разметка/ресурсы: ${matchedResources.size}")
        }

        // 3. Строки UI из resources.arsc
        val arscPool = runCatching { ArscTranslatorEngine.loadStringsFromApk(apkFile) }.getOrNull()
        val matchedStrongStrings = LinkedHashSet<String>()
        val matchedWeakStrings = LinkedHashSet<String>()

        if (arscPool != null) {
            for (item in arscPool.entries) {
                val raw = item.original.trim()
                if (raw.isEmpty() || raw.length > 90) continue
                if (ArscTranslatorEngine.isTechnicalString(raw)) continue
                if (isGenericCarServicePermissionString(raw)) continue

                if (isStrongClimateUiString(raw)) {
                    matchedStrongStrings.add(raw)
                } else if (WEAK_WEATHER_SHARED_TERMS.any { raw.contains(it) }) {
                    matchedWeakStrings.add(raw)
                }
            }
        }

        if (matchedStrongStrings.isNotEmpty()) {
            strongSignalCount++
            score += (matchedStrongStrings.size.coerceAtMost(6) * 8).coerceAtLeast(12)
            reasons.add("Строки UI (arsc): ${matchedStrongStrings.size}")
        }

        // 4. Права Manifest + потоковый поиск маркеров HVAC в classes*.dex
        val matchedCodeMarkers = LinkedHashSet<String>()
        for (perm in rawPermissions) {
            val upper = perm.uppercase(Locale.US)
            if (upper.contains("CLIMATE") || upper.contains("HVAC")) {
                matchedCodeMarkers.add(perm.substringAfterLast('.'))
            }
        }
        matchedCodeMarkers.addAll(scanDexClimateMarkersStreaming(apkFile))

        val hasUiOrMetaSignal = matchedMetaHits.isNotEmpty() ||
            matchedActivities.isNotEmpty() ||
            matchedResources.isNotEmpty() ||
            matchedStrongStrings.isNotEmpty()

        // Одиночный маркер вроде "AirCondition" или "CarHvacManager" часто лежит в общем SDK во всех APK ГУ.
        // Считаем код-маркеры сильным признаком только если есть UI/метаданные ИЛИ 3+ разных HVAC-API маркера.
        val hasStrongCodeSignal = matchedCodeMarkers.isNotEmpty() && (hasUiOrMetaSignal || matchedCodeMarkers.size >= 3)
        if (hasStrongCodeSignal) {
            strongSignalCount++
            score += (matchedCodeMarkers.size.coerceAtMost(4) * 14)
            reasons.add("Код/права HVAC: ${matchedCodeMarkers.take(3).joinToString(", ")}")
        }

        // Слабые погодные строки добавляем только как бонус при наличии хотя бы 1 сильного признака
        val finalMatchedStrings = if (strongSignalCount > 0) {
            (matchedStrongStrings + matchedWeakStrings.take(4)).take(16)
        } else {
            emptyList()
        }
        if (strongSignalCount > 0 && matchedWeakStrings.isNotEmpty()) {
            score += matchedWeakStrings.size.coerceAtMost(4) * 2
        }

        val dictMatch = KnownAutoAppsDict.match(
            packageName = packageName,
            appLabel = rawAppName,
            fileName = entry.name,
            fullPath = entry.fullPath
        )
        val displayTitle = inspected?.displayTitle
            ?: KnownAutoAppsDict.formatDisplayTitle(rawAppName, dictMatch)

        // Если найдены реальные признаки климата
        if (strongSignalCount > 0 && score >= 12) {
            val confidence = if (score >= 35) {
                ClimateMatchConfidence.HIGH
            } else {
                ClimateMatchConfidence.MEDIUM
            }
            return ClimateCandidateResult(
                entry = entry,
                packageName = packageName,
                appName = rawAppName,
                displayTitle = displayTitle,
                icon = inspected?.icon,
                activities = activities,
                score = score,
                confidence = confidence,
                reasons = reasons,
                matchedStrings = finalMatchedStrings,
                matchedResourceFiles = matchedResources,
                matchedCodeMarkers = matchedCodeMarkers.take(10)
            )
        }

        // Системный fallback (только если это ключевой контейнер ГУ: SystemUI, GeneralCarService, CarService, CAN)
        val combinedHintBlob = "${entry.fullPath} $packageName $rawAppName".lowercase(Locale.US)
        val isManualContainer = MANUAL_FALLBACK_CONTAINER_HINTS.any { combinedHintBlob.contains(it) }
        if (isManualContainer) {
            val hintReason = when {
                combinedHintBlob.contains("systemui") -> "Системный UI (в китайских ГУ панель климата часто внутри SystemUI)"
                combinedHintBlob.contains("generalcarservice") || combinedHintBlob.contains("canbus") ->
                    "Служба автомобиля / шины CAN (стоит проверить ресурсы и код)"
                combinedHintBlob.contains("carservice") || combinedHintBlob.contains("android.car") ->
                    "Системный сервис CarService (мост к HVAC HAL)"
                else -> "Системный / инженерный модуль автомобиля"
            }
            val hintPriority = when {
                combinedHintBlob.contains("systemui") -> 8
                combinedHintBlob.contains("generalcarservice") -> 7
                combinedHintBlob.contains("carservice") || combinedHintBlob.contains("android.car") -> 6
                else -> 4
            }
            return ClimateCandidateResult(
                entry = entry,
                packageName = packageName,
                appName = rawAppName,
                displayTitle = displayTitle,
                icon = inspected?.icon,
                activities = activities,
                score = hintPriority,
                confidence = ClimateMatchConfidence.LOW,
                reasons = listOf(hintReason)
            )
        }

        return null
    }

    private fun isGenericCarServicePermissionString(raw: String): Boolean {
        val low = raw.trim().lowercase(Locale.US)
        return low == "car hvac" ||
            low.startsWith("access your car's hvac") ||
            low.startsWith("control car's hvac") ||
            low.startsWith("control car climate")
    }

    internal fun isStrongClimateUiString(raw: String): Boolean {
        val text = raw.trim()
        if (text.isEmpty()) return false

        if (STRONG_CHINESE_HVAC_TERMS.any { text.contains(it) }) {
            return true
        }

        val lower = text.lowercase(Locale.US)
        if (STRONG_LATIN_RU_HVAC_PHRASES.any { lower.contains(it) }) {
            return true
        }

        val tokens = lower
            .split(' ', '\t', '\n', '\r', ':', ';', ',', '.', '!', '?', '(', ')', '[', ']', '-', '_')
            .filter { it.isNotEmpty() }
            .toSet()

        // Для очень коротких аббревиатур вроде A/C, LO, HI, DUAL, SYNC требуем либо совпадение "a/c"/"hvac",
        // либо чтобы вся строка была короткой кнопкой панели климата
        if ("a/c" in tokens || "hvac" in tokens || "defrost" in tokens || "defroster" in tokens || "recirculation" in tokens) {
            return true
        }
        if (tokens.size <= 3 && tokens.any { it in STRONG_EXACT_TOKENS && it != "lo" && it != "hi" && it != "sync" }) {
            return true
        }
        return false
    }

    private fun scanDexClimateMarkersStreaming(apkFile: File): Set<String> {
        val found = LinkedHashSet<String>()
        runCatching {
            ZipFile(apkFile).use { zip ->
                val entries = zip.entries()
                while (entries.hasMoreElements()) {
                    val ze = entries.nextElement()
                    val nameLower = ze.name.lowercase(Locale.US)
                    if (!nameLower.startsWith("classes") || !nameLower.endsWith(".dex")) continue
                    if (ze.size > MAX_DEX_SCAN_BYTES) continue

                    val overlapSize = 128
                    val buffer = ByteArray(DEX_STREAM_CHUNK_BYTES + overlapSize)
                    var carryLen = 0
                    var totalRead = 0L

                    zip.getInputStream(ze).use { input ->
                        while (totalRead < MAX_DEX_SCAN_BYTES) {
                            val read = input.read(buffer, carryLen, DEX_STREAM_CHUNK_BYTES)
                            if (read <= 0) break
                            totalRead += read
                            val validLen = carryLen + read

                            for ((markerName, markerBytes) in DEX_HVAC_MARKER_BYTES) {
                                if (markerName in found) continue
                                if (containsBytes(buffer, validLen, markerBytes)) {
                                    found.add(markerName)
                                }
                            }
                            if (found.size >= DEX_HVAC_MARKER_BYTES.size) break

                            carryLen = minOf(overlapSize, validLen)
                            System.arraycopy(buffer, validLen - carryLen, buffer, 0, carryLen)
                        }
                    }
                }
            }
        }
        return found
    }

    private fun containsBytes(haystack: ByteArray, haystackLen: Int, needle: ByteArray): Boolean {
        if (needle.isEmpty() || haystackLen < needle.size) return false
        val limit = haystackLen - needle.size
        val first = needle[0]
        var i = 0
        while (i <= limit) {
            if (haystack[i] == first) {
                var match = true
                var j = 1
                while (j < needle.size) {
                    if (haystack[i + j] != needle[j]) {
                        match = false
                        break
                    }
                    j++
                }
                if (match) return true
            }
            i++
        }
        return false
    }

    private fun readManifestFallback(apkFile: File, entries: List<ZipSectionEntry>): ApkManifestInfo? {
        return runCatching {
            val manifestEntry = entries.firstOrNull {
                it.fileName.equals("AndroidManifest.xml", ignoreCase = true)
            } ?: return@runCatching null
            if (manifestEntry.isEncrypted) return@runCatching null
            java.io.RandomAccessFile(apkFile, "r").use { raf ->
                val xmlBytes = ZipSectionReader.readEntryBytesLimitedFromRaf(
                    raf = raf,
                    baseOffset = 0L,
                    sectionSize = apkFile.length(),
                    entry = manifestEntry,
                    maxBytes = 512 * 1024
                )
                ApkManifestParser.parse(xmlBytes)
            }
        }.getOrNull()
    }

    fun formatReportText(summary: ClimateScanSummary): String {
        return buildString {
            appendLine("Автопоиск климата (HVAC / A/C): ${summary.imageName}")
            appendLine("Просканировано APK/.bak: ${summary.scannedApksCount}")
            appendLine("Найдено кандидатов климата: ${summary.candidates.size}")
            appendLine()

            if (summary.candidates.isEmpty()) {
                appendLine("Прямых признаков интерфейса/API климата в этом образе не найдено.")
                if (summary.manualFallbackHints.isNotEmpty()) {
                    appendLine("Рекомендуется вручную проверить системные модули:")
                    summary.manualFallbackHints.forEachIndexed { idx, item ->
                        appendLine("${idx + 1}. ${item.displayTitle} (${item.packageName}) — ${item.entry.fullPath}")
                        item.reasons.forEach { appendLine("   • $it") }
                    }
                }
            } else {
                summary.candidates.forEachIndexed { idx, item ->
                    val confLabel = when (item.confidence) {
                        ClimateMatchConfidence.HIGH -> "ВЫСОКАЯ"
                        ClimateMatchConfidence.MEDIUM -> "СРЕДНЯЯ"
                        ClimateMatchConfidence.LOW -> "НИЗКАЯ"
                    }
                    appendLine("${idx + 1}. [$confLabel • ${item.score} б.] ${item.displayTitle}")
                    appendLine("   Пакет: ${item.packageName}")
                    appendLine("   Путь: ${item.entry.fullPath}")
                    if (item.reasons.isNotEmpty()) {
                        appendLine("   Причины: ${item.reasons.joinToString(" | ")}")
                    }
                    if (item.matchedStrings.isNotEmpty()) {
                        appendLine("   Строки: ${item.matchedStrings.take(6).joinToString(", ")}")
                    }
                    if (item.matchedResourceFiles.isNotEmpty()) {
                        appendLine("   Ресурсы: ${item.matchedResourceFiles.take(5).joinToString(", ")}")
                    }
                    if (item.matchedCodeMarkers.isNotEmpty()) {
                        appendLine("   Код/права: ${item.matchedCodeMarkers.take(5).joinToString(", ")}")
                    }
                    appendLine()
                }
            }
        }.trim()
    }
}
