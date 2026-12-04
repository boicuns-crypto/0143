package com.example.fwtool

import android.content.Context
import java.io.File
import java.io.RandomAccessFile
import java.nio.charset.StandardCharsets
import java.util.Locale
import java.util.zip.ZipFile

enum class McuCanCategory(val label: String) {
    HAL_AND_NATIVE("HAL / .so / bin"),
    CONFIG_AND_INIT("Конфиги / init.rc"),
    APK_MODULE("APK модули"),
    FIRMWARE_SECTION("Секции .bin")
}

enum class McuCanConfidence {
    HIGH,
    MEDIUM,
    LOW
}

data class McuCanFinding(
    val title: String,
    val subtitle: String,
    val category: McuCanCategory,
    val confidence: McuCanConfidence,
    val score: Int,
    val reasons: List<String>,
    val matchedMarkers: List<String> = emptyList(),
    val matchedLinesOrEntries: List<String> = emptyList(),
    val ext4Entry: Ext4Entry? = null,
    val isApk: Boolean = false,
    val isTextOpenable: Boolean = false,
    val manifestPart: ManifestPart? = null
)

data class McuCanScanSummary(
    val sourceTitle: String,
    val isContainerBinScan: Boolean,
    val scannedItemsCount: Int,
    val verdictTitle: String,
    val verdictDetails: String,
    val findings: List<McuCanFinding>
)

object McuCanFinderEngine {

    private val PATH_KEYWORDS = listOf(
        "mcu",
        "canbus",
        "can_bus",
        "can-bus",
        "vhal",
        "vehicle",
        "hvac",
        "climate",
        "generalcar",
        "carservice",
        "desay",
        "svauto",
        "car_config",
        "carconfig",
        "carprotocol",
        "uart",
        "serial_car",
        "serialport",
        "tty",
        "carcontrol",
        "2q0980653",
        "svadapter",
        "dsvengmode",
        "generalcarservice",
        "carplayapp",
        "carlifeapp",
        "clima",
        "defrost",
        "windshield",
        "adas"
    )

    private val PATH_TOKEN_KEYWORDS = setOf(
        "can",
        "mcu",
        "vhal",
        "hvac",
        "car",
        "rvc",
        "lane"
    )

    private val STRICT_OEM_PERMISSION_MARKERS = listOf(
        "2q0980653", "svadapter", "dsvengmode", "generalcarservice",
        "carplayapp", "carlifeapp", "desay", "vag", "jetta", "hvac",
        "clima", "defrost", "windshield", "adas"
    )

    private val TEXT_CONFIG_EXTS = setOf(
        "rc", "xml", "json", "cfg", "conf", "prop", "txt", "sh", "ini", "dts", "dtsi", "te"
    )

    private val NATIVE_MARKERS = listOf(
        "VehicleProperty",
        "android.hardware.automotive.vehicle",
        "IVehicle",
        "CarHvacManager",
        "CONTROL_CAR_CLIMATE",
        "HVAC_TEMPERATURE_SET",
        "HVAC_FAN_SPEED",
        "HVAC_AC_ON",
        "HVAC_DEFROSTER",
        "/dev/ttyS",
        "/dev/ttyAMA",
        "/dev/ttyMSM",
        "/dev/ttyHS",
        "/dev/ttyUSB",
        "/dev/can",
        "canbus",
        "CAN_ID",
        "McuService",
        "McuManager",
        "McuProtocol",
        "CanManager",
        "CanProtocol",
        "DesayCan",
        "SerialPort",
        "mcu_update",
        "mcu_version",
        "aircondition",
        "AirCondition",
        "2Q0980653",
        "SvAdapter",
        "DsvEngMode",
        "GeneralCarService",
        "CarPlayApp",
        "CarLifeApp"
    )

    private val NATIVE_MARKER_BYTES: List<Pair<String, ByteArray>> = NATIVE_MARKERS.map { m ->
        m to m.toByteArray(StandardCharsets.US_ASCII)
    }

    private val APK_ENTRY_KEYWORDS = listOf(
        "libcan",
        "libmcu",
        "libvehicle",
        "libhvac",
        "libserial",
        "libuart",
        "canbus",
        "mcu",
        "vehicle",
        "hvac",
        "climate",
        "car_config",
        "protocol",
        "desay",
        "svauto",
        "serial"
    )

    private val ZIP_ENTRY_SECTION_KEYWORDS = listOf(
        "mcu",
        "can",
        "v850",
        "stm32",
        "renesas",
        "nxp",
        "vehicle",
        "hvac",
        "climate",
        "car",
        "protocol",
        "vendor",
        "product",
        "odm",
        "oem",
        "dtbo",
        "boot",
        "payload.bin"
    )

    private const val MAX_TEXT_READ_BYTES = 192 * 1024
    private const val MAX_NATIVE_STREAM_BYTES = 12L * 1024L * 1024L
    private const val MAX_DEX_SCAN_BYTES = 24L * 1024L * 1024L
    private const val MAX_SECTION_SCAN_BYTES = 8L * 1024L * 1024L

    fun scanExt4ForMcuCan(
        context: Context,
        imgFile: File,
        superblock: Ext4Superblock,
        imageName: String,
        onProgress: (fraction: Float?, message: String, foundCount: Int) -> Unit
    ): McuCanScanSummary {
        onProgress(null, "Индексация файлов и каталогов в $imageName…", 0)
        val allFiles = Ext4Engine.walkAllFiles(
            imgFile = imgFile,
            superblock = superblock
        ) { dir, count ->
            onProgress(null, "Сканирование $dir ($count файлов)…", 0)
        }

        val apkFiles = allFiles.filter { it.isApkOrBak }
        val nonApkCandidates = allFiles.filter { entry ->
            !entry.isApkOrBak && isCandidateSystemFile(entry)
        }

        val totalSteps = (nonApkCandidates.size + apkFiles.size).coerceAtLeast(1)
        var doneSteps = 0
        val findings = mutableListOf<McuCanFinding>()

        // 1. HAL, бинарники .so/bin, init.rc и конфиги
        for (entry in nonApkCandidates) {
            doneSteps++
            if (doneSteps % 4 == 1 || doneSteps == nonApkCandidates.size) {
                onProgress(
                    (doneSteps.toFloat() / totalSteps.toFloat()).coerceIn(0f, 1f),
                    "Проверка HAL/конфига: ${entry.name}",
                    findings.size
                )
            }
            runCatching {
                analyzeSystemFileInExt4(imgFile, superblock, entry)
            }.getOrNull()?.let { findings.add(it) }
        }

        // 2. Глубокая потоковая проверка APK (lib/, assets/, classes*.dex)
        val probeDir = File(context.cacheDir, "mcu_can_probe").apply { mkdirs() }
        try {
            apkFiles.forEachIndexed { idx, entry ->
                doneSteps++
                onProgress(
                    (doneSteps.toFloat() / totalSteps.toFloat()).coerceIn(0f, 1f),
                    "Проверка APK (${idx + 1}/${apkFiles.size}): ${entry.name}",
                    findings.size
                )
                val tempApk = File(probeDir, "mcucan_${idx}_${System.nanoTime()}.apk")
                try {
                    Ext4Engine.extractEntryToTempFile(imgFile, superblock, entry, tempApk)
                    analyzeApkForMcuCan(context, tempApk, entry)?.let { findings.add(it) }
                } catch (_: Throwable) {
                    // Продолжаем на остальных APK
                } finally {
                    if (tempApk.exists()) tempApk.delete()
                }
            }
        } finally {
            runCatching { probeDir.deleteRecursively() }
        }

        val sorted = findings.sortedWith(
            compareByDescending<McuCanFinding> { it.score }
                .thenBy { it.category.ordinal }
                .thenBy { it.subtitle }
        )

        val (verdictTitle, verdictDetails) = buildExt4Verdict(imageName, allFiles.size, sorted)
        return McuCanScanSummary(
            sourceTitle = imageName,
            isContainerBinScan = false,
            scannedItemsCount = allFiles.size,
            verdictTitle = verdictTitle,
            verdictDetails = verdictDetails,
            findings = sorted
        )
    }

    internal fun analyzeApkForMcuCan(
        context: Context?,
        apkFile: File,
        entry: Ext4Entry
    ): McuCanFinding? {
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

        val pkgName = inspected?.packageName?.takeIf { it.isNotBlank() && it != "Не определён" }
            ?: manifestFallback?.packageName?.takeIf { it.isNotBlank() }
            ?: entry.name.substringBeforeLast('.')
        val rawName = inspected?.rawAppName?.takeIf { it.isNotBlank() }
            ?: manifestFallback?.appLabel?.takeIf { it.isNotBlank() }
            ?: entry.name.substringBeforeLast('.')
        val displayTitle = inspected?.displayTitle ?: rawName

        val matchedInternalEntries = zipEntries
            .asSequence()
            .filter { !it.fileName.endsWith("/") }
            .map { it.fileName }
            .filter { filePath ->
                val low = filePath.lowercase(Locale.US)
                val relevantFolder = low.startsWith("lib/") ||
                    low.startsWith("assets/") ||
                    low.startsWith("res/xml/") ||
                    low.startsWith("res/raw/")
                if (!relevantFolder) return@filter false
                APK_ENTRY_KEYWORDS.any { kw -> low.contains(kw) }
            }
            .distinct()
            .take(15)
            .toList()

        val matchedDexMarkers = scanDexMarkersStreaming(apkFile)
        val pathMatches = matchesMcuCanPath(entry.fullPath) || matchesMcuCanPath(pkgName)

        // Отсеиваем обычные пользовательские APK, где случайно затесался лишь 1 общий класс SDK (AirCondition / CarHvacManager)
        val strongTransportMarkers = matchedDexMarkers.filter { marker ->
            marker.startsWith("/dev/") ||
                marker.contains("Vehicle", ignoreCase = true) ||
                marker.contains("Mcu", ignoreCase = true) ||
                marker.contains("Can", ignoreCase = true) ||
                marker.contains("Serial", ignoreCase = true) ||
                marker.contains("HVAC_")
        }

        var score = 0
        val reasons = mutableListOf<String>()

        if (matchedInternalEntries.isNotEmpty()) {
            val libCount = matchedInternalEntries.count { it.startsWith("lib/", ignoreCase = true) }
            val assetCount = matchedInternalEntries.size - libCount
            score += (matchedInternalEntries.size.coerceAtMost(5) * 12).coerceAtLeast(16)
            if (libCount > 0) reasons.add("Нативные .so: $libCount")
            if (assetCount > 0) reasons.add("Assets/XML конфиги: $assetCount")
        }
        if (strongTransportMarkers.isNotEmpty()) {
            score += (strongTransportMarkers.size.coerceAtMost(5) * 14)
            reasons.add("Шина/протокол (DEX): ${strongTransportMarkers.take(3).joinToString(", ")}")
        } else if (matchedDexMarkers.size >= 3) {
            score += matchedDexMarkers.size * 8
            reasons.add("API в DEX: ${matchedDexMarkers.take(3).joinToString(", ")}")
        }
        if (pathMatches) {
            score += 14
            reasons.add("Системный модуль авто/MCU")
        }

        // Должен быть либо реальный нативный/конфиг-файл в APK, либо 2+ транспортных маркера в DEX, либо путь + маркер
        val isMeaningful = matchedInternalEntries.isNotEmpty() ||
            strongTransportMarkers.size >= 2 ||
            (pathMatches && matchedDexMarkers.isNotEmpty()) ||
            (pathMatches && (pkgName.contains("car", ignoreCase = true) || pkgName.contains("mcu", ignoreCase = true) || pkgName.contains("can", ignoreCase = true)))

        if (!isMeaningful || score < 14) return null

        val confidence = when {
            score >= 40 -> McuCanConfidence.HIGH
            score >= 22 -> McuCanConfidence.MEDIUM
            else -> McuCanConfidence.LOW
        }

        return McuCanFinding(
            title = displayTitle,
            subtitle = "${entry.fullPath} ($pkgName)",
            category = McuCanCategory.APK_MODULE,
            confidence = confidence,
            score = score,
            reasons = reasons,
            matchedMarkers = matchedDexMarkers.toList().take(12),
            matchedLinesOrEntries = matchedInternalEntries,
            ext4Entry = entry,
            isApk = true,
            isTextOpenable = false
        )
    }

    internal fun analyzeSystemFileInExt4(
        imgFile: File,
        superblock: Ext4Superblock,
        entry: Ext4Entry
    ): McuCanFinding? {
        val lowPath = entry.fullPath.lowercase(Locale.US)
        val ext = entry.name.substringAfterLast('.', "").lowercase(Locale.US)
        val isTextCandidate = ext in TEXT_CONFIG_EXTS || entry.isTextCandidate

        if (isTextCandidate && entry.size in 1L..MAX_TEXT_READ_BYTES.toLong()) {
            val (previewText, _) = Ext4Engine.readTextLimited(imgFile, superblock, entry, maxBytes = MAX_TEXT_READ_BYTES)
            val lines = previewText.lineSequence()
                .map { it.trim() }
                .filter { line ->
                    line.isNotEmpty() && !line.startsWith("#") &&
                        lineContainsMcuCanSignal(line)
                }
                .distinct()
                .take(12)
                .toList()

            val pathHit = matchesMcuCanPath(lowPath)
            if (lines.isEmpty() && !pathHit) return null

            var score = 0
            val reasons = mutableListOf<String>()
            if (pathHit) {
                score += 18
                reasons.add("Путь/имя конфига")
            }
            if (lines.isNotEmpty()) {
                score += (lines.size.coerceAtMost(5) * 8).coerceAtLeast(12)
                reasons.add("Совпадений в файле: ${lines.size}")
            }
            val markers = extractMarkersFromText(lines.joinToString("\n"))
            if (markers.isNotEmpty()) score += markers.size * 5

            val confidence = when {
                score >= 34 -> McuCanConfidence.HIGH
                score >= 18 -> McuCanConfidence.MEDIUM
                else -> McuCanConfidence.LOW
            }
            return McuCanFinding(
                title = entry.name,
                subtitle = entry.fullPath,
                category = McuCanCategory.CONFIG_AND_INIT,
                confidence = confidence,
                score = score,
                reasons = reasons,
                matchedMarkers = markers,
                matchedLinesOrEntries = lines,
                ext4Entry = entry,
                isApk = false,
                isTextOpenable = true
            )
        }

        // Нативные .so / bin / HAL / драйверы (.ko)
        val isNativeOrBinary = ext in setOf("so", "ko", "bin", "fw", "hex", "s19") ||
            lowPath.contains("/bin/") ||
            lowPath.contains("/lib/") ||
            lowPath.contains("/lib64/") ||
            lowPath.contains("/firmware/")

        if (!isNativeOrBinary) return null
        if (!matchesMcuCanPath(lowPath)) return null

        val foundMarkers = scanExt4BinaryMarkersStreaming(imgFile, superblock, entry)
        var score = 18 + (foundMarkers.size.coerceAtMost(6) * 10)
        val reasons = buildList {
            if (lowPath.contains("vehicle") || lowPath.contains("vhal")) add("Android Vehicle HAL (VHAL)")
            if (lowPath.contains("mcu")) add("Модуль/библиотека MCU")
            if (lowPath.contains("can")) add("Модуль шины CAN")
            if (lowPath.contains("hvac")) add("Нативный модуль HVAC")
            if (foundMarkers.isNotEmpty()) add("Маркеры в бинарнике: ${foundMarkers.size}")
        }.ifEmpty { listOf("Системный бинарник/библиотека авто") }

        val confidence = when {
            score >= 38 -> McuCanConfidence.HIGH
            score >= 22 -> McuCanConfidence.MEDIUM
            else -> McuCanConfidence.LOW
        }
        return McuCanFinding(
            title = entry.name,
            subtitle = entry.fullPath,
            category = McuCanCategory.HAL_AND_NATIVE,
            confidence = confidence,
            score = score,
            reasons = reasons,
            matchedMarkers = foundMarkers,
            ext4Entry = entry,
            isApk = false,
            isTextOpenable = false
        )
    }

    fun scanFirmwareBinForMcuCan(
        originalFile: File,
        parts: List<ManifestPart>,
        payloadInfo: PayloadManifestInfo? = null,
        onProgress: (fraction: Float?, message: String, foundCount: Int) -> Unit
    ): McuCanScanSummary {
        val findings = mutableListOf<McuCanFinding>()

        if (payloadInfo != null) {
            onProgress(0.2f, "Анализ разделов Android OTA (CrAU)…", 0)
            for (part in payloadInfo.partitions) {
                val low = part.name.lowercase(Locale.US)
                val isInteresting = low in setOf(
                    "vendor", "product", "odm", "oem", "system_ext",
                    "dtbo", "boot", "mcu", "scp", "mcupm", "spmfw"
                ) || low.contains("mcu") || low.contains("can") || low.contains("car")
                if (!isInteresting) continue

                val isMcuDirect = low.contains("mcu") || low.contains("can")
                val score = if (isMcuDirect) 48 else 26
                val reason = when {
                    isMcuDirect -> "Прямой раздел MCU/CAN в payload.bin"
                    low == "vendor" || low == "odm" || low == "oem" -> "Здесь обычно лежат VHAL, UART/CAN-драйверы и vendor-оверлеи климата"
                    low == "product" || low == "system_ext" -> "Могут находиться системные UI-оверлеи и приложения производителя"
                    else -> "Ядро / Device Tree (UART, SPI, CAN-интерфейсы оборудования)"
                }
                findings.add(
                    McuCanFinding(
                        title = "Раздел payload.bin: ${part.name}",
                        subtitle = "${part.imgFileName} • %.2f МБ".format(Locale.US, part.sizeBytes / (1024.0 * 1024.0)),
                        category = McuCanCategory.FIRMWARE_SECTION,
                        confidence = if (isMcuDirect) McuCanConfidence.HIGH else McuCanConfidence.MEDIUM,
                        score = score,
                        reasons = listOf(reason)
                    )
                )
            }
        }

        if (parts.isNotEmpty() && originalFile.exists()) {
            val fileLen = originalFile.length()
            RandomAccessFile(originalFile, "r").use { raf ->
                parts.forEachIndexed { idx, part ->
                    onProgress(
                        (idx.toFloat() / parts.size.toFloat()).coerceIn(0f, 1f),
                        "Сканирование секции ${part.name}…",
                        findings.size
                    )
                    if (part.offset < 0L || part.offset >= fileLen || part.size <= 0L) return@forEachIndexed
                    val clampedSize = minOf(part.size, fileLen - part.offset)
                    val head = ByteArray(minOf(clampedSize, 4096L).toInt())
                    raf.seek(part.offset)
                    raf.readFully(head)

                    val isZip = head.size >= 4 &&
                        head[0] == 0x50.toByte() && head[1] == 0x4B.toByte() &&
                        head[2] == 0x03.toByte() && head[3] == 0x04.toByte()

                    if (isZip) {
                        val zipEntries = runCatching {
                            ZipSectionReader.listEntries(raf, part.offset, clampedSize)
                        }.getOrDefault(emptyList())
                        val interestingZipEntries = zipEntries
                            .filter { ze ->
                                val low = ze.fileName.lowercase(Locale.US)
                                ZIP_ENTRY_SECTION_KEYWORDS.any { kw -> low.contains(kw) } ||
                                    low.endsWith(".bin") || low.endsWith(".hex") || low.endsWith(".s19") || low.endsWith(".apk")
                            }
                            .map { ze ->
                                val mb = ze.uncompressedSize / (1024.0 * 1024.0)
                                val sizeStr = if (mb >= 0.1) String.format(Locale.US, "%.2f МБ", mb) else "${ze.uncompressedSize} Б"
                                "${ze.fileName} ($sizeStr)"
                            }
                            .take(20)

                        val hasDirectMcuName = zipEntries.any { ze ->
                            val low = ze.fileName.lowercase(Locale.US)
                            low.contains("mcu") || low.contains("can") || low.contains("v850") || low.contains("stm32")
                        }
                        if (interestingZipEntries.isNotEmpty() || matchesMcuCanPath(part.name)) {
                            findings.add(
                                McuCanFinding(
                                    title = part.name,
                                    subtitle = "ZIP-секция • ${zipEntries.size} файлов • offset 0x%X".format(Locale.US, part.offset),
                                    category = McuCanCategory.FIRMWARE_SECTION,
                                    confidence = if (hasDirectMcuName) McuCanConfidence.HIGH else McuCanConfidence.MEDIUM,
                                    score = if (hasDirectMcuName) 50 else 28,
                                    reasons = listOf(
                                        if (hasDirectMcuName) "Внутри ZIP найдены файлы MCU/CAN!" else "ZIP-архив прошивки (содержит образы/конфиги)"
                                    ),
                                    matchedLinesOrEntries = interestingZipEntries,
                                    manifestPart = part
                                )
                            )
                        }
                    } else {
                        // Не-ZIP секция (сырой бинарник: возможно прошивка MCU/Bootloader/DTB/RSA/UBI)
                        val scanLen = minOf(clampedSize, MAX_SECTION_SCAN_BYTES)
                        val markers = scanRafRangeMarkersStreaming(raf, part.offset, scanLen)
                        val magicDesc = describeBinaryMagic(head)
                        val nameHit = matchesMcuCanPath(part.name) || part.name.contains("desa_part_", ignoreCase = true)

                        if (markers.isNotEmpty() || nameHit || magicDesc != null) {
                            val score = (if (markers.isNotEmpty()) 24 + markers.size * 6 else 12) +
                                (if (matchesMcuCanPath(part.name)) 20 else 0)
                            val reasons = buildList {
                                if (magicDesc != null) add("Формат: $magicDesc")
                                if (markers.isNotEmpty()) add("Найдены маркеры MCU/CAN/UART: ${markers.size}")
                                if (reasonsEmptyFallback(magicDesc, markers)) add("Сырая бинарная секция DESA (возможна прошивка MCU/загрузчика)")
                            }
                            findings.add(
                                McuCanFinding(
                                    title = part.name,
                                    subtitle = "RAW-секция • %.2f МБ • offset 0x%X".format(Locale.US, clampedSize / (1024.0 * 1024.0), part.offset),
                                    category = McuCanCategory.FIRMWARE_SECTION,
                                    confidence = when {
                                        score >= 38 -> McuCanConfidence.HIGH
                                        score >= 22 -> McuCanConfidence.MEDIUM
                                        else -> McuCanConfidence.LOW
                                    },
                                    score = score,
                                    reasons = reasons,
                                    matchedMarkers = markers,
                                    manifestPart = part
                                )
                            )
                        }
                    }
                }
            }
        }

        val sorted = findings.sortedByDescending { it.score }
        val highCount = sorted.count { it.confidence == McuCanConfidence.HIGH }
        val verdictTitle = if (highCount > 0) {
            "Найдены прямые секции/архивы MCU/CAN ($highCount)"
        } else {
            "Сводка секций прошивки для проверки MCU/CAN"
        }
        val verdictDetails = buildString {
            append("Проверено секций: ${parts.size}. ")
            if (sorted.any { it.title.contains("vendor", ignoreCase = true) }) {
                append("Извлеките и откройте раздел vendor.img (в payload.bin внутри desa_part_3.zip) и запустите там «Автопроверку MCU / CAN» и «Автопоиск климата» — драйверы VHAL/UART/CAN обычно лежат именно в vendor.img.")
            } else {
                append("Откройте найденные ZIP-секции через «Содержимое» или извлеките их для проверки прошивки MCU.")
            }
        }

        return McuCanScanSummary(
            sourceTitle = originalFile.name,
            isContainerBinScan = true,
            scannedItemsCount = parts.size,
            verdictTitle = verdictTitle,
            verdictDetails = verdictDetails,
            findings = sorted
        )
    }

    private fun reasonsEmptyFallback(magicDesc: String?, markers: List<String>): Boolean {
        return magicDesc == null && markers.isEmpty()
    }

    private fun describeBinaryMagic(head: ByteArray): String? {
        if (head.size < 4) return null
        val ascii4 = String(head, 0, 4, StandardCharsets.US_ASCII)
        return when {
            head[0] == 0x7F.toByte() && ascii4.substring(1) == "ELF" -> "ELF исполняемый образ / прошивка"
            ascii4 == "ANDR" && head.size >= 8 && String(head, 0, 8, StandardCharsets.US_ASCII) == "ANDROID!" -> "Android Boot Image"
            head[0] == 0xD0.toByte() && head[1] == 0x0D.toByte() && head[2] == 0xFE.toByte() && head[3] == 0xED.toByte() -> "Device Tree Blob (DTB)"
            ascii4 == "CrAU" -> "Android OTA payload.bin (CrAU)"
            ascii4.startsWith("S0") || ascii4.startsWith("S3") -> "Motorola S-Record (часто прошивка MCU)"
            head[0] == ':'.code.toByte() && head.size >= 9 && head[7] == '0'.code.toByte() -> "Intel HEX (часто прошивка MCU)"
            else -> null
        }
    }

    private fun isCandidateSystemFile(entry: Ext4Entry): Boolean {
        val low = entry.fullPath.lowercase(Locale.US)
        val ext = entry.name.substringAfterLast('.', "").lowercase(Locale.US)
        val isStockDescriptor = low.contains("/etc/permissions/") ||
            low.contains("/etc/sysconfig/") ||
            low.contains("/etc/vintf/") ||
            entry.name.startsWith("privapp-permissions", ignoreCase = true) ||
            entry.name.startsWith("android.hardware.", ignoreCase = true) ||
            entry.name.startsWith("android.software.", ignoreCase = true)
        if (isStockDescriptor) {
            return STRICT_OEM_PERMISSION_MARKERS.any { low.contains(it) } &&
                entry.size in 1L..MAX_TEXT_READ_BYTES.toLong()
        }
        if (low.contains("/etc/init/") || low.endsWith(".rc")) {
            return entry.size in 1L..MAX_TEXT_READ_BYTES.toLong()
        }
        if (matchesMcuCanPath(low)) return true
        if (ext in TEXT_CONFIG_EXTS && (low.contains("/etc/") || low.contains("/vendor/"))) {
            return low.contains("car") || low.contains("auto") || low.contains("serial") ||
                low.contains("tty") || low.contains("device") || low.contains("board") ||
                STRICT_OEM_PERMISSION_MARKERS.any { low.contains(it) }
        }
        return false
    }

    internal fun matchesMcuCanPath(pathOrPkg: String): Boolean {
        val low = pathOrPkg.lowercase(Locale.US)
        if (PATH_KEYWORDS.any { low.contains(it) }) return true
        val tokens = low.split('/', '.', '_', '-', ' ', ':').filter { it.isNotEmpty() }
        return tokens.any { it in PATH_TOKEN_KEYWORDS }
    }

    internal fun lineContainsMcuCanSignal(line: String): Boolean {
        val low = line.lowercase(Locale.US)
        return low.contains("mcu") ||
            low.contains("canbus") ||
            low.contains("can_bus") ||
            low.contains("can_id") ||
            low.contains("vehicle") ||
            low.contains("vhal") ||
            low.contains("hvac") ||
            low.contains("clima") ||
            low.contains("defrost") ||
            low.contains("windshield") ||
            low.contains("rvc") ||
            low.contains("adas") ||
            low.contains("2q0980653") ||
            low.contains("svadapter") ||
            low.contains("dsvengmode") ||
            low.contains("generalcarservice") ||
            low.contains("carplayapp") ||
            low.contains("carlifeapp") ||
            low.contains("/dev/tty") ||
            low.contains("/dev/can") ||
            low.contains("generalcar") ||
            low.contains("carservice") ||
            low.contains("desay")
    }

    private fun extractMarkersFromText(text: String): List<String> {
        return NATIVE_MARKERS.filter { m -> text.contains(m, ignoreCase = true) }.take(10)
    }

    private fun scanExt4BinaryMarkersStreaming(
        imgFile: File,
        superblock: Ext4Superblock,
        entry: Ext4Entry
    ): List<String> {
        val found = LinkedHashSet<String>()
        val overlap = 128
        var tail = ByteArray(0)
        val combined = ByteArray(FirmwareEngine.STREAM_BUFFER_SIZE + overlap)

        runCatching {
            Ext4Engine.streamScanEntryData(
                imgFile = imgFile,
                superblock = superblock,
                entry = entry,
                maxBytes = MAX_NATIVE_STREAM_BYTES
            ) { buf, off, len ->
                if (found.size >= NATIVE_MARKER_BYTES.size) return@streamScanEntryData
                var pos = 0
                while (pos < len) {
                    val chunk = minOf(len - pos, FirmwareEngine.STREAM_BUFFER_SIZE)
                    val carry = minOf(tail.size, overlap)
                    if (carry > 0) {
                        System.arraycopy(tail, tail.size - carry, combined, 0, carry)
                    }
                    System.arraycopy(buf, off + pos, combined, carry, chunk)
                    val validLen = carry + chunk
                    for ((name, pattern) in NATIVE_MARKER_BYTES) {
                        if (name !in found && containsBytes(combined, validLen, pattern)) {
                            found.add(name)
                        }
                    }
                    val nextTailLen = minOf(overlap, validLen)
                    tail = combined.copyOfRange(validLen - nextTailLen, validLen)
                    pos += chunk
                }
            }
        }
        return found.toList()
    }

    private fun scanRafRangeMarkersStreaming(
        raf: RandomAccessFile,
        startOffset: Long,
        length: Long
    ): List<String> {
        val found = LinkedHashSet<String>()
        val overlap = 128
        val chunkSize = 64 * 1024
        val buf = ByteArray(chunkSize + overlap)
        var carryLen = 0
        var remaining = length
        raf.seek(startOffset)

        while (remaining > 0L && found.size < NATIVE_MARKER_BYTES.size) {
            val toRead = minOf(remaining, chunkSize.toLong()).toInt()
            val read = raf.read(buf, carryLen, toRead)
            if (read <= 0) break
            remaining -= read
            val validLen = carryLen + read
            for ((name, pattern) in NATIVE_MARKER_BYTES) {
                if (name !in found && containsBytes(buf, validLen, pattern)) {
                    found.add(name)
                }
            }
            carryLen = minOf(overlap, validLen)
            System.arraycopy(buf, validLen - carryLen, buf, 0, carryLen)
        }
        return found.toList()
    }

    private fun scanDexMarkersStreaming(apkFile: File): Set<String> {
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
                    val chunkSize = 64 * 1024
                    val buffer = ByteArray(chunkSize + overlapSize)
                    var carryLen = 0
                    var totalRead = 0L

                    zip.getInputStream(ze).use { input ->
                        while (totalRead < MAX_DEX_SCAN_BYTES) {
                            val read = input.read(buffer, carryLen, chunkSize)
                            if (read <= 0) break
                            totalRead += read
                            val validLen = carryLen + read
                            for ((markerName, markerBytes) in NATIVE_MARKER_BYTES) {
                                if (markerName !in found && containsBytes(buffer, validLen, markerBytes)) {
                                    found.add(markerName)
                                }
                            }
                            if (found.size >= NATIVE_MARKER_BYTES.size) break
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
            RandomAccessFile(apkFile, "r").use { raf ->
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

    private fun buildExt4Verdict(
        imageName: String,
        scannedCount: Int,
        findings: List<McuCanFinding>
    ): Pair<String, String> {
        val hasHalOrVhal = findings.any {
            it.category == McuCanCategory.HAL_AND_NATIVE &&
                it.matchedMarkers.any { m ->
                    m.contains("Vehicle", ignoreCase = true) ||
                        m.startsWith("/dev/") ||
                        m.contains("can", ignoreCase = true) ||
                        m.contains("mcu", ignoreCase = true)
                }
        }
        val hasUartOrVhalConfig = findings.any {
            it.category == McuCanCategory.CONFIG_AND_INIT &&
                it.matchedLinesOrEntries.any { line ->
                    line.contains("/dev/tty", ignoreCase = true) ||
                        line.contains("vehicle", ignoreCase = true) ||
                        line.contains("mcu", ignoreCase = true) ||
                        line.contains("can", ignoreCase = true)
                }
        }
        val apkBridges = findings.filter { it.category == McuCanCategory.APK_MODULE }
        val hvacInsideTransport = findings.any { f ->
            f.matchedMarkers.any { it.contains("HVAC", ignoreCase = true) } ||
                f.matchedLinesOrEntries.any { it.contains("hvac", ignoreCase = true) || it.contains("climate", ignoreCase = true) }
        }

        val title = when {
            hasHalOrVhal || hasUartOrVhalConfig -> "Обнаружен нативный мост MCU / CAN / VHAL"
            apkBridges.isNotEmpty() -> "Найдены Android-службы связи с авто (${apkBridges.size})"
            else -> "Нативные драйверы MCU / CAN в $imageName не обнаружены"
        }

        val details = buildString {
            append("Проверено файлов в $imageName: $scannedCount. ")
            if (hasHalOrVhal || hasUartOrVhalConfig) {
                append("Найдены HAL-библиотеки, конфиги init.rc или порты /dev/tty*/CAN для обмена с MCU. ")
            } else if (apkBridges.isNotEmpty()) {
                append("Прямых HAL-драйверов (/vendor/lib/hw, /dev/tty*) в этом разделе нет (они обычно лежат в vendor.img). ")
            } else {
                append("В этом разделе нет нативных библиотек VHAL/CAN — проверьте vendor.img и секции desa_part_* в .bin. ")
            }
            if (hvacInsideTransport) {
                append("Внутри найденных модулей присутствуют маркеры HVAC/климата.")
            } else {
                append("Признаков отрисовки UI климата внутри найденных модулей MCU/CAN не обнаружено.")
            }
        }
        return title to details
    }

    fun formatReportText(summary: McuCanScanSummary): String {
        return buildString {
            appendLine("Автопроверка MCU / CAN / Vehicle: ${summary.sourceTitle}")
            appendLine("Проверено объектов: ${summary.scannedItemsCount}")
            appendLine("Вывод: ${summary.verdictTitle}")
            appendLine(summary.verdictDetails)
            appendLine()
            if (summary.findings.isEmpty()) {
                appendLine("Совпадений MCU/CAN не найдено.")
            } else {
                summary.findings.forEachIndexed { idx, item ->
                    val conf = when (item.confidence) {
                        McuCanConfidence.HIGH -> "ВЫСОКАЯ"
                        McuCanConfidence.MEDIUM -> "СРЕДНЯЯ"
                        McuCanConfidence.LOW -> "НИЗКАЯ"
                    }
                    appendLine("${idx + 1}. [$conf • ${item.category.label} • ${item.score} б.] ${item.title}")
                    appendLine("   ${item.subtitle}")
                    if (item.reasons.isNotEmpty()) {
                        appendLine("   Причины: ${item.reasons.joinToString(" | ")}")
                    }
                    if (item.matchedMarkers.isNotEmpty()) {
                        appendLine("   Маркеры: ${item.matchedMarkers.joinToString(", ")}")
                    }
                    if (item.matchedLinesOrEntries.isNotEmpty()) {
                        appendLine("   Файлы/строки:")
                        item.matchedLinesOrEntries.take(8).forEach { line ->
                            appendLine("     • $line")
                        }
                    }
                    appendLine()
                }
            }
        }.trim()
    }
}
