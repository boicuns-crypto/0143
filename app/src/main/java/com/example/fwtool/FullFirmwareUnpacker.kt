package com.example.fwtool

import android.content.Context
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import java.io.File
import java.io.FileInputStream
import java.io.RandomAccessFile
import java.nio.charset.StandardCharsets
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.TimeZone

data class FullUnpackPartReport(
    val index: Int,
    val name: String,
    val sizeBytes: Long,
    val outputDir: String,
    val unpackedFiles: List<String>,
    val unpackedFilesCount: Int,
    val truncated: Boolean = false,
    val encryptedFiles: List<String> = emptyList(),
    val isEncryptedSection: Boolean = false,
    val isUnextractedSection: Boolean = false,
    val unextractedNote: String? = null
)

data class FullUnpackPayloadPartition(
    val name: String,
    val imgFileName: String,
    val sizeBytes: Long,
    val fsType: String,
    val sha256Matched: Boolean? = null,
    val errorNote: String? = null,
    val isEncryptedOrUnextracted: Boolean = false
)

data class FullUnpackExt4Highlights(
    val scannedExt4Images: List<String>,
    val customRootDirs: List<String>,
    val customRootDirsCount: Int,
    val specialAssetsAndConfigs: List<String>,
    val specialAssetsAndConfigsCount: Int,
    val automotiveBinariesAndLibs: List<String>,
    val automotiveBinariesAndLibsCount: Int
)

data class FullUnpackSummary(
    val sourceFileName: String,
    val sourceSizeBytes: Long,
    val containerKind: String,
    val unpackedAllDir: String,
    val reportFilePath: String,
    val generatedAtIso: String,
    val durationMs: Long,
    val parts: List<FullUnpackPartReport>,
    val payloadPartitions: List<FullUnpackPayloadPartition>,
    val autosarSourceFile: String?,
    val autosarStrings: List<String>,
    val autosarStringsTotalMatched: Int,
    val systemAndVendorHighlights: FullUnpackExt4Highlights
)

object FullFirmwareUnpacker {

    const val UNPACKED_ALL_DIR_NAME = "unpacked_all"
    const val SUMMARY_FILE_NAME = "full_unpack_summary.json"
    const val AUTOSAR_MAX_STRINGS = 200
    private const val AUTOSAR_CANDIDATE_CAP = 3000
    private const val JSON_FILES_LIST_CAP = 300
    private const val JSON_HIGHLIGHTS_CAP = 600
    private const val STREAM_CHUNK_SIZE = 4 * 1024 * 1024

    val AUTOSAR_KEYWORDS: List<String> = listOf(
        "can", "hvac", "air", "clim", "clima", "defrost", "heat", "windshield",
        "acc", "aeb", "front", "lane", "bsd", "park", "fatigue", "rvc",
        "vag", "vw", "jetta", "hmi", "car", "adas",
        "2q0980653", "svadapter", "dsvengmode", "generalcarservice", "carplayapp", "carlifeapp"
    )

    private val SHORT_BOUNDARY_KEYWORDS = setOf(
        "can", "air", "acc", "aeb", "bsd", "rvc", "vag", "vw", "hmi", "car"
    )

    private val HIGH_PRIORITY_AUTOSAR_TERMS = setOf(
        "hvac", "clim", "clima", "defrost", "heat", "windshield", "acc", "aeb", "bsd", "lane",
        "park", "fatigue", "rvc", "vag", "vw", "jetta", "hmi", "adas", "can",
        "2q0980653", "svadapter", "dsvengmode", "generalcarservice", "carplayapp", "carlifeapp"
    )

    private val KNOWN_AUTO_COMPOUNDS = listOf(
        "carplay", "carlife", "carlink", "carinfo", "carservice", "carset",
        "generalcarservice", "carplayapp", "carlifeapp", "svadapter", "dsvengmode", "2q0980653",
        "carsetting", "carmode", "carstatus", "cartype", "canbus", "canfd",
        "aircond", "aircondition", "climatronic", "vwapp", "ebocar", "ebonavi", "ebosetting",
        "desaysv", "libcar", "libcan", "libhvac", "libmcu", "librvc", "libavm",
        "libadas", "libhmi", "libvag", "libvw", "libair"
    )

    private val CUSTOM_ROOT_NAMES = setOf(
        "oem", "preload", "product", "odm", "car", "hmi"
    )

    private val ALWAYS_KEEP_EXTS = setOf("kzb", "pak", "qnx")
    private val CONFIG_EXTS = setOf("cfg", "ini", "json")

    val BIN_LIB_KEYWORDS: List<String> = listOf(
        "car", "hvac", "air", "clim", "clima", "defrost", "windshield",
        "adas", "lane", "vag", "vw", "jetta", "ebo", "desay", "kanzi",
        "hmi", "can", "mcu", "rvc", "avm",
        "2q0980653", "svadapter", "dsvengmode", "generalcarservice", "carplayapp", "carlifeapp"
    )

    private val SHORT_BIN_LIB_KEYWORDS = setOf(
        "car", "air", "vag", "vw", "ebo", "hmi", "can", "mcu", "rvc", "avm"
    )

    private val STRICT_OEM_CONFIG_MARKERS = listOf(
        "2q0980653", "svadapter", "dsvengmode", "generalcarservice",
        "carplay", "carlife", "desay", "vag", "jetta", "hvac",
        "clima", "defrost", "windshield", "adas", "kanzi", "qnx", "ebo"
    )

    private val NOISY_AUTOSAR_FRAGMENTS = listOf(
        "can not", "cannot", "can't", "appops", "app_ops", "bitops", "chmod",
        "accelerometer", "theme park", "national park", "car park", "park_avenue"
    )

    private val STOCK_ANDROID_CONFIG_PATH_MARKERS = listOf(
        "/apex/", "/selinux/", "/vintf/", "/permissions/", "/sysconfig/",
        "/security/", "/linkerconfig/", "/vndk", "/usr/icu/", "/usr/keylayout/",
        "/usr/keychars/", "/usr/hyphen-data/", "/usr/share/", "/etc/init/",
        "/etc/wifi/", "/etc/wpa_supplicant", "/etc/bluetooth/", "/etc/seccomp_policy/",
        "/etc/sensors/", "/etc/thermal", "/etc/gnss/", "/etc/gps/", "/etc/perf/",
        "/etc/a2dp", "/etc/acdbdata/", "/etc/firmware/wlan", "/etc/media_",
        "/overlay/", "/fonts/", "/framework/"
    )

    private val STOCK_ANDROID_CONFIG_FILE_NAMES = setOf(
        "cgroups.json",
        "task_profiles.json",
        "powerhint.json",
        "apex_manifest.json",
        "aconfig_flags.json",
        "linker.config.json",
        "ld.config.json",
        "public.libraries.json",
        "wifi_concurrency_cfg.json",
        "compatibility_matrix.json",
        "manifest.json",
        "build.prop.json"
    )

    fun summaryFile(context: Context): File =
        File(FirmwareEngine.workDir(context), SUMMARY_FILE_NAME)

    fun unpackedAllDir(context: Context): File =
        File(FirmwareEngine.workDir(context), UNPACKED_ALL_DIR_NAME)

    suspend fun unpackAndSummarize(
        context: Context,
        sourceFile: File,
        displayName: String = sourceFile.name,
        manifestPartsHint: List<ManifestPart> = emptyList(),
        onProgress: (fraction: Float, stageLabel: String) -> Unit = { _, _ -> }
    ): FullUnpackSummary {
        return unpackAndSummarizeToWorkspace(
            workDir = FirmwareEngine.workDir(context),
            sourceFile = sourceFile,
            displayName = displayName,
            manifestPartsHint = manifestPartsHint,
            onProgress = onProgress
        )
    }

    suspend fun unpackAndSummarizeToWorkspace(
        workDir: File,
        sourceFile: File,
        displayName: String = sourceFile.name,
        manifestPartsHint: List<ManifestPart> = emptyList(),
        onProgress: (fraction: Float, stageLabel: String) -> Unit = { _, _ -> }
    ): FullUnpackSummary {
        require(sourceFile.exists() && sourceFile.isFile && sourceFile.length() > 0L) {
            "Файл прошивки не найден или пуст: ${sourceFile.name}"
        }

        val startedMs = System.currentTimeMillis()
        workDir.mkdirs()
        val unpackedRoot = File(workDir, UNPACKED_ALL_DIR_NAME)
        cleanDirectory(unpackedRoot)
        unpackedRoot.mkdirs()

        val summaryOutFile = File(workDir, SUMMARY_FILE_NAME)
        val fileLen = sourceFile.length()

        onProgress(0.02f, "Анализ структуры контейнера $displayName…")

        val desaInfo = runCatching { FirmwareEngine.parseDesaInfoIfPresent(sourceFile) }.getOrNull()
        val payloadOnlyInfo = if (desaInfo == null) {
            runCatching { PayloadEngine.parseManifestIfPresent(sourceFile) }.getOrNull()
        } else null
        val isStandaloneZip = desaInfo == null && payloadOnlyInfo == null && isZipMagicAtFile(sourceFile, 0L)

        val containerKind = when {
            desaInfo != null -> "DESA Container (v${desaInfo.version}, секций: ${desaInfo.partCount})"
            payloadOnlyInfo != null -> "CrAU Android OTA (v${payloadOnlyInfo.fileFormatVersion}, разделов: ${payloadOnlyInfo.partitions.size})"
            isStandaloneZip -> "ZIP-архив"
            manifestPartsHint.isNotEmpty() -> "Контейнер прошивки (${manifestPartsHint.size} секц.)"
            else -> "Сырой образ (.bin / .img)"
        }

        data class SegmentSpec(
            val index: Int,
            val name: String,
            val offset: Long,
            val size: Long,
            val isZipHint: Boolean
        )

        val segments: List<SegmentSpec> = when {
            desaInfo != null -> desaInfo.entries.map { e ->
                SegmentSpec(
                    index = e.index,
                    name = e.fileName,
                    offset = e.offset,
                    size = e.size,
                    isZipHint = e.isZip
                )
            }
            manifestPartsHint.isNotEmpty() -> manifestPartsHint.mapIndexed { idx, p ->
                SegmentSpec(
                    index = idx,
                    name = p.name,
                    offset = p.offset,
                    size = p.size,
                    isZipHint = p.isZipSection || p.name.endsWith(".zip", ignoreCase = true)
                )
            }
            isStandaloneZip -> listOf(
                SegmentSpec(0, displayName, 0L, fileLen, isZipHint = true)
            )
            else -> listOf(
                SegmentSpec(0, displayName, 0L, fileLen, isZipHint = false)
            )
        }

        val partReports = mutableListOf<FullUnpackPartReport>()
        val payloadPartitions = mutableListOf<FullUnpackPayloadPartition>()
        val discoveredExt4Files = linkedMapOf<String, File>() // absolutePath -> File
        var autosarFile: File? = null
        var autosarRelPath: String? = null

        val totalUnpackBytes = segments.sumOf { it.size.coerceAtLeast(1L) }.coerceAtLeast(1L)
        var cumulativeWeight = 0L

        RandomAccessFile(sourceFile, "r").use { raf ->
            val buf = ByteArray(STREAM_CHUNK_SIZE)

            for (seg in segments) {
                currentCoroutineContext().ensureActive()
                val clampedSize = minOf(seg.size, (fileLen - seg.offset).coerceAtLeast(0L))
                val baseStartFrac = 0.03f + 0.67f * (cumulativeWeight.toFloat() / totalUnpackBytes.toFloat())
                val segSpanFrac = 0.67f * (clampedSize.coerceAtLeast(1L).toFloat() / totalUnpackBytes.toFloat())

                val isZip = seg.isZipHint || (clampedSize >= 22L && isZipMagicAtRaf(raf, seg.offset))
                val isDirectCrAu = !isZip && clampedSize >= 24L && isCrAuMagicAtRaf(raf, seg.offset)

                if (isZip) {
                    onProgress(baseStartFrac, "Чтение оглавления ${seg.name}…")
                    val cdEntries = runCatching {
                        ZipSectionReader.listEntries(raf, seg.offset, clampedSize)
                    }.getOrDefault(emptyList())

                    val hasPayloadEntry = cdEntries.any {
                        it.fileName.substringAfterLast('/').equals("payload.bin", ignoreCase = true)
                    }
                    val partFolderName = if (hasPayloadEntry) {
                        "part_${seg.index}_payload"
                    } else {
                        "part_${seg.index}"
                    }
                    val partDir = File(unpackedRoot, partFolderName).apply { mkdirs() }
                    val unpackedRelPaths = mutableListOf<String>()
                    val encryptedRelPaths = mutableListOf<String>()

                    var payloadEntry: ZipSectionEntry? = null
                    val regularEntries = mutableListOf<ZipSectionEntry>()
                    for (entry in cdEntries) {
                        if (entry.isEncrypted || FirmwareEngine.looksEncryptedByName(entry.fileName)) {
                            encryptedRelPaths.add("$partFolderName/${entry.fileName.trimStart('/')}")
                            continue
                        }
                        if (entry.fileName.substringAfterLast('/').equals("payload.bin", ignoreCase = true) && payloadEntry == null) {
                            payloadEntry = entry
                        } else {
                            regularEntries.add(entry)
                        }
                    }

                    val regularSpan = if (payloadEntry != null) segSpanFrac * 0.15f else segSpanFrac
                    val payloadSpan = if (payloadEntry != null) segSpanFrac * 0.85f else 0f

                    val regTotal = regularEntries.size.coerceAtLeast(1)
                    regularEntries.forEachIndexed { eIdx, ze ->
                        currentCoroutineContext().ensureActive()
                        val targetOut = resolveSafeChildFile(partDir, ze.fileName)
                        if (targetOut != null) {
                            targetOut.parentFile?.mkdirs()
                            ZipSectionReader.openEntryInputStreamFromRaf(raf, seg.offset, clampedSize, ze) { input ->
                                targetOut.outputStream().use { out ->
                                    while (true) {
                                        val r = input.read(buf)
                                        if (r <= 0) break
                                        out.write(buf, 0, r)
                                    }
                                }
                            }
                            val rel = "$partFolderName/${ze.fileName.trimStart('/')}"
                            unpackedRelPaths.add(rel)

                            val baseLower = targetOut.name.lowercase(Locale.US)
                            if (autosarFile == null &&
                                (baseLower == "autosar.bin" || (baseLower.contains("autosar") && baseLower.endsWith(".bin")))
                            ) {
                                autosarFile = targetOut
                                autosarRelPath = rel
                            }
                            if ((baseLower.endsWith(".img") || baseLower.endsWith(".bin")) &&
                                !Ext4Engine.isSparseImage(targetOut) &&
                                runCatching { Ext4Engine.isExt4Image(targetOut) }.getOrDefault(false) &&
                                FirmwareEngine.classifyUnopenableAsExt4OrBootReason(targetOut) == null
                            ) {
                                discoveredExt4Files[targetOut.absolutePath] = targetOut
                            }
                        }
                        val frac = baseStartFrac + regularSpan * ((eIdx + 1).toFloat() / regTotal.toFloat())
                        onProgress(frac.coerceIn(0.03f, 0.72f), "Распаковка ${seg.name}: ${ze.displayName}…")
                    }

                    if (payloadEntry != null) {
                        val tmpPayloadFile = File(partDir, ".payload_tmp.bin")
                        try {
                            onProgress(
                                (baseStartFrac + regularSpan).coerceIn(0.03f, 0.72f),
                                "Извлечение payload.bin из ${seg.name}…"
                            )
                            val expectedPayloadBytes = payloadEntry.uncompressedSize.coerceAtLeast(1L)
                            var copiedPayload = 0L
                            var lastReport = 0L

                            ZipSectionReader.openEntryInputStreamFromRaf(raf, seg.offset, clampedSize, payloadEntry) { input ->
                                tmpPayloadFile.outputStream().use { out ->
                                    while (true) {
                                        val r = input.read(buf)
                                        if (r <= 0) break
                                        out.write(buf, 0, r)
                                        copiedPayload += r.toLong()
                                        if (copiedPayload - lastReport >= 4L * 1024L * 1024L) {
                                            lastReport = copiedPayload
                                            val copyRatio = (copiedPayload.toFloat() / expectedPayloadBytes.toFloat()).coerceIn(0f, 1f)
                                            val frac = baseStartFrac + regularSpan + payloadSpan * 0.35f * copyRatio
                                            val mb = copiedPayload / (1024L * 1024L)
                                            onProgress(frac.coerceIn(0.03f, 0.72f), "Извлечение payload.bin ($mb МБ)…")
                                        }
                                    }
                                }
                            }

                            currentCoroutineContext().ensureActive()
                            val extractedImages = unpackPayloadFileToDir(
                                payloadFile = tmpPayloadFile,
                                outDir = partDir,
                                partFolderName = partFolderName,
                                baseFrac = baseStartFrac + regularSpan + payloadSpan * 0.35f,
                                spanFrac = payloadSpan * 0.65f,
                                onProgress = onProgress
                            )
                            for ((relImg, imgFile, partMeta) in extractedImages) {
                                unpackedRelPaths.add(relImg)
                                payloadPartitions.add(partMeta)
                                if (partMeta.fsType == "EXT4") {
                                    discoveredExt4Files[imgFile.absolutePath] = imgFile
                                }
                            }
                        } finally {
                            if (tmpPayloadFile.exists()) {
                                tmpPayloadFile.delete()
                            }
                        }
                    }

                    val cappedList = unpackedRelPaths.take(JSON_FILES_LIST_CAP)
                    val zipFailedOrEmpty = cdEntries.isEmpty() && clampedSize > 22L
                    val hasEnc = encryptedRelPaths.isNotEmpty() || FirmwareEngine.looksEncryptedByName(seg.name)
                    val unextractedNote = when {
                        hasEnc -> "Зашифрованных записей в ZIP: ${encryptedRelPaths.size} (пропущены, не распакованы)"
                        zipFailedOrEmpty -> "ZIP-оглавление недоступно или зашифровано — файлы не распакованы"
                        else -> null
                    }
                    partReports.add(
                        FullUnpackPartReport(
                            index = seg.index,
                            name = seg.name,
                            sizeBytes = clampedSize,
                            outputDir = partFolderName,
                            unpackedFiles = cappedList,
                            unpackedFilesCount = unpackedRelPaths.size,
                            truncated = unpackedRelPaths.size > JSON_FILES_LIST_CAP,
                            encryptedFiles = encryptedRelPaths.take(JSON_FILES_LIST_CAP),
                            isEncryptedSection = hasEnc,
                            isUnextractedSection = hasEnc || zipFailedOrEmpty,
                            unextractedNote = unextractedNote
                        )
                    )
                } else if (isDirectCrAu) {
                    val partFolderName = "part_${seg.index}_payload"
                    val partDir = File(unpackedRoot, partFolderName).apply { mkdirs() }
                    val tmpPayload = if (seg.offset == 0L && clampedSize == fileLen) {
                        sourceFile
                    } else {
                        File(partDir, ".payload_tmp.bin").also { outF ->
                            copyRafRangeToFile(raf, seg.offset, clampedSize, outF, buf) { copied ->
                                val ratio = (copied.toFloat() / clampedSize.coerceAtLeast(1L).toFloat()).coerceIn(0f, 1f)
                                onProgress(
                                    (baseStartFrac + segSpanFrac * 0.35f * ratio).coerceIn(0.03f, 0.72f),
                                    "Подготовка payload (${seg.name})…"
                                )
                            }
                        }
                    }

                    val unpackedRelPaths = mutableListOf<String>()
                    try {
                        val extractedImages = unpackPayloadFileToDir(
                            payloadFile = tmpPayload,
                            outDir = partDir,
                            partFolderName = partFolderName,
                            baseFrac = baseStartFrac + segSpanFrac * 0.35f,
                            spanFrac = segSpanFrac * 0.65f,
                            onProgress = onProgress
                        )
                        for ((relImg, imgFile, partMeta) in extractedImages) {
                            unpackedRelPaths.add(relImg)
                            payloadPartitions.add(partMeta)
                            if (partMeta.fsType == "EXT4") {
                                discoveredExt4Files[imgFile.absolutePath] = imgFile
                            }
                        }
                    } finally {
                        if (tmpPayload != sourceFile && tmpPayload.exists()) {
                            tmpPayload.delete()
                        }
                    }

                    partReports.add(
                        FullUnpackPartReport(
                            index = seg.index,
                            name = seg.name,
                            sizeBytes = clampedSize,
                            outputDir = partFolderName,
                            unpackedFiles = unpackedRelPaths.take(JSON_FILES_LIST_CAP),
                            unpackedFilesCount = unpackedRelPaths.size,
                            truncated = unpackedRelPaths.size > JSON_FILES_LIST_CAP
                        )
                    )
                } else {
                    // Сырая бинарная часть (например, part_2/desa_part_2.bin или part_4/desa_part_4.bin)
                    val partFolderName = "part_${seg.index}"
                    val partDir = File(unpackedRoot, partFolderName).apply { mkdirs() }
                    val safeName = seg.name.substringAfterLast('/').ifBlank { "part_${seg.index}.bin" }
                    val destFile = File(partDir, safeName)

                    onProgress(baseStartFrac, "Сохранение ${seg.name}…")
                    copyRafRangeToFile(raf, seg.offset, clampedSize, destFile, buf) { copied ->
                        val ratio = (copied.toFloat() / clampedSize.coerceAtLeast(1L).toFloat()).coerceIn(0f, 1f)
                        onProgress(
                            (baseStartFrac + segSpanFrac * ratio).coerceIn(0.03f, 0.72f),
                            "Сохранение $partFolderName/$safeName…"
                        )
                    }

                    val relPath = "$partFolderName/$safeName"
                    val unopenableReason = FirmwareEngine.classifyUnopenableAsExt4OrBootReason(destFile)
                    val isPlainExt4 = unopenableReason == null &&
                        !Ext4Engine.isSparseImage(destFile) &&
                        runCatching { Ext4Engine.isExt4Image(destFile) }.getOrDefault(false)
                    if (isPlainExt4) {
                        discoveredExt4Files[destFile.absolutePath] = destFile
                    }
                    if (autosarFile == null && safeName.lowercase(Locale.US).contains("autosar")) {
                        autosarFile = destFile
                        autosarRelPath = relPath
                    }
                    val isRawEncrypted = FirmwareEngine.looksEncryptedByName(safeName) ||
                        runCatching {
                            RandomAccessFile(destFile, "r").use { destRaf ->
                                FirmwareEngine.detectSectionEncrypted(destRaf, 0L, destFile.length(), safeName, false)
                            }
                        }.getOrDefault(false)
                    val isRawUnextracted = unopenableReason != null

                    partReports.add(
                        FullUnpackPartReport(
                            index = seg.index,
                            name = seg.name,
                            sizeBytes = clampedSize,
                            outputDir = partFolderName,
                            unpackedFiles = listOf(relPath),
                            unpackedFilesCount = 1,
                            truncated = false,
                            isEncryptedSection = isRawEncrypted,
                            isUnextractedSection = isRawUnextracted,
                            unextractedNote = unopenableReason
                        )
                    )
                }

                cumulativeWeight += clampedSize.coerceAtLeast(1L)
            }
        }

        // Этап 2: Поиск и анализ строк AUTOSAR.bin (72% -> 82%)
        currentCoroutineContext().ensureActive()
        onProgress(0.73f, "Поиск ключевых ASCII-строк в AUTOSAR.bin…")
        if (autosarFile == null) {
            autosarFile = findAutosarBinaryRecursive(unpackedRoot)
            autosarRelPath = autosarFile?.relativeTo(unpackedRoot)?.invariantSeparatorsPath
        }
        val (autosarStrings, autosarTotalMatched) = autosarFile?.let { f ->
            extractAutosarStrings(f)
        } ?: (emptyList<String>() to 0)

        // Этап 3: Сканирование ФС всех найденных EXT4-образов (82% -> 96%)
        currentCoroutineContext().ensureActive()
        onProgress(0.82f, "Сканирование файловых систем EXT4 (${discoveredExt4Files.size})…")
        val ext4Images = discoveredExt4Files.values.sortedBy { it.name.lowercase(Locale.US) }
        val highlights = scanExt4Highlights(ext4Images) { status, subFrac ->
            val overall = 0.82f + 0.14f * subFrac.coerceIn(0f, 1f)
            onProgress(overall, status)
        }

        // Этап 4: Сохранение компактного JSON workspace/full_unpack_summary.json (96% -> 100%)
        currentCoroutineContext().ensureActive()
        onProgress(0.97f, "Сохранение full_unpack_summary.json…")
        val durationMs = (System.currentTimeMillis() - startedMs).coerceAtLeast(1L)
        val isoNow = SimpleDateFormat("yyyy-MM-dd'T'HH:mm:ss'Z'", Locale.US).apply {
            timeZone = TimeZone.getTimeZone("UTC")
        }.format(Date())

        val summary = FullUnpackSummary(
            sourceFileName = displayName,
            sourceSizeBytes = fileLen,
            containerKind = containerKind,
            unpackedAllDir = unpackedRoot.absolutePath,
            reportFilePath = summaryOutFile.absolutePath,
            generatedAtIso = isoNow,
            durationMs = durationMs,
            parts = partReports,
            payloadPartitions = payloadPartitions,
            autosarSourceFile = autosarRelPath,
            autosarStrings = autosarStrings,
            autosarStringsTotalMatched = autosarTotalMatched,
            systemAndVendorHighlights = highlights
        )

        val jsonText = serializeSummaryJson(summary)
        summaryOutFile.writeText(jsonText, StandardCharsets.UTF_8)
        onProgress(1.0f, "Готово: ${summaryOutFile.name}")
        return summary
    }

    private suspend fun unpackPayloadFileToDir(
        payloadFile: File,
        outDir: File,
        partFolderName: String,
        baseFrac: Float,
        spanFrac: Float,
        onProgress: (Float, String) -> Unit
    ): List<Triple<String, File, FullUnpackPayloadPartition>> {
        val manifestInfo = PayloadEngine.parseManifestIfPresent(payloadFile) ?: return emptyList()
        val partitions = manifestInfo.partitions
        if (partitions.isEmpty()) return emptyList()

        val results = mutableListOf<Triple<String, File, FullUnpackPayloadPartition>>()
        val totalWeight = partitions.sumOf { it.sizeBytes.coerceAtLeast(64L * 1024L) }.coerceAtLeast(1L)
        var doneWeight = 0L

        for (p in partitions) {
            currentCoroutineContext().ensureActive()
            val pWeight = p.sizeBytes.coerceAtLeast(64L * 1024L)
            val pStartFrac = baseFrac + spanFrac * (doneWeight.toFloat() / totalWeight.toFloat())
            val pSpanFrac = spanFrac * (pWeight.toFloat() / totalWeight.toFloat())

            val safeImgName = sanitizeFileName(p.imgFileName)
            val outImgFile = File(outDir, safeImgName)
            val relPath = "$partFolderName/$safeImgName"

            var shaMatched: Boolean? = null
            var errNote: String? = null
            var actualSize = p.sizeBytes

            try {
                val res = PayloadEngine.extractPartitionToFile(
                    payloadFile = payloadFile,
                    dataOffset = manifestInfo.dataOffset,
                    partition = p,
                    blockSize = manifestInfo.blockSize,
                    outImgFile = outImgFile
                ) { subFrac ->
                    val overall = (pStartFrac + pSpanFrac * subFrac).coerceIn(0.03f, 0.74f)
                    onProgress(overall, "Распаковка payload.bin → $safeImgName (${(subFrac * 100).toInt()}%)…")
                }
                shaMatched = res.sha256Matched
                if (outImgFile.exists() && outImgFile.length() > 0L) {
                    actualSize = outImgFile.length()
                }
            } catch (e: Throwable) {
                if (e is CancellationException) throw e
                errNote = e.message ?: "Ошибка распаковки ${p.name}"
            }

            val fsType = if (outImgFile.exists() && outImgFile.length() > 0L) {
                detectImageFsType(outImgFile)
            } else {
                "Unknown"
            }
            val isPartitionUnextractedOrEncrypted = errNote != null || fsType == "Unknown" ||
                (fsType != "EXT4" && fsType != "Android Boot" && fsType != "DTB")

            results.add(
                Triple(
                    relPath,
                    outImgFile,
                    FullUnpackPayloadPartition(
                        name = p.name,
                        imgFileName = safeImgName,
                        sizeBytes = actualSize,
                        fsType = fsType,
                        sha256Matched = shaMatched,
                        errorNote = errNote,
                        isEncryptedOrUnextracted = isPartitionUnextractedOrEncrypted
                    )
                )
            )
            doneWeight += pWeight
        }
        return results
    }

    fun detectImageFsType(imgFile: File): String {
        if (!imgFile.exists() || imgFile.length() < 4L) return "Unknown"
        if (!Ext4Engine.isSparseImage(imgFile) && runCatching { Ext4Engine.isExt4Image(imgFile) }.getOrDefault(false)) {
            return "EXT4"
        }
        if (isAndroidBootOrVendorBoot(imgFile)) {
            return "Android Boot"
        }
        if (isDtbOrDtboImage(imgFile)) {
            return "DTB"
        }
        return "Unknown"
    }

    private fun isAndroidBootOrVendorBoot(file: File): Boolean {
        if (BootImgEngine.isBootImage(file)) return true
        if (file.length() < 8L) return false
        return runCatching {
            RandomAccessFile(file, "r").use { raf ->
                val hdr = ByteArray(8)
                raf.seek(0L)
                raf.readFully(hdr)
                String(hdr, StandardCharsets.US_ASCII) == "VNDRBOOT"
            }
        }.getOrDefault(false)
    }

    private fun isDtbOrDtboImage(file: File): Boolean {
        if (file.length() < 16L) return false
        return runCatching {
            RandomAccessFile(file, "r").use { raf ->
                val probeLen = minOf(file.length(), 64L * 1024L).toInt()
                val buf = ByteArray(probeLen)
                raf.seek(0L)
                var total = 0
                while (total < probeLen) {
                    val r = raf.read(buf, total, probeLen - total)
                    if (r <= 0) break
                    total += r
                }
                if (total < 16) return@use false

                // 1. Стандартный FDT header magic 0xD00DFEED (big-endian) в начале
                if (hasFdtHeaderAt(buf, total, 0)) return@use true
                // 2. Android DTBO table header magic 0xD7B7AB1E (big-endian) в начале
                if (hasDtboHeaderAt(buf, total, 0)) return@use true

                // 3. Для файлов dtb/dtbo допускаем смещённый FDT внутри первых 64 КБ (4-байтовое выравнивание)
                val lowerName = file.name.lowercase(Locale.US)
                if (lowerName.contains("dtb")) {
                    var pos = 4
                    while (pos + 40 <= total) {
                        if (hasFdtHeaderAt(buf, total, pos) || hasDtboHeaderAt(buf, total, pos)) {
                            return@use true
                        }
                        pos += 4
                    }
                }
                false
            }
        }.getOrDefault(false)
    }

    private fun hasFdtHeaderAt(buf: ByteArray, len: Int, off: Int): Boolean {
        if (off + 40 > len) return false
        if (buf[off] != 0xD0.toByte() ||
            buf[off + 1] != 0x0D.toByte() ||
            buf[off + 2] != 0xFE.toByte() ||
            buf[off + 3] != 0xED.toByte()
        ) return false
        val totalSize = readU32BE(buf, off + 4)
        return totalSize in 40L..64L * 1024L * 1024L
    }

    private fun hasDtboHeaderAt(buf: ByteArray, len: Int, off: Int): Boolean {
        if (off + 32 > len) return false
        if (buf[off] != 0xD7.toByte() ||
            buf[off + 1] != 0xB7.toByte() ||
            buf[off + 2] != 0xAB.toByte() ||
            buf[off + 3] != 0x1E.toByte()
        ) return false
        val headerSize = readU32BE(buf, off + 8)
        return headerSize >= 32L
    }

    suspend fun extractAutosarStrings(autosarFile: File): Pair<List<String>, Int> {
        if (!autosarFile.exists() || !autosarFile.isFile || autosarFile.length() == 0L) {
            return emptyList<String>() to 0
        }

        val candidates = LinkedHashMap<String, Int>()
        val runBuf = StringBuilder(256)
        var runTooLong = false
        val ioBuf = ByteArray(256 * 1024)

        fun flushRun() {
            if (!runTooLong && runBuf.length >= 5) {
                val str = runBuf.toString().trim()
                if (str.length in 5..80 && !candidates.containsKey(str)) {
                    val score = scoreAutosarString(str)
                    if (score > 0 && candidates.size < AUTOSAR_CANDIDATE_CAP) {
                        candidates[str] = score
                    }
                }
            }
            runBuf.setLength(0)
            runTooLong = false
        }

        FileInputStream(autosarFile).use { fis ->
            while (true) {
                currentCoroutineContext().ensureActive()
                val read = fis.read(ioBuf)
                if (read <= 0) break
                for (i in 0 until read) {
                    val b = ioBuf[i].toInt() and 0xFF
                    if (b in 0x20..0x7E) {
                        if (!runTooLong) {
                            if (runBuf.length < 160) {
                                runBuf.append(b.toChar())
                            } else {
                                runTooLong = true
                            }
                        }
                    } else {
                        flushRun()
                    }
                }
            }
            flushRun()
        }

        val totalUnique = candidates.size
        val selected = if (candidates.size <= AUTOSAR_MAX_STRINGS) {
            candidates.keys.toList()
        } else {
            candidates.entries
                .sortedWith(compareByDescending<Map.Entry<String, Int>> { it.value }.thenBy { it.key.length })
                .take(AUTOSAR_MAX_STRINGS)
                .map { it.key }
        }
        return selected to totalUnique
    }

    internal fun scoreAutosarString(text: String): Int {
        if (text.length !in 5..80) return 0
        val low = text.lowercase(Locale.US)
        if (NOISY_AUTOSAR_FRAGMENTS.any { low.contains(it) }) return 0
        val matched = findKeywordMatches(
            text = text,
            keywords = AUTOSAR_KEYWORDS,
            shortBoundaryTerms = SHORT_BOUNDARY_KEYWORDS,
            stripLibPrefix = false,
            allowEboPrefix = false
        )
        if (matched.isEmpty()) return 0
        val onlyNoisyShort = matched.all { it in setOf("can", "acc", "park") }
        if (onlyNoisyShort) {
            // Пропускаем разговорные строки в нижнем регистре с одиночным "can"/"acc"/"park"
            if (text.count { it == ' ' } >= 2 && text.indexOf('_') < 0) return 0
            if (matched == listOf("can") && !text.contains("CAN") && text.indexOf('_') < 0) return 0
        }
        var score = matched.size * 10
        for (kw in matched) {
            if (kw in HIGH_PRIORITY_AUTOSAR_TERMS) score += 5
        }
        return score
    }

    private suspend fun scanExt4Highlights(
        ext4Files: List<File>,
        onProgress: (String, Float) -> Unit
    ): FullUnpackExt4Highlights {
        if (ext4Files.isEmpty()) {
            return FullUnpackExt4Highlights(
                scannedExt4Images = emptyList(),
                customRootDirs = emptyList(),
                customRootDirsCount = 0,
                specialAssetsAndConfigs = emptyList(),
                specialAssetsAndConfigsCount = 0,
                automotiveBinariesAndLibs = emptyList(),
                automotiveBinariesAndLibsCount = 0
            )
        }

        val scannedNames = mutableListOf<String>()
        val customRootPaths = mutableListOf<String>()
        val specialAssetPaths = mutableListOf<String>()
        val autoBinLibPaths = mutableListOf<String>()

        val totalImages = ext4Files.size.coerceAtLeast(1)
        ext4Files.forEachIndexed { idx, imgFile ->
            currentCoroutineContext().ensureActive()
            val imgName = imgFile.name
            val baseFrac = idx.toFloat() / totalImages.toFloat()
            onProgress("Сканирование EXT4 $imgName…", baseFrac)

            val sb = runCatching { Ext4Engine.parseSuperblock(imgFile) }.getOrNull() ?: return@forEachIndexed
            scannedNames.add(imgName)

            val entries = runCatching {
                Ext4Engine.walkAllFiles(imgFile, sb, roots = listOf("/")) { _, _ -> }
            }.getOrDefault(emptyList())

            val imgStem = imgName.substringBeforeLast('.').lowercase(Locale.US)
            val isDedicatedCustomPartition = imgStem in CUSTOM_ROOT_NAMES ||
                sb.volumeName.trim().lowercase(Locale.US) in CUSTOM_ROOT_NAMES

            for (entry in entries) {
                currentCoroutineContext().ensureActive()
                val fullPath = entry.fullPath
                val lowerPath = fullPath.lowercase(Locale.US)
                val fileName = entry.name
                val lowerFile = fileName.lowercase(Locale.US)
                val displayEntry = "$imgName:$fullPath"

                // a) Файлы в корневых нестандартных папках (/oem, /preload, /product, /odm, /car, /hmi)
                val firstSeg = lowerPath.trimStart('/').substringBefore('/')
                val secondSeg = lowerPath.trimStart('/').substringAfter('/', "").substringBefore('/')
                val inCustomRoot = isDedicatedCustomPartition ||
                    firstSeg in CUSTOM_ROOT_NAMES ||
                    (firstSeg == "system" && secondSeg in setOf("oem", "preload", "car", "hmi")) ||
                    (firstSeg == "vendor" && secondSeg in setOf("car", "hmi"))
                if (inCustomRoot) {
                    customRootPaths.add(displayEntry)
                }

                // b) Файлы .kzb, .pak, .qnx, .cfg, .ini, .json (кроме стандартных Android-конфигов)
                val ext = lowerFile.substringAfterLast('.', "")
                if (ext in ALWAYS_KEEP_EXTS) {
                    specialAssetPaths.add(displayEntry)
                } else if (ext in CONFIG_EXTS && !isStandardAndroidConfig(lowerPath, lowerFile, fullPath)) {
                    specialAssetPaths.add(displayEntry)
                }

                // c) Бинарники и библиотеки (.so, файлы в /bin/), с ключевыми словами в имени
                val isBinOrLib = lowerFile.endsWith(".so") ||
                    lowerPath.contains("/bin/") ||
                    lowerPath.contains("/xbin/") ||
                    lowerPath.contains("/sbin/")
                if (isBinOrLib && matchesAutomotiveBinOrLibName(fileName)) {
                    autoBinLibPaths.add(displayEntry)
                }
            }
        }

        val sortedCustom = customRootPaths.distinct().sorted()
        val sortedSpecial = specialAssetPaths.distinct().sorted()
        val sortedBinLibs = autoBinLibPaths.distinct().sorted()

        return FullUnpackExt4Highlights(
            scannedExt4Images = scannedNames,
            customRootDirs = sortedCustom.take(JSON_HIGHLIGHTS_CAP),
            customRootDirsCount = sortedCustom.size,
            specialAssetsAndConfigs = sortedSpecial.take(JSON_HIGHLIGHTS_CAP),
            specialAssetsAndConfigsCount = sortedSpecial.size,
            automotiveBinariesAndLibs = sortedBinLibs.take(JSON_HIGHLIGHTS_CAP),
            automotiveBinariesAndLibsCount = sortedBinLibs.size
        )
    }

    internal fun isStandardAndroidConfig(lowerPath: String, lowerFileName: String, originalPath: String): Boolean {
        // Системные permission/vintf/selinux дескрипторы Android отфильтровываются первыми,
        // если в них нет явных OEM/VAG/Desay маркеров (svadapter, generalcarservice, 2q0980653 и др.)
        val isPermissionOrFrameworkDescriptor = lowerPath.contains("/permissions/") ||
            lowerPath.contains("/sysconfig/") ||
            lowerPath.contains("/vintf/") ||
            lowerPath.contains("/selinux/") ||
            lowerFileName.startsWith("privapp-permissions") ||
            lowerFileName.startsWith("android.hardware.") ||
            lowerFileName.startsWith("android.software.") ||
            lowerFileName.startsWith("android.frameworks.") ||
            lowerFileName.startsWith("com.android.") ||
            lowerFileName == "platform.xml"
        if (isPermissionOrFrameworkDescriptor) {
            return STRICT_OEM_CONFIG_MARKERS.none { lowerPath.contains(it) }
        }

        // Если путь содержит явные маркеры авто/VAG/HMI/Kanzi/Desay — не отбрасываем
        val autoHits = findKeywordMatches(
            text = originalPath,
            keywords = BIN_LIB_KEYWORDS + listOf("oem", "preload", "qnx", "cluster", "automotive"),
            shortBoundaryTerms = SHORT_BIN_LIB_KEYWORDS + setOf("oem", "qnx"),
            stripLibPrefix = false,
            allowEboPrefix = false
        )
        if (autoHits.isNotEmpty()) return false

        if (lowerFileName in STOCK_ANDROID_CONFIG_FILE_NAMES) return true
        if (STOCK_ANDROID_CONFIG_PATH_MARKERS.any { lowerPath.contains(it) }) return true
        return false
    }

    internal fun matchesAutomotiveBinOrLibName(fileName: String): Boolean {
        return findKeywordMatches(
            text = fileName,
            keywords = BIN_LIB_KEYWORDS,
            shortBoundaryTerms = SHORT_BIN_LIB_KEYWORDS,
            stripLibPrefix = true,
            allowEboPrefix = true
        ).isNotEmpty()
    }

    private fun findKeywordMatches(
        text: String,
        keywords: List<String>,
        shortBoundaryTerms: Set<String>,
        stripLibPrefix: Boolean,
        allowEboPrefix: Boolean
    ): List<String> {
        if (text.isBlank()) return emptyList()
        val found = LinkedHashSet<String>()
        val candidates = if (stripLibPrefix && text.startsWith("lib", ignoreCase = true) && text.length > 5) {
            listOf(text, text.substring(3))
        } else {
            listOf(text)
        }

        for (candidate in candidates) {
            val lower = candidate.lowercase(Locale.US)
            if (allowEboPrefix && lower.startsWith("ebo")) {
                found.add("ebo")
            }
            for (term in keywords) {
                if (term in found) continue
                if (term !in shortBoundaryTerms) {
                    if (lower.contains(term)) {
                        found.add(term)
                    }
                    continue
                }
                var searchFrom = 0
                while (searchFrom <= candidate.length - term.length) {
                    val idx = lower.indexOf(term, searchFrom)
                    if (idx < 0) break
                    val end = idx + term.length

                    val startOk = idx == 0 ||
                        !candidate[idx - 1].isLetterOrDigit() ||
                        (candidate[idx].isUpperCase() && candidate[idx - 1].isLowerCase())

                    val endOk = end == candidate.length ||
                        !candidate[end].isLetterOrDigit() ||
                        (candidate[end].isUpperCase() && !candidate[end - 1].isUpperCase())

                    if (startOk && endOk) {
                        found.add(term)
                        break
                    }
                    searchFrom = idx + 1
                }
            }
            for (compound in KNOWN_AUTO_COMPOUNDS) {
                if (lower.contains(compound)) {
                    for (kw in keywords) {
                        if (compound.contains(kw)) found.add(kw)
                    }
                }
            }
        }
        return found.toList()
    }

    fun serializeSummaryJson(summary: FullUnpackSummary): String {
        val sb = StringBuilder(8192)
        sb.append("{\n")
        sb.append("  \"schemaVersion\": 1,\n")
        sb.append("  \"sourceFileName\": \"").append(escapeJson(summary.sourceFileName)).append("\",\n")
        sb.append("  \"sourceSizeBytes\": ").append(summary.sourceSizeBytes).append(",\n")
        sb.append("  \"containerKind\": \"").append(escapeJson(summary.containerKind)).append("\",\n")
        sb.append("  \"unpackedAllDir\": \"").append(escapeJson(summary.unpackedAllDir)).append("\",\n")
        sb.append("  \"generatedAtIso\": \"").append(escapeJson(summary.generatedAtIso)).append("\",\n")
        sb.append("  \"durationMs\": ").append(summary.durationMs).append(",\n")

        sb.append("  \"parts\": [\n")
        summary.parts.forEachIndexed { idx, p ->
            val comma = if (idx < summary.parts.lastIndex) "," else ""
            sb.append("    {\n")
            sb.append("      \"index\": ").append(p.index).append(",\n")
            sb.append("      \"name\": \"").append(escapeJson(p.name)).append("\",\n")
            sb.append("      \"sizeBytes\": ").append(p.sizeBytes).append(",\n")
            sb.append("      \"outputDir\": \"").append(escapeJson(p.outputDir)).append("\",\n")
            sb.append("      \"unpackedFilesCount\": ").append(p.unpackedFilesCount).append(",\n")
            if (p.truncated) sb.append("      \"truncated\": true,\n")
            if (p.isEncryptedSection) sb.append("      \"isEncryptedSection\": true,\n")
            if (p.isUnextractedSection) sb.append("      \"isUnextractedSection\": true,\n")
            p.unextractedNote?.let { note ->
                sb.append("      \"unextractedNote\": \"").append(escapeJson(note)).append("\",\n")
            }
            if (p.encryptedFiles.isNotEmpty()) {
                sb.append("      \"encryptedFiles\": ")
                appendJsonStringArray(sb, p.encryptedFiles, "      ")
                sb.append(",\n")
            }
            sb.append("      \"unpackedFiles\": ")
            appendJsonStringArray(sb, p.unpackedFiles, "      ")
            sb.append('\n')
            sb.append("    }").append(comma).append('\n')
        }
        sb.append("  ],\n")

        sb.append("  \"payloadPartitions\": [\n")
        summary.payloadPartitions.forEachIndexed { idx, pp ->
            val comma = if (idx < summary.payloadPartitions.lastIndex) "," else ""
            sb.append("    {\n")
            sb.append("      \"name\": \"").append(escapeJson(pp.name)).append("\",\n")
            sb.append("      \"imgFileName\": \"").append(escapeJson(pp.imgFileName)).append("\",\n")
            sb.append("      \"sizeBytes\": ").append(pp.sizeBytes).append(",\n")
            sb.append("      \"fsType\": \"").append(escapeJson(pp.fsType)).append("\"")
            if (pp.isEncryptedOrUnextracted) {
                sb.append(",\n      \"isEncryptedOrUnextracted\": true")
            }
            pp.sha256Matched?.let {
                sb.append(",\n      \"sha256Matched\": ").append(it)
            }
            pp.errorNote?.let {
                sb.append(",\n      \"errorNote\": \"").append(escapeJson(it)).append("\"")
            }
            sb.append("\n    }").append(comma).append('\n')
        }
        sb.append("  ],\n")

        sb.append("  \"autosarStrings\": {\n")
        val srcJson = summary.autosarSourceFile?.let { "\"${escapeJson(it)}\"" } ?: "null"
        sb.append("    \"sourceFile\": ").append(srcJson).append(",\n")
        sb.append("    \"totalUniqueMatched\": ").append(summary.autosarStringsTotalMatched).append(",\n")
        sb.append("    \"returnedCount\": ").append(summary.autosarStrings.size).append(",\n")
        sb.append("    \"strings\": ")
        appendJsonStringArray(sb, summary.autosarStrings, "    ")
        sb.append('\n')
        sb.append("  },\n")

        val hl = summary.systemAndVendorHighlights
        sb.append("  \"systemAndVendorHighlights\": {\n")
        sb.append("    \"scannedExt4Images\": ")
        appendJsonStringArray(sb, hl.scannedExt4Images, "    ")
        sb.append(",\n")
        sb.append("    \"customRootDirsCount\": ").append(hl.customRootDirsCount).append(",\n")
        sb.append("    \"customRootDirs\": ")
        appendJsonStringArray(sb, hl.customRootDirs, "    ")
        sb.append(",\n")
        sb.append("    \"specialAssetsAndConfigsCount\": ").append(hl.specialAssetsAndConfigsCount).append(",\n")
        sb.append("    \"specialAssetsAndConfigs\": ")
        appendJsonStringArray(sb, hl.specialAssetsAndConfigs, "    ")
        sb.append(",\n")
        sb.append("    \"automotiveBinariesAndLibsCount\": ").append(hl.automotiveBinariesAndLibsCount).append(",\n")
        sb.append("    \"automotiveBinariesAndLibs\": ")
        appendJsonStringArray(sb, hl.automotiveBinariesAndLibs, "    ")
        sb.append('\n')
        sb.append("  }\n")
        sb.append("}\n")
        return sb.toString()
    }

    private fun appendJsonStringArray(sb: StringBuilder, items: List<String>, indent: String) {
        if (items.isEmpty()) {
            sb.append("[]")
            return
        }
        sb.append("[\n")
        val childIndent = "$indent  "
        items.forEachIndexed { idx, s ->
            val comma = if (idx < items.lastIndex) "," else ""
            sb.append(childIndent).append('"').append(escapeJson(s)).append('"').append(comma).append('\n')
        }
        sb.append(indent).append(']')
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

    private fun findAutosarBinaryRecursive(rootDir: File): File? {
        if (!rootDir.exists()) return null
        val files = rootDir.walkTopDown().filter { it.isFile }.toList()
        return files.firstOrNull { it.name.equals("AUTOSAR.bin", ignoreCase = true) }
            ?: files.firstOrNull {
                val l = it.name.lowercase(Locale.US)
                l.contains("autosar") && l.endsWith(".bin")
            }
    }

    private fun resolveSafeChildFile(baseDir: File, relativeEntryPath: String): File? {
        val cleaned = relativeEntryPath.replace('\\', '/').trimStart('/')
        if (cleaned.isBlank() || cleaned.endsWith("/")) return null
        val target = File(baseDir, cleaned)
        val baseCanon = baseDir.canonicalFile
        val targetCanon = target.canonicalFile
        val basePathWithSep = baseCanon.path.let { if (it.endsWith(File.separator)) it else it + File.separator }
        if (targetCanon.path != baseCanon.path && !targetCanon.path.startsWith(basePathWithSep)) {
            return null
        }
        return target
    }

    private fun sanitizeFileName(raw: String): String {
        val cleaned = raw.replace(Regex("[^a-zA-Z0-9._-]"), "_")
        return cleaned.ifBlank { "partition.img" }
    }

    private suspend fun copyRafRangeToFile(
        raf: RandomAccessFile,
        offset: Long,
        size: Long,
        destFile: File,
        buf: ByteArray,
        onBytesCopied: (Long) -> Unit
    ) {
        destFile.parentFile?.mkdirs()
        raf.seek(offset)
        var remaining = size
        var copied = 0L
        var lastReport = 0L
        destFile.outputStream().use { out ->
            while (remaining > 0L) {
                currentCoroutineContext().ensureActive()
                val toRead = minOf(remaining, buf.size.toLong()).toInt()
                val read = raf.read(buf, 0, toRead)
                if (read <= 0) break
                out.write(buf, 0, read)
                remaining -= read.toLong()
                copied += read.toLong()
                if (copied - lastReport >= 4L * 1024L * 1024L || remaining == 0L) {
                    lastReport = copied
                    onBytesCopied(copied)
                }
            }
        }
    }

    private fun isZipMagicAtFile(file: File, offset: Long): Boolean {
        if (offset < 0L || offset + 4L > file.length()) return false
        return runCatching {
            RandomAccessFile(file, "r").use { raf -> isZipMagicAtRaf(raf, offset) }
        }.getOrDefault(false)
    }

    private fun isZipMagicAtRaf(raf: RandomAccessFile, offset: Long): Boolean {
        if (offset < 0L || offset + 4L > raf.length()) return false
        val magic = ByteArray(4)
        raf.seek(offset)
        val n = raf.read(magic)
        return n == 4 &&
            magic[0] == 0x50.toByte() &&
            magic[1] == 0x4B.toByte() &&
            magic[2] == 0x03.toByte() &&
            magic[3] == 0x04.toByte()
    }

    private fun isCrAuMagicAtRaf(raf: RandomAccessFile, offset: Long): Boolean {
        if (offset < 0L || offset + 4L > raf.length()) return false
        val magic = ByteArray(4)
        raf.seek(offset)
        val n = raf.read(magic)
        return n == 4 && PayloadEngine.isCrAuMagic(magic, 4)
    }

    private fun readU32BE(buf: ByteArray, offset: Int): Long {
        val b0 = buf[offset].toLong() and 0xFFL
        val b1 = buf[offset + 1].toLong() and 0xFFL
        val b2 = buf[offset + 2].toLong() and 0xFFL
        val b3 = buf[offset + 3].toLong() and 0xFFL
        return (b0 shl 24) or (b1 shl 16) or (b2 shl 8) or b3
    }

    private fun cleanDirectory(dir: File) {
        if (!dir.exists()) return
        dir.listFiles()?.forEach { child ->
            if (child.isDirectory) {
                cleanDirectory(child)
            }
            child.delete()
        }
    }
}
