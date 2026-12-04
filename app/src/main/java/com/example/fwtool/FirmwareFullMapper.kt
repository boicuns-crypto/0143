package com.example.fwtool

import android.content.Context
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import org.json.JSONObject
import java.io.EOFException
import java.io.File
import java.io.FilterInputStream
import java.io.InputStream
import java.io.RandomAccessFile
import java.nio.charset.StandardCharsets
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.TimeZone
import java.util.zip.GZIPInputStream
import java.util.zip.ZipInputStream

enum class FirmwareDetectedType(val label: String) {
    EXT4("EXT4"),
    ANDROID_SPARSE("Android Sparse"),
    SQUASHFS("SquashFS"),
    UBIFS("UBIFS / UBI#"),
    QNX_IFS("QNX IFS / QFS"),
    ANDROID_BOOT("Android Boot"),
    GZIP("GZIP"),
    LZ4("LZ4"),
    ZIP_APK("ZIP/APK"),
    ELF("ELF"),
    KANZI_BINARY("Kanzi Binary"),
    CRAU_PAYLOAD("CrAU Payload"),
    TAR("TAR"),
    DESA("DESA"),
    UNKNOWN("Unknown")
}

data class FirmwareMapNestedNode(
    val name: String,
    val path: String,
    val sizeBytes: Long,
    val compressedSizeBytes: Long? = null,
    val detectedType: FirmwareDetectedType = FirmwareDetectedType.UNKNOWN,
    val offsetHex: String? = null,
    val details: String = "",
    val isEncrypted: Boolean = false,
    val isUnextracted: Boolean = false,
    val vagHmiMarkers: List<String> = emptyList(),
    val children: List<FirmwareMapNestedNode> = emptyList()
)

data class FirmwareMapPartNode(
    val index: Int,
    val name: String,
    val offsetBytes: Long,
    val offsetHex: String,
    val sizeBytes: Long,
    val desaId: Long? = null,
    val desaFlags: Long? = null,
    val isZipContainer: Boolean = false,
    val isEncrypted: Boolean = false,
    val isUnextracted: Boolean = false,
    val primaryType: FirmwareDetectedType = FirmwareDetectedType.UNKNOWN,
    val summary: String = "",
    val vagHmiMarkers: List<String> = emptyList(),
    val zipEntries: List<FirmwareMapNestedNode> = emptyList(),
    val rawSignatures: List<FirmwareMapNestedNode> = emptyList(),
    val rawSignaturesTruncated: Boolean = false
)

data class FirmwareFullMapResult(
    val fileName: String,
    val filePath: String,
    val fileSizeBytes: Long,
    val containerKind: String,
    val headerOffsetHex: String = "0x00000000",
    val desaVersion: Long? = null,
    val desaPartCount: Long? = null,
    val postTableOffsetHex: String? = null,
    val postTableHex: String? = null,
    val generatedAtIso: String,
    val durationMs: Long,
    val scannedBytes: Long,
    val totalPartsCount: Int,
    val totalNestedEntriesCount: Int,
    val totalRawSignaturesCount: Int,
    val totalVagHmiMatchesCount: Int,
    val formatBreakdown: Map<FirmwareDetectedType, Int>,
    val parts: List<FirmwareMapPartNode>
)

object FirmwareFullMapper {

    const val STREAM_CHUNK_SIZE = 4 * 1024 * 1024 // 4 МБ чанки
    private const val PRE_RESERVE_BYTES = 1152     // > 0x438 (1080 байт для EXT4 superblock)
    private const val LOOKAHEAD_BYTES = 256
    private const val OVERLAP_BYTES = PRE_RESERVE_BYTES + LOOKAHEAD_BYTES // 1408 байт
    private const val MAX_RAW_HITS_PER_SECTION = 250
    private const val MAX_NESTED_DEPTH = 3
    private const val MAX_NESTED_ENTRIES_PER_ARCHIVE = 3000

    val VAG_HMI_MARKERS: List<String> = listOf(
        "vag", "vw", "jetta", "hmi", "car", "hvac", "air", "climate",
        "adas", "kanzi", "qnx", "mcu", "autosar", "oem", "product", "odm", "preload"
    )

    private val KNOWN_AUTO_COMPOUNDS = listOf(
        "carplay", "carlife", "carlink", "carinfo", "carservice", "carset",
        "carsetting", "carmode", "carstatus", "aircond", "aircondition", "vwapp",
        "generalcarservice", "carplayapp", "carlifeapp", "svadapter", "dsvengmode",
        "2q0980653", "climatronic", "clima", "defrost", "windshield"
    )

    private val EXTRA_VAG_MARKERS = listOf(
        "defrost", "windshield", "rvc", "lane",
        "2q0980653", "svadapter", "dsvengmode", "generalcarservice", "carplayapp", "carlifeapp"
    )

    // Таблица быстрого отсечения первых байт при 4 МБ потоковом сканировании
    private val START_BYTE_LUT = BooleanArray(256).apply {
        this[0x53] = true // EXT4 0xEF53 (LE: 53 EF) на +0x438
        this[0x3A] = true // Android Sparse 0xED26FF3A (LE: 3A FF 26 ED)
        this['h'.code] = true // SquashFS LE: hsqs
        this['s'.code] = true // SquashFS BE: sqsh
        this['U'.code] = true // UBIFS/UBI#: UBI#
        this[0x31] = true // UBIFS node magic 0x06101831 (LE: 31 18 10 06)
        this[0xEB] = true // QNX IFS 0x00FF7EEB (LE: EB 7E FF 00)
        this[0x00] = true // QNX IFS BE (00 FF 7E EB)
        this[0x22] = true // QNX6 superblock 0x68191122 (LE)
        this[0x68] = true // QNX6 superblock BE
        this['Q'.code] = true // QNXIFS / QNX4FS / QNX6
        this['A'.code] = true // ANDROID!
        this[0x1F] = true // GZIP 1F 8B 08
        this[0x04] = true // LZ4 04 22 4D 18
        this['P'.code] = true // PK\x03\x04
        this[0x7F] = true // \x7FELF
        this['K'.code] = true // KZB (Kanzi Binary)
    }

    fun findVagHmiMarkers(text: String): List<String> {
        if (text.isBlank()) return emptyList()
        val found = LinkedHashSet<String>()
        val lower = text.lowercase(Locale.US)

        for (term in VAG_HMI_MARKERS + EXTRA_VAG_MARKERS) {
            var searchFrom = 0
            while (searchFrom <= text.length - term.length) {
                val idx = lower.indexOf(term, searchFrom)
                if (idx < 0) break
                val end = idx + term.length

                val startBoundaryOk = idx == 0 ||
                    !text[idx - 1].isLetterOrDigit() ||
                    (text[idx].isUpperCase() && text[idx - 1].isLowerCase())

                val endBoundaryOk = end == text.length ||
                    !text[end].isLetterOrDigit() ||
                    (text[end].isUpperCase() && !text[end - 1].isUpperCase())

                if (startBoundaryOk && endBoundaryOk) {
                    found.add(term)
                    break
                }
                searchFrom = idx + 1
            }
        }

        // Дополнительные слитные автомобильные названия (carplay, aircondition, clima, svadapter и т.д.)
        for (compound in KNOWN_AUTO_COMPOUNDS) {
            if (lower.contains(compound)) {
                when {
                    compound == "clima" || compound == "climatronic" -> found.add("climate")
                    compound.startsWith("car") -> found.add("car")
                    compound.startsWith("air") -> found.add("air")
                    compound.startsWith("vw") -> found.add("vw")
                    else -> found.add(compound)
                }
            }
        }

        return found.toList()
    }

    suspend fun mapFirmwareFile(
        file: File,
        displayName: String = file.name,
        manifestPartsHint: List<ManifestPart> = emptyList(),
        onProgress: (fraction: Float?, readBytes: Long, totalBytes: Long, stageLabel: String) -> Unit = { _, _, _, _ -> }
    ): FirmwareFullMapResult {
        require(file.exists() && file.isFile && file.length() > 0L) {
            "Файл прошивки не найден или пуст: ${file.name}"
        }

        val startedMs = System.currentTimeMillis()
        val fileLen = file.length()
        val desaInfo = runCatching { FirmwareEngine.parseDesaInfoIfPresent(file) }.getOrNull()
        val payloadInfo = if (desaInfo == null) {
            runCatching { PayloadEngine.parseManifestIfPresent(file) }.getOrNull()
        } else null
        val isStandaloneZip = desaInfo == null && payloadInfo == null && isZipMagicAt(file, 0L)

        val containerKind = when {
            desaInfo != null -> "DESA Container (v${desaInfo.version}, секций: ${desaInfo.partCount})"
            payloadInfo != null -> "CrAU Android OTA (v${payloadInfo.fileFormatVersion}, разделов: ${payloadInfo.partitions.size})"
            isStandaloneZip -> "ZIP-архив"
            manifestPartsHint.isNotEmpty() -> "Контейнер прошивки (${manifestPartsHint.size} секц.)"
            else -> "Сырой образ (.bin / .img)"
        }

        data class SegmentSpec(
            val index: Int,
            val name: String,
            val offset: Long,
            val size: Long,
            val desaId: Long?,
            val desaFlags: Long?,
            val isZipHint: Boolean
        )

        val segments: List<SegmentSpec> = when {
            desaInfo != null -> desaInfo.entries.map { e ->
                SegmentSpec(
                    index = e.index,
                    name = e.fileName,
                    offset = e.offset,
                    size = e.size,
                    desaId = e.id,
                    desaFlags = e.flags,
                    isZipHint = e.isZip
                )
            }
            manifestPartsHint.isNotEmpty() -> manifestPartsHint.mapIndexed { idx, p ->
                SegmentSpec(
                    index = idx,
                    name = p.name,
                    offset = p.offset,
                    size = p.size,
                    desaId = null,
                    desaFlags = null,
                    isZipHint = p.isZipSection || p.name.endsWith(".zip", ignoreCase = true)
                )
            }
            isStandaloneZip -> listOf(
                SegmentSpec(
                    index = 0,
                    name = displayName,
                    offset = 0L,
                    size = fileLen,
                    desaId = null,
                    desaFlags = null,
                    isZipHint = true
                )
            )
            else -> listOf(
                SegmentSpec(
                    index = 0,
                    name = displayName,
                    offset = 0L,
                    size = fileLen,
                    desaId = null,
                    desaFlags = null,
                    isZipHint = false
                )
            )
        }

        val mappedParts = ArrayList<FirmwareMapPartNode>(segments.size.coerceAtLeast(1))
        val reusableChunkBuf = ByteArray(STREAM_CHUNK_SIZE + OVERLAP_BYTES)
        var scannedBytesTotal = 0L
        val estimatedBytesTotal = segments.sumOf { it.size.coerceAtLeast(0L) }.coerceAtLeast(fileLen).coerceAtLeast(1L)
        var cumulativeBase = 0L

        if (payloadInfo != null) {
            onProgress(0.1f, 0L, fileLen, "Разбор разделов CrAU (${payloadInfo.partitions.size})…")
            payloadInfo.partitions.forEachIndexed { idx, p ->
                currentCoroutineContext().ensureActive()
                val markers = findVagHmiMarkers("${p.name} ${p.summary}")
                val pType = inferTypeFromPartitionName(p.name)
                val partNode = FirmwareMapPartNode(
                    index = idx,
                    name = p.imgFileName,
                    offsetBytes = payloadInfo.dataOffset,
                    offsetHex = formatHexOffset(payloadInfo.dataOffset),
                    sizeBytes = p.sizeBytes,
                    isZipContainer = false,
                    primaryType = pType,
                    summary = "${p.summary} • операций: ${p.operations.size}",
                    vagHmiMarkers = markers
                )
                mappedParts.add(partNode)
            }
            scannedBytesTotal = payloadInfo.manifestSize + 24L
            onProgress(1f, scannedBytesTotal, fileLen, "Готово")
        } else {
            RandomAccessFile(file, "r").use { raf ->
                for (seg in segments) {
                    currentCoroutineContext().ensureActive()
                    if (seg.offset < 0L || seg.offset >= fileLen || seg.size <= 0L) {
                        mappedParts.add(
                            FirmwareMapPartNode(
                                index = seg.index,
                                name = seg.name,
                                offsetBytes = seg.offset.coerceAtLeast(0L),
                                offsetHex = formatHexOffset(seg.offset.coerceAtLeast(0L)),
                                sizeBytes = seg.size.coerceAtLeast(0L),
                                desaId = seg.desaId,
                                desaFlags = seg.desaFlags,
                                isZipContainer = false,
                                primaryType = FirmwareDetectedType.UNKNOWN,
                                summary = "Смещение/размер вне файла",
                                vagHmiMarkers = findVagHmiMarkers(seg.name)
                            )
                        )
                        continue
                    }

                    val clampedSize = minOf(seg.size, fileLen - seg.offset)
                    val baseFrac = (cumulativeBase.toFloat() / estimatedBytesTotal.toFloat()).coerceIn(0f, 1f)
                    onProgress(baseFrac, cumulativeBase, estimatedBytesTotal, "Разбор ${seg.name}…")

                    val isZipSection = seg.isZipHint || hasZipMagic(raf, seg.offset, fileLen)
                    if (isZipSection) {
                        val zipEntries = inspectZipSectionEntries(
                            raf = raf,
                            baseOffset = seg.offset,
                            sectionSize = clampedSize,
                            partName = seg.name
                        ) { entryLabel ->
                            onProgress(baseFrac, cumulativeBase, estimatedBytesTotal, "${seg.name} -> $entryLabel")
                        }

                        val partMarkers = LinkedHashSet<String>().apply {
                            addAll(findVagHmiMarkers(seg.name))
                            zipEntries.forEach { entry -> addAll(collectNodeMarkers(entry)) }
                        }.toList()

                        val nestedPayloadCount = zipEntries.count { it.detectedType == FirmwareDetectedType.CRAU_PAYLOAD }
                        val encryptedEntriesCount = zipEntries.count { it.isEncrypted }
                        val cdReadFailed = zipEntries.isEmpty() && clampedSize > 22L
                        val partEncrypted = encryptedEntriesCount > 0 || looksEncryptedName(seg.name)
                        val partUnextracted = cdReadFailed || encryptedEntriesCount > 0
                        val summary = buildString {
                            append("ZIP-секция • файлов: ${zipEntries.size}")
                            if (nestedPayloadCount > 0) append(" • payload.bin: $nestedPayloadCount")
                            if (encryptedEntriesCount > 0) append(" • ЗАШИФРОВАНО: $encryptedEntriesCount")
                            if (cdReadFailed) append(" • НЕ РАСПАКОВАНО (повреждённый/закрытый ZIP)")
                        }

                        mappedParts.add(
                            FirmwareMapPartNode(
                                index = seg.index,
                                name = seg.name,
                                offsetBytes = seg.offset,
                                offsetHex = formatHexOffset(seg.offset),
                                sizeBytes = clampedSize,
                                desaId = seg.desaId,
                                desaFlags = seg.desaFlags,
                                isZipContainer = true,
                                isEncrypted = partEncrypted,
                                isUnextracted = partUnextracted,
                                primaryType = FirmwareDetectedType.ZIP_APK,
                                summary = summary,
                                vagHmiMarkers = partMarkers,
                                zipEntries = zipEntries
                            )
                        )
                        scannedBytesTotal += clampedSize
                        cumulativeBase += clampedSize
                        onProgress(
                            (cumulativeBase.toFloat() / estimatedBytesTotal.toFloat()).coerceIn(0f, 1f),
                            cumulativeBase,
                            estimatedBytesTotal,
                            "Готово: ${seg.name}"
                        )
                    } else {
                        val (rawHits, truncated, readInSection) = scanRawSectionSignatures(
                            raf = raf,
                            sectionOffset = seg.offset,
                            sectionSize = clampedSize,
                            partName = seg.name,
                            buffer = reusableChunkBuf
                        ) { bytesInSec ->
                            val curBytes = cumulativeBase + bytesInSec
                            onProgress(
                                (curBytes.toFloat() / estimatedBytesTotal.toFloat()).coerceIn(0f, 1f),
                                curBytes,
                                estimatedBytesTotal,
                                "Сканирование ${seg.name} (${bytesInSec / (1024 * 1024)} МБ)…"
                            )
                        }

                        // Если это отдельный EXT4 .img (или секция начинается с EXT4), добавим ключевые директории/APK
                        val ext4ChildEntries = if (seg.offset == 0L && clampedSize == fileLen &&
                            rawHits.firstOrNull()?.detectedType == FirmwareDetectedType.EXT4
                        ) {
                            listKeyExt4Nodes(file)
                        } else {
                            emptyList()
                        }

                        val primaryType = choosePrimaryRawType(rawHits)
                        val entropy = if (primaryType == FirmwareDetectedType.UNKNOWN && rawHits.isEmpty() && clampedSize >= 256L) {
                            estimateRafEntropy(raf, seg.offset, clampedSize)
                        } else 0.0
                        val partEncrypted = looksEncryptedName(seg.name) ||
                            (primaryType == FirmwareDetectedType.UNKNOWN && rawHits.isEmpty() && entropy >= 7.85)
                        val partUnextracted = partEncrypted || ext4ChildEntries.isEmpty()
                        val partMarkers = LinkedHashSet<String>().apply {
                            addAll(findVagHmiMarkers(seg.name))
                            rawHits.forEach { addAll(collectNodeMarkers(it)) }
                            ext4ChildEntries.forEach { addAll(collectNodeMarkers(it)) }
                        }.toList()

                        val summary = buildString {
                            append("Тип: ${primaryType.label}")
                            if (rawHits.isNotEmpty()) {
                                append(" • сигнатур: ${rawHits.size}")
                                if (truncated) append("+")
                            }
                            if (ext4ChildEntries.isNotEmpty()) {
                                append(" • объектов EXT4: ${ext4ChildEntries.size}")
                            }
                            if (partEncrypted) {
                                append(" • ЗАШИФРОВАНО (не открывать как EXT4/Boot)")
                            } else if (partUnextracted && primaryType != FirmwareDetectedType.EXT4) {
                                append(" • НЕ РАСПАКОВАНО")
                            }
                        }

                        mappedParts.add(
                            FirmwareMapPartNode(
                                index = seg.index,
                                name = seg.name,
                                offsetBytes = seg.offset,
                                offsetHex = formatHexOffset(seg.offset),
                                sizeBytes = clampedSize,
                                desaId = seg.desaId,
                                desaFlags = seg.desaFlags,
                                isZipContainer = false,
                                isEncrypted = partEncrypted,
                                isUnextracted = partUnextracted,
                                primaryType = primaryType,
                                summary = summary,
                                vagHmiMarkers = partMarkers,
                                zipEntries = ext4ChildEntries,
                                rawSignatures = rawHits,
                                rawSignaturesTruncated = truncated
                            )
                        )
                        scannedBytesTotal += readInSection
                        cumulativeBase += clampedSize
                    }
                }
            }
        }

        val durationMs = (System.currentTimeMillis() - startedMs).coerceAtLeast(1L)
        val isoNow = SimpleDateFormat("yyyy-MM-dd'T'HH:mm:ss'Z'", Locale.US).apply {
            timeZone = TimeZone.getTimeZone("UTC")
        }.format(Date())

        val breakdown = LinkedHashMap<FirmwareDetectedType, Int>()
        var nestedEntriesCount = 0
        var rawSignaturesCount = 0
        var vagMatchesCount = 0

        fun countNested(node: FirmwareMapNestedNode) {
            nestedEntriesCount++
            breakdown[node.detectedType] = (breakdown[node.detectedType] ?: 0) + 1
            if (node.vagHmiMarkers.isNotEmpty()) vagMatchesCount++
            node.children.forEach { countNested(it) }
        }

        for (part in mappedParts) {
            breakdown[part.primaryType] = (breakdown[part.primaryType] ?: 0) + 1
            if (part.vagHmiMarkers.isNotEmpty()) vagMatchesCount++
            part.zipEntries.forEach { countNested(it) }
            part.rawSignatures.forEach { hit ->
                rawSignaturesCount++
                breakdown[hit.detectedType] = (breakdown[hit.detectedType] ?: 0) + 1
                if (hit.vagHmiMarkers.isNotEmpty()) vagMatchesCount++
            }
        }

        return FirmwareFullMapResult(
            fileName = displayName,
            filePath = file.absolutePath,
            fileSizeBytes = fileLen,
            containerKind = containerKind,
            headerOffsetHex = "0x00000000",
            desaVersion = desaInfo?.version,
            desaPartCount = desaInfo?.partCount,
            postTableOffsetHex = desaInfo?.let { formatHexOffset(it.postTableOffset) },
            postTableHex = desaInfo?.postTableHex,
            generatedAtIso = isoNow,
            durationMs = durationMs,
            scannedBytes = scannedBytesTotal,
            totalPartsCount = mappedParts.size,
            totalNestedEntriesCount = nestedEntriesCount,
            totalRawSignaturesCount = rawSignaturesCount,
            totalVagHmiMatchesCount = vagMatchesCount,
            formatBreakdown = breakdown,
            parts = mappedParts
        )
    }

    private suspend fun inspectZipSectionEntries(
        raf: RandomAccessFile,
        baseOffset: Long,
        sectionSize: Long,
        partName: String,
        onEntryProgress: (String) -> Unit
    ): List<FirmwareMapNestedNode> {
        val cdEntries = runCatching {
            ZipSectionReader.listEntries(raf, baseOffset, sectionSize)
        }.getOrDefault(emptyList())
        if (cdEntries.isEmpty()) return emptyList()

        val result = ArrayList<FirmwareMapNestedNode>(minOf(cdEntries.size, MAX_NESTED_ENTRIES_PER_ARCHIVE))
        val limit = minOf(cdEntries.size, MAX_NESTED_ENTRIES_PER_ARCHIVE)

        for (i in 0 until limit) {
            currentCoroutineContext().ensureActive()
            val ze = cdEntries[i]
            val entryPath = "$partName -> ${ze.fileName}"
            val lower = ze.fileName.lowercase(Locale.US)
            val baseName = lower.substringAfterLast('/')

            if (i % 25 == 0) onEntryProgress(ze.fileName)

            val shouldSniffHeader = !ze.isEncrypted && ze.uncompressedSize > 0L && (
                baseName == "payload.bin" ||
                    lower.endsWith(".zip") ||
                    lower.endsWith(".tar.gz") ||
                    lower.endsWith(".tgz") ||
                    lower.endsWith(".tar") ||
                    lower.endsWith(".gz") ||
                    lower.endsWith(".bin") ||
                    lower.endsWith(".img") ||
                    lower.endsWith(".kzb") ||
                    lower.endsWith(".so") ||
                    lower.endsWith(".elf") ||
                    lower.endsWith(".ifs") ||
                    lower.endsWith(".qfs") ||
                    !baseName.contains('.')
                )

            var detectedType = inferTypeFromFileName(ze.fileName)
            val nodeEncrypted = ze.isEncrypted || looksEncryptedName(ze.fileName)
            var nodeUnextracted = nodeEncrypted
            var details = if (nodeEncrypted) {
                "[ЗАШИФРОВАНО • НЕ РАСПАКОВАНО] ${ze.roleHint}"
            } else {
                ze.roleHint
            }
            var children = emptyList<FirmwareMapNestedNode>()

            if (shouldSniffHeader && !nodeEncrypted) {
                try {
                    ZipSectionReader.openEntryInputStreamFromRaf(raf, baseOffset, sectionSize, ze) { input ->
                        val probe = readUpToBytes(input, 2048)
                        if (probe.isNotEmpty()) {
                            val headerType = detectHeaderMagic(probe, probe.size, ze.fileName)
                            if (headerType != FirmwareDetectedType.UNKNOWN) {
                                detectedType = headerType
                            }
                            when {
                                baseName == "payload.bin" || PayloadEngine.isCrAuMagic(probe, probe.size) -> {
                                    detectedType = FirmwareDetectedType.CRAU_PAYLOAD
                                    val payloadNodes = parsePayloadFromStream(probe, input, entryPath)
                                    children = payloadNodes
                                    if (payloadNodes.isNotEmpty()) {
                                        details = "Android OTA CrAU • разделов: ${payloadNodes.size}"
                                    } else {
                                        nodeUnextracted = true
                                    }
                                }
                                lower.endsWith(".tar.gz") || lower.endsWith(".tgz") ||
                                    (probe.size >= 3 && probe[0] == 0x1F.toByte() && probe[1] == 0x8B.toByte() && probe[2] == 0x08.toByte()) -> {
                                    detectedType = FirmwareDetectedType.GZIP
                                    children = inspectGzipStreamWithoutDisk(probe, input, entryPath, depth = 1)
                                    if (children.isNotEmpty()) {
                                        details = "GZIP/TAR • вложено: ${children.size}"
                                    } else {
                                        nodeUnextracted = true
                                    }
                                }
                                lower.endsWith(".tar") || hasTarUstarMagic(probe) -> {
                                    detectedType = FirmwareDetectedType.TAR
                                    children = inspectTarStream(ConcatInputStream(probe, input), entryPath, depth = 1)
                                    if (children.isNotEmpty()) {
                                        details = "TAR • файлов: ${children.size}"
                                    } else {
                                        nodeUnextracted = true
                                    }
                                }
                                lower.endsWith(".zip") || (!lower.endsWith(".apk") && !lower.endsWith(".jar") &&
                                    probe.size >= 4 && probe[0] == 0x50.toByte() && probe[1] == 0x4B.toByte() &&
                                    probe[2] == 0x03.toByte() && probe[3] == 0x04.toByte()) -> {
                                    detectedType = FirmwareDetectedType.ZIP_APK
                                    children = inspectNestedZipStream(ConcatInputStream(probe, input), entryPath, depth = 1)
                                    if (children.isNotEmpty()) {
                                        details = "Вложенный ZIP • файлов: ${children.size}"
                                    } else {
                                        nodeUnextracted = true
                                    }
                                }
                            }
                        }
                    }
                } catch (e: Throwable) {
                    if (e is CancellationException) throw e
                    nodeUnextracted = true
                    details = "[НЕ РАСПАКОВАНО] $details"
                }
            } else if (!nodeEncrypted && ze.uncompressedSize > 0L && detectedType in UNEXTRACTED_CONTAINER_TYPES) {
                nodeUnextracted = true
            }

            val markers = findVagHmiMarkers("${ze.fileName} $details")
            result.add(
                FirmwareMapNestedNode(
                    name = ze.displayName.ifBlank { ze.fileName },
                    path = ze.fileName,
                    sizeBytes = ze.uncompressedSize.coerceAtLeast(0L),
                    compressedSizeBytes = ze.compressedSize.coerceAtLeast(0L),
                    detectedType = detectedType,
                    offsetHex = formatHexOffset(baseOffset + ze.localHeaderOffset),
                    details = details,
                    isEncrypted = nodeEncrypted,
                    isUnextracted = nodeUnextracted,
                    vagHmiMarkers = markers,
                    children = children
                )
            )
        }
        return result
    }

    private fun parsePayloadFromStream(
        firstProbe: ByteArray,
        restStream: InputStream,
        parentPath: String
    ): List<FirmwareMapNestedNode> {
        if (firstProbe.size < 20 || !PayloadEngine.isCrAuMagic(firstProbe, firstProbe.size)) {
            return emptyList()
        }
        val combined = ConcatInputStream(firstProbe, restStream)
        val header = ByteArray(24)
        val hdrRead = readExactUpTo(combined, header, 24)
        if (hdrRead < 20) return emptyList()

        val version = readU64BE(header, 4)
        val manifestSize = readU64BE(header, 12)
        if (manifestSize <= 0L || manifestSize > 32L * 1024L * 1024L) return emptyList()

        val metadataSigSize: Int
        val preReadOverflow: ByteArray
        if (version >= 2L) {
            if (hdrRead < 24) return emptyList()
            metadataSigSize = readU32BE(header, 20).toInt().coerceAtLeast(0)
            preReadOverflow = ByteArray(0)
        } else {
            metadataSigSize = 0
            preReadOverflow = header.copyOfRange(20, hdrRead)
        }

        val manifestStream = if (preReadOverflow.isNotEmpty()) {
            ConcatInputStream(preReadOverflow, combined)
        } else {
            combined
        }

        val manifestBytes = ByteArray(manifestSize.toInt())
        val got = readExactUpTo(manifestStream, manifestBytes, manifestBytes.size)
        if (got < manifestBytes.size) return emptyList()

        val info = runCatching {
            PayloadEngine.parseDeltaArchiveManifest(
                manifestBytes = manifestBytes,
                fileFormatVersion = version,
                manifestSize = manifestSize,
                metadataSignatureSize = metadataSigSize
            )
        }.getOrNull() ?: return emptyList()

        return info.partitions.map { p ->
            val partType = inferTypeFromPartitionName(p.name)
            val markers = findVagHmiMarkers("${p.name} ${p.summary}")
            FirmwareMapNestedNode(
                name = p.imgFileName,
                path = "$parentPath -> ${p.imgFileName}",
                sizeBytes = p.sizeBytes,
                detectedType = partType,
                details = "${p.summary} • операций: ${p.operations.size}",
                vagHmiMarkers = markers
            )
        }
    }

    private fun inspectGzipStreamWithoutDisk(
        firstProbe: ByteArray,
        restStream: InputStream,
        parentPath: String,
        depth: Int
    ): List<FirmwareMapNestedNode> {
        if (depth > MAX_NESTED_DEPTH) return emptyList()
        return runCatching {
            GZIPInputStream(ConcatInputStream(firstProbe, restStream), 64 * 1024).use { gz ->
                val innerProbe = readUpToBytes(gz, 2048)
                if (innerProbe.isEmpty()) return emptyList()
                when {
                    hasTarUstarMagic(innerProbe) || parentPath.lowercase(Locale.US).let {
                        it.endsWith(".tar.gz") || it.endsWith(".tgz")
                    } -> {
                        inspectTarStream(ConcatInputStream(innerProbe, gz), parentPath, depth + 1)
                    }
                    PayloadEngine.isCrAuMagic(innerProbe, innerProbe.size) -> {
                        parsePayloadFromStream(innerProbe, gz, parentPath)
                    }
                    else -> {
                        val innerName = parentPath.substringAfterLast(" -> ").substringAfterLast('/').let {
                            when {
                                it.endsWith(".gz", ignoreCase = true) -> it.dropLast(3).ifBlank { "payload" }
                                else -> "${it}_unpacked"
                            }
                        }
                        val t = detectHeaderMagic(innerProbe, innerProbe.size, innerName)
                        val extraRead = drainCountBytes(gz, 16L * 1024L * 1024L)
                        listOf(
                            FirmwareMapNestedNode(
                                name = innerName,
                                path = "$parentPath -> $innerName",
                                sizeBytes = innerProbe.size.toLong() + extraRead,
                                detectedType = t,
                                details = "Распаковано из GZIP (${t.label})",
                                vagHmiMarkers = findVagHmiMarkers(innerName)
                            )
                        )
                    }
                }
            }
        }.getOrDefault(emptyList())
    }

    private fun inspectTarStream(
        tarStream: InputStream,
        parentPath: String,
        depth: Int
    ): List<FirmwareMapNestedNode> {
        if (depth > MAX_NESTED_DEPTH) return emptyList()
        val entries = mutableListOf<FirmwareMapNestedNode>()
        val hdr = ByteArray(512)
        while (entries.size < MAX_NESTED_ENTRIES_PER_ARCHIVE) {
            val r = readExactUpTo(tarStream, hdr, 512)
            if (r < 512 || hdr.all { it == 0.toByte() }) break

            val name = parseTarString(hdr, 0, 100)
            val prefix = parseTarString(hdr, 345, 155)
            val fullName = if (prefix.isNotEmpty()) "$prefix/$name" else name
            val size = parseTarOctal(hdr, 124, 12).coerceAtLeast(0L)
            val typeFlag = hdr[156].toInt().toChar()
            val paddedSize = ((size + 511L) / 512L) * 512L

            if (fullName.isNotBlank() && typeFlag != '5' && !fullName.endsWith("/")) {
                var detectedType = inferTypeFromFileName(fullName)
                var children = emptyList<FirmwareMapNestedNode>()
                var details = ZipSectionReader.describeFileRole(fullName)
                var consumed = 0L

                if (size > 0L) {
                    val sampleLen = minOf(size, 2048L).toInt()
                    val sample = ByteArray(sampleLen)
                    val got = readExactUpTo(tarStream, sample, sampleLen)
                    consumed += got.toLong()
                    if (got > 0) {
                        val magicType = detectHeaderMagic(sample, got, fullName)
                        if (magicType != FirmwareDetectedType.UNKNOWN) detectedType = magicType
                        val lower = fullName.lowercase(Locale.US)
                        val childPath = "$parentPath -> $fullName"
                        if (depth < MAX_NESTED_DEPTH && (lower.endsWith("payload.bin") || PayloadEngine.isCrAuMagic(sample, got))) {
                            detectedType = FirmwareDetectedType.CRAU_PAYLOAD
                            val bounded = BoundedRemainingStream(tarStream, (size - consumed).coerceAtLeast(0L))
                            children = parsePayloadFromStream(sample, bounded, childPath)
                            consumed += bounded.bytesRead
                            if (children.isNotEmpty()) details = "CrAU Payload • разделов: ${children.size}"
                        } else if (depth < MAX_NESTED_DEPTH && lower.endsWith(".zip")) {
                            val bounded = BoundedRemainingStream(tarStream, (size - consumed).coerceAtLeast(0L))
                            children = inspectNestedZipStream(ConcatInputStream(sample, bounded), childPath, depth + 1)
                            consumed += bounded.bytesRead
                            if (children.isNotEmpty()) details = "ZIP • файлов: ${children.size}"
                        }
                    }
                }
                val toSkip = (paddedSize - consumed).coerceAtLeast(0L)
                if (toSkip > 0L) skipFully(tarStream, toSkip)

                entries.add(
                    FirmwareMapNestedNode(
                        name = fullName.substringAfterLast('/'),
                        path = fullName,
                        sizeBytes = size,
                        detectedType = detectedType,
                        details = details,
                        vagHmiMarkers = findVagHmiMarkers("$fullName $details"),
                        children = children
                    )
                )
            } else if (paddedSize > 0L) {
                skipFully(tarStream, paddedSize)
            }
        }
        return entries
    }

    private fun inspectNestedZipStream(
        zipInputStreamSource: InputStream,
        parentPath: String,
        depth: Int
    ): List<FirmwareMapNestedNode> {
        if (depth > MAX_NESTED_DEPTH) return emptyList()
        val entries = mutableListOf<FirmwareMapNestedNode>()
        runCatching {
            val zis = ZipInputStream(zipInputStreamSource)
            while (entries.size < MAX_NESTED_ENTRIES_PER_ARCHIVE) {
                val ze = zis.nextEntry ?: break
                if (ze.isDirectory || ze.name.endsWith("/")) {
                    zis.closeEntry()
                    continue
                }
                val lower = ze.name.lowercase(Locale.US)
                val baseName = lower.substringAfterLast('/')
                var detectedType = inferTypeFromFileName(ze.name)
                var details = ZipSectionReader.describeFileRole(ze.name)
                var children = emptyList<FirmwareMapNestedNode>()

                val nonClosingZis = NonClosingInputStream(zis)
                val probe = readUpToBytes(nonClosingZis, 2048)
                var measuredExtra = 0L
                if (probe.isNotEmpty()) {
                    val m = detectHeaderMagic(probe, probe.size, ze.name)
                    if (m != FirmwareDetectedType.UNKNOWN) detectedType = m
                    val childPath = "$parentPath -> ${ze.name}"
                    when {
                        depth < MAX_NESTED_DEPTH && (baseName == "payload.bin" || PayloadEngine.isCrAuMagic(probe, probe.size)) -> {
                            detectedType = FirmwareDetectedType.CRAU_PAYLOAD
                            val counting = CountingInputStream(nonClosingZis)
                            children = parsePayloadFromStream(probe, counting, childPath)
                            measuredExtra = counting.bytesRead
                            if (children.isNotEmpty()) details = "CrAU Payload • разделов: ${children.size}"
                        }
                        depth < MAX_NESTED_DEPTH && (lower.endsWith(".tar.gz") || lower.endsWith(".tgz")) -> {
                            detectedType = FirmwareDetectedType.GZIP
                            val counting = CountingInputStream(nonClosingZis)
                            children = inspectGzipStreamWithoutDisk(probe, counting, childPath, depth + 1)
                            measuredExtra = counting.bytesRead
                            if (children.isNotEmpty()) details = "TAR.GZ • файлов: ${children.size}"
                        }
                        depth < MAX_NESTED_DEPTH && lower.endsWith(".tar") -> {
                            detectedType = FirmwareDetectedType.TAR
                            val counting = CountingInputStream(nonClosingZis)
                            children = inspectTarStream(ConcatInputStream(probe, counting), childPath, depth + 1)
                            measuredExtra = counting.bytesRead
                            if (children.isNotEmpty()) details = "TAR • файлов: ${children.size}"
                        }
                        depth < MAX_NESTED_DEPTH && lower.endsWith(".zip") -> {
                            detectedType = FirmwareDetectedType.ZIP_APK
                            val counting = CountingInputStream(nonClosingZis)
                            children = inspectNestedZipStream(ConcatInputStream(probe, counting), childPath, depth + 1)
                            measuredExtra = counting.bytesRead
                            if (children.isNotEmpty()) details = "ZIP • файлов: ${children.size}"
                        }
                    }
                }

                val reportedSize = if (ze.size >= 0L) {
                    ze.size
                } else {
                    probe.size.toLong() + measuredExtra + drainCountBytes(nonClosingZis, Long.MAX_VALUE)
                }
                zis.closeEntry()

                entries.add(
                    FirmwareMapNestedNode(
                        name = ze.name.substringAfterLast('/'),
                        path = ze.name,
                        sizeBytes = reportedSize,
                        compressedSizeBytes = ze.compressedSize.takeIf { it >= 0L },
                        detectedType = detectedType,
                        details = details,
                        vagHmiMarkers = findVagHmiMarkers("${ze.name} $details"),
                        children = children
                    )
                )
            }
        }
        return entries
    }

    /**
     * Быстрое потоковое сканирование сырого бинарного сегмента чанками по 4 МБ с перекрытием 1408 байт
     * для выявления всех встроенных форматов (EXT4, Sparse, SquashFS, UBIFS, QNX, Boot, GZIP, LZ4, ZIP, ELF, KZB).
     */
    private suspend fun scanRawSectionSignatures(
        raf: RandomAccessFile,
        sectionOffset: Long,
        sectionSize: Long,
        partName: String,
        buffer: ByteArray,
        onBytesAdvanced: (Long) -> Unit
    ): Triple<List<FirmwareMapNestedNode>, Boolean, Long> {
        if (sectionSize <= 0L) return Triple(emptyList(), false, 0L)
        val hits = ArrayList<FirmwareMapNestedNode>(32)
        val seenOffsets = HashSet<Long>()
        var truncated = false
        var remaining = sectionSize
        var carryLen = 0
        var streamPos = 0L

        raf.seek(sectionOffset)

        while (remaining > 0L && hits.size < MAX_RAW_HITS_PER_SECTION) {
            currentCoroutineContext().ensureActive()
            val toRead = minOf(remaining, STREAM_CHUNK_SIZE.toLong()).toInt()
            var readTotal = 0
            while (readTotal < toRead) {
                val r = raf.read(buffer, carryLen + readTotal, toRead - readTotal)
                if (r <= 0) break
                readTotal += r
            }
            if (readTotal <= 0) break

            val validLen = carryLen + readTotal
            val isLastChunk = (remaining - readTotal) <= 0L
            val bufAbsOffset = sectionOffset + streamPos - carryLen.toLong()
            val scanStart = if (streamPos == 0L) 0 else PRE_RESERVE_BYTES
            val scanEnd = if (isLastChunk) validLen else (validLen - LOOKAHEAD_BYTES).coerceAtLeast(scanStart)

            var pos = scanStart
            while (pos < scanEnd && hits.size < MAX_RAW_HITS_PER_SECTION) {
                val b = buffer[pos].toInt() and 0xFF
                if (START_BYTE_LUT[b]) {
                    val match = detectRawSignatureInBuffer(
                        buf = buffer,
                        validLen = validLen,
                        pos = pos,
                        bufAbsOffset = bufAbsOffset,
                        sectionOffset = sectionOffset,
                        partName = partName
                    )
                    if (match != null) {
                        val key = match.first
                        val node = match.second
                        if (seenOffsets.add(key)) {
                            hits.add(node)
                            if (hits.size >= MAX_RAW_HITS_PER_SECTION) {
                                truncated = true
                                break
                            }
                            // Перешагиваем короткие заголовки/строки, но не пропускаем EXT4 суперблоки
                            if (node.detectedType == FirmwareDetectedType.QNX_IFS ||
                                node.detectedType == FirmwareDetectedType.KANZI_BINARY
                            ) {
                                pos += 8
                                continue
                            }
                        }
                    }
                }
                pos++
            }

            streamPos += readTotal.toLong()
            remaining -= readTotal.toLong()
            onBytesAdvanced(streamPos)

            if (!isLastChunk && hits.size < MAX_RAW_HITS_PER_SECTION) {
                val nextCarry = minOf(OVERLAP_BYTES, validLen)
                if (nextCarry > 0) {
                    System.arraycopy(buffer, validLen - nextCarry, buffer, 0, nextCarry)
                }
                carryLen = nextCarry
            }
        }

        if (remaining > 0L && hits.size >= MAX_RAW_HITS_PER_SECTION) {
            truncated = true
        }
        return Triple(hits, truncated, streamPos)
    }

    private fun detectRawSignatureInBuffer(
        buf: ByteArray,
        validLen: Int,
        pos: Int,
        bufAbsOffset: Long,
        sectionOffset: Long,
        partName: String
    ): Pair<Long, FirmwareMapNestedNode>? {
        val b = buf[pos].toInt() and 0xFF

        // 1. EXT4 magic 0xEF53 (LE: 53 EF) по смещению +0x438 от начала образа (т.е. суперблок на pos - 0x38)
        if (b == 0x53 && pos + 1 < validLen && (buf[pos + 1].toInt() and 0xFF) == 0xEF && pos >= 0x438) {
            val sb = pos - 0x38
            if (sb + 0x100 <= validLen && isValidExt4Superblock(buf, sb)) {
                val fsStartInBuf = pos - 0x438
                val absStart = bufAbsOffset + fsStartInBuf.toLong()
                if (absStart >= sectionOffset) {
                    val logBlk = readU32LE(buf, sb + 0x18).toInt().coerceIn(0, 6)
                    val blkSize = 1024L shl logBlk
                    val blocksLo = readU32LE(buf, sb + 0x04)
                    val fsBytes = blocksLo * blkSize
                    val volName = readCString(buf, sb + 0x78, 16)
                    val details = buildString {
                        append("EXT4")
                        if (volName.isNotEmpty()) append(" • том: $volName")
                        append(" • блок: $blkSize Б")
                    }
                    val markers = findVagHmiMarkers("$partName $volName")
                    val label = if (volName.isNotEmpty()) "EXT4 ($volName)" else "EXT4 Image"
                    return absStart to FirmwareMapNestedNode(
                        name = label,
                        path = "$partName @ ${formatHexOffset(absStart)}",
                        sizeBytes = fsBytes,
                        detectedType = FirmwareDetectedType.EXT4,
                        offsetHex = formatHexOffset(absStart),
                        details = details,
                        vagHmiMarkers = markers
                    )
                }
            }
        }

        // 2. Android Sparse (0xED26FF3A -> LE: 3A FF 26 ED)
        if (b == 0x3A && pos + 28 <= validLen &&
            (buf[pos + 1].toInt() and 0xFF) == 0xFF &&
            (buf[pos + 2].toInt() and 0xFF) == 0x26 &&
            (buf[pos + 3].toInt() and 0xFF) == 0xED
        ) {
            val major = readU16LE(buf, pos + 4)
            val fileHdrSz = readU16LE(buf, pos + 8)
            val chunkHdrSz = readU16LE(buf, pos + 10)
            val blkSz = readU32LE(buf, pos + 12)
            val totalBlks = readU32LE(buf, pos + 16)
            if (major == 1 && fileHdrSz >= 28 && chunkHdrSz >= 12 &&
                blkSz >= 1024L && (blkSz and (blkSz - 1L)) == 0L && totalBlks > 0L
            ) {
                val absStart = bufAbsOffset + pos.toLong()
                val rawBytes = blkSz * totalBlks
                return absStart to FirmwareMapNestedNode(
                    name = "Android Sparse Image",
                    path = "$partName @ ${formatHexOffset(absStart)}",
                    sizeBytes = rawBytes,
                    detectedType = FirmwareDetectedType.ANDROID_SPARSE,
                    offsetHex = formatHexOffset(absStart),
                    details = "Sparse v1 • блок: $blkSz Б • блоков: $totalBlks",
                    vagHmiMarkers = findVagHmiMarkers(partName)
                )
            }
        }

        // 3. SquashFS (hsqs LE / sqsh BE)
        if ((b == 'h'.code || b == 's'.code) && pos + 96 <= validLen) {
            val isLe = buf[pos] == 'h'.code.toByte() && buf[pos + 1] == 's'.code.toByte() &&
                buf[pos + 2] == 'q'.code.toByte() && buf[pos + 3] == 's'.code.toByte()
            val isBe = buf[pos] == 's'.code.toByte() && buf[pos + 1] == 'q'.code.toByte() &&
                buf[pos + 2] == 's'.code.toByte() && buf[pos + 3] == 'h'.code.toByte()
            if (isLe || isBe) {
                val blkSz = if (isLe) readU32LE(buf, pos + 12) else readU32BE(buf, pos + 12)
                val major = if (isLe) readU16LE(buf, pos + 28) else readU16BE(buf, pos + 28)
                if (major in 1..5 && blkSz in 4096L..1048576L && (blkSz and (blkSz - 1L)) == 0L) {
                    val bytesUsed = if (major >= 4) {
                        if (isLe) readU64LE(buf, pos + 40) else readU64BE(buf, pos + 40)
                    } else 0L
                    val absStart = bufAbsOffset + pos.toLong()
                    return absStart to FirmwareMapNestedNode(
                        name = if (isLe) "SquashFS (LE)" else "SquashFS (BE)",
                        path = "$partName @ ${formatHexOffset(absStart)}",
                        sizeBytes = bytesUsed.coerceAtLeast(0L),
                        detectedType = FirmwareDetectedType.SQUASHFS,
                        offsetHex = formatHexOffset(absStart),
                        details = "SquashFS v$major • блок: $blkSz Б",
                        vagHmiMarkers = findVagHmiMarkers(partName)
                    )
                }
            }
        }

        // 4. UBIFS / UBI# ("UBI#" или 0x06101831)
        if (b == 'U'.code && pos + 8 <= validLen &&
            buf[pos + 1] == 'B'.code.toByte() &&
            buf[pos + 2] == 'I'.code.toByte() &&
            buf[pos + 3] == '#'.code.toByte()
        ) {
            val absStart = bufAbsOffset + pos.toLong()
            return absStart to FirmwareMapNestedNode(
                name = "UBI# Erase Block / UBI Image",
                path = "$partName @ ${formatHexOffset(absStart)}",
                sizeBytes = 0L,
                detectedType = FirmwareDetectedType.UBIFS,
                offsetHex = formatHexOffset(absStart),
                details = "Сигнатура UBI#",
                vagHmiMarkers = findVagHmiMarkers(partName)
            )
        }
        if (b == 0x31 && pos + 24 <= validLen &&
            (buf[pos + 1].toInt() and 0xFF) == 0x18 &&
            (buf[pos + 2].toInt() and 0xFF) == 0x10 &&
            (buf[pos + 3].toInt() and 0xFF) == 0x06 &&
            (pos % 512 == 0)
        ) {
            val absStart = bufAbsOffset + pos.toLong()
            return absStart to FirmwareMapNestedNode(
                name = "UBIFS Superblock/Node",
                path = "$partName @ ${formatHexOffset(absStart)}",
                sizeBytes = 0L,
                detectedType = FirmwareDetectedType.UBIFS,
                offsetHex = formatHexOffset(absStart),
                details = "UBIFS magic 0x06101831",
                vagHmiMarkers = findVagHmiMarkers(partName)
            )
        }

        // 5. QNX IFS / QFS (0x00FF7EEB / QNX6 superblock 0x68191122 / ASCII QNXIFS|QNX4FS|QNX6)
        if ((b == 0xEB && pos + 8 <= validLen &&
                (buf[pos + 1].toInt() and 0xFF) == 0x7E &&
                (buf[pos + 2].toInt() and 0xFF) == 0xFF &&
                (buf[pos + 3].toInt() and 0xFF) == 0x00) ||
            (b == 0x00 && pos + 8 <= validLen &&
                (buf[pos + 1].toInt() and 0xFF) == 0xFF &&
                (buf[pos + 2].toInt() and 0xFF) == 0x7E &&
                (buf[pos + 3].toInt() and 0xFF) == 0xEB)
        ) {
            val isLe = b == 0xEB
            val storedSize = if (pos + 0x30 <= validLen) {
                val hdrSize = if (isLe) readU16LE(buf, pos + 4) else readU16BE(buf, pos + 4)
                val startupSz = if (isLe) readU32LE(buf, pos + 0x20) else readU32BE(buf, pos + 0x20)
                val ss = if (isLe) readU32LE(buf, pos + 0x24) else readU32BE(buf, pos + 0x24)
                if (hdrSize in 64..4096 && ss >= 64L && (startupSz == 0L || startupSz <= ss)) ss else 0L
            } else 0L
            val absStart = bufAbsOffset + pos.toLong()
            val details = if (storedSize > 0L) {
                "Сигнатура 0x00FF7EEB (QNX Image File System) • stored_size: $storedSize Б"
            } else {
                "Сигнатура 0x00FF7EEB (QNX Image File System)"
            }
            return absStart to FirmwareMapNestedNode(
                name = "QNX IFS Startup",
                path = "$partName @ ${formatHexOffset(absStart)}",
                sizeBytes = storedSize,
                detectedType = FirmwareDetectedType.QNX_IFS,
                offsetHex = formatHexOffset(absStart),
                details = details,
                vagHmiMarkers = listOf("qnx")
            )
        }
        if ((b == 0x22 && pos + 16 <= validLen &&
                (buf[pos + 1].toInt() and 0xFF) == 0x11 &&
                (buf[pos + 2].toInt() and 0xFF) == 0x19 &&
                (buf[pos + 3].toInt() and 0xFF) == 0x68) ||
            (b == 0x68 && pos + 16 <= validLen &&
                (buf[pos + 1].toInt() and 0xFF) == 0x19 &&
                (buf[pos + 2].toInt() and 0xFF) == 0x11 &&
                (buf[pos + 3].toInt() and 0xFF) == 0x22)
        ) {
            val isLe = b == 0x22
            val qfsBytes = if (pos + 0x40 <= validLen) {
                val blkSz = if (isLe) readU32LE(buf, pos + 0x30) else readU32BE(buf, pos + 0x30)
                val nBlks = if (isLe) readU32LE(buf, pos + 0x38) else readU32BE(buf, pos + 0x38)
                if (blkSz in setOf(512L, 1024L, 2048L, 4096L) && nBlks in 1L..(Long.MAX_VALUE / blkSz)) {
                    blkSz * nBlks
                } else 0L
            } else 0L
            val absStart = bufAbsOffset + pos.toLong()
            return absStart to FirmwareMapNestedNode(
                name = "QNX6 Superblock (QFS)",
                path = "$partName @ ${formatHexOffset(absStart)}",
                sizeBytes = qfsBytes,
                detectedType = FirmwareDetectedType.QNX_IFS,
                offsetHex = formatHexOffset(absStart),
                details = "Сигнатура 0x68191122 (QNX6 Power-Safe FS)",
                vagHmiMarkers = listOf("qnx")
            )
        }
        if (b == 'Q'.code && pos + 4 <= validLen &&
            buf[pos + 1] == 'N'.code.toByte() &&
            buf[pos + 2] == 'X'.code.toByte()
        ) {
            val next = buf[pos + 3].toInt().toChar()
            if (next in setOf('I', 'F', '4', '6', '_', '-', ' ')) {
                val absStart = bufAbsOffset + pos.toLong()
                val tag = readPrintableTag(buf, pos, validLen, 24)
                return absStart to FirmwareMapNestedNode(
                    name = "QNX ($tag)",
                    path = "$partName @ ${formatHexOffset(absStart)}",
                    sizeBytes = 0L,
                    detectedType = FirmwareDetectedType.QNX_IFS,
                    offsetHex = formatHexOffset(absStart),
                    details = "Маркер QNX: $tag",
                    vagHmiMarkers = (listOf("qnx") + findVagHmiMarkers(tag)).distinct()
                )
            }
        }

        // 6. Android Boot ("ANDROID!")
        if (b == 'A'.code && pos + 48 <= validLen &&
            buf[pos + 1] == 'N'.code.toByte() &&
            buf[pos + 2] == 'D'.code.toByte() &&
            buf[pos + 3] == 'R'.code.toByte() &&
            buf[pos + 4] == 'O'.code.toByte() &&
            buf[pos + 5] == 'I'.code.toByte() &&
            buf[pos + 6] == 'D'.code.toByte() &&
            buf[pos + 7] == '!'.code.toByte()
        ) {
            val kernelSz = readU32LE(buf, pos + 8)
            val ramdiskSz = readU32LE(buf, pos + 16)
            val pageSz = readU32LE(buf, pos + 36)
            if (pageSz in setOf(2048L, 4096L, 8192L, 16384L) || kernelSz > 0L) {
                val absStart = bufAbsOffset + pos.toLong()
                return absStart to FirmwareMapNestedNode(
                    name = "Android Boot Image",
                    path = "$partName @ ${formatHexOffset(absStart)}",
                    sizeBytes = kernelSz + ramdiskSz + pageSz,
                    detectedType = FirmwareDetectedType.ANDROID_BOOT,
                    offsetHex = formatHexOffset(absStart),
                    details = "kernel: $kernelSz Б • ramdisk: $ramdiskSz Б • page: $pageSz Б",
                    vagHmiMarkers = findVagHmiMarkers(partName)
                )
            }
        }

        // 7. GZIP (1F 8B 08)
        if (b == 0x1F && pos + 10 <= validLen &&
            (buf[pos + 1].toInt() and 0xFF) == 0x8B &&
            (buf[pos + 2].toInt() and 0xFF) == 0x08
        ) {
            val flg = buf[pos + 3].toInt() and 0xFF
            val xfl = buf[pos + 8].toInt() and 0xFF
            val os = buf[pos + 9].toInt() and 0xFF
            if ((flg and 0xE0) == 0 && xfl in setOf(0, 2, 4) && (os <= 13 || os == 255)) {
                val absStart = bufAbsOffset + pos.toLong()
                return absStart to FirmwareMapNestedNode(
                    name = "GZIP Stream",
                    path = "$partName @ ${formatHexOffset(absStart)}",
                    sizeBytes = 0L,
                    detectedType = FirmwareDetectedType.GZIP,
                    offsetHex = formatHexOffset(absStart),
                    details = "GZIP (1F 8B 08 • os=$os)",
                    vagHmiMarkers = findVagHmiMarkers(partName)
                )
            }
        }

        // 8. LZ4 Frame (04 22 4D 18)
        if (b == 0x04 && pos + 8 <= validLen &&
            (buf[pos + 1].toInt() and 0xFF) == 0x22 &&
            (buf[pos + 2].toInt() and 0xFF) == 0x4D &&
            (buf[pos + 3].toInt() and 0xFF) == 0x18
        ) {
            val flg = buf[pos + 4].toInt() and 0xFF
            if (((flg ushr 6) and 0x03) == 1) {
                val absStart = bufAbsOffset + pos.toLong()
                return absStart to FirmwareMapNestedNode(
                    name = "LZ4 Frame",
                    path = "$partName @ ${formatHexOffset(absStart)}",
                    sizeBytes = 0L,
                    detectedType = FirmwareDetectedType.LZ4,
                    offsetHex = formatHexOffset(absStart),
                    details = "LZ4 Frame (04 22 4D 18)",
                    vagHmiMarkers = findVagHmiMarkers(partName)
                )
            }
        }

        // 9. ZIP / APK (PK\x03\x04)
        if (b == 'P'.code && pos + 30 <= validLen &&
            buf[pos + 1] == 'K'.code.toByte() &&
            (buf[pos + 2].toInt() and 0xFF) == 0x03 &&
            (buf[pos + 3].toInt() and 0xFF) == 0x04
        ) {
            val ver = readU16LE(buf, pos + 4)
            val method = readU16LE(buf, pos + 8)
            val nameLen = readU16LE(buf, pos + 26)
            if (ver in 10..63 && method in setOf(0, 8, 9, 12, 14, 93) && nameLen in 1..256) {
                val entryName = if (pos + 30 + nameLen <= validLen) {
                    readPrintableAsciiOrEmpty(buf, pos + 30, nameLen)
                } else ""
                if (entryName.isNotEmpty()) {
                    val absStart = bufAbsOffset + pos.toLong()
                    val isApkLike = entryName == "AndroidManifest.xml" ||
                        entryName == "classes.dex" ||
                        entryName.endsWith(".apk", ignoreCase = true)
                    return absStart to FirmwareMapNestedNode(
                        name = if (isApkLike) "APK / ZIP ($entryName)" else "ZIP ($entryName)",
                        path = "$partName @ ${formatHexOffset(absStart)}",
                        sizeBytes = readU32LE(buf, pos + 22),
                        compressedSizeBytes = readU32LE(buf, pos + 18),
                        detectedType = FirmwareDetectedType.ZIP_APK,
                        offsetHex = formatHexOffset(absStart),
                        details = "Первая запись: $entryName",
                        vagHmiMarkers = findVagHmiMarkers("$partName $entryName")
                    )
                }
            }
        }

        // 10. ELF (\x7FELF)
        if (b == 0x7F && pos + 20 <= validLen &&
            buf[pos + 1] == 'E'.code.toByte() &&
            buf[pos + 2] == 'L'.code.toByte() &&
            buf[pos + 3] == 'F'.code.toByte()
        ) {
            val eiClass = buf[pos + 4].toInt() and 0xFF
            val eiData = buf[pos + 5].toInt() and 0xFF
            val eiVer = buf[pos + 6].toInt() and 0xFF
            if (eiClass in 1..2 && eiData in 1..2 && eiVer == 1) {
                val absStart = bufAbsOffset + pos.toLong()
                val bits = if (eiClass == 2) "ELF64" else "ELF32"
                val endian = if (eiData == 1) "LE" else "BE"
                return absStart to FirmwareMapNestedNode(
                    name = "$bits Binary ($endian)",
                    path = "$partName @ ${formatHexOffset(absStart)}",
                    sizeBytes = 0L,
                    detectedType = FirmwareDetectedType.ELF,
                    offsetHex = formatHexOffset(absStart),
                    details = "$bits ($endian)",
                    vagHmiMarkers = findVagHmiMarkers(partName)
                )
            }
        }

        // 11. Kanzi Binary (KZB\0..KZB\x0F / KZBF)
        if (b == 'K'.code && pos + 4 <= validLen &&
            buf[pos + 1] == 'Z'.code.toByte() &&
            buf[pos + 2] == 'B'.code.toByte()
        ) {
            val fourth = buf[pos + 3].toInt() and 0xFF
            if (fourth in 0x00..0x0F || fourth == 'F'.code) {
                val absStart = bufAbsOffset + pos.toLong()
                val kzbSize = if (fourth == 'F'.code && pos + 16 <= validLen) {
                    val hdrSz = readU32LE(buf, pos + 4)
                    val totalSz = readU32LE(buf, pos + 8)
                    if (hdrSz in 16L..4096L && totalSz >= hdrSz) totalSz else 0L
                } else 0L
                val kzbDetails = if (kzbSize > 0L) {
                    "Заголовок Kanzi Studio (KZB) • контейнер: $kzbSize Б"
                } else {
                    "Заголовок Kanzi Studio (KZB)"
                }
                return absStart to FirmwareMapNestedNode(
                    name = "Kanzi Binary (.kzb)",
                    path = "$partName @ ${formatHexOffset(absStart)}",
                    sizeBytes = kzbSize,
                    detectedType = FirmwareDetectedType.KANZI_BINARY,
                    offsetHex = formatHexOffset(absStart),
                    details = kzbDetails,
                    vagHmiMarkers = listOf("kanzi")
                )
            }
        }

        return null
    }

    private fun listKeyExt4Nodes(imgFile: File): List<FirmwareMapNestedNode> {
        return runCatching {
            val sb = Ext4Engine.parseSuperblock(imgFile)
            val entries = Ext4Engine.walkAllFiles(imgFile, sb)
            entries
                .asSequence()
                .filter { !it.isDir && !it.isSymlink }
                .filter { e ->
                    val low = e.fullPath.lowercase(Locale.US)
                    low.endsWith(".apk") ||
                        low.endsWith(".bak") ||
                        low.endsWith(".kzb") ||
                        low.endsWith(".so") && findVagHmiMarkers(low).isNotEmpty() ||
                        findVagHmiMarkers(low).isNotEmpty()
                }
                .take(400)
                .map { e ->
                    FirmwareMapNestedNode(
                        name = e.name,
                        path = e.fullPath,
                        sizeBytes = e.size,
                        detectedType = inferTypeFromFileName(e.name),
                        details = "EXT4 файл",
                        vagHmiMarkers = findVagHmiMarkers(e.fullPath)
                    )
                }
                .toList()
        }.getOrDefault(emptyList())
    }

    private fun choosePrimaryRawType(hits: List<FirmwareMapNestedNode>): FirmwareDetectedType {
        if (hits.isEmpty()) return FirmwareDetectedType.UNKNOWN
        val priority = listOf(
            FirmwareDetectedType.EXT4,
            FirmwareDetectedType.ANDROID_SPARSE,
            FirmwareDetectedType.SQUASHFS,
            FirmwareDetectedType.UBIFS,
            FirmwareDetectedType.QNX_IFS,
            FirmwareDetectedType.ANDROID_BOOT,
            FirmwareDetectedType.KANZI_BINARY,
            FirmwareDetectedType.ELF,
            FirmwareDetectedType.ZIP_APK,
            FirmwareDetectedType.LZ4,
            FirmwareDetectedType.GZIP
        )
        for (p in priority) {
            if (hits.any { it.detectedType == p }) return p
        }
        return hits.first().detectedType
    }

    private fun detectHeaderMagic(buf: ByteArray, len: Int, fileName: String): FirmwareDetectedType {
        if (len >= 0x43A && (buf[0x438].toInt() and 0xFF) == 0x53 && (buf[0x439].toInt() and 0xFF) == 0xEF &&
            isValidExt4Superblock(buf, 0x400)
        ) {
            return FirmwareDetectedType.EXT4
        }
        if (len >= 4) {
            val b0 = buf[0].toInt() and 0xFF
            val b1 = buf[1].toInt() and 0xFF
            val b2 = buf[2].toInt() and 0xFF
            val b3 = buf[3].toInt() and 0xFF
            when {
                PayloadEngine.isCrAuMagic(buf, len) -> return FirmwareDetectedType.CRAU_PAYLOAD
                b0 == 0x3A && b1 == 0xFF && b2 == 0x26 && b3 == 0xED -> return FirmwareDetectedType.ANDROID_SPARSE
                (b0 == 'h'.code && b1 == 's'.code && b2 == 'q'.code && b3 == 's'.code) ||
                    (b0 == 's'.code && b1 == 'q'.code && b2 == 's'.code && b3 == 'h'.code) -> return FirmwareDetectedType.SQUASHFS
                b0 == 'U'.code && b1 == 'B'.code && b2 == 'I'.code && b3 == '#'.code -> return FirmwareDetectedType.UBIFS
                (b0 == 0xEB && b1 == 0x7E && b2 == 0xFF && b3 == 0x00) ||
                    (b0 == 0x00 && b1 == 0xFF && b2 == 0x7E && b3 == 0xEB) ||
                    (b0 == 0x22 && b1 == 0x11 && b2 == 0x19 && b3 == 0x68) ||
                    (b0 == 0x68 && b1 == 0x19 && b2 == 0x11 && b3 == 0x22) -> return FirmwareDetectedType.QNX_IFS
                len >= 8 && String(buf, 0, 8, StandardCharsets.US_ASCII) == "ANDROID!" -> return FirmwareDetectedType.ANDROID_BOOT
                b0 == 0x1F && b1 == 0x8B && b2 == 0x08 -> return FirmwareDetectedType.GZIP
                b0 == 0x04 && b1 == 0x22 && b2 == 0x4D && b3 == 0x18 -> return FirmwareDetectedType.LZ4
                b0 == 0x50 && b1 == 0x4B && b2 == 0x03 && b3 == 0x04 -> return FirmwareDetectedType.ZIP_APK
                b0 == 0x7F && b1 == 'E'.code && b2 == 'L'.code && b3 == 'F'.code -> return FirmwareDetectedType.ELF
                b0 == 'K'.code && b1 == 'Z'.code && b2 == 'B'.code -> return FirmwareDetectedType.KANZI_BINARY
                b0 == 'D'.code && b1 == 'E'.code && b2 == 'S'.code && b3 == 'A'.code -> return FirmwareDetectedType.DESA
            }
        }
        if (hasTarUstarMagic(buf)) return FirmwareDetectedType.TAR
        return inferTypeFromFileName(fileName)
    }

    private fun inferTypeFromFileName(fileName: String): FirmwareDetectedType {
        val low = fileName.substringAfterLast('/').lowercase(Locale.US)
        val ext = low.substringAfterLast('.', "")
        return when {
            low == "payload.bin" -> FirmwareDetectedType.CRAU_PAYLOAD
            ext == "kzb" -> FirmwareDetectedType.KANZI_BINARY
            ext in setOf("apk", "bak", "zip", "jar") -> FirmwareDetectedType.ZIP_APK
            ext in setOf("gz", "tgz") -> FirmwareDetectedType.GZIP
            ext == "tar" -> FirmwareDetectedType.TAR
            ext == "lz4" -> FirmwareDetectedType.LZ4
            ext in setOf("so", "elf") -> FirmwareDetectedType.ELF
            ext in setOf("ifs", "qfs") -> FirmwareDetectedType.QNX_IFS
            ext in setOf("ubi", "ubifs") -> FirmwareDetectedType.UBIFS
            ext in setOf("sqsh", "squashfs") -> FirmwareDetectedType.SQUASHFS
            low.contains("boot") && ext == "img" -> FirmwareDetectedType.ANDROID_BOOT
            else -> FirmwareDetectedType.UNKNOWN
        }
    }

    private fun inferTypeFromPartitionName(partName: String): FirmwareDetectedType {
        val low = partName.lowercase(Locale.US)
        return when {
            low in setOf("boot", "boot_a", "boot_b", "vendor_boot", "recovery", "init_boot") -> FirmwareDetectedType.ANDROID_BOOT
            low.contains("system") || low.contains("vendor") || low.contains("product") ||
                low.contains("odm") || low.contains("oem") || low.contains("userdata") ||
                low.contains("preload") -> FirmwareDetectedType.EXT4
            low.contains("qnx") -> FirmwareDetectedType.QNX_IFS
            else -> FirmwareDetectedType.UNKNOWN
        }
    }

    private fun collectNodeMarkers(node: FirmwareMapNestedNode): Set<String> {
        val set = LinkedHashSet<String>()
        set.addAll(node.vagHmiMarkers)
        node.children.forEach { set.addAll(collectNodeMarkers(it)) }
        return set
    }

    private fun isValidExt4Superblock(buf: ByteArray, sbOffset: Int): Boolean {
        if (sbOffset < 0 || sbOffset + 0x100 > buf.size) return false
        val inodesCount = readU32LE(buf, sbOffset + 0x00)
        val blocksCountLo = readU32LE(buf, sbOffset + 0x04)
        val logBlockSize = readU32LE(buf, sbOffset + 0x18)
        val blocksPerGroup = readU32LE(buf, sbOffset + 0x20)
        val inodesPerGroup = readU32LE(buf, sbOffset + 0x28)
        val revLevel = readU32LE(buf, sbOffset + 0x4C)
        val inodeSize = readU16LE(buf, sbOffset + 0x58)
        if (inodesCount == 0L || blocksCountLo == 0L) return false
        if (logBlockSize > 6L) return false
        if (blocksPerGroup == 0L || inodesPerGroup == 0L) return false
        if (revLevel > 2L) return false
        if (revLevel >= 1L && (inodeSize < 128 || inodeSize > 4096 || (inodeSize and (inodeSize - 1)) != 0)) {
            return false
        }
        return true
    }

    private fun hasZipMagic(raf: RandomAccessFile, offset: Long, fileLen: Long): Boolean {
        if (offset < 0L || offset + 4L > fileLen) return false
        val saved = raf.filePointer
        return try {
            val h = ByteArray(4)
            raf.seek(offset)
            raf.readFully(h)
            h[0] == 0x50.toByte() && h[1] == 0x4B.toByte() && h[2] == 0x03.toByte() && h[3] == 0x04.toByte()
        } catch (_: Throwable) {
            false
        } finally {
            runCatching { raf.seek(saved) }
        }
    }

    private val UNEXTRACTED_CONTAINER_TYPES = setOf(
        FirmwareDetectedType.ANDROID_SPARSE,
        FirmwareDetectedType.SQUASHFS,
        FirmwareDetectedType.UBIFS,
        FirmwareDetectedType.QNX_IFS,
        FirmwareDetectedType.KANZI_BINARY,
        FirmwareDetectedType.LZ4
    )

    private fun looksEncryptedName(name: String): Boolean {
        val low = name.lowercase(Locale.US)
        return low.endsWith(".enc") || low.contains("encrypt") || low.contains("cipher")
    }

    private fun estimateRafEntropy(raf: RandomAccessFile, offset: Long, size: Long): Double {
        if (offset < 0L || size <= 0L) return 0.0
        val saved = raf.filePointer
        return runCatching {
            val sampleLen = minOf(size, 8192L).toInt()
            val buf = ByteArray(sampleLen)
            raf.seek(offset)
            var got = 0
            while (got < sampleLen) {
                val r = raf.read(buf, got, sampleLen - got)
                if (r <= 0) break
                got += r
            }
            if (got <= 0) return@runCatching 0.0
            val counts = IntArray(256)
            for (i in 0 until got) counts[buf[i].toInt() and 0xFF]++
            var h = 0.0
            val n = got.toDouble()
            for (c in counts) {
                if (c > 0) {
                    val p = c / n
                    h -= p * (kotlin.math.ln(p) / kotlin.math.ln(2.0))
                }
            }
            h
        }.getOrDefault(0.0).also {
            runCatching { raf.seek(saved) }
        }
    }

    private fun isZipMagicAt(file: File, offset: Long): Boolean {
        if (!file.exists() || offset + 4L > file.length()) return false
        return runCatching {
            RandomAccessFile(file, "r").use { raf ->
                hasZipMagic(raf, offset, file.length())
            }
        }.getOrDefault(false)
    }

    private fun hasTarUstarMagic(buf: ByteArray): Boolean {
        return buf.size >= 263 &&
            buf[257] == 'u'.code.toByte() &&
            buf[258] == 's'.code.toByte() &&
            buf[259] == 't'.code.toByte() &&
            buf[260] == 'a'.code.toByte() &&
            buf[261] == 'r'.code.toByte()
    }

    private fun formatHexOffset(offset: Long): String = "0x%08X".format(Locale.US, offset)

    private fun readU16LE(b: ByteArray, off: Int): Int =
        (b[off].toInt() and 0xFF) or ((b[off + 1].toInt() and 0xFF) shl 8)

    private fun readU16BE(b: ByteArray, off: Int): Int =
        ((b[off].toInt() and 0xFF) shl 8) or (b[off + 1].toInt() and 0xFF)

    private fun readU32LE(b: ByteArray, off: Int): Long =
        (b[off].toLong() and 0xFFL) or
            ((b[off + 1].toLong() and 0xFFL) shl 8) or
            ((b[off + 2].toLong() and 0xFFL) shl 16) or
            ((b[off + 3].toLong() and 0xFFL) shl 24)

    private fun readU32BE(b: ByteArray, off: Int): Long =
        ((b[off].toLong() and 0xFFL) shl 24) or
            ((b[off + 1].toLong() and 0xFFL) shl 16) or
            ((b[off + 2].toLong() and 0xFFL) shl 8) or
            (b[off + 3].toLong() and 0xFFL)

    private fun readU64LE(b: ByteArray, off: Int): Long {
        var res = 0L
        for (i in 0 until 8) {
            res = res or ((b[off + i].toLong() and 0xFFL) shl (8 * i))
        }
        return res
    }

    private fun readU64BE(b: ByteArray, off: Int): Long {
        var res = 0L
        for (i in 0 until 8) {
            res = (res shl 8) or (b[off + i].toLong() and 0xFFL)
        }
        return res
    }

    private fun readCString(b: ByteArray, off: Int, maxLen: Int): String {
        val sb = StringBuilder()
        val end = minOf(b.size, off + maxLen)
        for (i in off until end) {
            val c = b[i].toInt() and 0xFF
            if (c == 0) break
            if (c in 0x20..0x7E) sb.append(c.toChar())
        }
        return sb.toString().trim()
    }

    private fun readPrintableTag(b: ByteArray, off: Int, validLen: Int, maxLen: Int): String {
        val sb = StringBuilder()
        val end = minOf(validLen, off + maxLen)
        for (i in off until end) {
            val c = b[i].toInt() and 0xFF
            if (c !in 0x20..0x7E) break
            sb.append(c.toChar())
        }
        return sb.toString().trim()
    }

    private fun readPrintableAsciiOrEmpty(b: ByteArray, off: Int, len: Int): String {
        if (off + len > b.size || len <= 0) return ""
        val sb = StringBuilder(len)
        for (i in off until off + len) {
            val c = b[i].toInt() and 0xFF
            if (c < 0x20 || c > 0x7E) return ""
            sb.append(c.toChar())
        }
        return sb.toString()
    }

    private fun parseTarString(hdr: ByteArray, off: Int, len: Int): String {
        val end = minOf(hdr.size, off + len)
        var actualEnd = off
        while (actualEnd < end && hdr[actualEnd] != 0.toByte()) {
            actualEnd++
        }
        return String(hdr, off, actualEnd - off, StandardCharsets.UTF_8).trim()
    }

    private fun parseTarOctal(hdr: ByteArray, off: Int, len: Int): Long {
        val raw = parseTarString(hdr, off, len).trim()
        if (raw.isEmpty()) return 0L
        return raw.toLongOrNull(8) ?: 0L
    }

    private fun readUpToBytes(input: InputStream, maxBytes: Int): ByteArray {
        val buf = ByteArray(maxBytes)
        val n = readExactUpTo(input, buf, maxBytes)
        return if (n == maxBytes) buf else buf.copyOf(n)
    }

    private fun readExactUpTo(input: InputStream, buf: ByteArray, target: Int): Int {
        var total = 0
        while (total < target) {
            val r = input.read(buf, total, target - total)
            if (r <= 0) break
            total += r
        }
        return total
    }

    private fun skipFully(input: InputStream, bytesToSkip: Long) {
        var remaining = bytesToSkip
        val skipBuf = ByteArray(16 * 1024)
        while (remaining > 0L) {
            val r = input.read(skipBuf, 0, minOf(remaining, skipBuf.size.toLong()).toInt())
            if (r <= 0) break
            remaining -= r.toLong()
        }
    }

    private fun drainCountBytes(input: InputStream, cap: Long): Long {
        var total = 0L
        val buf = ByteArray(16 * 1024)
        while (total < cap) {
            val r = input.read(buf, 0, minOf(buf.size.toLong(), cap - total).toInt())
            if (r <= 0) break
            total += r.toLong()
        }
        return total
    }

    private class ConcatInputStream(
        private val prefix: ByteArray,
        private val tail: InputStream
    ) : InputStream() {
        private var pos = 0

        override fun read(): Int {
            return if (pos < prefix.size) {
                prefix[pos++].toInt() and 0xFF
            } else {
                tail.read()
            }
        }

        override fun read(b: ByteArray, off: Int, len: Int): Int {
            if (len == 0) return 0
            if (pos < prefix.size) {
                val take = minOf(len, prefix.size - pos)
                System.arraycopy(prefix, pos, b, off, take)
                pos += take
                return take
            }
            return tail.read(b, off, len)
        }
    }

    private class NonClosingInputStream(inner: InputStream) : FilterInputStream(inner) {
        override fun close() {
            // Не закрываем ZipInputStream до вызова zis.closeEntry()
        }
    }

    private class CountingInputStream(inner: InputStream) : FilterInputStream(inner) {
        var bytesRead: Long = 0L
            private set

        override fun read(): Int {
            val v = super.read()
            if (v >= 0) bytesRead++
            return v
        }

        override fun read(b: ByteArray, off: Int, len: Int): Int {
            val r = super.read(b, off, len)
            if (r > 0) bytesRead += r.toLong()
            return r
        }
    }

    private class BoundedRemainingStream(
        private val inner: InputStream,
        private val maxBytes: Long
    ) : InputStream() {
        var bytesRead: Long = 0L
            private set

        override fun read(): Int {
            if (bytesRead >= maxBytes) return -1
            val v = inner.read()
            if (v >= 0) bytesRead++
            return v
        }

        override fun read(b: ByteArray, off: Int, len: Int): Int {
            if (bytesRead >= maxBytes) return -1
            val allow = minOf(len.toLong(), maxBytes - bytesRead).toInt()
            val r = inner.read(b, off, allow)
            if (r > 0) bytesRead += r.toLong()
            return r
        }
    }

    // ==================== Сохранение и сериализация JSON ====================

    fun reportFile(context: Context): File =
        File(FirmwareEngine.workDir(context), "firmware_full_map.json")

    fun saveMapToWorkspace(context: Context, map: FirmwareFullMapResult): File {
        val out = reportFile(context)
        out.parentFile?.mkdirs()
        out.writeText(serializeMapJson(map), StandardCharsets.UTF_8)
        return out
    }

    fun serializeMapJson(map: FirmwareFullMapResult): String {
        val sb = StringBuilder(16 * 1024)
        sb.append("{\n")
        sb.append("  \"schemaVersion\": 1,\n")
        sb.append("  \"fileName\": \"").append(escapeJson(map.fileName)).append("\",\n")
        sb.append("  \"fileSizeBytes\": ").append(map.fileSizeBytes).append(",\n")
        sb.append("  \"containerKind\": \"").append(escapeJson(map.containerKind)).append("\",\n")
        sb.append("  \"headerOffsetHex\": \"").append(escapeJson(map.headerOffsetHex)).append("\",\n")
        map.desaVersion?.let { sb.append("  \"desaVersion\": ").append(it).append(",\n") }
        map.desaPartCount?.let { sb.append("  \"desaPartCount\": ").append(it).append(",\n") }
        map.postTableOffsetHex?.let { sb.append("  \"postTableOffsetHex\": \"").append(escapeJson(it)).append("\",\n") }
        map.postTableHex?.let { sb.append("  \"postTableHex\": \"").append(escapeJson(it)).append("\",\n") }
        sb.append("  \"generatedAt\": \"").append(escapeJson(map.generatedAtIso)).append("\",\n")
        sb.append("  \"durationMs\": ").append(map.durationMs).append(",\n")
        sb.append("  \"scannedBytes\": ").append(map.scannedBytes).append(",\n")
        sb.append("  \"totalPartsCount\": ").append(map.totalPartsCount).append(",\n")
        sb.append("  \"totalNestedEntriesCount\": ").append(map.totalNestedEntriesCount).append(",\n")
        sb.append("  \"totalRawSignaturesCount\": ").append(map.totalRawSignaturesCount).append(",\n")
        sb.append("  \"totalVagHmiMatchesCount\": ").append(map.totalVagHmiMatchesCount).append(",\n")

        sb.append("  \"formatBreakdown\": {\n")
        val bdEntries = map.formatBreakdown.entries.toList()
        bdEntries.forEachIndexed { idx, (type, count) ->
            val comma = if (idx < bdEntries.lastIndex) "," else ""
            sb.append("    \"").append(escapeJson(type.label)).append("\": ").append(count).append(comma).append('\n')
        }
        sb.append("  },\n")

        sb.append("  \"parts\": [\n")
        map.parts.forEachIndexed { pIdx, part ->
            val pComma = if (pIdx < map.parts.lastIndex) "," else ""
            sb.append("    {\n")
            sb.append("      \"index\": ").append(part.index).append(",\n")
            sb.append("      \"name\": \"").append(escapeJson(part.name)).append("\",\n")
            sb.append("      \"offsetHex\": \"").append(escapeJson(part.offsetHex)).append("\",\n")
            sb.append("      \"offsetBytes\": ").append(part.offsetBytes).append(",\n")
            sb.append("      \"sizeBytes\": ").append(part.sizeBytes).append(",\n")
            part.desaId?.let { sb.append("      \"desaId\": ").append(it).append(",\n") }
            part.desaFlags?.let { sb.append("      \"desaFlags\": ").append(it).append(",\n") }
            sb.append("      \"isZipContainer\": ").append(part.isZipContainer).append(",\n")
            sb.append("      \"isEncrypted\": ").append(part.isEncrypted).append(",\n")
            sb.append("      \"isUnextracted\": ").append(part.isUnextracted).append(",\n")
            sb.append("      \"primaryType\": \"").append(escapeJson(part.primaryType.label)).append("\",\n")
            sb.append("      \"summary\": \"").append(escapeJson(part.summary)).append("\",\n")
            sb.append("      \"vagHmiMarkers\": ")
            appendJsonStringArray(sb, part.vagHmiMarkers)
            sb.append(",\n")
            sb.append("      \"zipEntries\": ")
            appendNestedArray(sb, part.zipEntries, indent = "      ")
            sb.append(",\n")
            sb.append("      \"rawSignaturesTruncated\": ").append(part.rawSignaturesTruncated).append(",\n")
            sb.append("      \"rawSignatures\": ")
            appendNestedArray(sb, part.rawSignatures, indent = "      ")
            sb.append('\n')
            sb.append("    }").append(pComma).append('\n')
        }
        sb.append("  ]\n")
        sb.append("}\n")
        return sb.toString()
    }

    private fun appendNestedArray(sb: StringBuilder, nodes: List<FirmwareMapNestedNode>, indent: String) {
        if (nodes.isEmpty()) {
            sb.append("[]")
            return
        }
        sb.append("[\n")
        val childIndent = "$indent  "
        nodes.forEachIndexed { idx, node ->
            val comma = if (idx < nodes.lastIndex) "," else ""
            sb.append(childIndent).append("{\n")
            sb.append(childIndent).append("  \"name\": \"").append(escapeJson(node.name)).append("\",\n")
            sb.append(childIndent).append("  \"path\": \"").append(escapeJson(node.path)).append("\",\n")
            sb.append(childIndent).append("  \"sizeBytes\": ").append(node.sizeBytes).append(",\n")
            node.compressedSizeBytes?.let {
                sb.append(childIndent).append("  \"compressedSizeBytes\": ").append(it).append(",\n")
            }
            sb.append(childIndent).append("  \"detectedType\": \"").append(escapeJson(node.detectedType.label)).append("\",\n")
            node.offsetHex?.let {
                sb.append(childIndent).append("  \"offsetHex\": \"").append(escapeJson(it)).append("\",\n")
            }
            sb.append(childIndent).append("  \"details\": \"").append(escapeJson(node.details)).append("\",\n")
            if (node.isEncrypted) sb.append(childIndent).append("  \"isEncrypted\": true,\n")
            if (node.isUnextracted) sb.append(childIndent).append("  \"isUnextracted\": true,\n")
            sb.append(childIndent).append("  \"vagHmiMarkers\": ")
            appendJsonStringArray(sb, node.vagHmiMarkers)
            sb.append(",\n")
            sb.append(childIndent).append("  \"children\": ")
            appendNestedArray(sb, node.children, "$childIndent  ")
            sb.append('\n')
            sb.append(childIndent).append("}").append(comma).append('\n')
        }
        sb.append(indent).append("]")
    }

    private fun appendJsonStringArray(sb: StringBuilder, items: List<String>) {
        sb.append('[')
        items.forEachIndexed { idx, s ->
            if (idx > 0) sb.append(", ")
            sb.append('"').append(escapeJson(s)).append('"')
        }
        sb.append(']')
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
