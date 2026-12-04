package com.example.fwtool

import android.content.Context
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import java.io.File
import java.io.InputStream
import java.io.RandomAccessFile
import java.nio.charset.StandardCharsets
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.TimeZone
import java.util.zip.ZipFile

enum class BinarySearchMode(val label: String) {
    RAW("Сырой поиск (.bin/.img)"),
    DEEP("Глубокий (внутри APK и архивов)")
}

enum class BinarySearchEncoding(val label: String) {
    UTF_8("UTF-8"),
    UTF_16LE("UTF-16LE")
}

data class BinarySearchHit(
    val filePath: String,
    val offsetBytes: Long,
    val offsetHex: String,
    val encoding: BinarySearchEncoding,
    val matchedQuery: String,
    val contextSnippet: String
)

data class BinarySearchSummary(
    val targetTitle: String,
    val mode: BinarySearchMode,
    val queries: List<String>,
    val scannedFilesCount: Int,
    val scannedBytes: Long,
    val totalMatches: Int,
    val truncatedByLimit: Boolean,
    val durationMs: Long,
    val generatedAtIso: String,
    val hits: List<BinarySearchHit>
)

data class BinarySearchTargetDescriptor(
    val file: File,
    val displayTitle: String,
    val parts: List<ManifestPart> = emptyList()
)

object BinarySearchEngine {

    const val CHUNK_SIZE_BYTES = 4 * 1024 * 1024 // 4 МБ чанки
    const val OVERLAP_BYTES = 256                 // 256 байт перекрытие
    const val CONTEXT_RADIUS_BYTES = 64           // ±64 байта контекста
    const val MAX_RESULTS = 500
    private const val PRE_CONTEXT_RESERVE = 64
    private const val LOOKAHEAD_RESERVE = OVERLAP_BYTES - PRE_CONTEXT_RESERVE // 192 байта

    private val DEEP_ARCHIVE_EXTS = setOf("apk", "bak", "jar", "zip")
    private val DEEP_DIRECT_SCAN_EXTS = setOf(
        "so", "xml", "json", "kzb", "prop", "rc", "cfg", "conf",
        "ini", "txt", "arsc", "dex", "sh", "html", "js", "dts", "dtsi", "ko", "bin", "img"
    )

    internal data class EncodedPattern(
        val query: String,
        val encoding: BinarySearchEncoding,
        val bytes: ByteArray,
        val asciiMask: BooleanArray
    )

    fun parseQueries(rawInput: String): List<String> {
        return rawInput.split(',', ';', '\n')
            .map { it.trim() }
            .filter { it.isNotEmpty() }
            .distinct()
    }

    suspend fun search(
        context: Context?,
        targets: List<BinarySearchTargetDescriptor>,
        rawQueryInput: String,
        mode: BinarySearchMode,
        maxResults: Int = MAX_RESULTS,
        onProgress: (
            fraction: Float?,
            readBytes: Long,
            totalBytes: Long,
            currentFile: String,
            matchesCount: Int
        ) -> Unit
    ): BinarySearchSummary {
        val queries = parseQueries(rawQueryInput)
        require(queries.isNotEmpty()) { "Введите хотя бы одну фразу для поиска." }
        val existingTargets = targets.filter { it.file.exists() && it.file.isFile }
        require(existingTargets.isNotEmpty()) { "Не выбран файл прошивки (.bin / .img) для сканирования." }

        val patterns = compilePatterns(queries)
        require(patterns.isNotEmpty()) { "Не удалось подготовить поисковый шаблон." }

        val startedMs = System.currentTimeMillis()
        val hits = ArrayList<BinarySearchHit>(minOf(maxResults, 128))
        var scannedFilesCount = 0
        var scannedBytesTotal = 0L
        val estimatedTotalBytes = existingTargets.sumOf { it.file.length().coerceAtLeast(0L) }.coerceAtLeast(1L)
        var truncatedByLimit = false

        val probeDir = if (context != null) {
            File(context.cacheDir, "binary_search_probe").apply { mkdirs() }
        } else {
            kotlin.io.path.createTempDirectory("binary_search_probe").toFile()
        }

        try {
            val reusableChunkBuf = ByteArray(CHUNK_SIZE_BYTES + OVERLAP_BYTES)

            for ((targetIdx, target) in existingTargets.withIndex()) {
                currentCoroutineContext().ensureActive()
                if (hits.size >= maxResults) {
                    truncatedByLimit = true
                    break
                }

                val targetBaseBytes = existingTargets.take(targetIdx).sumOf { it.file.length().coerceAtLeast(0L) }

                when (mode) {
                    BinarySearchMode.RAW -> {
                        scannedFilesCount++
                        val fileLen = target.file.length()
                        onProgress(
                            (targetBaseBytes.toFloat() / estimatedTotalBytes.toFloat()).coerceIn(0f, 1f),
                            targetBaseBytes,
                            estimatedTotalBytes,
                            target.displayTitle,
                            hits.size
                        )
                        RandomAccessFile(target.file, "r").use { raf ->
                            val readForFile = scanRafRange(
                                raf = raf,
                                startOffset = 0L,
                                length = fileLen,
                                displayOffsetBase = 0L,
                                filePath = target.displayTitle,
                                patterns = patterns,
                                buffer = reusableChunkBuf,
                                hits = hits,
                                maxResults = maxResults
                            ) { bytesDoneInFile ->
                                val globalRead = targetBaseBytes + bytesDoneInFile
                                onProgress(
                                    (globalRead.toFloat() / estimatedTotalBytes.toFloat()).coerceIn(0f, 1f),
                                    globalRead,
                                    estimatedTotalBytes,
                                    target.displayTitle,
                                    hits.size
                                )
                            }
                            scannedBytesTotal += readForFile
                        }
                        if (hits.size >= maxResults) truncatedByLimit = true
                    }

                    BinarySearchMode.DEEP -> {
                        val file = target.file
                        val lowName = target.displayTitle.lowercase(Locale.US)
                        val isExt4 = FirmwareEngine.classifyUnopenableAsExt4OrBootReason(file) == null &&
                            runCatching { Ext4Engine.isExt4Image(file) }.getOrDefault(false)
                        val isZipContainer = target.parts.any { it.isZipSection } ||
                            isZipMagicFile(file) ||
                            lowName.endsWith(".apk") ||
                            lowName.endsWith(".zip") ||
                            lowName.endsWith(".jar")

                        when {
                            isExt4 -> {
                                val res = deepScanExt4(
                                    imgFile = file,
                                    imageTitle = target.displayTitle,
                                    patterns = patterns,
                                    reusableChunkBuf = reusableChunkBuf,
                                    probeDir = probeDir,
                                    hits = hits,
                                    maxResults = maxResults
                                ) { frac, currentPath ->
                                    val globalRead = if (frac != null) {
                                        targetBaseBytes + (file.length() * frac).toLong()
                                    } else {
                                        targetBaseBytes
                                    }
                                    onProgress(
                                        frac?.let { ((targetBaseBytes + file.length() * it) / estimatedTotalBytes.toFloat()).toFloat().coerceIn(0f, 1f) },
                                        globalRead,
                                        estimatedTotalBytes,
                                        currentPath,
                                        hits.size
                                    )
                                }
                                scannedFilesCount += res.first
                                scannedBytesTotal += res.second
                            }

                            isZipContainer && target.parts.isNotEmpty() -> {
                                val res = deepScanManifestParts(
                                    binFile = file,
                                    binTitle = target.displayTitle,
                                    parts = target.parts,
                                    patterns = patterns,
                                    reusableChunkBuf = reusableChunkBuf,
                                    probeDir = probeDir,
                                    hits = hits,
                                    maxResults = maxResults
                                ) { frac, currentPath ->
                                    val globalRead = if (frac != null) {
                                        targetBaseBytes + (file.length() * frac).toLong()
                                    } else {
                                        targetBaseBytes
                                    }
                                    onProgress(
                                        frac?.let { ((targetBaseBytes + file.length() * it) / estimatedTotalBytes.toFloat()).toFloat().coerceIn(0f, 1f) },
                                        globalRead,
                                        estimatedTotalBytes,
                                        currentPath,
                                        hits.size
                                    )
                                }
                                scannedFilesCount += res.first
                                scannedBytesTotal += res.second
                            }

                            isZipMagicFile(file) -> {
                                val res = deepScanZipArchiveFile(
                                    zipFile = file,
                                    archiveLabel = target.displayTitle,
                                    patterns = patterns,
                                    reusableChunkBuf = reusableChunkBuf,
                                    probeDir = probeDir,
                                    hits = hits,
                                    maxResults = maxResults
                                ) { frac, currentPath ->
                                    onProgress(frac, targetBaseBytes, estimatedTotalBytes, currentPath, hits.size)
                                }
                                scannedFilesCount += res.first
                                scannedBytesTotal += res.second
                            }

                            else -> {
                                // Не-ZIP и не-EXT4 файл — сканируем сырым 4 МБ потоком
                                scannedFilesCount++
                                RandomAccessFile(file, "r").use { raf ->
                                    scannedBytesTotal += scanRafRange(
                                        raf = raf,
                                        startOffset = 0L,
                                        length = file.length(),
                                        displayOffsetBase = 0L,
                                        filePath = target.displayTitle,
                                        patterns = patterns,
                                        buffer = reusableChunkBuf,
                                        hits = hits,
                                        maxResults = maxResults
                                    ) { bytesDone ->
                                        val globalRead = targetBaseBytes + bytesDone
                                        onProgress(
                                            (globalRead.toFloat() / estimatedTotalBytes.toFloat()).coerceIn(0f, 1f),
                                            globalRead,
                                            estimatedTotalBytes,
                                            target.displayTitle,
                                            hits.size
                                        )
                                    }
                                }
                            }
                        }

                        if (hits.size >= maxResults) truncatedByLimit = true
                    }
                }
            }
        } finally {
            runCatching { probeDir.deleteRecursively() }
        }

        val durationMs = (System.currentTimeMillis() - startedMs).coerceAtLeast(1L)
        val isoNow = SimpleDateFormat("yyyy-MM-dd'T'HH:mm:ss'Z'", Locale.US).apply {
            timeZone = TimeZone.getTimeZone("UTC")
        }.format(Date())

        val targetTitle = if (existingTargets.size == 1) {
            existingTargets.first().displayTitle
        } else {
            "${existingTargets.first().displayTitle} (+${existingTargets.size - 1})"
        }

        return BinarySearchSummary(
            targetTitle = targetTitle,
            mode = mode,
            queries = queries,
            scannedFilesCount = scannedFilesCount,
            scannedBytes = scannedBytesTotal,
            totalMatches = hits.size,
            truncatedByLimit = truncatedByLimit,
            durationMs = durationMs,
            generatedAtIso = isoNow,
            hits = hits
        )
    }

    private suspend fun deepScanExt4(
        imgFile: File,
        imageTitle: String,
        patterns: List<EncodedPattern>,
        reusableChunkBuf: ByteArray,
        probeDir: File,
        hits: MutableList<BinarySearchHit>,
        maxResults: Int,
        onProgress: (fraction: Float?, currentFile: String) -> Unit
    ): Pair<Int, Long> {
        var filesCount = 0
        var bytesScanned = 0L
        val sb = Ext4Engine.parseSuperblock(imgFile)

        onProgress(null, "$imageTitle: индексация EXT4…")
        val allEntries = Ext4Engine.walkAllFiles(imgFile, sb) { dir, count ->
            onProgress(null, "$imageTitle -> $dir ($count)")
        }

        val candidates = allEntries.filter { entry ->
            !entry.isDir && !entry.isSymlink && entry.size > 0L && isDeepExt4Candidate(entry)
        }
        val total = candidates.size.coerceAtLeast(1)

        candidates.forEachIndexed { idx, entry ->
            currentCoroutineContext().ensureActive()
            if (hits.size >= maxResults) return@forEachIndexed

            val label = "$imageTitle -> ${entry.fullPath}"
            onProgress((idx.toFloat() / total.toFloat()).coerceIn(0f, 1f), label)

            val ext = entry.name.substringAfterLast('.', "").lowercase(Locale.US)
            if (ext in DEEP_ARCHIVE_EXTS) {
                val tempArch = File(probeDir, "ext4_${idx}_${System.nanoTime()}.zip")
                try {
                    Ext4Engine.extractEntryToTempFile(imgFile, sb, entry, tempArch)
                    val (nestedCount, nestedBytes) = deepScanZipArchiveFile(
                        zipFile = tempArch,
                        archiveLabel = label,
                        patterns = patterns,
                        reusableChunkBuf = reusableChunkBuf,
                        probeDir = probeDir,
                        hits = hits,
                        maxResults = maxResults
                    ) { _, innerLabel ->
                        onProgress((idx.toFloat() / total.toFloat()).coerceIn(0f, 1f), innerLabel)
                    }
                    filesCount += nestedCount.coerceAtLeast(1)
                    bytesScanned += nestedBytes
                } catch (e: Throwable) {
                    if (e is CancellationException) throw e
                } finally {
                    if (tempArch.exists()) tempArch.delete()
                }
            } else {
                filesCount++
                try {
                    var streamOffset = 0L
                    var carryLen = 0
                    Ext4Engine.streamScanEntryData(
                        imgFile = imgFile,
                        superblock = sb,
                        entry = entry,
                        maxBytes = entry.size
                    ) { buf, off, len ->
                        // Корректное потоковое сканирование по 4 МБ буферу с overlap 256 байт
                        var srcPos = 0
                        while (srcPos < len) {
                            if (hits.size >= maxResults) break
                            val space = CHUNK_SIZE_BYTES + OVERLAP_BYTES - carryLen
                            val take = minOf(len - srcPos, space)
                            System.arraycopy(buf, off + srcPos, reusableChunkBuf, carryLen, take)
                            val validLen = carryLen + take
                            val isLast = (streamOffset + srcPos + take >= entry.size)
                            val bufStartOffset = (streamOffset + srcPos) - carryLen
                            val scanStart = if (bufStartOffset == 0L) 0 else PRE_CONTEXT_RESERVE
                            val scanLimit = if (isLast) validLen else (validLen - LOOKAHEAD_RESERVE).coerceAtLeast(scanStart)

                            if (scanLimit > scanStart) {
                                scanBufferWindow(
                                    buf = reusableChunkBuf,
                                    validLen = validLen,
                                    scanStart = scanStart,
                                    scanEnd = scanLimit,
                                    bufFileOffset = bufStartOffset,
                                    filePath = label,
                                    patterns = patterns,
                                    hits = hits,
                                    maxResults = maxResults
                                )
                            }

                            if (validLen >= OVERLAP_BYTES) {
                                System.arraycopy(reusableChunkBuf, validLen - OVERLAP_BYTES, reusableChunkBuf, 0, OVERLAP_BYTES)
                                carryLen = OVERLAP_BYTES
                            } else {
                                carryLen = validLen
                            }
                            srcPos += take
                        }
                        streamOffset += len
                    }
                    bytesScanned += entry.size
                } catch (e: Throwable) {
                    if (e is CancellationException) throw e
                }
            }
        }
        return filesCount to bytesScanned
    }

    private suspend fun deepScanManifestParts(
        binFile: File,
        binTitle: String,
        parts: List<ManifestPart>,
        patterns: List<EncodedPattern>,
        reusableChunkBuf: ByteArray,
        probeDir: File,
        hits: MutableList<BinarySearchHit>,
        maxResults: Int,
        onProgress: (fraction: Float?, currentFile: String) -> Unit
    ): Pair<Int, Long> {
        var filesCount = 0
        var bytesScanned = 0L
        val fileLen = binFile.length()
        val totalParts = parts.size.coerceAtLeast(1)

        parts.forEachIndexed { partIdx, part ->
            currentCoroutineContext().ensureActive()
            if (hits.size >= maxResults) return@forEachIndexed
            if (part.offset < 0L || part.offset >= fileLen || part.size <= 0L) return@forEachIndexed

            val clampedSize = minOf(part.size, fileLen - part.offset)
            val partLabel = "$binTitle -> ${part.name}"
            onProgress((partIdx.toFloat() / totalParts.toFloat()).coerceIn(0f, 1f), partLabel)

            val entries = if (part.isZipSection) {
                runCatching {
                    RandomAccessFile(binFile, "r").use { raf ->
                        ZipSectionReader.listEntries(raf, part.offset, clampedSize)
                    }
                }.getOrDefault(emptyList())
            } else {
                emptyList()
            }

            if (entries.isNotEmpty()) {
                val filteredEntries = entries.filter { e ->
                    !e.isEncrypted && e.uncompressedSize > 0L && isDeepZipEntryCandidate(e.fileName)
                }
                val entryTotal = filteredEntries.size.coerceAtLeast(1)
                filteredEntries.forEachIndexed { eIdx, ze ->
                    currentCoroutineContext().ensureActive()
                    if (hits.size >= maxResults) return@forEachIndexed

                    val entryPath = "$partLabel -> ${ze.fileName}"
                    val combinedFrac = (partIdx.toFloat() + (eIdx.toFloat() / entryTotal.toFloat())) / totalParts.toFloat()
                    onProgress(combinedFrac.coerceIn(0f, 1f), entryPath)

                    val innerExt = ze.displayName.substringAfterLast('.', "").lowercase(Locale.US)
                    if (innerExt in DEEP_ARCHIVE_EXTS) {
                        val tempNested = File(probeDir, "part_${partIdx}_${eIdx}_${System.nanoTime()}.zip")
                        try {
                            ZipSectionReader.extractEntryToTempFile(binFile, part.offset, clampedSize, ze, tempNested)
                            val (c, b) = deepScanZipArchiveFile(
                                zipFile = tempNested,
                                archiveLabel = entryPath,
                                patterns = patterns,
                                reusableChunkBuf = reusableChunkBuf,
                                probeDir = probeDir,
                                hits = hits,
                                maxResults = maxResults
                            ) { _, deepPath ->
                                onProgress(combinedFrac.coerceIn(0f, 1f), deepPath)
                            }
                            filesCount += c.coerceAtLeast(1)
                            bytesScanned += b
                        } catch (e: Throwable) {
                            if (e is CancellationException) throw e
                        } finally {
                            if (tempNested.exists()) tempNested.delete()
                        }
                    } else {
                        filesCount++
                        try {
                            val corCtx = currentCoroutineContext()
                            val readBytes = ZipSectionReader.openEntryInputStream(
                                sourceFile = binFile,
                                baseOffset = part.offset,
                                sectionSize = clampedSize,
                                entry = ze
                            ) { input ->
                                scanInputStreamWithOverlap(
                                    input = input,
                                    filePath = entryPath,
                                    patterns = patterns,
                                    buffer = reusableChunkBuf,
                                    hits = hits,
                                    maxResults = maxResults,
                                    corCtx = corCtx
                                )
                            }
                            bytesScanned += readBytes
                        } catch (e: Throwable) {
                            if (e is CancellationException) throw e
                        }
                    }
                }
            } else {
                // Сырая секция внутри .bin — сканируем её потоково со смещения part.offset
                filesCount++
                RandomAccessFile(binFile, "r").use { raf ->
                    bytesScanned += scanRafRange(
                        raf = raf,
                        startOffset = part.offset,
                        length = clampedSize,
                        displayOffsetBase = part.offset,
                        filePath = partLabel,
                        patterns = patterns,
                        buffer = reusableChunkBuf,
                        hits = hits,
                        maxResults = maxResults
                    ) { bytesInPart ->
                        val frac = (partIdx.toFloat() + (bytesInPart.toFloat() / clampedSize.coerceAtLeast(1L).toFloat())) / totalParts.toFloat()
                        onProgress(frac.coerceIn(0f, 1f), partLabel)
                    }
                }
            }
        }
        return filesCount to bytesScanned
    }

    internal suspend fun deepScanZipArchiveFile(
        zipFile: File,
        archiveLabel: String,
        patterns: List<EncodedPattern>,
        reusableChunkBuf: ByteArray,
        probeDir: File,
        hits: MutableList<BinarySearchHit>,
        maxResults: Int,
        onProgress: (fraction: Float?, currentFile: String) -> Unit
    ): Pair<Int, Long> {
        var filesCount = 0
        var bytesScanned = 0L

        try {
            ZipFile(zipFile).use { zip ->
                val list = mutableListOf<java.util.zip.ZipEntry>()
                val en = zip.entries()
                while (en.hasMoreElements()) {
                    val ze = en.nextElement()
                    if (!ze.isDirectory && isDeepZipEntryCandidate(ze.name)) {
                        list.add(ze)
                    }
                }
                val total = list.size.coerceAtLeast(1)
                list.forEachIndexed { idx, ze ->
                    currentCoroutineContext().ensureActive()
                    if (hits.size >= maxResults) return@forEachIndexed

                    val itemPath = "$archiveLabel -> ${ze.name}"
                    onProgress((idx.toFloat() / total.toFloat()).coerceIn(0f, 1f), itemPath)

                    val ext = ze.name.substringAfterLast('/', ze.name)
                        .substringAfterLast('.', "")
                        .lowercase(Locale.US)
                    if (ext in DEEP_ARCHIVE_EXTS) {
                        val tempNested = File(probeDir, "nested_${idx}_${System.nanoTime()}.zip")
                        try {
                            zip.getInputStream(ze).use { input ->
                                tempNested.outputStream().use { out ->
                                    val copyBuf = ByteArray(FirmwareEngine.STREAM_BUFFER_SIZE)
                                    while (true) {
                                        currentCoroutineContext().ensureActive()
                                        val r = input.read(copyBuf)
                                        if (r <= 0) break
                                        out.write(copyBuf, 0, r)
                                    }
                                }
                            }
                            val (c, b) = deepScanZipArchiveFile(
                                zipFile = tempNested,
                                archiveLabel = itemPath,
                                patterns = patterns,
                                reusableChunkBuf = reusableChunkBuf,
                                probeDir = probeDir,
                                hits = hits,
                                maxResults = maxResults,
                                onProgress = onProgress
                            )
                            filesCount += c.coerceAtLeast(1)
                            bytesScanned += b
                        } catch (e: Throwable) {
                            if (e is CancellationException) throw e
                        } finally {
                            if (tempNested.exists()) tempNested.delete()
                        }
                    } else {
                        filesCount++
                        try {
                            val corCtx = currentCoroutineContext()
                            zip.getInputStream(ze).use { input ->
                                bytesScanned += scanInputStreamWithOverlap(
                                    input = input,
                                    filePath = itemPath,
                                    patterns = patterns,
                                    buffer = reusableChunkBuf,
                                    hits = hits,
                                    maxResults = maxResults,
                                    corCtx = corCtx
                                )
                            }
                        } catch (e: Throwable) {
                            if (e is CancellationException) throw e
                        }
                    }
                }
            }
        } catch (e: Throwable) {
            if (e is CancellationException) throw e
        }
        return filesCount to bytesScanned
    }

    /**
     * Потоково читает диапазон RandomAccessFile чанками по 4 МБ с перекрытием 256 байт.
     */
    private suspend fun scanRafRange(
        raf: RandomAccessFile,
        startOffset: Long,
        length: Long,
        displayOffsetBase: Long,
        filePath: String,
        patterns: List<EncodedPattern>,
        buffer: ByteArray,
        hits: MutableList<BinarySearchHit>,
        maxResults: Int,
        onBytesAdvanced: (Long) -> Unit
    ): Long {
        if (length <= 0L) return 0L
        var remaining = length
        var carryLen = 0
        var streamPos = 0L
        raf.seek(startOffset)

        while (remaining > 0L && hits.size < maxResults) {
            currentCoroutineContext().ensureActive()
            val toRead = minOf(remaining, CHUNK_SIZE_BYTES.toLong()).toInt()
            var readTotal = 0
            while (readTotal < toRead) {
                val r = raf.read(buffer, carryLen + readTotal, toRead - readTotal)
                if (r <= 0) break
                readTotal += r
            }
            if (readTotal <= 0) break

            val validLen = carryLen + readTotal
            val isLastChunk = (remaining - readTotal) <= 0L
            val bufFileOffset = displayOffsetBase + streamPos - carryLen.toLong()
            val scanStart = if (streamPos == 0L) 0 else PRE_CONTEXT_RESERVE
            val scanLimit = if (isLastChunk) validLen else (validLen - LOOKAHEAD_RESERVE).coerceAtLeast(scanStart)

            if (scanLimit > scanStart) {
                scanBufferWindow(
                    buf = buffer,
                    validLen = validLen,
                    scanStart = scanStart,
                    scanEnd = scanLimit,
                    bufFileOffset = bufFileOffset,
                    filePath = filePath,
                    patterns = patterns,
                    hits = hits,
                    maxResults = maxResults
                )
            }

            streamPos += readTotal.toLong()
            remaining -= readTotal.toLong()
            onBytesAdvanced(streamPos)

            if (!isLastChunk && hits.size < maxResults) {
                val nextCarry = minOf(OVERLAP_BYTES, validLen)
                if (nextCarry > 0) {
                    System.arraycopy(buffer, validLen - nextCarry, buffer, 0, nextCarry)
                }
                carryLen = nextCarry
            }
        }
        return streamPos
    }

    /**
     * Потоково читает InputStream (например, распакованную DEFLATE-запись ZIP) чанками до 4 МБ с overlap 256 байт.
     */
    internal fun scanInputStreamWithOverlap(
        input: InputStream,
        filePath: String,
        patterns: List<EncodedPattern>,
        buffer: ByteArray,
        hits: MutableList<BinarySearchHit>,
        maxResults: Int,
        corCtx: kotlin.coroutines.CoroutineContext
    ): Long {
        var carryLen = 0
        var streamPos = 0L
        var eof = false

        while (!eof && hits.size < maxResults) {
            corCtx.ensureActive()
            var readTotal = 0
            while (readTotal < CHUNK_SIZE_BYTES) {
                val r = input.read(buffer, carryLen + readTotal, CHUNK_SIZE_BYTES - readTotal)
                if (r < 0) {
                    eof = true
                    break
                }
                if (r == 0) break
                readTotal += r
            }
            if (readTotal == 0 && carryLen == 0) break

            val validLen = carryLen + readTotal
            val bufFileOffset = streamPos - carryLen.toLong()
            val scanStart = if (streamPos == 0L) 0 else PRE_CONTEXT_RESERVE
            val scanLimit = if (eof) validLen else (validLen - LOOKAHEAD_RESERVE).coerceAtLeast(scanStart)

            if (scanLimit > scanStart) {
                scanBufferWindow(
                    buf = buffer,
                    validLen = validLen,
                    scanStart = scanStart,
                    scanEnd = scanLimit,
                    bufFileOffset = bufFileOffset,
                    filePath = filePath,
                    patterns = patterns,
                    hits = hits,
                    maxResults = maxResults
                )
            }

            streamPos += readTotal.toLong()
            if (!eof && hits.size < maxResults) {
                val nextCarry = minOf(OVERLAP_BYTES, validLen)
                if (nextCarry > 0) {
                    System.arraycopy(buffer, validLen - nextCarry, buffer, 0, nextCarry)
                }
                carryLen = nextCarry
            }
        }
        return streamPos
    }

    private fun scanBufferWindow(
        buf: ByteArray,
        validLen: Int,
        scanStart: Int,
        scanEnd: Int,
        bufFileOffset: Long,
        filePath: String,
        patterns: List<EncodedPattern>,
        hits: MutableList<BinarySearchHit>,
        maxResults: Int
    ) {
        val lastMatchPos = IntArray(patterns.size) { -1 }

        var pos = scanStart
        while (pos < scanEnd) {
            val b = buf[pos]
            for (pIdx in patterns.indices) {
                val pat = patterns[pIdx]
                val pLen = pat.bytes.size
                if (pos + pLen > validLen) continue
                val prevMatch = lastMatchPos[pIdx]
                if (prevMatch >= 0 && pos - prevMatch < pLen) continue
                if (!byteMatches(b, pat.bytes[0], pat.asciiMask[0])) continue

                var matched = true
                var j = 1
                while (j < pLen) {
                    if (!byteMatches(buf[pos + j], pat.bytes[j], pat.asciiMask[j])) {
                        matched = false
                        break
                    }
                    j++
                }
                if (matched) {
                    lastMatchPos[pIdx] = pos
                    val absOffset = bufFileOffset + pos.toLong()
                    val snippet = extractReadableContext(
                        buf = buf,
                        validLen = validLen,
                        matchStart = pos,
                        matchLen = pLen,
                        encoding = pat.encoding
                    )
                    hits.add(
                        BinarySearchHit(
                            filePath = filePath,
                            offsetBytes = absOffset,
                            offsetHex = "0x%08X".format(Locale.US, absOffset),
                            encoding = pat.encoding,
                            matchedQuery = pat.query,
                            contextSnippet = snippet
                        )
                    )
                    if (hits.size >= maxResults) return
                }
            }
            pos++
        }
    }

    private fun byteMatches(hay: Byte, patByteLower: Byte, isAsciiLetter: Boolean): Boolean {
        if (hay == patByteLower) return true
        if (!isAsciiLetter) return false
        val c = hay.toInt() and 0xFF
        val folded = if (c in 'A'.code..'Z'.code) (c + 32).toByte() else hay
        return folded == patByteLower
    }

    internal fun extractReadableContext(
        buf: ByteArray,
        validLen: Int,
        matchStart: Int,
        matchLen: Int,
        encoding: BinarySearchEncoding
    ): String {
        var ctxStart = (matchStart - CONTEXT_RADIUS_BYTES).coerceAtLeast(0)
        var ctxEnd = (matchStart + matchLen + CONTEXT_RADIUS_BYTES).coerceAtMost(validLen)

        if (encoding == BinarySearchEncoding.UTF_16LE) {
            // Выравниваем начало и конец среза по чётной 2-байтовой границе относительно matchStart
            if ((matchStart - ctxStart) % 2 != 0 && ctxStart + 1 < matchStart) {
                ctxStart++
            }
            if ((ctxEnd - ctxStart) % 2 != 0 && ctxEnd > matchStart + matchLen) {
                ctxEnd--
            }
            val raw = String(buf, ctxStart, (ctxEnd - ctxStart).coerceAtLeast(0), StandardCharsets.UTF_16LE)
            return cleanPrintableSnippet(raw)
        }

        val raw = String(buf, ctxStart, (ctxEnd - ctxStart).coerceAtLeast(0), StandardCharsets.UTF_8)
        return cleanPrintableSnippet(raw)
    }

    private fun cleanPrintableSnippet(raw: String): String {
        val sb = StringBuilder(raw.length)
        var lastWasSpace = true
        for (ch in raw) {
            val printable = when {
                ch == '\uFFFD' -> false
                ch == '\n' || ch == '\r' || ch == '\t' || ch == '\u0000' -> false
                ch.code < 0x20 || ch.code == 0x7F -> false
                Character.isISOControl(ch) -> false
                else -> true
            }
            if (printable) {
                sb.append(ch)
                lastWasSpace = ch.isWhitespace()
            } else if (!lastWasSpace) {
                sb.append(' ')
                lastWasSpace = true
            }
        }
        return sb.toString().trim()
    }

    private fun compilePatterns(queries: List<String>): List<EncodedPattern> {
        val list = ArrayList<EncodedPattern>(queries.size * 2)
        for (q in queries) {
            // UTF-8 pattern (ASCII letters folded to lowercase)
            val utf8 = q.toByteArray(StandardCharsets.UTF_8)
            if (utf8.isNotEmpty()) {
                val folded = ByteArray(utf8.size)
                val mask = BooleanArray(utf8.size)
                for (i in utf8.indices) {
                    val b = utf8[i].toInt() and 0xFF
                    if (b in 'A'.code..'Z'.code) {
                        folded[i] = (b + 32).toByte()
                        mask[i] = true
                    } else if (b in 'a'.code..'z'.code) {
                        folded[i] = b.toByte()
                        mask[i] = true
                    } else {
                        folded[i] = utf8[i]
                        mask[i] = false
                    }
                }
                list.add(EncodedPattern(q, BinarySearchEncoding.UTF_8, folded, mask))
            }

            // UTF-16LE pattern (ASCII letter BMP units folded to lowercase)
            val utf16 = q.toByteArray(StandardCharsets.UTF_16LE)
            if (utf16.size >= 2) {
                val folded = utf16.copyOf()
                val mask = BooleanArray(utf16.size)
                var i = 0
                while (i + 1 < utf16.size) {
                    val lo = utf16[i].toInt() and 0xFF
                    val hi = utf16[i + 1].toInt() and 0xFF
                    if (hi == 0 && (lo in 'A'.code..'Z'.code || lo in 'a'.code..'z'.code)) {
                        folded[i] = (if (lo in 'A'.code..'Z'.code) lo + 32 else lo).toByte()
                        mask[i] = true
                    }
                    i += 2
                }
                list.add(EncodedPattern(q, BinarySearchEncoding.UTF_16LE, folded, mask))
            }
        }
        return list
    }

    private fun isDeepExt4Candidate(entry: Ext4Entry): Boolean {
        val low = entry.fullPath.lowercase(Locale.US)
        val ext = entry.name.substringAfterLast('.', "").lowercase(Locale.US)
        if (ext in DEEP_ARCHIVE_EXTS || ext in DEEP_DIRECT_SCAN_EXTS) return true
        return low.contains("/etc/") ||
            low.contains("/assets/") ||
            low.contains("/lib/") ||
            low.contains("/lib64/") ||
            low.contains("/bin/") ||
            low.endsWith(".prop") ||
            low.endsWith(".rc")
    }

    private fun isDeepZipEntryCandidate(entryName: String): Boolean {
        if (entryName.endsWith("/")) return false
        val low = entryName.lowercase(Locale.US)
        if (low.startsWith("assets/") || low.startsWith("res/xml/") || low.startsWith("res/raw/") || low.startsWith("lib/")) {
            return true
        }
        val base = low.substringAfterLast('/')
        val ext = base.substringAfterLast('.', "")
        if (ext in DEEP_ARCHIVE_EXTS || ext in DEEP_DIRECT_SCAN_EXTS) return true
        return base == "resources.arsc" || base.startsWith("classes") || base == "build.prop"
    }

    private fun isZipMagicFile(file: File): Boolean {
        if (!file.exists() || file.length() < 4L) return false
        return runCatching {
            val h = ByteArray(4)
            RandomAccessFile(file, "r").use { it.readFully(h) }
            h[0] == 0x50.toByte() && h[1] == 0x4B.toByte() && h[2] == 0x03.toByte() && h[3] == 0x04.toByte()
        }.getOrDefault(false)
    }

    fun reportFile(context: Context): File = File(FirmwareEngine.workDir(context), "binary_search_report.json")

    fun saveReportToWorkspace(context: Context, summary: BinarySearchSummary): File {
        val out = reportFile(context)
        out.parentFile?.mkdirs()
        out.writeText(serializeReportJson(summary), StandardCharsets.UTF_8)
        return out
    }

    fun serializeReportJson(summary: BinarySearchSummary): String {
        val sb = StringBuilder(summary.hits.size * 160 + 512)
        sb.append("{\n")
        sb.append("  \"schemaVersion\": 1,\n")
        sb.append("  \"targetTitle\": \"").append(escapeJson(summary.targetTitle)).append("\",\n")
        sb.append("  \"mode\": \"").append(summary.mode.name).append("\",\n")
        sb.append("  \"generatedAt\": \"").append(escapeJson(summary.generatedAtIso)).append("\",\n")
        sb.append("  \"queries\": [")
        summary.queries.forEachIndexed { idx, q ->
            if (idx > 0) sb.append(", ")
            sb.append('"').append(escapeJson(q)).append('"')
        }
        sb.append("],\n")
        sb.append("  \"scannedFilesCount\": ").append(summary.scannedFilesCount).append(",\n")
        sb.append("  \"scannedBytes\": ").append(summary.scannedBytes).append(",\n")
        sb.append("  \"totalMatches\": ").append(summary.totalMatches).append(",\n")
        sb.append("  \"truncatedByLimit\": ").append(summary.truncatedByLimit).append(",\n")
        sb.append("  \"durationMs\": ").append(summary.durationMs).append(",\n")
        sb.append("  \"hits\": [\n")
        summary.hits.forEachIndexed { idx, hit ->
            val comma = if (idx < summary.hits.lastIndex) "," else ""
            sb.append("    {\n")
            sb.append("      \"filePath\": \"").append(escapeJson(hit.filePath)).append("\",\n")
            sb.append("      \"offsetHex\": \"").append(escapeJson(hit.offsetHex)).append("\",\n")
            sb.append("      \"offsetBytes\": ").append(hit.offsetBytes).append(",\n")
            sb.append("      \"encoding\": \"").append(hit.encoding.label).append("\",\n")
            sb.append("      \"matchedQuery\": \"").append(escapeJson(hit.matchedQuery)).append("\",\n")
            sb.append("      \"contextSnippet\": \"").append(escapeJson(hit.contextSnippet)).append("\"\n")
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
