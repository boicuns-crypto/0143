package com.example.fwtool

import android.content.Context
import android.net.Uri
import android.provider.OpenableColumns
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.io.InputStream
import java.io.OutputStream
import java.io.RandomAccessFile
import java.security.MessageDigest
import java.util.Arrays
import java.util.Locale
import java.util.zip.CRC32

data class AnalysisResult(
    val fileName: String,
    val size: Long,
    val sha256: String,
    val crc32: String,
    val headerHex: String,
    val signatures: List<Pair<Long, String>>
)

data class HexRow(
    val offset: Long,
    val hexBytes: List<String>,
    val ascii: String
)

data class ManifestPart(
    val name: String,
    val offset: Long,
    val size: Long,
    val padByte: Int,
    val category: PartCategory = PartCategory.DATA_UNKNOWN,
    val summary: String = "",
    val isExtracted: Boolean,
    val extractedSize: Long?,
    val isModified: Boolean
)

data class WorkspaceSnapshot(
    val analysis: AnalysisResult,
    val manifestText: String,
    val parts: List<ManifestPart>
)

object FirmwareEngine {

    const val STREAM_BUFFER_SIZE = 4 * 1024 * 1024 // 4 МБ

    private val SIGNATURES = linkedMapOf(
        "GPT (EFI PART)" to "EFI PART".toByteArray(),
        "SquashFS (LE)" to "hsqs".toByteArray(),
        "SquashFS (BE)" to "sqsh".toByteArray(),
        "U-Boot uImage" to byteArrayOf(0x27, 0x05, 0x19, 0x56),
        "Android Boot" to "ANDROID!".toByteArray(),
        "Device Tree (DTB)" to byteArrayOf(0xD0.toByte(), 0x0D, 0xFE.toByte(), 0xED.toByte()),
        "Sparse Image" to byteArrayOf(0x3A, 0xFF.toByte(), 0x26, 0xED.toByte()),
        "UBIFS/UBI" to "UBI#".toByteArray(),
        "ELF Binary" to byteArrayOf(0x7F, 'E'.code.toByte(), 'L'.code.toByte(), 'F'.code.toByte()),
        "ZIP Archive" to byteArrayOf('P'.code.toByte(), 'K'.code.toByte(), 0x03, 0x04),
        "GZIP" to byteArrayOf(0x1F, 0x8B.toByte(), 0x08)
    )

    fun workDir(context: Context): File =
        File(context.filesDir, "firmware_workspace").apply { mkdirs() }

    fun resolveDisplayName(context: Context, uri: Uri): String {
        val cursor = runCatching {
            context.contentResolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null)
        }.getOrNull()
        cursor?.use {
            if (it.moveToFirst()) {
                val idx = it.getColumnIndex(OpenableColumns.DISPLAY_NAME)
                if (idx >= 0) {
                    val name = it.getString(idx)
                    if (!name.isNullOrBlank()) return name
                }
            }
        }
        return uri.lastPathSegment?.substringAfterLast('/')?.takeIf { it.isNotBlank() } ?: "firmware.bin"
    }

    fun resolveFileSize(context: Context, uri: Uri): Long? {
        val cursor = runCatching {
            context.contentResolver.query(uri, arrayOf(OpenableColumns.SIZE), null, null, null)
        }.getOrNull()
        cursor?.use {
            if (it.moveToFirst()) {
                val idx = it.getColumnIndex(OpenableColumns.SIZE)
                if (idx >= 0 && !it.isNull(idx)) {
                    val size = it.getLong(idx)
                    if (size > 0L) return size
                }
            }
        }
        return null
    }

    fun analyzeAndSaveOriginal(
        context: Context,
        uri: Uri,
        displayName: String,
        onProgress: ((Float?, String) -> Unit)? = null
    ): AnalysisResult {
        val dir = workDir(context)
        val origFile = File(dir, "original.bin")
        val partsDir = File(dir, "parts")
        if (partsDir.exists()) {
            partsDir.deleteRecursively()
        }

        val expectedSize = resolveFileSize(context, uri)
        val analysis = try {
            context.contentResolver.openInputStream(uri)?.use { input ->
                origFile.outputStream().use { output ->
                    analyzeStream(
                        input = input,
                        copyOutput = output,
                        displayName = displayName,
                        expectedSize = expectedSize,
                        onProgress = onProgress
                    )
                }
            } ?: error("Не удалось прочитать файл")
        } catch (t: Throwable) {
            if (origFile.exists()) origFile.delete()
            throw t
        }

        buildAndWriteClassifiedManifest(origFile, File(dir, "manifest.json"), analysis)
        return analysis
    }

    fun analyzeAndSaveOriginalFromFile(
        context: Context,
        sourceFile: File,
        displayName: String,
        onProgress: ((Float?, String) -> Unit)? = null
    ): AnalysisResult {
        val dir = workDir(context)
        val origFile = File(dir, "original.bin")
        val partsDir = File(dir, "parts")
        if (partsDir.exists()) {
            partsDir.deleteRecursively()
        }
        if (origFile.exists()) {
            origFile.delete()
        }

        val expectedSize = sourceFile.length().takeIf { it > 0L }
        val analysis = try {
            if (sourceFile.renameTo(origFile)) {
                origFile.inputStream().use { input ->
                    analyzeStream(
                        input = input,
                        copyOutput = null,
                        displayName = displayName,
                        expectedSize = expectedSize,
                        onProgress = onProgress
                    )
                }
            } else {
                sourceFile.inputStream().use { input ->
                    origFile.outputStream().use { output ->
                        analyzeStream(
                            input = input,
                            copyOutput = output,
                            displayName = displayName,
                            expectedSize = expectedSize,
                            onProgress = onProgress
                        )
                    }
                }
            }
        } catch (t: Throwable) {
            if (origFile.exists()) origFile.delete()
            throw t
        } finally {
            if (sourceFile.exists() && sourceFile.absolutePath != origFile.absolutePath) {
                sourceFile.delete()
            }
        }

        buildAndWriteClassifiedManifest(origFile, File(dir, "manifest.json"), analysis)
        return analysis
    }

    fun loadExistingWorkspace(context: Context): WorkspaceSnapshot? {
        val dir = workDir(context)
        val origFile = File(dir, "original.bin")
        val manifestFile = File(dir, "manifest.json")
        if (!origFile.exists() || origFile.length() == 0L || !manifestFile.exists()) {
            return null
        }

        val manifestText = manifestFile.readText()
        val displayName = runCatching {
            JSONObject(manifestText).optString("original_name", "firmware.bin")
        }.getOrDefault("firmware.bin").ifBlank { "firmware.bin" }

        val analysis = origFile.inputStream().use { input ->
            analyzeStream(input = input, copyOutput = null, displayName = displayName)
        }
        val parts = readManifestParts(context, origFile.length())
        return WorkspaceSnapshot(
            analysis = analysis,
            manifestText = manifestText,
            parts = parts
        )
    }

    fun readHexSlice(context: Context, startOffset: Long, length: Int = 64): List<HexRow> {
        val origFile = File(workDir(context), "original.bin")
        if (!origFile.exists()) return emptyList()
        val fileLen = origFile.length()
        if (fileLen <= 0L) return emptyList()

        val safeStart = startOffset.coerceIn(0L, fileLen - 1L)
        val alignedStart = (safeStart / 16L) * 16L
        val toRead = minOf(length.toLong(), fileLen - alignedStart).toInt()
        if (toRead <= 0) return emptyList()

        val slice = ByteArray(toRead)
        RandomAccessFile(origFile, "r").use { raf ->
            raf.seek(alignedStart)
            raf.readFully(slice)
        }

        val rows = mutableListOf<HexRow>()
        var rowOffset = 0
        while (rowOffset < slice.size) {
            val rowEnd = minOf(rowOffset + 16, slice.size)
            val hexBytes = ArrayList<String>(rowEnd - rowOffset)
            val asciiBuilder = StringBuilder(rowEnd - rowOffset)
            for (idx in rowOffset until rowEnd) {
                val b = slice[idx]
                hexBytes.add("%02X".format(Locale.US, b))
                val v = b.toInt() and 0xFF
                asciiBuilder.append(if (v in 0x20..0x7E) v.toChar() else '.')
            }
            rows.add(
                HexRow(
                    offset = alignedStart + rowOffset.toLong(),
                    hexBytes = hexBytes,
                    ascii = asciiBuilder.toString()
                )
            )
            rowOffset += 16
        }
        return rows
    }

    fun readManifestText(context: Context): String {
        val manifestFile = File(workDir(context), "manifest.json")
        return if (manifestFile.exists()) manifestFile.readText() else ""
    }

    fun saveManifestText(context: Context, jsonText: String): List<ManifestPart> {
        val dir = workDir(context)
        val origFile = File(dir, "original.bin")
        require(origFile.exists()) { "Сначала откройте исходный .bin файл" }
        val fileLen = origFile.length()

        val parsed = try {
            JSONObject(jsonText)
        } catch (e: Exception) {
            error("Некорректный JSON: ${e.message}")
        }
        val partsArr = parsed.optJSONArray("parts")
            ?: error("В manifest.json отсутствует массив \"parts\"")

        RandomAccessFile(origFile, "r").use { raf ->
            for (i in 0 until partsArr.length()) {
                val part = partsArr.getJSONObject(i)
                val name = part.optString("name", "").trim()
                val offset = part.optLong("offset", -1L)
                val size = part.optLong("size", -1L)
                require(isValidPartName(name)) {
                    "Недопустимое имя раздела #$i: \"$name\""
                }
                require(offset in 0L until fileLen) {
                    "Смещение раздела $name ($offset) вне пределов файла ($fileLen)"
                }
                require(size > 0L && offset + size <= fileLen) {
                    "Размер раздела $name ($offset + $size) выходит за пределы файла ($fileLen)"
                }
                if (!part.has("category") || part.optString("category").isBlank() ||
                    !part.has("summary") || part.optString("summary").isBlank()
                ) {
                    val classification = PartClassifier.classifyFromFile(raf, offset, size, name)
                    if (!part.has("category") || part.optString("category").isBlank()) {
                        part.put("category", classification.category.name)
                    }
                    if (!part.has("summary") || part.optString("summary").isBlank()) {
                        part.put("summary", classification.summary)
                    }
                }
            }
        }

        File(dir, "manifest.json").writeText(parsed.toString(2))
        return readManifestParts(context, fileLen)
    }

    fun generateManifestFromSignatures(context: Context, analysis: AnalysisResult): Pair<String, List<ManifestPart>> {
        val dir = workDir(context)
        val origFile = File(dir, "original.bin")
        require(origFile.exists()) { "Сначала откройте исходный .bin файл" }
        val manifestFile = File(dir, "manifest.json")
        val formatted = buildAndWriteClassifiedManifest(origFile, manifestFile, analysis)
        return formatted to readManifestParts(context, origFile.length())
    }

    fun readManifestParts(context: Context, cachedOriginalSize: Long? = null): List<ManifestPart> {
        val dir = workDir(context)
        val origFile = File(dir, "original.bin")
        val manifestFile = File(dir, "manifest.json")
        if (!origFile.exists() || !manifestFile.exists()) return emptyList()

        val fileLen = cachedOriginalSize ?: origFile.length()
        val partsDir = File(dir, "parts")
        val manifest = runCatching { JSONObject(manifestFile.readText()) }.getOrNull() ?: return emptyList()
        val partsArr = manifest.optJSONArray("parts") ?: return emptyList()

        val result = ArrayList<ManifestPart>(partsArr.length())
        var origBuffer: ByteArray? = null
        var partBuffer: ByteArray? = null

        RandomAccessFile(origFile, "r").use { raf ->
            for (i in 0 until partsArr.length()) {
                val part = partsArr.optJSONObject(i) ?: continue
                val name = part.optString("name", "part_$i.bin")
                val offset = part.optLong("offset", 0L).coerceAtLeast(0L)
                val size = part.optLong("size", 0L).coerceAtLeast(0L)
                val padByte = part.optInt("pad_byte", 0) and 0xFF

                val rawCategory = part.optString("category", "")
                val rawSummary = part.optString("summary", "")
                val classification = if (rawCategory.isBlank() || rawSummary.isBlank()) {
                    PartClassifier.classifyFromFile(raf, offset, size, name)
                } else {
                    PartClassification(
                        category = PartCategory.fromNameOrDefault(rawCategory),
                        summary = rawSummary
                    )
                }

                val partFile = if (isValidPartName(name)) File(partsDir, name) else null
                val extracted = partFile?.exists() == true
                val extractedSize = if (partFile != null && extracted) partFile.length() else null

                val modified = if (partFile != null && extracted && offset < fileLen) {
                    val expectedOrigLen = minOf(size, fileLen - offset)
                    if (extractedSize != expectedOrigLen) {
                        true
                    } else {
                        val b1 = origBuffer ?: ByteArray(STREAM_BUFFER_SIZE).also { origBuffer = it }
                        val b2 = partBuffer ?: ByteArray(STREAM_BUFFER_SIZE).also { partBuffer = it }
                        !streamsEqual(raf, offset, expectedOrigLen, partFile, b1, b2)
                    }
                } else {
                    false
                }

                result.add(
                    ManifestPart(
                        name = name,
                        offset = offset,
                        size = size,
                        padByte = padByte,
                        category = classification.category,
                        summary = classification.summary,
                        isExtracted = extracted,
                        extractedSize = extractedSize,
                        isModified = modified
                    )
                )
            }
        }
        return result
    }

    fun unpackParts(context: Context): List<String> {
        val dir = workDir(context)
        val origFile = File(dir, "original.bin")
        val manifestFile = File(dir, "manifest.json")
        require(origFile.exists() && manifestFile.exists()) { "Сначала откройте .bin файл" }

        val partsDir = File(dir, "parts").apply { mkdirs() }
        val manifest = JSONObject(manifestFile.readText())
        val parts = manifest.getJSONArray("parts")
        val extracted = mutableListOf<String>()
        val buffer = ByteArray(STREAM_BUFFER_SIZE)

        RandomAccessFile(origFile, "r").use { raf ->
            val fileLen = raf.length()
            for (i in 0 until parts.length()) {
                val part = parts.getJSONObject(i)
                val name = part.getString("name")
                require(isValidPartName(name)) { "Недопустимое имя раздела: $name" }
                val offset = part.getLong("offset")
                val size = part.getLong("size")
                require(offset in 0L until fileLen) {
                    "Смещение $offset для $name выходит за пределы файла"
                }
                require(size > 0L) {
                    "Некорректный размер $size для $name"
                }

                val actualSize = minOf(size, fileLen - offset)
                raf.seek(offset)
                var remaining = actualSize
                File(partsDir, name).outputStream().use { out ->
                    while (remaining > 0L) {
                        val toRead = minOf(remaining, buffer.size.toLong()).toInt()
                        val read = raf.read(buffer, 0, toRead)
                        if (read <= 0) break
                        out.write(buffer, 0, read)
                        remaining -= read.toLong()
                    }
                }
                extracted.add("$name (0x${offset.toString(16).uppercase(Locale.US)}, $actualSize Б)")
            }
        }
        return extracted
    }

    fun exportPartToUri(context: Context, partName: String, outputUri: Uri): String {
        require(isValidPartName(partName)) { "Недопустимое имя раздела: $partName" }
        val partFile = File(File(workDir(context), "parts"), partName)
        require(partFile.exists()) { "Раздел $partName ещё не распакован" }

        val buffer = ByteArray(STREAM_BUFFER_SIZE)
        val totalSize = partFile.length()
        partFile.inputStream().use { input ->
            context.contentResolver.openOutputStream(outputUri)?.use { out ->
                copyStreamWithBuffer(input, out, buffer)
            } ?: error("Не удалось сохранить раздел $partName")
        }
        return "Экспортирован раздел $partName ($totalSize байт)"
    }

    fun replacePartFromUri(context: Context, partName: String, maxSize: Long, inputUri: Uri): String {
        require(isValidPartName(partName)) { "Недопустимое имя раздела: $partName" }
        val partsDir = File(workDir(context), "parts").apply { mkdirs() }
        val targetPart = File(partsDir, partName)
        val tmpPart = File(partsDir, "$partName.tmp")
        val buffer = ByteArray(STREAM_BUFFER_SIZE)
        var totalWritten = 0L

        try {
            context.contentResolver.openInputStream(inputUri)?.use { input ->
                tmpPart.outputStream().use { out ->
                    while (true) {
                        val read = input.read(buffer)
                        if (read <= 0) break
                        totalWritten += read.toLong()
                        require(totalWritten <= maxSize) {
                            "Файл больше слота $partName ($totalWritten > $maxSize байт)"
                        }
                        out.write(buffer, 0, read)
                    }
                }
            } ?: error("Не удалось прочитать файл для замены")

            if (targetPart.exists()) {
                targetPart.delete()
            }
            if (!tmpPart.renameTo(targetPart)) {
                tmpPart.inputStream().use { src ->
                    targetPart.outputStream().use { dst ->
                        copyStreamWithBuffer(src, dst, buffer)
                    }
                }
            }
        } finally {
            if (tmpPart.exists()) tmpPart.delete()
        }

        return "Раздел $partName заменён ($totalWritten / $maxSize байт)"
    }

    fun repackToUri(context: Context, outputUri: Uri): String {
        val dir = workDir(context)
        val origFile = File(dir, "original.bin")
        val manifestFile = File(dir, "manifest.json")
        val partsDir = File(dir, "parts")
        require(origFile.exists() && manifestFile.exists()) { "Сначала откройте .bin файл" }

        val manifest = JSONObject(manifestFile.readText())
        val parts = manifest.getJSONArray("parts")
        val tmpFile = File(dir, "repacked_tmp.bin")
        val buffer = ByteArray(STREAM_BUFFER_SIZE)
        var patchedCount = 0

        try {
            // 1. Потоково копируем original.bin во временный файл repacked_tmp.bin
            origFile.inputStream().use { input ->
                tmpFile.outputStream().use { output ->
                    copyStreamWithBuffer(input, output, buffer)
                }
            }

            // 2. Открываем repacked_tmp.bin через RandomAccessFile("rw") и точечно вшиваем разделы
            RandomAccessFile(tmpFile, "rw").use { raf ->
                val imageLength = raf.length()
                for (i in 0 until parts.length()) {
                    val part = parts.getJSONObject(i)
                    val name = part.getString("name")
                    require(isValidPartName(name)) { "Недопустимое имя раздела: $name" }
                    val offset = part.getLong("offset")
                    val maxSize = part.getLong("size")
                    val padByte = (part.optInt("pad_byte", 0) and 0xFF).toByte()
                    val partFile = File(partsDir, name)
                    if (!partFile.exists()) continue

                    val partSize = partFile.length()
                    require(partSize <= maxSize) {
                        "Раздел $name больше исходного слота ($partSize > $maxSize)"
                    }
                    require(offset >= 0L && maxSize > 0L && offset + maxSize <= imageLength) {
                        "Слот $name выходит за пределы образа"
                    }

                    // Записываем данные раздела потоково
                    raf.seek(offset)
                    var written = 0L
                    partFile.inputStream().use { partIn ->
                        while (true) {
                            val read = partIn.read(buffer)
                            if (read <= 0) break
                            raf.write(buffer, 0, read)
                            written += read.toLong()
                        }
                    }

                    // Добиваем остаток слота pad-байтом
                    var padRemaining = maxSize - written
                    if (padRemaining > 0L) {
                        val fillLen = minOf(padRemaining, buffer.size.toLong()).toInt()
                        Arrays.fill(buffer, 0, fillLen, padByte)
                        while (padRemaining > 0L) {
                            val chunk = minOf(padRemaining, fillLen.toLong()).toInt()
                            raf.write(buffer, 0, chunk)
                            padRemaining -= chunk.toLong()
                        }
                    }
                    patchedCount++
                }

                // TODO: Пересчёт контрольных сумм под конкретную магнитолу
                recalculateChecksums(raf)
            }

            // 3. Потоково выгружаем repacked_tmp.bin в выбранный пользователем выходной Uri
            val digest = MessageDigest.getInstance("SHA-256")
            val crc32 = CRC32()
            var outSize = 0L

            tmpFile.inputStream().use { tmpIn ->
                context.contentResolver.openOutputStream(outputUri)?.use { out ->
                    while (true) {
                        val read = tmpIn.read(buffer)
                        if (read <= 0) break
                        out.write(buffer, 0, read)
                        digest.update(buffer, 0, read)
                        crc32.update(buffer, 0, read)
                        outSize += read.toLong()
                    }
                } ?: error("Не удалось записать выходной файл")
            }

            val crcHex = "0x%08X".format(Locale.US, crc32.value)
            val sha256 = digest.digest().joinToString("") { "%02x".format(Locale.US, it) }
            return buildString {
                appendLine("Собрано: $outSize байт")
                appendLine("Вшито разделов: $patchedCount")
                appendLine("CRC32:  $crcHex")
                append("SHA256: ${sha256.take(24)}...")
            }
        } finally {
            if (tmpFile.exists()) {
                tmpFile.delete()
            }
        }
    }

    fun clearWorkspace(context: Context) {
        val dir = workDir(context)
        if (dir.exists()) {
            dir.deleteRecursively()
        }
        dir.mkdirs()
    }

    private fun buildAndWriteClassifiedManifest(
        origFile: File,
        manifestFile: File,
        analysis: AnalysisResult
    ): String {
        val fileLen = origFile.length()
        val partsArray = JSONArray()

        RandomAccessFile(origFile, "r").use { raf ->
            if (analysis.signatures.isEmpty()) {
                val partSize = minOf(4096L, fileLen)
                val cls = PartClassifier.classifyFromFile(raf, 0L, partSize, "header.bin")
                partsArray.put(JSONObject().apply {
                    put("name", "header.bin")
                    put("offset", 0L)
                    put("size", partSize)
                    put("pad_byte", 0)
                    put("category", cls.category.name)
                    put("summary", cls.summary)
                })
            } else {
                val offsets = mutableListOf<Pair<Long, String>>()
                if (analysis.signatures.none { it.first == 0L }) {
                    offsets.add(0L to "header")
                }
                val seenOffsets = HashSet<Long>()
                for ((offset, label) in analysis.signatures) {
                    if (seenOffsets.add(offset)) {
                        offsets.add(offset to sanitizePartLabel(label))
                    }
                }
                offsets.sortBy { it.first }

                for (i in offsets.indices) {
                    val (start, label) = offsets[i]
                    val end = if (i + 1 < offsets.size) offsets[i + 1].first else fileLen
                    val partSize = (end - start).coerceAtLeast(1L)
                    val fileName = if (i == 0 && start == 0L && label == "header") {
                        "header.bin"
                    } else {
                        "%02d_%s_0x%x.bin".format(Locale.US, i, label, start)
                    }
                    val cls = PartClassifier.classifyFromFile(raf, start, partSize, fileName)
                    partsArray.put(JSONObject().apply {
                        put("name", fileName)
                        put("offset", start)
                        put("size", partSize)
                        put("pad_byte", 0)
                        put("category", cls.category.name)
                        put("summary", cls.summary)
                    })
                }
            }
        }

        val manifest = JSONObject().apply {
            put("original_name", analysis.fileName)
            put("original_size", fileLen)
            put("original_sha256", analysis.sha256)
            put("parts", partsArray)
        }
        val formatted = manifest.toString(2)
        manifestFile.writeText(formatted)
        return formatted
    }

    private fun analyzeStream(
        input: InputStream,
        copyOutput: OutputStream?,
        displayName: String,
        expectedSize: Long? = null,
        onProgress: ((Float?, String) -> Unit)? = null
    ): AnalysisResult {
        val buffer = ByteArray(STREAM_BUFFER_SIZE)
        val digest = MessageDigest.getInstance("SHA-256")
        val crc32 = CRC32()

        val headerBytes = ByteArray(64)
        var headerLen = 0
        var totalBytes = 0L

        val maxSigLen = SIGNATURES.values.maxOf { it.size }
        val overlap = maxSigLen - 1
        val tail = ByteArray(overlap)
        var tailLen = 0
        val boundaryBuf = ByteArray(overlap * 2)

        val matchCounts = HashMap<String, Int>(SIGNATURES.size)
        val lastEndOffsets = HashMap<String, Long>(SIGNATURES.size)
        val found = mutableListOf<Pair<Long, String>>()

        onProgress?.invoke(if (expectedSize != null && expectedSize > 0L) 0f else null, "Анализ $displayName…")

        while (true) {
            val bytesRead = input.read(buffer)
            if (bytesRead <= 0) break

            copyOutput?.write(buffer, 0, bytesRead)
            digest.update(buffer, 0, bytesRead)
            crc32.update(buffer, 0, bytesRead)

            if (headerLen < 64) {
                val toCopy = minOf(64 - headerLen, bytesRead)
                System.arraycopy(buffer, 0, headerBytes, headerLen, toCopy)
                headerLen += toCopy
            }

            for ((name, sig) in SIGNATURES) {
                var count = matchCounts[name] ?: 0
                if (count >= 5) continue

                var nextAllowedGlobalOffset = lastEndOffsets[name] ?: 0L

                // Поиск сигнатур, пересекающих стык предыдущего чанка (хвоста) и текущего буфера
                if (tailLen > 0) {
                    val headTake = minOf(bytesRead, sig.size - 1)
                    val combinedLen = tailLen + headTake
                    if (combinedLen >= sig.size) {
                        System.arraycopy(tail, 0, boundaryBuf, 0, tailLen)
                        if (headTake > 0) {
                            System.arraycopy(buffer, 0, boundaryBuf, tailLen, headTake)
                        }
                        val tailGlobalStart = totalBytes - tailLen.toLong()
                        var pos = 0
                        while (pos < tailLen && pos <= combinedLen - sig.size && count < 5) {
                            val matchIdx = indexOfInRange(boundaryBuf, combinedLen, sig, pos)
                            if (matchIdx == -1 || matchIdx >= tailLen) break
                            val globalPos = tailGlobalStart + matchIdx.toLong()
                            if (globalPos >= nextAllowedGlobalOffset) {
                                found.add(globalPos to name)
                                count++
                                nextAllowedGlobalOffset = globalPos + sig.size.toLong()
                            }
                            pos = matchIdx + sig.size
                        }
                    }
                }

                // Поиск сигнатур внутри текущего чанка
                var pos = 0
                if (nextAllowedGlobalOffset > totalBytes) {
                    val skip = nextAllowedGlobalOffset - totalBytes
                    pos = if (skip >= bytesRead) bytesRead else skip.toInt()
                }
                while (pos <= bytesRead - sig.size && count < 5) {
                    val matchIdx = indexOfInRange(buffer, bytesRead, sig, pos)
                    if (matchIdx == -1) break
                    val globalPos = totalBytes + matchIdx.toLong()
                    found.add(globalPos to name)
                    count++
                    nextAllowedGlobalOffset = globalPos + sig.size.toLong()
                    pos = matchIdx + sig.size
                }

                matchCounts[name] = count
                lastEndOffsets[name] = nextAllowedGlobalOffset
            }

            // Сохраняем короткий «хвост» текущего чанка для следующего шага
            if (bytesRead >= overlap) {
                System.arraycopy(buffer, bytesRead - overlap, tail, 0, overlap)
                tailLen = overlap
            } else {
                val keepFromOld = minOf(tailLen, overlap - bytesRead)
                if (keepFromOld > 0) {
                    System.arraycopy(tail, tailLen - keepFromOld, tail, 0, keepFromOld)
                }
                System.arraycopy(buffer, 0, tail, keepFromOld, bytesRead)
                tailLen = keepFromOld + bytesRead
            }

            totalBytes += bytesRead.toLong()
            if (onProgress != null) {
                val fraction = if (expectedSize != null && expectedSize > 0L) {
                    (totalBytes.toFloat() / expectedSize.toFloat()).coerceIn(0f, 1f)
                } else {
                    null
                }
                val pct = fraction?.let { " (${(it * 100).toInt()}%)" }.orEmpty()
                onProgress(fraction, "Анализ $displayName$pct")
            }
        }

        require(totalBytes > 0L) { "Выбранный файл пустой (0 байт)" }

        found.sortBy { it.first }
        val sha256 = digest.digest().joinToString("") { "%02x".format(Locale.US, it) }
        val crcHex = "0x%08X".format(Locale.US, crc32.value)
        val headerHex = formatHeaderHex(headerBytes, headerLen)

        return AnalysisResult(
            fileName = displayName,
            size = totalBytes,
            sha256 = sha256,
            crc32 = crcHex,
            headerHex = headerHex,
            signatures = found
        )
    }

    private fun streamsEqual(
        raf: RandomAccessFile,
        offset: Long,
        length: Long,
        partFile: File,
        origBuf: ByteArray,
        partBuf: ByteArray
    ): Boolean {
        raf.seek(offset)
        var remaining = length
        partFile.inputStream().use { partIn ->
            while (remaining > 0L) {
                val toRead = minOf(remaining, origBuf.size.toLong()).toInt()
                val r1 = readFullyUpTo(raf, origBuf, toRead)
                val r2 = readFullyUpTo(partIn, partBuf, toRead)
                if (r1 != r2) return false
                for (i in 0 until r1) {
                    if (origBuf[i] != partBuf[i]) return false
                }
                remaining -= r1.toLong()
                if (r1 == 0) break
            }
        }
        return true
    }

    private fun readFullyUpTo(raf: RandomAccessFile, buf: ByteArray, target: Int): Int {
        var total = 0
        while (total < target) {
            val read = raf.read(buf, total, target - total)
            if (read <= 0) break
            total += read
        }
        return total
    }

    private fun readFullyUpTo(input: InputStream, buf: ByteArray, target: Int): Int {
        var total = 0
        while (total < target) {
            val read = input.read(buf, total, target - total)
            if (read <= 0) break
            total += read
        }
        return total
    }

    private fun copyStreamWithBuffer(input: InputStream, output: OutputStream, buffer: ByteArray) {
        while (true) {
            val read = input.read(buffer)
            if (read <= 0) break
            output.write(buffer, 0, read)
        }
    }

    private fun formatHeaderHex(headerBytes: ByteArray, length: Int): String {
        val sb = StringBuilder()
        var rowStart = 0
        while (rowStart < length) {
            if (rowStart > 0) sb.append('\n')
            val rowEnd = minOf(rowStart + 16, length)
            sb.append("0x%04X: ".format(Locale.US, rowStart))
            for (i in rowStart until rowEnd) {
                if (i > rowStart) sb.append(' ')
                sb.append("%02X".format(Locale.US, headerBytes[i]))
            }
            rowStart += 16
        }
        return sb.toString()
    }

    private fun recalculateChecksums(raf: RandomAccessFile) {
        // Реализуется после анализа заголовка вашей прошивки
        if (raf.length() <= 0L) return
    }

    private fun indexOfInRange(data: ByteArray, dataLength: Int, pattern: ByteArray, start: Int): Int {
        if (pattern.isEmpty() || start < 0 || dataLength < pattern.size) return -1
        val limit = dataLength - pattern.size
        outer@ for (i in start..limit) {
            for (j in pattern.indices) {
                if (data[i + j] != pattern[j]) continue@outer
            }
            return i
        }
        return -1
    }

    private fun isValidPartName(name: String): Boolean =
        name.isNotBlank() && !name.contains('/') && !name.contains('\\') && !name.contains("..")

    private fun sanitizePartLabel(label: String): String =
        label.lowercase(Locale.US)
            .replace(Regex("[^a-z0-9]+"), "_")
            .trim('_')
            .ifBlank { "part" }
}
