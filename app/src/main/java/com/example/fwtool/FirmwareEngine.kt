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
import java.util.zip.GZIPInputStream

data class DesaEntry(
    val index: Int,
    val id: Long,
    val flags: Long,
    val offset: Long,
    val size: Long,
    val isZip: Boolean
) {
    val fileName: String
        get() = if (isZip) "desa_part_$index.zip" else "desa_part_$index.bin"
}

data class DesaInfo(
    val partCount: Long,
    val version: Long,
    val postTableOffset: Long,
    val postTableHex: String,
    val entries: List<DesaEntry>
)

enum class ImgContainerKind {
    EXT4,
    ANDROID_BOOT,
    SPARSE
}

data class AnalysisResult(
    val fileName: String,
    val size: Long,
    val sha256: String,
    val crc32: String,
    val headerHex: String,
    val signatures: List<Pair<Long, String>>,
    val desaInfo: DesaInfo? = null,
    val payloadInfo: PayloadManifestInfo? = null,
    val imgKind: ImgContainerKind? = null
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
    val friendlyTitle: String = "",
    val summary: String = "",
    val risk: PartRisk = PartRisk.CAUTION,
    val isZipSection: Boolean = false,
    val isExtracted: Boolean,
    val extractedSize: Long?,
    val isModified: Boolean,
    val origSha256: String = "",
    val isEncrypted: Boolean = false
) {
    val sizeDeltaBytes: Long?
        get() = if (isExtracted && extractedSize != null) extractedSize - size else null

    val isUnextractedOrEncrypted: Boolean
        get() = isEncrypted || !isExtracted
}

data class PreBuildSummary(
    val isDesa: Boolean,
    val parts: List<ManifestPart>,
    val anySizeChanged: Boolean,
    val modifiedCount: Int,
    val oversizedParts: List<ManifestPart>,
    val hasRawBinaryOrBootSections: Boolean = false,
    val buildWarnings: List<String> = emptyList()
)

data class DesaCrcResult(
    val checkedOffset: Long,
    val crcUpdated: Boolean,
    val endian: String?,
    val origComputedHex: String,
    val origStoredHex: String,
    val newWrittenHex: String?,
    val warningMessage: String?,
    val formulaLog: String? = null
)

data class WorkspaceRepackOutcome(
    val isDesa: Boolean,
    val sizeChangedInDesa: Boolean,
    val patchedCount: Int,
    val outSizeBytes: Long,
    val desaCrcResult: DesaCrcResult?,
    val desaSignatureReport: DesaSignatureReport? = null
)

data class WorkspaceSnapshot(
    val analysis: AnalysisResult,
    val manifestText: String,
    val parts: List<ManifestPart>
)

data class DeepScanHit(
    val relativeOffset: Long,
    val absoluteOffset: Long,
    val estimatedSize: Long,
    val signatureType: String,
    val classification: PartClassification,
    val packageName: String? = null,
    val appLabel: String? = null,
    val isExactSize: Boolean = false,
    val tags: List<String> = emptyList()
) {
    val isApk: Boolean
        get() = signatureType == "APK" || signatureType == "APK / ZIP" || packageName != null

    val isGzip: Boolean
        get() = signatureType == "GZIP"

    val supportsContentsInspection: Boolean
        get() = isApk || isGzip || signatureType.contains("ZIP") || signatureType.contains("TAR")

    val suggestedExtension: String
        get() = when {
            isApk -> ".apk"
            signatureType.contains("Kanzi", ignoreCase = true) || signatureType.contains("kzb", ignoreCase = true) -> ".kzb"
            signatureType.contains("QNX IFS", ignoreCase = true) -> ".ifs"
            signatureType.contains("QFS", ignoreCase = true) || signatureType.contains("QNX6", ignoreCase = true) -> ".qfs"
            signatureType.contains("ZIP") -> ".zip"
            signatureType == "GZIP" -> ".gz"
            signatureType == "TAR" -> ".tar"
            signatureType.contains("ELF") -> ".elf"
            signatureType.contains("DTB") -> ".dtb"
            signatureType in setOf(
                "Android Boot", "EXT4", "SquashFS (LE)",
                "SquashFS (BE)", "Sparse Image", "UBIFS/UBI"
            ) -> ".img"
            else -> ".bin"
        }

    val suggestedExportFileName: String
        get() {
            if (!packageName.isNullOrBlank()) {
                val cleanPkg = packageName.replace(Regex("[^a-zA-Z0-9._-]"), "_")
                return "$cleanPkg.apk"
            }
            val cleanType = signatureType.lowercase(Locale.US)
                .replace(Regex("[^a-z0-9]+"), "_")
                .trim('_')
                .ifBlank { "object" }
            return "%s_0x%08X%s".format(Locale.US, cleanType, absoluteOffset, suggestedExtension)
        }
}

object FirmwareEngine {

    const val STREAM_BUFFER_SIZE = 4 * 1024 * 1024 // 4 МБ

    private const val DESA_HEADER_SIZE = 12L // 0x00..0x0B
    private const val DESA_ENTRY_SIZE = 16L  // id(4) + flags(4) + offset(4) + size(4)
    private const val MAX_DESA_PARTS = 4096L
    private const val ZIP_EOCD_MAX_WINDOW = 50L * 1024L * 1024L // 50 МБ

    private val DESA_MAGIC = byteArrayOf(0x44, 0x45, 0x53, 0x41) // "DESA"
    private val ZIP_MAGIC = byteArrayOf(0x50, 0x4B, 0x03, 0x04)
    private val ZIP_EOCD_MAGIC = byteArrayOf(0x50, 0x4B, 0x05, 0x06)
    private val ZIP_CD_MAGIC = byteArrayOf(0x50, 0x4B, 0x01, 0x02)

    private val SIGNATURES = linkedMapOf(
        "GPT (EFI PART)" to "EFI PART".toByteArray(),
        "SquashFS (LE)" to "hsqs".toByteArray(),
        "SquashFS (BE)" to "sqsh".toByteArray(),
        "U-Boot uImage" to byteArrayOf(0x27, 0x05, 0x19, 0x56),
        "Android Boot" to "ANDROID!".toByteArray(),
        "QNX IFS Startup (LE)" to byteArrayOf(0xEB.toByte(), 0x7E, 0xFF.toByte(), 0x00),
        "QNX IFS Startup (BE)" to byteArrayOf(0x00, 0xFF.toByte(), 0x7E, 0xEB.toByte()),
        "QNX6 Superblock (QFS)" to byteArrayOf(0x22, 0x11, 0x19, 0x68),
        "Device Tree (DTB)" to byteArrayOf(0xD0.toByte(), 0x0D, 0xFE.toByte(), 0xED.toByte()),
        "Sparse Image" to byteArrayOf(0x3A, 0xFF.toByte(), 0x26, 0xED.toByte()),
        "UBIFS/UBI" to "UBI#".toByteArray(),
        "ELF Binary" to byteArrayOf(0x7F, 'E'.code.toByte(), 'L'.code.toByte(), 'F'.code.toByte()),
        "Kanzi Binary (KZBF)" to "KZBF".toByteArray(),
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
        val rawAnalysis = try {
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

        val desaInfo = parseDesaInfoIfPresent(origFile)
        val payloadInfo = if (desaInfo == null) PayloadEngine.parseManifestIfPresent(origFile) else null
        val imgKind = if (desaInfo == null && payloadInfo == null) detectImgKind(origFile) else null
        val refinedSigs = refineSignaturesWithFile(origFile, rawAnalysis.signatures)
        val analysis = rawAnalysis.copy(
            signatures = refinedSigs,
            desaInfo = desaInfo,
            payloadInfo = payloadInfo,
            imgKind = imgKind
        )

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
        val rawAnalysis = try {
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

        val desaInfo = parseDesaInfoIfPresent(origFile)
        val payloadInfo = if (desaInfo == null) PayloadEngine.parseManifestIfPresent(origFile) else null
        val imgKind = if (desaInfo == null && payloadInfo == null) detectImgKind(origFile) else null
        val refinedSigs = refineSignaturesWithFile(origFile, rawAnalysis.signatures)
        val analysis = rawAnalysis.copy(
            signatures = refinedSigs,
            desaInfo = desaInfo,
            payloadInfo = payloadInfo,
            imgKind = imgKind
        )

        buildAndWriteClassifiedManifest(origFile, File(dir, "manifest.json"), analysis)
        return analysis
    }

    fun detectImgKind(file: File): ImgContainerKind? = when {
        Ext4Engine.isExt4Image(file) -> ImgContainerKind.EXT4
        BootImgEngine.isBootImage(file) -> ImgContainerKind.ANDROID_BOOT
        Ext4Engine.isSparseImage(file) -> ImgContainerKind.SPARSE
        else -> null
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

        val rawAnalysis = origFile.inputStream().use { input ->
            analyzeStream(input = input, copyOutput = null, displayName = displayName)
        }
        val desaInfo = parseDesaInfoIfPresent(origFile)
        val payloadInfo = if (desaInfo == null) PayloadEngine.parseManifestIfPresent(origFile) else null
        val imgKind = if (desaInfo == null && payloadInfo == null) detectImgKind(origFile) else null
        val refinedSigs = refineSignaturesWithFile(origFile, rawAnalysis.signatures)
        val analysis = rawAnalysis.copy(
            signatures = refinedSigs,
            desaInfo = desaInfo,
            payloadInfo = payloadInfo,
            imgKind = imgKind
        )
        val parts = readManifestParts(context, origFile.length())
        return WorkspaceSnapshot(
            analysis = analysis,
            manifestText = manifestText,
            parts = parts
        )
    }

    fun parseDesaInfoIfPresent(origFile: File): DesaInfo? {
        if (!origFile.exists() || origFile.length() < DESA_HEADER_SIZE) return null
        return RandomAccessFile(origFile, "r").use { raf ->
            val fileLen = raf.length()
            val header = ByteArray(12)
            raf.seek(0L)
            raf.readFully(header)
            if (!header.sliceArray(0 until 4).contentEquals(DESA_MAGIC)) {
                return@use null
            }

            val partCount = readUInt32LE(header, 4)
            val version = readUInt32LE(header, 8)
            val tableEnd = DESA_HEADER_SIZE + partCount * DESA_ENTRY_SIZE
            if (partCount <= 0L || partCount > MAX_DESA_PARTS || tableEnd > fileLen) {
                return@use null
            }

            val entryBuf = ByteArray(16)
            val magicBuf = ByteArray(4)
            val entries = ArrayList<DesaEntry>(partCount.toInt())

            for (i in 0 until partCount.toInt()) {
                raf.seek(DESA_HEADER_SIZE + i * DESA_ENTRY_SIZE)
                raf.readFully(entryBuf)
                val id = readUInt32LE(entryBuf, 0)
                val flags = readUInt32LE(entryBuf, 4)
                val offset = readUInt32LE(entryBuf, 8)
                val size = readUInt32LE(entryBuf, 12)

                val isZip = if (offset in 0L until fileLen && size >= 4L && offset + 4L <= fileLen) {
                    raf.seek(offset)
                    raf.readFully(magicBuf)
                    magicBuf.contentEquals(ZIP_MAGIC)
                } else {
                    false
                }

                entries.add(
                    DesaEntry(
                        index = i,
                        id = id,
                        flags = flags,
                        offset = offset,
                        size = size,
                        isZip = isZip
                    )
                )
            }

            val postLen = minOf(4L, (fileLen - tableEnd).coerceAtLeast(0L)).toInt()
            val postHex = if (postLen > 0) {
                val postBytes = ByteArray(postLen)
                raf.seek(tableEnd)
                raf.readFully(postBytes)
                postBytes.joinToString(" ") { "%02X".format(Locale.US, it) }
            } else {
                "—"
            }

            DesaInfo(
                partCount = partCount,
                version = version,
                postTableOffset = tableEnd,
                postTableHex = postHex,
                entries = entries
            )
        }
    }

    fun isDesaWorkspace(context: Context): Boolean {
        val dir = workDir(context)
        val origFile = File(dir, "original.bin")
        if (!origFile.exists() || origFile.length() < DESA_HEADER_SIZE) return false
        val magic = ByteArray(4)
        return runCatching {
            RandomAccessFile(origFile, "r").use { raf ->
                raf.seek(0L)
                raf.readFully(magic)
                magic.contentEquals(DESA_MAGIC)
            }
        }.getOrDefault(false)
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

        val shaBuf = ByteArray(STREAM_BUFFER_SIZE)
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
                if (!part.has("orig_sha256") || part.optString("orig_sha256").isBlank()) {
                    val safeLen = minOf(size, fileLen - offset).coerceAtLeast(0L)
                    part.put("orig_sha256", computeRangeSha256(raf, offset, safeLen, shaBuf))
                }
                if (!part.has("isModified")) {
                    part.put("isModified", false)
                }
                if (!part.has("category") || part.optString("category").isBlank() ||
                    !part.has("friendly_title") || part.optString("friendly_title").isBlank() ||
                    !part.has("summary") || part.optString("summary").isBlank() ||
                    !part.has("risk") || part.optString("risk").isBlank()
                ) {
                    val isZip = part.optBoolean("is_zip", false) || name.endsWith(".zip", ignoreCase = true)
                    val classification = PartClassifier.classifyFromFile(raf, offset, size, name, isZip)
                    if (!part.has("category") || part.optString("category").isBlank()) {
                        part.put("category", classification.category.name)
                    }
                    if (!part.has("friendly_title") || part.optString("friendly_title").isBlank()) {
                        part.put("friendly_title", classification.friendlyTitle)
                    }
                    if (!part.has("summary") || part.optString("summary").isBlank()) {
                        part.put("summary", classification.summary)
                    }
                    if (!part.has("risk") || part.optString("risk").isBlank()) {
                        part.put("risk", classification.risk.name)
                    }
                }
            }
        }

        File(dir, "manifest.json").writeText(parsed.toString(2))
        syncManifestModificationFlags(context)
        return readManifestParts(context, fileLen)
    }

    fun generateManifestFromSignatures(context: Context, analysis: AnalysisResult): Pair<String, List<ManifestPart>> {
        val dir = workDir(context)
        val origFile = File(dir, "original.bin")
        require(origFile.exists()) { "Сначала откройте исходный .bin файл" }
        val manifestFile = File(dir, "manifest.json")
        val resolvedAnalysis = if (analysis.desaInfo == null) {
            analysis.copy(desaInfo = parseDesaInfoIfPresent(origFile))
        } else {
            analysis
        }
        val formatted = buildAndWriteClassifiedManifest(origFile, manifestFile, resolvedAnalysis)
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
                val rawFriendlyTitle = part.optString("friendly_title", "")
                val rawSummary = part.optString("summary", "")
                val rawRisk = PartRisk.fromNameOrNull(part.optString("risk", ""))
                val isZipHint = part.optBoolean("is_zip", false) ||
                    name.endsWith(".zip", ignoreCase = true) ||
                    hasZipMagicAtOffset(raf, offset, fileLen)

                val classification = if (
                    rawCategory.isBlank() ||
                    rawFriendlyTitle.isBlank() ||
                    rawSummary.isBlank() ||
                    rawRisk == null
                ) {
                    PartClassifier.classifyFromFile(raf, offset, size, name, isZipHint)
                } else {
                    PartClassification(
                        category = PartCategory.fromNameOrDefault(rawCategory),
                        friendlyTitle = rawFriendlyTitle,
                        summary = rawSummary,
                        risk = rawRisk
                    )
                }

                val origSha256 = part.optString("orig_sha256", "")
                val partFile = if (isValidPartName(name)) File(partsDir, name) else null
                val extracted = partFile?.exists() == true
                val extractedSize = if (partFile != null && extracted) partFile.length() else null

                val modified = if (partFile != null && extracted && offset < fileLen) {
                    val expectedOrigLen = minOf(size, fileLen - offset)
                    if (extractedSize != expectedOrigLen) {
                        true
                    } else if (origSha256.isNotBlank()) {
                        val b2 = partBuffer ?: ByteArray(STREAM_BUFFER_SIZE).also { partBuffer = it }
                        computeFileSha256(partFile, b2) != origSha256
                    } else {
                        val b1 = origBuffer ?: ByteArray(STREAM_BUFFER_SIZE).also { origBuffer = it }
                        val b2 = partBuffer ?: ByteArray(STREAM_BUFFER_SIZE).also { partBuffer = it }
                        !streamsEqual(raf, offset, expectedOrigLen, partFile, b1, b2)
                    }
                } else {
                    false
                }

                val partEncrypted = if (part.has("is_encrypted")) {
                    part.optBoolean("is_encrypted", false)
                } else {
                    detectSectionEncrypted(raf, offset, minOf(size, (fileLen - offset).coerceAtLeast(0L)), name, isZipHint)
                }

                result.add(
                    ManifestPart(
                        name = name,
                        offset = offset,
                        size = size,
                        padByte = padByte,
                        category = classification.category,
                        friendlyTitle = classification.friendlyTitle,
                        summary = classification.summary,
                        risk = classification.risk,
                        isZipSection = isZipHint,
                        isExtracted = extracted,
                        extractedSize = extractedSize,
                        isModified = modified,
                        origSha256 = origSha256,
                        isEncrypted = partEncrypted
                    )
                )
            }
        }
        return result
    }

    fun syncManifestModificationFlags(context: Context) {
        val dir = workDir(context)
        val origFile = File(dir, "original.bin")
        val manifestFile = File(dir, "manifest.json")
        if (!origFile.exists() || !manifestFile.exists()) return

        val fileLen = origFile.length()
        val partsDir = File(dir, "parts")
        val manifest = runCatching { JSONObject(manifestFile.readText()) }.getOrNull() ?: return
        val partsArr = manifest.optJSONArray("parts") ?: return

        var changed = false
        var origBuf: ByteArray? = null
        var partBuf: ByteArray? = null

        RandomAccessFile(origFile, "r").use { raf ->
            for (i in 0 until partsArr.length()) {
                val obj = partsArr.optJSONObject(i) ?: continue
                val name = obj.optString("name", "")
                val offset = obj.optLong("offset", 0L).coerceAtLeast(0L)
                val size = obj.optLong("size", 0L).coerceAtLeast(0L)
                if (!isValidPartName(name) || offset >= fileLen) continue

                val expectedOrigLen = minOf(size, fileLen - offset).coerceAtLeast(0L)
                var origSha = obj.optString("orig_sha256", "")
                if (origSha.isBlank() && expectedOrigLen > 0L) {
                    val b1 = origBuf ?: ByteArray(STREAM_BUFFER_SIZE).also { origBuf = it }
                    origSha = computeRangeSha256(raf, offset, expectedOrigLen, b1)
                    obj.put("orig_sha256", origSha)
                    changed = true
                }

                val partFile = File(partsDir, name)
                val isModifiedNow = if (partFile.exists()) {
                    if (partFile.length() != expectedOrigLen) {
                        true
                    } else if (origSha.isNotBlank()) {
                        val b2 = partBuf ?: ByteArray(STREAM_BUFFER_SIZE).also { partBuf = it }
                        computeFileSha256(partFile, b2) != origSha
                    } else {
                        val b1 = origBuf ?: ByteArray(STREAM_BUFFER_SIZE).also { origBuf = it }
                        val b2 = partBuf ?: ByteArray(STREAM_BUFFER_SIZE).also { partBuf = it }
                        !streamsEqual(raf, offset, expectedOrigLen, partFile, b1, b2)
                    }
                } else {
                    false
                }

                if (!obj.has("isModified") || obj.optBoolean("isModified") != isModifiedNow) {
                    obj.put("isModified", isModifiedNow)
                    changed = true
                }
            }
        }

        if (changed) {
            manifestFile.writeText(manifest.toString(2))
        }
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
        syncManifestModificationFlags(context)
        return extracted
    }

    fun ensurePartExtractedToWorkspace(context: Context, part: ManifestPart): File {
        require(isValidPartName(part.name)) { "Недопустимое имя раздела: ${part.name}" }
        val dir = workDir(context)
        val partsDir = File(dir, "parts").apply { mkdirs() }
        val partFile = File(partsDir, part.name)
        if (partFile.exists() && partFile.length() > 0L) {
            return partFile
        }
        extractSinglePartFromOriginal(context, part, partFile)
        return partFile
    }

    fun revertPartToOriginal(context: Context, part: ManifestPart): String {
        require(isValidPartName(part.name)) { "Недопустимое имя раздела: ${part.name}" }
        val dir = workDir(context)
        val partsDir = File(dir, "parts").apply { mkdirs() }
        val partFile = File(partsDir, part.name)
        val tmpFile = File(partsDir, "${part.name}.revert_tmp")
        try {
            extractSinglePartFromOriginal(context, part, tmpFile)
            if (partFile.exists()) partFile.delete()
            if (!tmpFile.renameTo(partFile)) {
                val buf = ByteArray(STREAM_BUFFER_SIZE)
                tmpFile.inputStream().use { src ->
                    partFile.outputStream().use { dst ->
                        copyStreamWithBuffer(src, dst, buf)
                    }
                }
            }
        } finally {
            if (tmpFile.exists()) tmpFile.delete()
        }
        syncManifestModificationFlags(context)
        return "Секция ${part.name} возвращена к оригиналу (${partFile.length()} Б)"
    }

    private fun extractSinglePartFromOriginal(context: Context, part: ManifestPart, destFile: File) {
        val origFile = File(workDir(context), "original.bin")
        require(origFile.exists()) { "Исходный .bin файл не найден" }
        val buffer = ByteArray(STREAM_BUFFER_SIZE)
        RandomAccessFile(origFile, "r").use { raf ->
            val fileLen = raf.length()
            require(part.offset in 0L until fileLen) {
                "Смещение ${part.offset} для ${part.name} выходит за пределы файла"
            }
            val actualSize = minOf(part.size, fileLen - part.offset).coerceAtLeast(0L)
            destFile.outputStream().use { out ->
                copyRangeFromRaf(raf, part.offset, actualSize, out, buffer)
            }
        }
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
        val isDesa = isDesaWorkspace(context)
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
                        if (!isDesa) {
                            require(totalWritten <= maxSize) {
                                "Файл больше слота $partName ($totalWritten > $maxSize байт)"
                            }
                        } else {
                            require(totalWritten <= 0xFFFFFFFFL) {
                                "Размер секции DESA превышает 4 ГБ ($totalWritten байт)"
                            }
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

        syncManifestModificationFlags(context)

        return if (isDesa && totalWritten != maxSize) {
            "Секция $partName заменена ($totalWritten байт, размер пересчитается при сборке DESA)"
        } else {
            "Раздел $partName заменён ($totalWritten / $maxSize байт)"
        }
    }

    fun computeBuildControlWarnings(
        isDesa: Boolean,
        parts: List<ManifestPart>,
        oversizedParts: List<ManifestPart>
    ): List<String> {
        val warnings = mutableListOf<String>()
        if (oversizedParts.isNotEmpty() && !isDesa) {
            val names = oversizedParts.joinToString(", ") { it.name }
            warnings.add("Превышение фиксированного размера слота: $names. Сборка завершится ошибкой без уменьшения размера.")
        }

        val modifiedRawParts = parts.filter {
            !it.isZipSection && it.isModified && (it.extractedSize ?: it.size) != it.size
        }
        if (modifiedRawParts.isNotEmpty()) {
            val desc = modifiedRawParts.joinToString(", ") { p ->
                val actual = p.extractedSize ?: p.size
                "${p.name} (${p.size} → $actual Б)"
            }
            if (isDesa) {
                warnings.add("Изменён размер бинарных разделов ($desc): таблица смещений DESA будет пересчитана последовательно; проверьте выравнивание QNX/Boot/MCU.")
            } else {
                warnings.add("Изменён размер не-ZIP разделов ($desc): свободный остаток слота дополняется pad-байтом для сохранения смещений.")
            }
        }

        val unalignedParts = parts.filter { p ->
            !p.isZipSection && p.isModified && ((p.extractedSize ?: p.size) % 4L != 0L)
        }
        if (unalignedParts.isNotEmpty()) {
            val names = unalignedParts.joinToString(", ") { "${it.name} (${it.extractedSize ?: it.size} Б)" }
            warnings.add("Выравнивание не кратно 4 байтам: $names — убедитесь, что бинарный блок/QNX/KZB не требует 4-байтового или страничного выравнивания.")
        }

        if (isDesa) {
            val hasSigPart = parts.any {
                it.name.equals("desa_part_0.zip", ignoreCase = true) ||
                    it.category == PartCategory.BOOTLOADER
            }
            if (hasSigPart) {
                warnings.add("Контроль целостности DESA: CRC32 контейнера пересчитывается автоматически; для подписанных секций обновите RSA-подпись в desa_part_0.zip (cert/sign).")
            } else {
                warnings.add("Контроль целостности DESA: CRC32 заголовка и тела контейнера будет пересчитан при сборке.")
            }
        } else if (parts.any { !it.isZipSection && it.isModified }) {
            warnings.add("Контрольная сумма контейнера будет пересчитана (если формат поддерживается); подписи OEM-разделов не переподписываются автоматически.")
        }

        return warnings.distinct()
    }

    fun preparePreBuildSummary(context: Context): PreBuildSummary {
        syncManifestModificationFlags(context)
        val isDesa = isDesaWorkspace(context)
        val parts = readManifestParts(context)
        val anySizeChanged = parts.any { it.isExtracted && it.extractedSize != null && it.extractedSize != it.size }
        val modifiedCount = parts.count { it.isModified }
        val oversized = if (isDesa) {
            emptyList()
        } else {
            parts.filter { it.isExtracted && (it.extractedSize ?: 0L) > it.size }
        }
        val hasRawModified = parts.any { !it.isZipSection && it.isModified }
        val warnings = computeBuildControlWarnings(
            isDesa = isDesa,
            parts = parts,
            oversizedParts = oversized
        )
        return PreBuildSummary(
            isDesa = isDesa,
            parts = parts,
            anySizeChanged = anySizeChanged,
            modifiedCount = modifiedCount,
            oversizedParts = oversized,
            hasRawBinaryOrBootSections = hasRawModified,
            buildWarnings = warnings
        )
    }

    fun replaceWorkspacePartFromFile(context: Context, partName: String, sourceFile: File): String {
        require(isValidPartName(partName)) { "Недопустимое имя раздела: $partName" }
        require(sourceFile.exists() && sourceFile.length() > 0L) {
            "Файл для замены секции $partName не найден"
        }
        val isDesa = isDesaWorkspace(context)
        val partsDir = File(workDir(context), "parts").apply { mkdirs() }
        val targetPart = File(partsDir, partName)
        val tmpPart = File(partsDir, "$partName.replace_tmp")
        val buffer = ByteArray(STREAM_BUFFER_SIZE)
        try {
            if (isDesa) {
                require(sourceFile.length() <= 0xFFFFFFFFL) {
                    "Размер секции DESA превышает 4 ГБ"
                }
            }
            if (targetPart.exists()) targetPart.delete()
            if (!sourceFile.renameTo(targetPart)) {
                sourceFile.inputStream().use { input ->
                    tmpPart.outputStream().use { out ->
                        copyStreamWithBuffer(input, out, buffer)
                    }
                }
                if (!tmpPart.renameTo(targetPart)) {
                    tmpPart.inputStream().use { src ->
                        targetPart.outputStream().use { dst ->
                            copyStreamWithBuffer(src, dst, buffer)
                        }
                    }
                }
            }
        } finally {
            if (tmpPart.exists()) tmpPart.delete()
        }
        syncManifestModificationFlags(context)
        return "Секция $partName обновлена (${targetPart.length()} байт)"
    }

    fun repackWorkspaceToTempFile(
        context: Context,
        tmpFile: File,
        onProgress: (Float) -> Unit = {}
    ): WorkspaceRepackOutcome {
        val dir = workDir(context)
        val origFile = File(dir, "original.bin")
        val manifestFile = File(dir, "manifest.json")
        val partsDir = File(dir, "parts")
        require(origFile.exists() && manifestFile.exists()) { "Сначала откройте .bin файл" }

        tmpFile.parentFile?.mkdirs()
        if (tmpFile.exists()) tmpFile.delete()

        var manifest = JSONObject(manifestFile.readText())
        var parts = manifest.getJSONArray("parts")
        val buffer = ByteArray(STREAM_BUFFER_SIZE)
        val desa = parseDesaInfoIfPresent(origFile)
        val isDesa = desa != null
        var desaSignatureReport: DesaSignatureReport? = null

        if (desa != null) {
            desaSignatureReport = DesayPacker.inspectAndUpdateDesaSignature(
                context = context,
                origFile = origFile,
                partsDir = partsDir,
                desaInfo = desa
            )
            if (desaSignatureReport.signUpdated) {
                syncManifestModificationFlags(context)
                manifest = JSONObject(manifestFile.readText())
                parts = manifest.getJSONArray("parts")
            }
        }

        val sizeChangedInDesa = desa != null && hasAnyDesaSizeChanged(parts, partsDir)
        var patchedCount = 0
        var desaCrcResult: DesaCrcResult? = null

        if (desa != null && sizeChangedInDesa) {
            patchedCount = repackDesaSequential(
                origFile = origFile,
                tmpFile = tmpFile,
                parts = parts,
                partsDir = partsDir,
                desaInfo = desa,
                buffer = buffer,
                onProgress = onProgress
            )
            RandomAccessFile(tmpFile, "rw").use { raf ->
                desaCrcResult = verifyAndUpdateDesaHeaderCrc32(origFile, raf, desa)
            }
        } else {
            val totalLen = origFile.length().coerceAtLeast(1L)
            var copied = 0L
            origFile.inputStream().use { input ->
                tmpFile.outputStream().use { output ->
                    while (true) {
                        val r = input.read(buffer)
                        if (r <= 0) break
                        output.write(buffer, 0, r)
                        copied += r.toLong()
                        onProgress((copied.toFloat() / totalLen.toFloat()).coerceIn(0f, 0.8f))
                    }
                }
            }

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

                if (desa != null) {
                    desaCrcResult = verifyAndUpdateDesaHeaderCrc32(origFile, raf, desa)
                } else {
                    recalculateChecksums(raf)
                }
            }
            onProgress(1f)
        }

        return WorkspaceRepackOutcome(
            isDesa = isDesa,
            sizeChangedInDesa = sizeChangedInDesa,
            patchedCount = patchedCount,
            outSizeBytes = tmpFile.length(),
            desaCrcResult = desaCrcResult,
            desaSignatureReport = desaSignatureReport
        )
    }

    fun exportFileToUriWithProgress(
        context: Context,
        sourceFile: File,
        outputUri: Uri,
        onProgress: (Float) -> Unit = {}
    ): Triple<Long, String, String> {
        require(sourceFile.exists()) { "Файл не найден: ${sourceFile.name}" }
        val buffer = ByteArray(STREAM_BUFFER_SIZE)
        val digest = MessageDigest.getInstance("SHA-256")
        val crc32 = CRC32()
        val totalSize = sourceFile.length().coerceAtLeast(1L)
        var outSize = 0L

        sourceFile.inputStream().use { tmpIn ->
            context.contentResolver.openOutputStream(outputUri)?.use { out ->
                while (true) {
                    val read = tmpIn.read(buffer)
                    if (read <= 0) break
                    out.write(buffer, 0, read)
                    digest.update(buffer, 0, read)
                    crc32.update(buffer, 0, read)
                    outSize += read.toLong()
                    onProgress((outSize.toFloat() / totalSize.toFloat()).coerceIn(0f, 1f))
                }
            } ?: error("Не удалось записать выходной файл")
        }

        val crcHex = "0x%08X".format(Locale.US, crc32.value)
        val sha256 = digest.digest().joinToString("") { "%02x".format(Locale.US, it) }
        return Triple(outSize, crcHex, sha256)
    }

    fun verifyAndUpdateDesaHeaderCrc32(
        origFile: File,
        targetRaf: RandomAccessFile,
        desaInfo: DesaInfo
    ): DesaCrcResult? = DesayPacker.detectAndApplyDesaChecksum(origFile, targetRaf, desaInfo)

    fun repackToUri(context: Context, outputUri: Uri): String {
        val dir = workDir(context)
        val tmpFile = File(dir, "repacked_tmp.bin")
        try {
            val outcome = repackWorkspaceToTempFile(context, tmpFile)
            val (outSize, crcHex, sha256) = exportFileToUriWithProgress(context, tmpFile, outputUri)
            return buildString {
                if (outcome.isDesa) {
                    appendLine(
                        if (outcome.sizeChangedInDesa) {
                            "Контейнер DESA пересобран последовательно (таблица offset/size обновлена)"
                        } else {
                            "Контейнер DESA собран (размеры секций сохранены)"
                        }
                    )
                    outcome.desaCrcResult?.let { crcRes ->
                        if (crcRes.crcUpdated) {
                            crcRes.formulaLog?.let { appendLine(it) }
                            appendLine(
                                "Контрольная сумма DESA (0x%04X, ${crcRes.endian}) обновлена: ${crcRes.newWrittenHex}"
                                    .format(Locale.US, crcRes.checkedOffset)
                            )
                        } else if (!crcRes.warningMessage.isNullOrBlank()) {
                            appendLine(crcRes.warningMessage)
                        }
                    }
                    outcome.desaSignatureReport?.takeIf { it.hasPart0Signature }?.let { sig ->
                        appendLine(sig.certStatusLabel)
                        if (sig.targetStatusLabel.isNotBlank()) {
                            appendLine(sig.targetStatusLabel)
                        }
                        if (!sig.statusBanner.isNullOrBlank()) {
                            appendLine(sig.statusBanner)
                        } else if (sig.diagnosticMessage.isNotBlank()) {
                            appendLine(sig.diagnosticMessage.lines().lastOrNull().orEmpty())
                        }
                    }
                }
                val manifestParts = runCatching { readManifestParts(context) }.getOrDefault(emptyList())
                val rawChangedUnaligned = manifestParts.filter {
                    !it.isZipSection && it.isModified && ((it.extractedSize ?: it.size) % 4L != 0L)
                }
                if (rawChangedUnaligned.isNotEmpty()) {
                    appendLine(
                        "Внимание (выравнивание): ${rawChangedUnaligned.joinToString(", ") { it.name }} не кратны 4 байтам."
                    )
                }
                appendLine("Собрано: $outSize байт")
                appendLine("Вшито разделов: ${outcome.patchedCount}")
                appendLine("CRC32:  $crcHex")
                append("SHA256: ${sha256.take(24)}...")
            }
        } finally {
            if (tmpFile.exists()) {
                tmpFile.delete()
            }
        }
    }

    private fun hasAnyDesaSizeChanged(parts: JSONArray, partsDir: File): Boolean {
        for (i in 0 until parts.length()) {
            val part = parts.optJSONObject(i) ?: continue
            val name = part.optString("name", "")
            val origSize = part.optLong("size", 0L)
            if (!isValidPartName(name)) continue
            val partFile = File(partsDir, name)
            if (partFile.exists() && partFile.length() != origSize) {
                return true
            }
        }
        return false
    }

    private fun repackDesaSequential(
        origFile: File,
        tmpFile: File,
        parts: JSONArray,
        partsDir: File,
        desaInfo: DesaInfo,
        buffer: ByteArray,
        onProgress: (Float) -> Unit = {}
    ): Int {
        val origFileLen = origFile.length()
        val tableEnd = DESA_HEADER_SIZE + desaInfo.partCount * DESA_ENTRY_SIZE
        val minSectionOffset = (0 until parts.length())
            .mapNotNull { idx -> parts.optJSONObject(idx)?.optLong("offset", Long.MAX_VALUE) }
            .filter { it >= tableEnd }
            .minOrNull() ?: desaInfo.postTableOffset

        val headerCopySize = minOf(maxOf(tableEnd, minSectionOffset), origFileLen)
        val updatedOffsets = ArrayList<Pair<Long, Long>>(parts.length())
        var patchedCount = 0

        val totalEstimatedBytes = (0 until parts.length()).sumOf { i ->
            val p = parts.optJSONObject(i) ?: return@sumOf 0L
            val name = p.optString("name", "")
            val pf = if (isValidPartName(name)) File(partsDir, name) else null
            if (pf != null && pf.exists()) pf.length() else p.optLong("size", 0L)
        }.coerceAtLeast(1L)
        var writtenTotal = 0L

        RandomAccessFile(origFile, "r").use { origRaf ->
            tmpFile.outputStream().use { tmpOut ->
                // 1. Копируем заголовок DESA вместе с таблицей и байтами до начала первой секции
                copyRangeFromRaf(origRaf, 0L, headerCopySize, tmpOut, buffer)
                var currentOffset = headerCopySize

                // 2. Последовательно дописываем все секции друг за другом
                for (i in 0 until parts.length()) {
                    val part = parts.getJSONObject(i)
                    val name = part.getString("name")
                    require(isValidPartName(name)) { "Недопустимое имя раздела: $name" }
                    val origOffset = part.getLong("offset")
                    val origSize = part.getLong("size")
                    val partFile = File(partsDir, name)

                    val writtenSize: Long = if (partFile.exists()) {
                        val fileSize = partFile.length()
                        partFile.inputStream().use { partIn ->
                            while (true) {
                                val r = partIn.read(buffer)
                                if (r <= 0) break
                                tmpOut.write(buffer, 0, r)
                                writtenTotal += r.toLong()
                                onProgress((writtenTotal.toFloat() / totalEstimatedBytes.toFloat()).coerceIn(0f, 0.98f))
                            }
                        }
                        patchedCount++
                        fileSize
                    } else {
                        val copyLen = minOf(origSize, (origFileLen - origOffset).coerceAtLeast(0L))
                        origRaf.seek(origOffset)
                        var rem = copyLen
                        while (rem > 0L) {
                            val toRead = minOf(rem, buffer.size.toLong()).toInt()
                            val r = origRaf.read(buffer, 0, toRead)
                            if (r <= 0) break
                            tmpOut.write(buffer, 0, r)
                            rem -= r.toLong()
                            writtenTotal += r.toLong()
                            onProgress((writtenTotal.toFloat() / totalEstimatedBytes.toFloat()).coerceIn(0f, 0.98f))
                        }
                        copyLen
                    }

                    require(currentOffset <= 0xFFFFFFFFL && writtenSize <= 0xFFFFFFFFL) {
                        "Секция $name выходит за 32-битный предел таблицы DESA"
                    }
                    updatedOffsets.add(currentOffset to writtenSize)
                    currentOffset += writtenSize
                }
            }
        }

        // 3. Обновляем поля offset и size в 16-байтных записях таблицы DESA (начиная с 0x0C)
        RandomAccessFile(tmpFile, "rw").use { raf ->
            val u32Buf = ByteArray(4)
            val entriesToUpdate = minOf(desaInfo.partCount.toInt(), updatedOffsets.size)
            for (i in 0 until entriesToUpdate) {
                val (newOffset, newSize) = updatedOffsets[i]
                val entryBase = DESA_HEADER_SIZE + i * DESA_ENTRY_SIZE
                writeUInt32LE(u32Buf, newOffset)
                raf.seek(entryBase + 8L)
                raf.write(u32Buf)
                writeUInt32LE(u32Buf, newSize)
                raf.seek(entryBase + 12L)
                raf.write(u32Buf)
            }
        }
        onProgress(1f)

        return patchedCount
    }

    fun inspectZipSection(context: Context, part: ManifestPart): List<ZipSectionEntry> {
        val dir = workDir(context)
        val partFile = if (isValidPartName(part.name)) File(File(dir, "parts"), part.name) else null
        if (partFile != null && partFile.exists()) {
            return ZipSectionReader.listEntriesFromPartFile(partFile)
        }
        val origFile = File(dir, "original.bin")
        require(origFile.exists()) { "Исходный .bin файл не найден" }
        return RandomAccessFile(origFile, "r").use { raf ->
            ZipSectionReader.listEntries(raf, part.offset, part.size)
        }
    }

    private fun resolveZipSectionSource(
        context: Context,
        sourceFile: File?,
        part: ManifestPart?,
        baseOffset: Long,
        sectionSize: Long
    ): Triple<File, Long, Long> {
        if (sourceFile != null) {
            require(sourceFile.exists()) { "Файл архива не найден" }
            return Triple(sourceFile, baseOffset, sectionSize)
        }
        val targetPart = requireNotNull(part) { "Секция архива не указана" }
        val dir = workDir(context)
        val partFile = if (isValidPartName(targetPart.name)) File(File(dir, "parts"), targetPart.name) else null
        if (partFile != null && partFile.exists()) {
            return Triple(partFile, 0L, partFile.length())
        }
        val origFile = File(dir, "original.bin")
        require(origFile.exists()) { "Исходный .bin файл не найден" }
        return Triple(origFile, targetPart.offset, targetPart.size)
    }

    fun readZipSectionEntryPreview(
        context: Context,
        sourceFile: File?,
        part: ManifestPart?,
        baseOffset: Long,
        sectionSize: Long,
        entry: ZipSectionEntry
    ): EntryPreviewData {
        val (file, off, sz) = resolveZipSectionSource(context, sourceFile, part, baseOffset, sectionSize)
        return ZipSectionReader.readEntryPreview(
            sourceFile = file,
            baseOffset = off,
            sectionSize = sz,
            entry = entry
        )
    }

    fun readZipSectionEntryTextForEdit(
        context: Context,
        sourceFile: File?,
        part: ManifestPart?,
        baseOffset: Long,
        sectionSize: Long,
        entry: ZipSectionEntry
    ): String {
        val (file, off, sz) = resolveZipSectionSource(context, sourceFile, part, baseOffset, sectionSize)
        return ZipSectionReader.readEntryTextForEdit(
            sourceFile = file,
            baseOffset = off,
            sectionSize = sz,
            entry = entry
        )
    }

    fun saveTextToZipSectionEntry(
        context: Context,
        part: ManifestPart,
        entry: ZipSectionEntry,
        newText: String
    ): List<ZipSectionEntry> {
        val partFile = ensurePartExtractedToWorkspace(context, part)
        ZipSectionReader.replaceEntryText(
            zipFile = partFile,
            entryPath = entry.fileName,
            newText = newText,
            compressionMethodCode = entry.compressionMethod
        )
        syncManifestModificationFlags(context)
        return ZipSectionReader.listEntriesFromPartFile(partFile)
    }

    fun replaceZipSectionEntryFromUri(
        context: Context,
        part: ManifestPart,
        entry: ZipSectionEntry,
        inputUri: Uri
    ): List<ZipSectionEntry> {
        val partFile = ensurePartExtractedToWorkspace(context, part)
        context.contentResolver.openInputStream(inputUri)?.use { input ->
            ZipSectionReader.replaceOrAddEntryFromStream(
                zipFile = partFile,
                entryPath = entry.fileName,
                input = input,
                compressionMethodCode = entry.compressionMethod
            )
        } ?: error("Не удалось открыть выбранный файл для замены")
        syncManifestModificationFlags(context)
        return ZipSectionReader.listEntriesFromPartFile(partFile)
    }

    fun addFileToZipSectionFromUri(
        context: Context,
        part: ManifestPart,
        entryPath: String,
        inputUri: Uri
    ): List<ZipSectionEntry> {
        val partFile = ensurePartExtractedToWorkspace(context, part)
        context.contentResolver.openInputStream(inputUri)?.use { input ->
            ZipSectionReader.replaceOrAddEntryFromStream(
                zipFile = partFile,
                entryPath = entryPath,
                input = input,
                compressionMethodCode = null
            )
        } ?: error("Не удалось открыть выбранный файл для добавления")
        syncManifestModificationFlags(context)
        return ZipSectionReader.listEntriesFromPartFile(partFile)
    }

    fun deleteZipSectionEntry(
        context: Context,
        part: ManifestPart,
        entry: ZipSectionEntry
    ): List<ZipSectionEntry> {
        val partFile = ensurePartExtractedToWorkspace(context, part)
        ZipSectionReader.deleteEntry(partFile, entry.fileName)
        syncManifestModificationFlags(context)
        return ZipSectionReader.listEntriesFromPartFile(partFile)
    }

    fun exportZipSectionEntryToUri(
        context: Context,
        sourceFile: File?,
        part: ManifestPart?,
        baseOffset: Long,
        sectionSize: Long,
        entry: ZipSectionEntry,
        outputUri: Uri
    ): Long {
        val (file, off, sz) = resolveZipSectionSource(context, sourceFile, part, baseOffset, sectionSize)
        return ZipSectionReader.exportEntryToUri(
            context = context,
            sourceFile = file,
            baseOffset = off,
            sectionSize = sz,
            entry = entry,
            outputUri = outputUri
        )
    }

    fun openNestedArchiveEntry(
        context: Context,
        sourceFile: File?,
        part: ManifestPart?,
        baseOffset: Long,
        sectionSize: Long,
        entry: ZipSectionEntry,
        level: Int
    ): Triple<File, ArchiveContainerType, List<ZipSectionEntry>> {
        if (entry.isEncrypted) {
            error("Запись ${entry.displayName} зашифрована (GP bit 0) — прямое извлечение и открытие невозможны.")
        }
        val (file, off, sz) = resolveZipSectionSource(context, sourceFile, part, baseOffset, sectionSize)
        val safeName = sanitizePartLabel(entry.displayName.substringBeforeLast('.', entry.displayName))
        val ext = entry.displayName.substringAfterLast('.', "").lowercase(Locale.US)
            .replace(Regex("[^a-z0-9]"), "")
            .takeIf { it.isNotBlank() }
            ?.let { ".$it" }
            ?: ".arc"
        val cacheDir = File(context.cacheDir, "nested_archives").apply { mkdirs() }
        val destFile = File(cacheDir, "level_${level}_${safeName}$ext")
        ZipSectionReader.extractEntryToTempFile(
            sourceFile = file,
            baseOffset = off,
            sectionSize = sz,
            entry = entry,
            destFile = destFile
        )
        val (containerType, entries) = ZipSectionReader.inspectArchiveFile(destFile, entry.displayName)
        return Triple(destFile, containerType, entries)
    }

    fun clearNestedArchiveCache(context: Context) {
        val cacheDir = File(context.cacheDir, "nested_archives")
        if (cacheDir.exists()) {
            runCatching { cacheDir.deleteRecursively() }
        }
    }

    fun extractPayloadFromArchiveEntryToTemp(
        context: Context,
        sourceFile: File?,
        part: ManifestPart?,
        baseOffset: Long,
        sectionSize: Long,
        entry: ZipSectionEntry
    ): Pair<File, PayloadManifestInfo> {
        if (entry.isEncrypted) {
            error("Запись ${entry.displayName} зашифрована (GP bit 0) — извлечение payload.bin невозможно.")
        }
        val (file, off, sz) = resolveZipSectionSource(context, sourceFile, part, baseOffset, sectionSize)
        val cacheDir = File(context.cacheDir, "payload_cache").apply { mkdirs() }
        val destFile = File(cacheDir, "payload_from_archive.bin")
        ZipSectionReader.extractEntryToTempFile(
            sourceFile = file,
            baseOffset = off,
            sectionSize = sz,
            entry = entry,
            destFile = destFile
        )
        val info = PayloadEngine.parseManifestIfPresent(destFile)
            ?: run {
                if (destFile.exists()) destFile.delete()
                error("Файл ${entry.displayName} не является валидным контейнером CrAU (payload.bin)")
            }
        return destFile to info
    }

    fun clearPayloadCache(context: Context) {
        runCatching { File(context.cacheDir, "payload_cache").deleteRecursively() }
        runCatching { File(context.cacheDir, "payload_extract").deleteRecursively() }
    }

    fun originalBinaryFile(context: Context): File = File(workDir(context), "original.bin")

    fun deepScanSection(
        context: Context,
        part: ManifestPart,
        onProgress: ((Float?, String) -> Unit)? = null
    ): List<DeepScanHit> {
        val dir = workDir(context)
        val partFile = if (isValidPartName(part.name)) File(File(dir, "parts"), part.name) else null
        return if (partFile != null && partFile.exists()) {
            deepScanFileRange(
                file = partFile,
                scanStart = 0L,
                scanLength = partFile.length(),
                baseAbsoluteOffset = part.offset,
                onProgress = onProgress
            )
        } else {
            val origFile = File(dir, "original.bin")
            require(origFile.exists()) { "Исходный .bin файл не найден" }
            val fileLen = origFile.length()
            val clampedLen = if (part.offset in 0L until fileLen) {
                minOf(part.size, fileLen - part.offset).coerceAtLeast(0L)
            } else {
                0L
            }
            deepScanFileRange(
                file = origFile,
                scanStart = part.offset,
                scanLength = clampedLen,
                baseAbsoluteOffset = part.offset,
                onProgress = onProgress
            )
        }
    }

    fun deepScanFileRange(
        file: File,
        scanStart: Long,
        scanLength: Long,
        baseAbsoluteOffset: Long = scanStart,
        onProgress: ((Float?, String) -> Unit)? = null
    ): List<DeepScanHit> {
        if (!file.exists() || scanLength <= 0L || scanStart < 0L) return emptyList()
        val fileLen = file.length()
        if (scanStart >= fileLen) return emptyList()
        val actualLen = minOf(scanLength, fileLen - scanStart)
        if (actualLen <= 0L) return emptyList()

        val scanSignatures = linkedMapOf(
            "Android Boot" to "ANDROID!".toByteArray(),
            "QNX IFS Startup" to byteArrayOf(0xEB.toByte(), 0x7E, 0xFF.toByte(), 0x00),
            "QNX IFS Startup (BE)" to byteArrayOf(0x00, 0xFF.toByte(), 0x7E, 0xEB.toByte()),
            "QNX IFS / QFS" to byteArrayOf(0x22, 0x11, 0x19, 0x68),
            "QNX IFS / QFS (BE)" to byteArrayOf(0x68, 0x19, 0x11, 0x22),
            "QNX IFS / QFS (ASCII)" to "QNXIFS".toByteArray(),
            "SquashFS (LE)" to "hsqs".toByteArray(),
            "SquashFS (BE)" to "sqsh".toByteArray(),
            "Device Tree (DTB)" to byteArrayOf(0xD0.toByte(), 0x0D, 0xFE.toByte(), 0xED.toByte()),
            "U-Boot uImage" to byteArrayOf(0x27, 0x05, 0x19, 0x56),
            "Sparse Image" to byteArrayOf(0x3A, 0xFF.toByte(), 0x26, 0xED.toByte()),
            "UBIFS/UBI" to "UBI#".toByteArray(),
            "ELF Binary" to byteArrayOf(0x7F, 'E'.code.toByte(), 'L'.code.toByte(), 'F'.code.toByte()),
            "Kanzi Binary (.kzb)" to "KZB".toByteArray(),
            "ZIP / APK" to ZIP_MAGIC,
            "GZIP" to byteArrayOf(0x1F, 0x8B.toByte(), 0x08)
        )
        val ext4Magic = byteArrayOf(0x53, 0xEF.toByte())

        val maxSigLen = scanSignatures.values.maxOf { it.size }
        val overlap = maxSigLen - 1
        val buffer = ByteArray(STREAM_BUFFER_SIZE)
        val tail = ByteArray(overlap)
        var tailLen = 0
        val boundaryBuf = ByteArray(overlap * 2)

        val rawHits = mutableListOf<Pair<Long, String>>()
        val exactSizes = HashMap<Long, Long>()
        val sigCounts = HashMap<String, Int>(scanSignatures.size + 1)
        val lastSigEnd = HashMap<String, Long>(scanSignatures.size + 1)
        val seenImageOffsets = HashSet<Long>()
        val maxPerSig = 32
        val maxRawHits = 128

        onProgress?.invoke(0f, "Потоковое сканирование секции…")

        RandomAccessFile(file, "r").use { raf ->
            RandomAccessFile(file, "r").use { verifyRaf ->
                raf.seek(scanStart)
                var scanned = 0L

                fun acceptSignatureMatch(relPos: Long, sigName: String): Long {
                    if (sigName == "GZIP") {
                        if (!ZipSectionReader.isValidGzipStreamAt(verifyRaf, scanStart + relPos, actualLen - relPos)) {
                            return relPos + 3L
                        }
                    }
                    if (sigName == "Kanzi Binary (.kzb)") {
                        if (!isValidKzbHeaderAt(verifyRaf, scanStart + relPos, actualLen - relPos)) {
                            return relPos + 3L
                        }
                    }
                    val normalizedSig = when (sigName) {
                        "QNX IFS Startup (BE)" -> "QNX IFS Startup"
                        "QNX IFS / QFS (BE)", "QNX IFS / QFS (ASCII)" -> "QNX IFS / QFS"
                        else -> sigName
                    }
                    if (!seenImageOffsets.add(relPos)) {
                        return relPos + 512L
                    }
                    rawHits.add(relPos to normalizedSig)
                    when (normalizedSig) {
                        "ZIP / APK" -> {
                            val exactZip = findZipArchiveEndSize(verifyRaf, scanStart + relPos, actualLen - relPos)
                            if (exactZip != null && exactZip > 0L) {
                                exactSizes[relPos] = exactZip
                                return relPos + exactZip
                            }
                        }
                        "Kanzi Binary (.kzb)" -> {
                            val kzbSize = probeKzbContainerSize(verifyRaf, scanStart + relPos, actualLen - relPos)
                            if (kzbSize != null && kzbSize > 0L) {
                                exactSizes[relPos] = kzbSize
                                return relPos + kzbSize
                            }
                            return relPos + 16L
                        }
                        "QNX IFS Startup" -> {
                            val ifsSize = probeQnxIfsStoredSize(verifyRaf, scanStart + relPos, actualLen - relPos)
                            if (ifsSize != null && ifsSize > 0L) {
                                exactSizes[relPos] = ifsSize
                                return relPos + ifsSize
                            }
                            return relPos + 64L
                        }
                        "QNX IFS / QFS" -> {
                            val qfsSize = probeQnx6FsSize(verifyRaf, scanStart + relPos, actualLen - relPos)
                            if (qfsSize != null && qfsSize > 0L) {
                                exactSizes[relPos] = qfsSize
                            }
                            return relPos + 64L
                        }
                    }
                    return relPos + 512L
                }

                while (scanned < actualLen && rawHits.size < maxRawHits) {
                    val toRead = minOf(buffer.size.toLong(), actualLen - scanned).toInt()
                    val bytesRead = readFullyUpTo(raf, buffer, toRead)
                    if (bytesRead <= 0) break

                    for ((sigName, pattern) in scanSignatures) {
                        var count = sigCounts[sigName] ?: 0
                        if (count >= maxPerSig) continue
                        var nextAllowed = lastSigEnd[sigName] ?: 0L

                        if (tailLen > 0) {
                            val headTake = minOf(bytesRead, pattern.size - 1)
                            val combinedLen = tailLen + headTake
                            if (combinedLen >= pattern.size) {
                                System.arraycopy(tail, 0, boundaryBuf, 0, tailLen)
                                if (headTake > 0) {
                                    System.arraycopy(buffer, 0, boundaryBuf, tailLen, headTake)
                                }
                                val tailRelStart = scanned - tailLen.toLong()
                                var pos = 0
                                while (pos < tailLen && pos <= combinedLen - pattern.size && count < maxPerSig) {
                                    val idx = indexOfInRange(boundaryBuf, combinedLen, pattern, pos)
                                    if (idx == -1 || idx >= tailLen) break
                                    val relPos = tailRelStart + idx.toLong()
                                    if (relPos >= nextAllowed) {
                                        val beforeSize = rawHits.size
                                        nextAllowed = acceptSignatureMatch(relPos, sigName)
                                        if (rawHits.size > beforeSize) count++
                                    }
                                    pos = idx + pattern.size
                                }
                            }
                        }

                        var pos = 0
                        if (nextAllowed > scanned) {
                            val skip = nextAllowed - scanned
                            pos = if (skip >= bytesRead) bytesRead else skip.toInt()
                        }
                        while (pos <= bytesRead - pattern.size && count < maxPerSig && rawHits.size < maxRawHits) {
                            val idx = indexOfInRange(buffer, bytesRead, pattern, pos)
                            if (idx == -1) break
                            val relPos = scanned + idx.toLong()
                            if (relPos >= nextAllowed) {
                                val beforeSize = rawHits.size
                                nextAllowed = acceptSignatureMatch(relPos, sigName)
                                if (rawHits.size > beforeSize) count++
                                val jumpInBuf = nextAllowed - scanned
                                pos = if (jumpInBuf > pos + pattern.size) {
                                    if (jumpInBuf >= bytesRead) bytesRead else jumpInBuf.toInt()
                                } else {
                                    idx + pattern.size
                                }
                            } else {
                                pos = idx + pattern.size
                            }
                        }

                        sigCounts[sigName] = count
                        lastSigEnd[sigName] = nextAllowed
                    }

                    // Поиск EXT4 суперблока (magic 0x53 0xEF на смещении +0x438 от начала образа)
                    var extCount = sigCounts["EXT4"] ?: 0
                    if (extCount < maxPerSig && rawHits.size < maxRawHits) {
                        var extNextAllowed = lastSigEnd["EXT4"] ?: 0L
                        if (tailLen > 0 && bytesRead > 0) {
                            val combinedLen = tailLen + 1
                            System.arraycopy(tail, 0, boundaryBuf, 0, tailLen)
                            boundaryBuf[tailLen] = buffer[0]
                            val tailRelStart = scanned - tailLen.toLong()
                            val idx = indexOfInRange(boundaryBuf, combinedLen, ext4Magic, 0)
                            if (idx in 0 until tailLen) {
                                val magicRel = tailRelStart + idx.toLong()
                                val imgRel = magicRel - 0x438L
                                if (imgRel >= 0L && imgRel >= extNextAllowed &&
                                    isValidExt4At(verifyRaf, scanStart + imgRel, actualLen - imgRel) &&
                                    seenImageOffsets.add(imgRel)
                                ) {
                                    rawHits.add(imgRel to "EXT4")
                                    extCount++
                                    extNextAllowed = imgRel + 4096L
                                }
                            }
                        }
                        var pos = 0
                        while (pos <= bytesRead - ext4Magic.size && extCount < maxPerSig && rawHits.size < maxRawHits) {
                            val idx = indexOfInRange(buffer, bytesRead, ext4Magic, pos)
                            if (idx == -1) break
                            val magicRel = scanned + idx.toLong()
                            val imgRel = magicRel - 0x438L
                            if (imgRel >= 0L && imgRel >= extNextAllowed &&
                                isValidExt4At(verifyRaf, scanStart + imgRel, actualLen - imgRel) &&
                                seenImageOffsets.add(imgRel)
                            ) {
                                rawHits.add(imgRel to "EXT4")
                                extCount++
                                extNextAllowed = imgRel + 4096L
                            }
                            pos = idx + ext4Magic.size
                        }
                        sigCounts["EXT4"] = extCount
                        lastSigEnd["EXT4"] = extNextAllowed
                    }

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

                    scanned += bytesRead.toLong()
                    onProgress?.invoke(
                        (scanned.toFloat() / actualLen.toFloat()).coerceIn(0f, 1f),
                        "Сканирование: ${scanned / (1024 * 1024)} / ${(actualLen / (1024 * 1024)).coerceAtLeast(1)} МБ"
                    )
                }

                val sorted = rawHits.sortedBy { it.first }.take(64)
                val hits = ArrayList<DeepScanHit>(sorted.size)
                for (i in sorted.indices) {
                    val (relOffset, sigName) = sorted[i]
                    val nextRel = if (i + 1 < sorted.size) sorted[i + 1].first else actualLen
                    val isZip = sigName == "ZIP / APK"
                    val exactSize = exactSizes[relOffset]
                    val estSize = exactSize ?: (nextRel - relOffset).coerceAtLeast(1L)
                    val isExact = exactSize != null

                    var displaySig = sigName
                    var packageName: String? = null
                    var appLabel: String? = null
                    var hitTags: List<String> = when (sigName) {
                        "Kanzi Binary (.kzb)" -> listOf("KANZI")
                        "QNX IFS Startup", "QNX IFS / QFS" -> listOf("QNX")
                        else -> emptyList()
                    }
                    var cls: PartClassification

                    if (isZip) {
                        val entries = runCatching {
                            ZipSectionReader.listEntries(verifyRaf, scanStart + relOffset, estSize)
                        }.getOrDefault(emptyList())

                        val manifestEntry = entries.firstOrNull {
                            it.fileName.equals("AndroidManifest.xml", ignoreCase = true)
                        }
                        val hasDex = entries.any {
                            it.fileName.equals("classes.dex", ignoreCase = true)
                        }

                        if (manifestEntry != null || hasDex) {
                            displaySig = "APK"
                            val apkInfo = if (manifestEntry != null && !manifestEntry.isEncrypted) {
                                runCatching {
                                    val xmlBytes = ZipSectionReader.readEntryBytesLimitedFromRaf(
                                        raf = verifyRaf,
                                        baseOffset = scanStart + relOffset,
                                        sectionSize = estSize,
                                        entry = manifestEntry,
                                        maxBytes = 512 * 1024
                                    )
                                    ApkManifestParser.parse(xmlBytes)
                                }.getOrNull()
                            } else {
                                null
                            }
                            packageName = apkInfo?.packageName
                            appLabel = apkInfo?.appLabel
                            val title = when {
                                appLabel != null && packageName != null -> "$appLabel ($packageName)"
                                packageName != null -> "APK: $packageName"
                                appLabel != null -> "APK: $appLabel"
                                else -> "Android-приложение (APK)"
                            }
                            val verSuffix = apkInfo?.versionName?.let { " • v$it" }.orEmpty()
                            val pkgSuffix = packageName?.let { "Пакет: $it$verSuffix. " }.orEmpty()
                            cls = PartClassification(
                                category = PartCategory.APPS,
                                friendlyTitle = title,
                                summary = "${pkgSuffix}Установочный пакет Android (.apk), файлов внутри: ${entries.size}.",
                                risk = PartRisk.SAFE
                            )
                        } else if (entries.isNotEmpty()) {
                            displaySig = "ZIP"
                            cls = PartClassifier.classifyZipEntries(entries)
                        } else {
                            displaySig = "ZIP"
                            cls = PartClassifier.classifyFromFile(
                                raf = verifyRaf,
                                offset = scanStart + relOffset,
                                partSize = estSize,
                                partName = sigName,
                                isZipHint = true
                            )
                        }
                    } else if (sigName == "Kanzi Binary (.kzb)") {
                        cls = PartClassification(
                            category = PartCategory.APPS,
                            friendlyTitle = "Kanzi Binary (.kzb)",
                            summary = if (isExact) {
                                "Заголовок Kanzi Studio (KZB) • размер контейнера: $estSize Б"
                            } else {
                                "Заголовок Kanzi Studio (KZB) • фрагмент до след. границы: $estSize Б"
                            },
                            risk = PartRisk.SAFE
                        )
                    } else if (sigName == "QNX IFS Startup") {
                        cls = PartClassification(
                            category = PartCategory.OS_KERNEL,
                            friendlyTitle = "QNX IFS Startup",
                            summary = if (isExact) {
                                "Сигнатура 0x00FF7EEB (QNX Image File System) • stored_size: $estSize Б"
                            } else {
                                "Сигнатура 0x00FF7EEB (QNX Image File System)"
                            },
                            risk = PartRisk.CAUTION
                        )
                    } else if (sigName == "QNX IFS / QFS") {
                        cls = PartClassification(
                            category = PartCategory.OS_KERNEL,
                            friendlyTitle = "QNX IFS / QFS",
                            summary = "Сигнатура QNX IFS / Power-Safe QFS ($estSize Б)",
                            risk = PartRisk.CAUTION
                        )
                    } else {
                        cls = PartClassifier.classifyFromFile(
                            raf = verifyRaf,
                            offset = scanStart + relOffset,
                            partSize = estSize,
                            partName = sigName,
                            isZipHint = false
                        )
                        if (sigName == "GZIP") {
                            val gzTags = peekGzipInnerTags(verifyRaf, scanStart + relOffset, estSize)
                            if (gzTags.isNotEmpty()) {
                                hitTags = (hitTags + gzTags).distinct()
                            }
                        }
                    }

                    hits.add(
                        DeepScanHit(
                            relativeOffset = relOffset,
                            absoluteOffset = baseAbsoluteOffset + relOffset,
                            estimatedSize = estSize,
                            signatureType = displaySig,
                            classification = cls,
                            packageName = packageName,
                            appLabel = appLabel,
                            isExactSize = isExact,
                            tags = hitTags
                        )
                    )
                }
                return hits
            }
        }
    }

    fun openDeepScanHitArchive(
        context: Context,
        part: ManifestPart,
        hit: DeepScanHit
    ): Triple<File, ArchiveContainerType, List<ZipSectionEntry>> {
        val (sourceFile, baseOff, _) = resolveZipSectionSource(
            context = context,
            sourceFile = null,
            part = part,
            baseOffset = part.offset,
            sectionSize = part.size
        )
        val cacheDir = File(context.cacheDir, "deep_scan_cache").apply {
            if (exists()) deleteRecursively()
            mkdirs()
        }
        val destFile = File(cacheDir, "frag_%08X%s".format(Locale.US, hit.absoluteOffset, hit.suggestedExtension))
        val buffer = ByteArray(STREAM_BUFFER_SIZE)
        val startPos = baseOff + hit.relativeOffset
        val copyLen = minOf(hit.estimatedSize, (sourceFile.length() - startPos).coerceAtLeast(0L))
        require(copyLen > 0L) { ZipSectionReader.BROKEN_ZIP_FRAGMENT_ERROR }

        RandomAccessFile(sourceFile, "r").use { raf ->
            destFile.outputStream().use { out ->
                copyRangeFromRaf(raf, startPos, copyLen, out, buffer)
            }
        }

        return try {
            val (containerType, entries) = ZipSectionReader.inspectFragmentArchiveStrict(
                file = destFile,
                isGzip = hit.isGzip,
                suggestedName = hit.suggestedExportFileName
            )
            Triple(destFile, containerType, entries)
        } catch (t: Throwable) {
            if (destFile.exists()) destFile.delete()
            throw t
        }
    }

    fun extractDeepScanHitToStream(
        sourceFile: File,
        baseOffset: Long,
        hit: DeepScanHit,
        output: OutputStream
    ): Long {
        val startPos = baseOffset + hit.relativeOffset
        require(startPos >= 0L && startPos < sourceFile.length()) {
            "Фрагмент выходит за границы файла"
        }
        val copyLen = minOf(hit.estimatedSize, (sourceFile.length() - startPos).coerceAtLeast(0L))
        require(copyLen > 0L) { "Фрагмент пуст или выходит за границы файла" }

        val buffer = ByteArray(STREAM_BUFFER_SIZE)
        RandomAccessFile(sourceFile, "r").use { raf ->
            copyRangeFromRaf(raf, startPos, copyLen, output, buffer)
        }
        return copyLen
    }

    fun extractDeepScanHitToFile(
        sourceFile: File,
        baseOffset: Long,
        hit: DeepScanHit,
        outFile: File
    ): Long {
        outFile.parentFile?.mkdirs()
        return outFile.outputStream().use { out ->
            extractDeepScanHitToStream(sourceFile, baseOffset, hit, out)
        }
    }

    fun exportDeepScanHitToUri(
        context: Context,
        part: ManifestPart,
        hit: DeepScanHit,
        outputUri: Uri
    ): Long {
        val (sourceFile, baseOff, _) = resolveZipSectionSource(
            context = context,
            sourceFile = null,
            part = part,
            baseOffset = part.offset,
            sectionSize = part.size
        )
        return context.contentResolver.openOutputStream(outputUri)?.use { out ->
            extractDeepScanHitToStream(sourceFile, baseOff, hit, out)
        } ?: error("Не удалось открыть выходной файл для экспорта")
    }

    fun clearDeepScanCache(context: Context) {
        runCatching { File(context.cacheDir, "deep_scan_cache").deleteRecursively() }
    }

    private fun findZipArchiveEndSize(
        raf: RandomAccessFile,
        zipStart: Long,
        maxAvail: Long
    ): Long? {
        val windowLen = minOf(maxAvail, ZIP_EOCD_MAX_WINDOW, raf.length() - zipStart)
        if (windowLen < 22L || zipStart < 0L) return null

        val chunkSize = 256 * 1024
        val buf = ByteArray(chunkSize)
        val overlap = 3
        val tail = ByteArray(overlap)
        var tailLen = 0
        val boundaryBuf = ByteArray(overlap * 2)
        val eocdBuf = ByteArray(22)
        val cdMagicBuf = ByteArray(4)

        val savedPos = raf.filePointer
        try {
            var scanned = 0L
            while (scanned < windowLen) {
                raf.seek(zipStart + scanned)
                val toRead = minOf(buf.size.toLong(), windowLen - scanned).toInt()
                val read = readFullyUpTo(raf, buf, toRead)
                if (read <= 0) break

                if (tailLen > 0) {
                    val headTake = minOf(read, overlap)
                    val combinedLen = tailLen + headTake
                    if (combinedLen >= 4) {
                        System.arraycopy(tail, 0, boundaryBuf, 0, tailLen)
                        if (headTake > 0) System.arraycopy(buf, 0, boundaryBuf, tailLen, headTake)
                        val tailRelStart = scanned - tailLen.toLong()
                        var p = 0
                        while (p < tailLen && p <= combinedLen - 4) {
                            val idx = indexOfInRange(boundaryBuf, combinedLen, ZIP_EOCD_MAGIC, p)
                            if (idx == -1 || idx >= tailLen) break
                            val eocdRel = tailRelStart + idx.toLong()
                            val exact = validateEocdCandidate(raf, zipStart, eocdRel, windowLen, eocdBuf, cdMagicBuf)
                            if (exact != null) return exact
                            p = idx + 4
                        }
                    }
                }

                var p = 0
                while (p <= read - 4) {
                    val idx = indexOfInRange(buf, read, ZIP_EOCD_MAGIC, p)
                    if (idx == -1) break
                    val eocdRel = scanned + idx.toLong()
                    val exact = validateEocdCandidate(raf, zipStart, eocdRel, windowLen, eocdBuf, cdMagicBuf)
                    if (exact != null) return exact
                    p = idx + 4
                }

                if (read >= overlap) {
                    System.arraycopy(buf, read - overlap, tail, 0, overlap)
                    tailLen = overlap
                } else {
                    val keep = minOf(tailLen, overlap - read)
                    if (keep > 0) System.arraycopy(tail, tailLen - keep, tail, 0, keep)
                    System.arraycopy(buf, 0, tail, keep, read)
                    tailLen = keep + read
                }
                scanned += read.toLong()
            }
            return null
        } finally {
            raf.seek(savedPos)
        }
    }

    private fun validateEocdCandidate(
        raf: RandomAccessFile,
        zipStart: Long,
        eocdRel: Long,
        windowLen: Long,
        eocdBuf: ByteArray,
        cdMagicBuf: ByteArray
    ): Long? {
        if (eocdRel < 0L || eocdRel + 22L > windowLen) return null
        raf.seek(zipStart + eocdRel)
        if (readFullyUpTo(raf, eocdBuf, 22) < 22) return null
        val diskNum = readUInt16LE(eocdBuf, 4)
        val cdDisk = readUInt16LE(eocdBuf, 6)
        val diskEntries = readUInt16LE(eocdBuf, 8)
        val totalEntries = readUInt16LE(eocdBuf, 10)
        val cdSize = readUInt32LE(eocdBuf, 12)
        val cdOffset = readUInt32LE(eocdBuf, 16)
        val commentLen = readUInt16LE(eocdBuf, 20)

        if (diskNum != 0 || cdDisk != 0 || totalEntries <= 0 || diskEntries <= 0) return null
        if (cdSize <= 0L || cdOffset < 0L || cdOffset == 0xFFFFFFFFL) return null
        if (cdOffset + cdSize > eocdRel) return null

        val archiveEnd = eocdRel + 22L + commentLen.toLong()
        if (archiveEnd > windowLen) return null

        raf.seek(zipStart + cdOffset)
        if (readFullyUpTo(raf, cdMagicBuf, 4) < 4) return null
        if (!cdMagicBuf.contentEquals(ZIP_CD_MAGIC)) return null

        return archiveEnd
    }

    private fun isValidExt4At(raf: RandomAccessFile, imageStart: Long, availLen: Long): Boolean {
        if (imageStart < 0L || availLen < 0x460L || imageStart + 0x460L > raf.length()) return false
        val sb = ByteArray(0x60)
        raf.seek(imageStart + 0x400L)
        if (readFullyUpTo(raf, sb, sb.size) < sb.size) return false
        val magicOk = sb[0x38] == 0x53.toByte() && sb[0x39] == 0xEF.toByte()
        if (!magicOk) return false
        val inodesCount = readUInt32LE(sb, 0x00)
        val blocksCount = readUInt32LE(sb, 0x04)
        val logBlockSize = readUInt32LE(sb, 0x18)
        val revLevel = readUInt32LE(sb, 0x4C)
        return inodesCount > 0L && blocksCount > 0L && logBlockSize <= 6L && revLevel <= 10L
    }

    private fun isValidKzbHeaderAt(raf: RandomAccessFile, offset: Long, availLen: Long): Boolean {
        if (offset < 0L || availLen < 4L || offset + 4L > raf.length()) return false
        val hdr = ByteArray(4)
        raf.seek(offset)
        if (readFullyUpTo(raf, hdr, 4) < 4) return false
        if (hdr[0] != 'K'.code.toByte() || hdr[1] != 'Z'.code.toByte() || hdr[2] != 'B'.code.toByte()) return false
        val fourth = hdr[3].toInt() and 0xFF
        return fourth in 0x00..0x0F || fourth == 'F'.code
    }

    private fun probeKzbContainerSize(raf: RandomAccessFile, offset: Long, availLen: Long): Long? {
        if (offset < 0L || availLen < 16L || offset + 16L > raf.length()) return null
        val hdr = ByteArray(16)
        raf.seek(offset)
        if (readFullyUpTo(raf, hdr, 16) < 16) return null
        // Поддержка явного размера контейнера для заголовков KZBF с маркерным полем размера
        if (hdr[0] == 'K'.code.toByte() && hdr[1] == 'Z'.code.toByte() &&
            hdr[2] == 'B'.code.toByte() && hdr[3] == 'F'.code.toByte()
        ) {
            val headerSz = readUInt32LE(hdr, 4)
            val totalSz = readUInt32LE(hdr, 8)
            if (headerSz in 16L..4096L && totalSz in headerSz..availLen) {
                return totalSz
            }
        }
        return null
    }

    private fun probeQnxIfsStoredSize(raf: RandomAccessFile, offset: Long, availLen: Long): Long? {
        if (offset < 0L || availLen < 0x30L || offset + 0x30L > raf.length()) return null
        val hdr = ByteArray(0x30)
        raf.seek(offset)
        if (readFullyUpTo(raf, hdr, 0x30) < 0x30) return null
        val b0 = hdr[0].toInt() and 0xFF
        val b1 = hdr[1].toInt() and 0xFF
        val b2 = hdr[2].toInt() and 0xFF
        val b3 = hdr[3].toInt() and 0xFF
        val isLe = b0 == 0xEB && b1 == 0x7E && b2 == 0xFF && b3 == 0x00
        val isBe = b0 == 0x00 && b1 == 0xFF && b2 == 0x7E && b3 == 0xEB
        if (!isLe && !isBe) return null

        val hdrSize = if (isLe) readUInt16LE(hdr, 4) else ((b(hdr[4]) shl 8) or b(hdr[5]))
        val startupSize = if (isLe) readUInt32LE(hdr, 0x20) else readUInt32BE(hdr, 0x20)
        val storedSize = if (isLe) readUInt32LE(hdr, 0x24) else readUInt32BE(hdr, 0x24)
        if (hdrSize in 64..4096 && storedSize in 64L..availLen && (startupSize == 0L || startupSize <= storedSize)) {
            return storedSize
        }
        return null
    }

    private fun probeQnx6FsSize(raf: RandomAccessFile, offset: Long, availLen: Long): Long? {
        if (offset < 0L || availLen < 0x40L || offset + 0x40L > raf.length()) return null
        val sb = ByteArray(0x40)
        raf.seek(offset)
        if (readFullyUpTo(raf, sb, 0x40) < 0x40) return null
        val b0 = b(sb[0]); val b1 = b(sb[1]); val b2 = b(sb[2]); val b3 = b(sb[3])
        val isLe = b0 == 0x22 && b1 == 0x11 && b2 == 0x19 && b3 == 0x68
        val isBe = b0 == 0x68 && b1 == 0x19 && b2 == 0x11 && b3 == 0x22
        if (!isLe && !isBe) return null
        val blkSize = if (isLe) readUInt32LE(sb, 0x30) else readUInt32BE(sb, 0x30)
        val numBlocks = if (isLe) readUInt32LE(sb, 0x38) else readUInt32BE(sb, 0x38)
        if (blkSize in setOf(512L, 1024L, 2048L, 4096L) && numBlocks > 0L && numBlocks <= availLen / blkSize) {
            val total = blkSize * numBlocks
            if (total in blkSize..availLen) return total
        }
        return null
    }

    private fun peekGzipInnerTags(raf: RandomAccessFile, offset: Long, availLen: Long): List<String> {
        if (offset < 0L || availLen < 18L || offset + 18L > raf.length()) return emptyList()
        return runCatching {
            val limit = minOf(availLen, 256L * 1024L).toInt()
            val raw = ByteArray(limit)
            raf.seek(offset)
            val got = readFullyUpTo(raf, raw, limit)
            if (got < 18) return@runCatching emptyList()
            java.util.zip.GZIPInputStream(java.io.ByteArrayInputStream(raw, 0, got), 8192).use { gz ->
                val sample = ByteArray(32 * 1024)
                var total = 0
                while (total < sample.size) {
                    val r = runCatching { gz.read(sample, total, sample.size - total) }.getOrDefault(-1)
                    if (r <= 0) break
                    total += r
                }
                if (total < 4) return@use emptyList()
                val tags = LinkedHashSet<String>()
                for (i in 0..(total - 4)) {
                    val s0 = b(sample[i]); val s1 = b(sample[i + 1]); val s2 = b(sample[i + 2]); val s3 = b(sample[i + 3])
                    if ((s0 == 0xEB && s1 == 0x7E && s2 == 0xFF && s3 == 0x00) ||
                        (s0 == 0x00 && s1 == 0xFF && s2 == 0x7E && s3 == 0xEB) ||
                        (s0 == 0x22 && s1 == 0x11 && s2 == 0x19 && s3 == 0x68) ||
                        (s0 == 0x68 && s1 == 0x19 && s2 == 0x11 && s3 == 0x22)
                    ) {
                        tags.add("QNX")
                    }
                    if (s0 == 'K'.code && s1 == 'Z'.code && s2 == 'B'.code && (s3 in 0x00..0x0F || s3 == 'F'.code)) {
                        tags.add("KANZI")
                    }
                }
                tags.toList()
            }
        }.getOrDefault(emptyList())
    }

    private fun b(v: Byte): Int = v.toInt() and 0xFF

    fun clearWorkspace(context: Context) {
        clearNestedArchiveCache(context)
        clearDeepScanCache(context)
        clearPayloadCache(context)
        val dir = workDir(context)
        if (dir.exists()) {
            dir.deleteRecursively()
        }
        dir.mkdirs()
    }

    private fun hasZipMagicAtOffset(raf: RandomAccessFile, offset: Long, fileLen: Long): Boolean {
        if (offset < 0L || offset + 4L > fileLen) return false
        val buf = ByteArray(4)
        raf.seek(offset)
        val read = raf.read(buf)
        return read == 4 && buf.contentEquals(ZIP_MAGIC)
    }

    private fun buildAndWriteClassifiedManifest(
        origFile: File,
        manifestFile: File,
        analysis: AnalysisResult
    ): String {
        val fileLen = origFile.length()
        val partsArray = JSONArray()
        val desa = analysis.desaInfo
        val payload = analysis.payloadInfo

        val shaBuf = ByteArray(STREAM_BUFFER_SIZE)
        RandomAccessFile(origFile, "r").use { raf ->
            if (desa != null) {
                for (entry in desa.entries) {
                    val safeSize = if (entry.offset in 0L until fileLen) {
                        minOf(entry.size, fileLen - entry.offset).coerceAtLeast(0L)
                    } else {
                        entry.size
                    }
                    val fileName = entry.fileName
                    val cls = PartClassifier.classifyFromFile(
                        raf = raf,
                        offset = entry.offset,
                        partSize = safeSize,
                        partName = fileName,
                        isZipHint = entry.isZip
                    )
                    val origSha = if (entry.offset in 0L until fileLen && safeSize > 0L) {
                        computeRangeSha256(raf, entry.offset, safeSize, shaBuf)
                    } else {
                        ""
                    }
                    val partEncrypted = detectSectionEncrypted(raf, entry.offset, safeSize, fileName, entry.isZip)
                    partsArray.put(JSONObject().apply {
                        put("name", fileName)
                        put("offset", entry.offset)
                        put("size", entry.size)
                        put("pad_byte", 0)
                        put("desa_id", entry.id)
                        put("desa_flags", entry.flags)
                        put("is_zip", entry.isZip)
                        put("is_encrypted", partEncrypted)
                        put("orig_sha256", origSha)
                        put("isModified", false)
                        put("category", cls.category.name)
                        put("friendly_title", cls.friendlyTitle)
                        put("summary", cls.summary)
                        put("risk", cls.risk.name)
                    })
                }
            } else if (payload != null) {
                for (p in payload.partitions) {
                    partsArray.put(JSONObject().apply {
                        put("name", p.imgFileName)
                        put("offset", payload.dataOffset)
                        put("size", p.sizeBytes)
                        put("pad_byte", 0)
                        put("is_zip", false)
                        put("is_encrypted", false)
                        put("orig_sha256", p.expectedSha256Hex.orEmpty())
                        put("isModified", false)
                        put("category", p.category.name)
                        put("friendly_title", p.imgFileName)
                        put("summary", p.summary)
                        put("risk", p.risk.name)
                    })
                }
            } else if (analysis.signatures.isEmpty()) {
                val partSize = minOf(4096L, fileLen)
                val isZip = hasZipMagicAtOffset(raf, 0L, fileLen)
                val cls = PartClassifier.classifyFromFile(raf, 0L, partSize, "header.bin", isZip)
                val origSha = if (partSize > 0L) computeRangeSha256(raf, 0L, partSize, shaBuf) else ""
                val partEncrypted = detectSectionEncrypted(raf, 0L, partSize, "header.bin", isZip)
                partsArray.put(JSONObject().apply {
                    put("name", "header.bin")
                    put("offset", 0L)
                    put("size", partSize)
                    put("pad_byte", 0)
                    put("is_zip", isZip)
                    put("is_encrypted", partEncrypted)
                    put("orig_sha256", origSha)
                    put("isModified", false)
                    put("category", cls.category.name)
                    put("friendly_title", cls.friendlyTitle)
                    put("summary", cls.summary)
                    put("risk", cls.risk.name)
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
                    val isZip = hasZipMagicAtOffset(raf, start, fileLen)
                    val baseName = if (i == 0 && start == 0L && label == "header") {
                        "header.bin"
                    } else if (isZip) {
                        "%02d_%s_0x%x.zip".format(Locale.US, i, label, start)
                    } else {
                        "%02d_%s_0x%x.bin".format(Locale.US, i, label, start)
                    }
                    val cls = PartClassifier.classifyFromFile(raf, start, partSize, baseName, isZip)
                    val safeLen = minOf(partSize, (fileLen - start).coerceAtLeast(0L))
                    val origSha = if (start in 0L until fileLen && safeLen > 0L) {
                        computeRangeSha256(raf, start, safeLen, shaBuf)
                    } else {
                        ""
                    }
                    val partEncrypted = detectSectionEncrypted(raf, start, safeLen, baseName, isZip)
                    partsArray.put(JSONObject().apply {
                        put("name", baseName)
                        put("offset", start)
                        put("size", partSize)
                        put("pad_byte", 0)
                        put("is_zip", isZip)
                        put("is_encrypted", partEncrypted)
                        put("orig_sha256", origSha)
                        put("isModified", false)
                        put("category", cls.category.name)
                        put("friendly_title", cls.friendlyTitle)
                        put("summary", cls.summary)
                        put("risk", cls.risk.name)
                    })
                }
            }
        }

        val manifest = JSONObject().apply {
            put("original_name", analysis.fileName)
            put("original_size", fileLen)
            put("original_sha256", analysis.sha256)
            if (desa != null) {
                put("container_format", "DESA")
                put("desa", JSONObject().apply {
                    put("part_count", desa.partCount)
                    put("version", desa.version)
                    put("post_table_offset", desa.postTableOffset)
                    put("post_table_hex", desa.postTableHex)
                })
            } else if (payload != null) {
                put("container_format", "CRAU")
                put("crau", JSONObject().apply {
                    put("version", payload.fileFormatVersion)
                    put("block_size", payload.blockSize)
                    put("manifest_size", payload.manifestSize)
                    put("data_offset", payload.dataOffset)
                    put("partitions_count", payload.partitions.size)
                })
            }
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
                val maxHits = if (name == "GZIP" || name == "ZIP Archive") 24 else 5
                if (count >= maxHits) continue

                var nextAllowedGlobalOffset = lastEndOffsets[name] ?: 0L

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
                        while (pos < tailLen && pos <= combinedLen - sig.size && count < maxHits) {
                            val matchIdx = indexOfInRange(boundaryBuf, combinedLen, sig, pos)
                            if (matchIdx == -1 || matchIdx >= tailLen) break
                            val globalPos = tailGlobalStart + matchIdx.toLong()
                            if (globalPos >= nextAllowedGlobalOffset &&
                                isLikelyValidStreamSignature(name, boundaryBuf, combinedLen, matchIdx)
                            ) {
                                found.add(globalPos to name)
                                count++
                                nextAllowedGlobalOffset = globalPos + if (name == "ZIP Archive") 4096L else sig.size.toLong()
                            }
                            pos = matchIdx + sig.size
                        }
                    }
                }

                var pos = 0
                if (nextAllowedGlobalOffset > totalBytes) {
                    val skip = nextAllowedGlobalOffset - totalBytes
                    pos = if (skip >= bytesRead) bytesRead else skip.toInt()
                }
                while (pos <= bytesRead - sig.size && count < maxHits) {
                    val matchIdx = indexOfInRange(buffer, bytesRead, sig, pos)
                    if (matchIdx == -1) break
                    val globalPos = totalBytes + matchIdx.toLong()
                    if (isLikelyValidStreamSignature(name, buffer, bytesRead, matchIdx)) {
                        found.add(globalPos to name)
                        count++
                        nextAllowedGlobalOffset = globalPos + if (name == "ZIP Archive") 4096L else sig.size.toLong()
                    }
                    pos = matchIdx + sig.size
                }

                matchCounts[name] = count
                lastEndOffsets[name] = nextAllowedGlobalOffset
            }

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

    private fun isLikelyValidStreamSignature(
        sigName: String,
        buf: ByteArray,
        validLen: Int,
        pos: Int
    ): Boolean {
        return when (sigName) {
            "GZIP" -> {
                if (pos + 10 > validLen) return true // Допроверим по файлу в refineSignaturesWithFile
                val flg = buf[pos + 3].toInt() and 0xFF
                val xfl = buf[pos + 8].toInt() and 0xFF
                val os = buf[pos + 9].toInt() and 0xFF
                if ((flg and 0xE0) != 0 || xfl !in setOf(0, 2, 4) || (os > 13 && os != 255)) {
                    return false
                }
                if (pos + 32 <= validLen) {
                    val sampleLen = minOf(validLen - pos, 4096)
                    val ok = runCatching {
                        val outProbe = ByteArray(64)
                        GZIPInputStream(buf.inputStream(pos, sampleLen), 256).use { gz ->
                            val r = try {
                                gz.read(outProbe, 0, outProbe.size)
                            } catch (_: java.io.EOFException) {
                                0
                            }
                            r > 0
                        }
                    }.getOrDefault(false)
                    if (!ok) return false
                }
                true
            }
            "ZIP Archive" -> {
                if (pos + 30 > validLen) return true
                val ver = readUInt16LE(buf, pos + 4)
                val method = readUInt16LE(buf, pos + 8)
                val nameLen = readUInt16LE(buf, pos + 26)
                if (ver !in 10..63 || method !in setOf(0, 8, 9, 12, 14) || nameLen !in 1..256) {
                    return false
                }
                if (pos + 30 + nameLen <= validLen) {
                    for (i in 0 until nameLen) {
                        val c = buf[pos + 30 + i].toInt() and 0xFF
                        if (c !in 0x20..0x7E) return false
                    }
                }
                true
            }
            else -> true
        }
    }

    internal fun refineSignaturesWithFile(
        file: File,
        signatures: List<Pair<Long, String>>
    ): List<Pair<Long, String>> {
        if (signatures.isEmpty() || !file.exists() || !file.isFile) return signatures
        val fileLen = file.length()
        val refined = ArrayList<Pair<Long, String>>(signatures.size)
        val coveredZipRanges = ArrayList<LongRange>()
        RandomAccessFile(file, "r").use { raf ->
            for ((offset, name) in signatures.sortedBy { it.first }) {
                if (offset < 0L || offset >= fileLen) continue
                when (name) {
                    "GZIP" -> {
                        if (ZipSectionReader.isValidGzipStreamAt(raf, offset, minOf(fileLen - offset, 128L * 1024L))) {
                            refined.add(offset to name)
                        }
                    }
                    "ZIP Archive" -> {
                        if (coveredZipRanges.any { offset in it }) continue
                        val zipEnd = MaxPartitionScanner.findZipArchiveEndOffset(raf, offset, fileLen)
                        if (zipEnd != null && zipEnd > offset) {
                            coveredZipRanges.add(offset until zipEnd)
                            refined.add(offset to name)
                        } else {
                            // Проверяем хотя бы валидный заголовок ZIP-записи
                            val probe = ByteArray(minOf(64L, fileLen - offset).toInt())
                            raf.seek(offset)
                            raf.readFully(probe)
                            if (probe.size >= 30 && isLikelyValidStreamSignature("ZIP Archive", probe, probe.size, 0)) {
                                refined.add(offset to name)
                            }
                        }
                    }
                    else -> refined.add(offset to name)
                }
            }
        }
        return refined
    }

    private fun readUInt16LE(buf: ByteArray, offset: Int): Int =
        (buf[offset].toInt() and 0xFF) or ((buf[offset + 1].toInt() and 0xFF) shl 8)

    private fun readUInt32LE(buf: ByteArray, offset: Int): Long {
        val b0 = buf[offset].toLong() and 0xFFL
        val b1 = buf[offset + 1].toLong() and 0xFFL
        val b2 = buf[offset + 2].toLong() and 0xFFL
        val b3 = buf[offset + 3].toLong() and 0xFFL
        return b0 or (b1 shl 8) or (b2 shl 16) or (b3 shl 24)
    }

    private fun readUInt32BE(buf: ByteArray, offset: Int): Long {
        val b0 = buf[offset].toLong() and 0xFFL
        val b1 = buf[offset + 1].toLong() and 0xFFL
        val b2 = buf[offset + 2].toLong() and 0xFFL
        val b3 = buf[offset + 3].toLong() and 0xFFL
        return (b0 shl 24) or (b1 shl 16) or (b2 shl 8) or b3
    }

    private fun writeUInt32LE(buf: ByteArray, value: Long) {
        buf[0] = (value and 0xFFL).toByte()
        buf[1] = ((value ushr 8) and 0xFFL).toByte()
        buf[2] = ((value ushr 16) and 0xFFL).toByte()
        buf[3] = ((value ushr 24) and 0xFFL).toByte()
    }

    private fun writeUInt32BE(buf: ByteArray, value: Long) {
        buf[0] = ((value ushr 24) and 0xFFL).toByte()
        buf[1] = ((value ushr 16) and 0xFFL).toByte()
        buf[2] = ((value ushr 8) and 0xFFL).toByte()
        buf[3] = (value and 0xFFL).toByte()
    }

    private fun copyRangeFromRaf(
        raf: RandomAccessFile,
        offset: Long,
        length: Long,
        output: OutputStream,
        buffer: ByteArray
    ) {
        raf.seek(offset)
        var remaining = length
        while (remaining > 0L) {
            val toRead = minOf(remaining, buffer.size.toLong()).toInt()
            val read = raf.read(buffer, 0, toRead)
            if (read <= 0) break
            output.write(buffer, 0, read)
            remaining -= read.toLong()
        }
    }

    private fun computeRangeSha256(
        raf: RandomAccessFile,
        offset: Long,
        length: Long,
        buffer: ByteArray
    ): String {
        val digest = MessageDigest.getInstance("SHA-256")
        raf.seek(offset)
        var remaining = length
        while (remaining > 0L) {
            val toRead = minOf(remaining, buffer.size.toLong()).toInt()
            val read = raf.read(buffer, 0, toRead)
            if (read <= 0) break
            digest.update(buffer, 0, read)
            remaining -= read.toLong()
        }
        return digest.digest().joinToString("") { "%02x".format(Locale.US, it) }
    }

    private fun computeFileSha256(file: File, buffer: ByteArray): String {
        val digest = MessageDigest.getInstance("SHA-256")
        file.inputStream().use { input ->
            while (true) {
                val read = input.read(buffer)
                if (read <= 0) break
                digest.update(buffer, 0, read)
            }
        }
        return digest.digest().joinToString("") { "%02x".format(Locale.US, it) }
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

    fun classifyUnopenableAsExt4OrBootReason(file: File): String? {
        if (!file.exists() || !file.isFile) {
            return "Файл не найден: ${file.name}"
        }
        val len = file.length()
        if (len < 16L) {
            return "Файл ${file.name} слишком мал ($len Б) и не является образом EXT4 или Android Boot."
        }
        if (!Ext4Engine.isSparseImage(file) && runCatching { Ext4Engine.isExt4Image(file) }.getOrDefault(false)) {
            return null
        }
        if (runCatching { BootImgEngine.isBootImage(file) }.getOrDefault(false)) {
            return null
        }
        if (Ext4Engine.isSparseImage(file)) {
            return "Файл ${file.name} имеет формат Android Sparse (0xED26FF3A) и не распакован в raw EXT4. Используйте simg2img или извлеките разделы из CrAU payload.bin."
        }

        val headLen = minOf(len, 4096L).toInt()
        val head = ByteArray(headLen)
        val read = runCatching {
            RandomAccessFile(file, "r").use { raf ->
                raf.seek(0L)
                readFullyUpTo(raf, head, headLen)
            }
        }.getOrDefault(0)
        if (read < 4) {
            return "Не удалось прочитать заголовок ${file.name} — прямое открытие как EXT4/Boot заблокировано."
        }

        val b0 = head[0].toInt() and 0xFF
        val b1 = head[1].toInt() and 0xFF
        val b2 = head[2].toInt() and 0xFF
        val b3 = head[3].toInt() and 0xFF

        return when {
            b0 == 'D'.code && b1 == 'E'.code && b2 == 'S'.code && b3 == 'A'.code ->
                "Файл ${file.name} — нераспакованный контейнер DESA. Сначала разберите или распакуйте его, а не открывайте напрямую как EXT4/Boot."
            PayloadEngine.isCrAuMagic(head, read) ->
                "Файл ${file.name} — нераспакованный OTA-контейнер CrAU (payload.bin). Сначала извлеките нужные .img-разделы."
            b0 == 0x50 && b1 == 0x4B && b2 == 0x03 && b3 == 0x04 ->
                "Файл ${file.name} — ZIP/APK-архив, а не образ ФС EXT4 или Android Boot."
            MaxPartitionScanner.isErofsImage(file) ->
                "Файл ${file.name} — образ ФС EROFS (0xE0F5E1E2), а не EXT4 или Android Boot."
            b0 == 0x1F && b1 == 0x8B && b2 == 0x08 ->
                "Файл ${file.name} — сжатый поток GZIP (не распакован). Прямое открытие как EXT4/Boot невозможно."
            (b0 == 0x04 && b1 == 0x22 && b2 == 0x4D && b3 == 0x18) ||
                (b0 == 0x02 && b1 == 0x21 && b2 == 0x4C && b3 == 0x18) ->
                "Файл ${file.name} — сжатый блок LZ4 (не распакован). Прямое открытие как EXT4/Boot невозможно."
            b0 == 0x28 && b1 == 0xB5 && b2 == 0x2F && b3 == 0xFD ->
                "Файл ${file.name} — сжатый поток Zstandard (ZSTD, не распакован). Прямое открытие как EXT4/Boot невозможно."
            read >= 6 && b0 == 0xFD && b1 == 0x37 && b2 == 0x7A && b3 == 0x58 && (head[4].toInt() and 0xFF) == 0x5A ->
                "Файл ${file.name} — сжатый поток XZ/LZMA (не распакован). Прямое открытие как EXT4/Boot невозможно."
            (b0 == 'h'.code && b1 == 's'.code && b2 == 'q'.code && b3 == 's'.code) ||
                (b0 == 's'.code && b1 == 'q'.code && b2 == 's'.code && b3 == 'h'.code) ->
                "Файл ${file.name} — образ SquashFS (только чтение), не является EXT4 или Android Boot."
            b0 == 'U'.code && b1 == 'B'.code && b2 == 'I'.code && b3 == '#'.code ->
                "Файл ${file.name} — образ UBIFS/UBI, не является EXT4 или Android Boot."
            (b0 == 0xEB && b1 == 0x7E && b2 == 0xFF && b3 == 0x00) ||
                (b0 == 0x00 && b1 == 0xFF && b2 == 0x7E && b3 == 0xEB) ||
                (b0 == 0x22 && b1 == 0x11 && b2 == 0x19 && b3 == 0x68) ||
                (b0 == 0x68 && b1 == 0x19 && b2 == 0x11 && b3 == 0x22) ||
                (read >= 6 && head[0] == 'Q'.code.toByte() && head[1] == 'N'.code.toByte() && head[2] == 'X'.code.toByte()) ->
                "Файл ${file.name} — раздел QNX IFS / QFS, не является EXT4 или Android Boot."
            b0 == 0x7F && b1 == 'E'.code && b2 == 'L'.code && b3 == 'F'.code ->
                "Файл ${file.name} — бинарный ELF-модуль, не является образом EXT4 или Android Boot."
            b0 == 'K'.code && b1 == 'Z'.code && b2 == 'B'.code && (b3 in 0x00..0x0F || b3 == 'F'.code) ->
                "Файл ${file.name} — скомпилированный ресурс Kanzi Studio (.kzb), не является EXT4 или Android Boot."
            read >= 8 && String(head, 0, 8, Charsets.US_ASCII) == "VNDRBOOT" ->
                "Файл ${file.name} — vendor_boot (VNDRBOOT): не содержит EXT4 и отличается от legacy Android Boot."
            (b0 == 0xD0 && b1 == 0x0D && b2 == 0xFE && b3 == 0xED) ||
                (b0 == 0xD7 && b1 == 0xB7 && b2 == 0xAB && b3 == 0x1E) ->
                "Файл ${file.name} — бинарный Device Tree (DTB/DTBO), не является EXT4 или Android Boot."
            looksEncryptedByName(file.name) || (read >= 256 && shannonEntropyBytes(head, read) >= 7.85) ->
                "Раздел ${file.name} выглядит зашифрованным (маркер шифрования или энтропия >= 7.85 бит/Б). Прямое открытие как EXT4/Boot заблокировано."
            else ->
                "Раздел ${file.name} — нераспакованный/неизвестный бинарный блок (сигнатуры EXT4 0xEF53 и ANDROID! не найдены). Прямое открытие как EXT4/Boot заблокировано."
        }
    }

    internal fun detectSectionEncrypted(
        raf: RandomAccessFile,
        offset: Long,
        size: Long,
        name: String,
        isZipHint: Boolean
    ): Boolean {
        if (looksEncryptedByName(name)) return true
        if (offset < 0L || size <= 0L || offset >= raf.length()) return false
        val safeLen = minOf(size, raf.length() - offset)
        if (isZipHint && safeLen >= 22L) {
            val saved = raf.filePointer
            val zipHasEncrypted = runCatching {
                ZipSectionReader.listEntries(raf, offset, safeLen).any { it.isEncrypted }
            }.getOrDefault(false)
            runCatching { raf.seek(saved) }
            if (zipHasEncrypted) return true
        }
        if (safeLen < 256L) return false
        val saved = raf.filePointer
        return try {
            val probeLen = minOf(safeLen, 4096L).toInt()
            val buf = ByteArray(probeLen)
            raf.seek(offset)
            val got = readFullyUpTo(raf, buf, probeLen)
            if (got < 256) return false
            if (hasKnownPlainHeader(buf, got)) return false
            shannonEntropyBytes(buf, got) >= 7.85
        } catch (_: Throwable) {
            false
        } finally {
            runCatching { raf.seek(saved) }
        }
    }

    internal fun hasKnownPlainHeader(buf: ByteArray, len: Int): Boolean {
        if (len < 4) return false
        val b0 = buf[0].toInt() and 0xFF
        val b1 = buf[1].toInt() and 0xFF
        val b2 = buf[2].toInt() and 0xFF
        val b3 = buf[3].toInt() and 0xFF
        if (len >= 0x43A && (buf[0x438].toInt() and 0xFF) == 0x53 && (buf[0x439].toInt() and 0xFF) == 0xEF) return true
        if (len >= 0x404 && (buf[0x400].toInt() and 0xFF) == 0xE2 && (buf[0x401].toInt() and 0xFF) == 0xE1 &&
            (buf[0x402].toInt() and 0xFF) == 0xF5 && (buf[0x403].toInt() and 0xFF) == 0xE0
        ) return true
        if (PayloadEngine.isCrAuMagic(buf, len)) return true
        if (len >= 8 && String(buf, 0, 8, Charsets.US_ASCII).let { it == "ANDROID!" || it == "VNDRBOOT" }) return true
        return (b0 == 'D'.code && b1 == 'E'.code && b2 == 'S'.code && b3 == 'A'.code) ||
            (b0 == 0x50 && b1 == 0x4B && b2 == 0x03 && b3 == 0x04) ||
            (b0 == 0x1F && b1 == 0x8B && b2 == 0x08) ||
            (b0 == 0x04 && b1 == 0x22 && b2 == 0x4D && b3 == 0x18) ||
            (b0 == 0x02 && b1 == 0x21 && b2 == 0x4C && b3 == 0x18) ||
            (b0 == 0x28 && b1 == 0xB5 && b2 == 0x2F && b3 == 0xFD) ||
            (len >= 6 && b0 == 0xFD && b1 == 0x37 && b2 == 0x7A && b3 == 0x58 && (buf[4].toInt() and 0xFF) == 0x5A) ||
            (b0 == 0x3A && b1 == 0xFF && b2 == 0x26 && b3 == 0xED) ||
            (b0 == 'h'.code && b1 == 's'.code && b2 == 'q'.code && b3 == 's'.code) ||
            (b0 == 's'.code && b1 == 'q'.code && b2 == 's'.code && b3 == 'h'.code) ||
            (b0 == 'U'.code && b1 == 'B'.code && b2 == 'I'.code && b3 == '#'.code) ||
            (b0 == 0xEB && b1 == 0x7E && b2 == 0xFF && b3 == 0x00) ||
            (b0 == 0x00 && b1 == 0xFF && b2 == 0x7E && b3 == 0xEB) ||
            (b0 == 0x22 && b1 == 0x11 && b2 == 0x19 && b3 == 0x68) ||
            (b0 == 0x68 && b1 == 0x19 && b2 == 0x11 && b3 == 0x22) ||
            (b0 == 0x7F && b1 == 'E'.code && b2 == 'L'.code && b3 == 'F'.code) ||
            (b0 == 'K'.code && b1 == 'Z'.code && b2 == 'B'.code && (b3 in 0x00..0x0F || b3 == 'F'.code)) ||
            (b0 == 0xD0 && b1 == 0x0D && b2 == 0xFE && b3 == 0xED) ||
            (b0 == 0xD7 && b1 == 0xB7 && b2 == 0xAB && b3 == 0x1E)
    }

    internal fun looksEncryptedByName(name: String): Boolean {
        val low = name.lowercase(Locale.US)
        return low.endsWith(".enc") || low.contains("encrypt") || low.contains("cipher")
    }

    internal fun shannonEntropyBytes(bytes: ByteArray, length: Int = bytes.size): Double {
        val n = minOf(length, bytes.size)
        if (n <= 0) return 0.0
        val counts = IntArray(256)
        for (i in 0 until n) counts[bytes[i].toInt() and 0xFF]++
        var h = 0.0
        val nd = n.toDouble()
        for (c in counts) {
            if (c > 0) {
                val p = c / nd
                h -= p * (kotlin.math.ln(p) / kotlin.math.ln(2.0))
            }
        }
        return h
    }

    private fun isValidPartName(name: String): Boolean =
        name.isNotBlank() && !name.contains('/') && !name.contains('\\') && !name.contains("..")

    private fun sanitizePartLabel(label: String): String =
        label.lowercase(Locale.US)
            .replace(Regex("[^a-z0-9]+"), "_")
            .trim('_')
            .ifBlank { "part" }
}
