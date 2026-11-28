package com.example.fwtool

import android.content.Context
import android.net.Uri
import android.provider.OpenableColumns
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.security.MessageDigest
import java.util.Locale
import java.util.zip.CRC32

data class AnalysisResult(
    val fileName: String,
    val size: Long,
    val sha256: String,
    val crc32: String,
    val headerHex: String,
    val signatures: List<Pair<Int, String>>
)

data class HexRow(
    val offset: Int,
    val hexBytes: List<String>,
    val ascii: String
)

data class ManifestPart(
    val name: String,
    val offset: Int,
    val size: Int,
    val padByte: Int,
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

    private val SIGNATURES = linkedMapOf(
        "SquashFS (LE)" to "hsqs".toByteArray(),
        "SquashFS (BE)" to "sqsh".toByteArray(),
        "U-Boot uImage" to byteArrayOf(0x27, 0x05, 0x19, 0x56),
        "Android Boot" to "ANDROID!".toByteArray(),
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

    fun analyzeAndSaveOriginal(context: Context, uri: Uri, displayName: String): AnalysisResult {
        val dir = workDir(context)
        val origFile = File(dir, "original.bin")
        val partsDir = File(dir, "parts")
        if (partsDir.exists()) {
            partsDir.deleteRecursively()
        }

        // Копируем оригинал во внутреннее хранилище
        context.contentResolver.openInputStream(uri)?.use { input ->
            origFile.outputStream().use { output -> input.copyTo(output) }
        } ?: error("Не удалось прочитать файл")

        val data = origFile.readBytes()
        require(data.isNotEmpty()) { "Выбранный файл пустой (0 байт)" }

        val analysis = analyzeBytes(data, displayName)

        // Создаём базовый manifest.json
        val manifest = JSONObject().apply {
            put("original_name", displayName)
            put("original_size", data.size)
            put("original_sha256", analysis.sha256)
            put("parts", JSONArray().apply {
                put(JSONObject().apply {
                    put("name", "header.bin")
                    put("offset", 0)
                    put("size", minOf(4096, data.size))
                    put("pad_byte", 0)
                })
            })
        }
        File(dir, "manifest.json").writeText(manifest.toString(2))
        return analysis
    }

    fun loadExistingWorkspace(context: Context): WorkspaceSnapshot? {
        val dir = workDir(context)
        val origFile = File(dir, "original.bin")
        val manifestFile = File(dir, "manifest.json")
        if (!origFile.exists() || origFile.length() == 0L || !manifestFile.exists()) {
            return null
        }
        val data = origFile.readBytes()
        val manifestText = manifestFile.readText()
        val displayName = runCatching {
            JSONObject(manifestText).optString("original_name", "firmware.bin")
        }.getOrDefault("firmware.bin").ifBlank { "firmware.bin" }

        val analysis = analyzeBytes(data, displayName)
        val parts = readManifestParts(context, data)
        return WorkspaceSnapshot(
            analysis = analysis,
            manifestText = manifestText,
            parts = parts
        )
    }

    fun readHexSlice(context: Context, startOffset: Int, length: Int = 64): List<HexRow> {
        val origFile = File(workDir(context), "original.bin")
        if (!origFile.exists()) return emptyList()
        val data = origFile.readBytes()
        if (data.isEmpty()) return emptyList()

        val safeStart = startOffset.coerceIn(0, (data.size - 1).coerceAtLeast(0))
        val alignedStart = (safeStart / 16) * 16
        val end = (alignedStart + length).coerceAtMost(data.size)
        val slice = data.copyOfRange(alignedStart, end)

        val rows = mutableListOf<HexRow>()
        var rowOffset = 0
        while (rowOffset < slice.size) {
            val rowEnd = minOf(rowOffset + 16, slice.size)
            val chunk = slice.copyOfRange(rowOffset, rowEnd)
            val hexBytes = chunk.map { "%02X".format(Locale.US, it) }
            val ascii = chunk.map { byte ->
                val v = byte.toInt() and 0xFF
                if (v in 0x20..0x7E) v.toChar() else '.'
            }.joinToString("")
            rows.add(HexRow(offset = alignedStart + rowOffset, hexBytes = hexBytes, ascii = ascii))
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
        val data = origFile.readBytes()

        val parsed = try {
            JSONObject(jsonText)
        } catch (e: Exception) {
            error("Некорректный JSON: ${e.message}")
        }
        val partsArr = parsed.optJSONArray("parts")
            ?: error("В manifest.json отсутствует массив \"parts\"")

        for (i in 0 until partsArr.length()) {
            val part = partsArr.getJSONObject(i)
            val name = part.optString("name", "").trim()
            val offset = part.optInt("offset", -1)
            val size = part.optInt("size", -1)
            require(name.isNotEmpty() && !name.contains("/") && !name.contains("..")) {
                "Недопустимое имя раздела #$i: \"$name\""
            }
            require(offset >= 0 && offset < data.size) {
                "Смещение раздела $name ($offset) вне пределов файла (${data.size})"
            }
            require(size > 0 && offset + size <= data.size) {
                "Размер раздела $name ($offset + $size) выходит за пределы файла (${data.size})"
            }
        }

        File(dir, "manifest.json").writeText(parsed.toString(2))
        return readManifestParts(context, data)
    }

    fun generateManifestFromSignatures(context: Context, analysis: AnalysisResult): Pair<String, List<ManifestPart>> {
        val dir = workDir(context)
        val origFile = File(dir, "original.bin")
        require(origFile.exists()) { "Сначала откройте исходный .bin файл" }
        val data = origFile.readBytes()

        val offsets = mutableListOf<Pair<Int, String>>()
        if (analysis.signatures.none { it.first == 0 }) {
            offsets.add(0 to "header")
        }
        val seenOffsets = mutableSetOf<Int>()
        for ((offset, label) in analysis.signatures) {
            if (seenOffsets.add(offset)) {
                offsets.add(offset to sanitizePartLabel(label))
            }
        }
        offsets.sortBy { it.first }

        val partsArray = JSONArray()
        for (i in offsets.indices) {
            val (start, label) = offsets[i]
            val end = if (i + 1 < offsets.size) offsets[i + 1].first else data.size
            val partSize = (end - start).coerceAtLeast(1)
            val fileName = if (i == 0 && start == 0 && label == "header") {
                "header.bin"
            } else {
                "%02d_%s_0x%x.bin".format(Locale.US, i, label, start)
            }
            partsArray.put(JSONObject().apply {
                put("name", fileName)
                put("offset", start)
                put("size", partSize)
                put("pad_byte", 0)
            })
        }

        val manifest = JSONObject().apply {
            put("original_name", analysis.fileName)
            put("original_size", data.size)
            put("original_sha256", analysis.sha256)
            put("parts", partsArray)
        }
        val formatted = manifest.toString(2)
        File(dir, "manifest.json").writeText(formatted)
        return formatted to readManifestParts(context, data)
    }

    fun readManifestParts(context: Context, cachedOriginal: ByteArray? = null): List<ManifestPart> {
        val dir = workDir(context)
        val origFile = File(dir, "original.bin")
        val manifestFile = File(dir, "manifest.json")
        if (!origFile.exists() || !manifestFile.exists()) return emptyList()

        val data = cachedOriginal ?: origFile.readBytes()
        val partsDir = File(dir, "parts")
        val manifest = runCatching { JSONObject(manifestFile.readText()) }.getOrNull() ?: return emptyList()
        val partsArr = manifest.optJSONArray("parts") ?: return emptyList()

        val result = mutableListOf<ManifestPart>()
        for (i in 0 until partsArr.length()) {
            val part = partsArr.optJSONObject(i) ?: continue
            val name = part.optString("name", "part_$i.bin")
            val offset = part.optInt("offset", 0).coerceAtLeast(0)
            val size = part.optInt("size", 0).coerceAtLeast(0)
            val padByte = part.optInt("pad_byte", 0) and 0xFF
            val partFile = File(partsDir, name)
            val extracted = partFile.exists()
            val extractedSize = if (extracted) partFile.length() else null
            val modified = if (extracted && offset < data.size) {
                val origEnd = (offset + size).coerceAtMost(data.size)
                val origSlice = data.copyOfRange(offset, origEnd)
                val currentBytes = partFile.readBytes()
                !origSlice.contentEquals(currentBytes)
            } else {
                false
            }
            result.add(
                ManifestPart(
                    name = name,
                    offset = offset,
                    size = size,
                    padByte = padByte,
                    isExtracted = extracted,
                    extractedSize = extractedSize,
                    isModified = modified
                )
            )
        }
        return result
    }

    fun unpackParts(context: Context): List<String> {
        val dir = workDir(context)
        val origFile = File(dir, "original.bin")
        val manifestFile = File(dir, "manifest.json")
        require(origFile.exists() && manifestFile.exists()) { "Сначала откройте .bin файл" }

        val partsDir = File(dir, "parts").apply { mkdirs() }
        val data = origFile.readBytes()
        val manifest = JSONObject(manifestFile.readText())
        val parts = manifest.getJSONArray("parts")

        val extracted = mutableListOf<String>()
        for (i in 0 until parts.length()) {
            val part = parts.getJSONObject(i)
            val name = part.getString("name")
            val offset = part.getInt("offset")
            val size = part.getInt("size")
            require(offset in 0 until data.size) {
                "Смещение $offset для $name выходит за пределы файла"
            }
            val chunk = data.copyOfRange(offset, (offset + size).coerceAtMost(data.size))
            File(partsDir, name).writeBytes(chunk)
            extracted.add("$name (0x${offset.toString(16).uppercase(Locale.US)}, ${chunk.size} Б)")
        }
        return extracted
    }

    fun exportPartToUri(context: Context, partName: String, outputUri: Uri): String {
        val partFile = File(File(workDir(context), "parts"), partName)
        require(partFile.exists()) { "Раздел $partName ещё не распакован" }
        val bytes = partFile.readBytes()
        context.contentResolver.openOutputStream(outputUri)?.use { out ->
            out.write(bytes)
        } ?: error("Не удалось сохранить раздел $partName")
        return "Экспортирован раздел $partName (${bytes.size} байт)"
    }

    fun replacePartFromUri(context: Context, partName: String, maxSize: Int, inputUri: Uri): String {
        val partsDir = File(workDir(context), "parts").apply { mkdirs() }
        val bytes = context.contentResolver.openInputStream(inputUri)?.use { it.readBytes() }
            ?: error("Не удалось прочитать файл для замены")
        require(bytes.size <= maxSize) {
            "Файл больше слота $partName (${bytes.size} > $maxSize байт)"
        }
        File(partsDir, partName).writeBytes(bytes)
        return "Раздел $partName заменён (${bytes.size} / $maxSize байт)"
    }

    fun repackToUri(context: Context, outputUri: Uri): String {
        val dir = workDir(context)
        val origFile = File(dir, "original.bin")
        val manifestFile = File(dir, "manifest.json")
        val partsDir = File(dir, "parts")
        require(origFile.exists() && manifestFile.exists()) { "Сначала откройте .bin файл" }

        val buf = origFile.readBytes() // Копия оригинала в памяти
        val manifest = JSONObject(manifestFile.readText())
        val parts = manifest.getJSONArray("parts")
        var patchedCount = 0

        for (i in 0 until parts.length()) {
            val part = parts.getJSONObject(i)
            val name = part.getString("name")
            val offset = part.getInt("offset")
            val maxSize = part.getInt("size")
            val padByte = part.optInt("pad_byte", 0).toByte()
            val partFile = File(partsDir, name)
            if (!partFile.exists()) continue

            val newData = partFile.readBytes()
            require(newData.size <= maxSize) {
                "Раздел $name больше исходного слота (${newData.size} > $maxSize)"
            }
            require(offset >= 0 && offset + maxSize <= buf.size) {
                "Слот $name выходит за пределы образа"
            }

            // Вшиваем данные и добиваем остаток слота pad-байтом
            newData.copyInto(buf, destinationOffset = offset)
            for (j in newData.size until maxSize) {
                buf[offset + j] = padByte
            }
            patchedCount++
        }

        // TODO: Пересчёт контрольных сумм под конкретную магнитолу
        recalculateChecksums(buf)

        context.contentResolver.openOutputStream(outputUri)?.use { out ->
            out.write(buf)
        } ?: error("Не удалось записать выходной файл")

        val crc32 = CRC32().apply { update(buf) }.value
        val crcHex = "0x%08X".format(Locale.US, crc32)
        val sha256 = sha256Hex(buf)
        return buildString {
            appendLine("Собрано: ${buf.size} байт")
            appendLine("Вшито разделов: $patchedCount")
            appendLine("CRC32:  $crcHex")
            append("SHA256: ${sha256.take(24)}...")
        }
    }

    fun clearWorkspace(context: Context) {
        val dir = workDir(context)
        if (dir.exists()) {
            dir.deleteRecursively()
        }
        dir.mkdirs()
    }

    private fun analyzeBytes(data: ByteArray, displayName: String): AnalysisResult {
        val sha256 = sha256Hex(data)
        val crc32 = CRC32().apply { update(data) }.value
        val crcHex = "0x%08X".format(Locale.US, crc32)

        // Первые 64 байта в HEX
        val headerBytes = data.take(64)
        val headerHex = headerBytes.chunked(16).mapIndexed { row, chunk ->
            val hex = chunk.joinToString(" ") { "%02X".format(Locale.US, it) }
            "0x%04X: %s".format(Locale.US, row * 16, hex)
        }.joinToString("\n")

        // Поиск сигнатур
        val found = mutableListOf<Pair<Int, String>>()
        for ((name, sig) in SIGNATURES) {
            if (data.size < sig.size) continue
            var pos = indexOf(data, sig, 0)
            var count = 0
            while (pos != -1 && count < 5) {
                found.add(pos to name)
                pos = indexOf(data, sig, pos + sig.size)
                count++
            }
        }
        found.sortBy { it.first }

        return AnalysisResult(
            fileName = displayName,
            size = data.size.toLong(),
            sha256 = sha256,
            crc32 = crcHex,
            headerHex = headerHex,
            signatures = found
        )
    }

    private fun recalculateChecksums(buf: ByteArray) {
        // Реализуется после анализа заголовка вашей прошивки
        if (buf.isEmpty()) return
    }

    private fun sha256Hex(data: ByteArray): String =
        MessageDigest.getInstance("SHA-256")
            .digest(data)
            .joinToString("") { "%02x".format(Locale.US, it) }

    private fun indexOf(data: ByteArray, pattern: ByteArray, start: Int): Int {
        if (pattern.isEmpty() || start < 0 || data.size < pattern.size) return -1
        val limit = data.size - pattern.size
        outer@ for (i in start..limit) {
            for (j in pattern.indices) {
                if (data[i + j] != pattern[j]) continue@outer
            }
            return i
        }
        return -1
    }

    private fun sanitizePartLabel(label: String): String =
        label.lowercase(Locale.US)
            .replace(Regex("[^a-z0-9]+"), "_")
            .trim('_')
            .ifBlank { "part" }
}
