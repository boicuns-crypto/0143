package com.example.fwtool

import android.content.Context
import android.net.Uri
import net.lingala.zip4j.ZipFile
import net.lingala.zip4j.exception.ZipException
import java.io.File

data class ZipEntryInfo(
    val fileName: String,
    val uncompressedSize: Long,
    val isEncrypted: Boolean
) {
    val displayName: String
        get() = fileName.substringAfterLast('/')

    val isBinFile: Boolean
        get() = fileName.endsWith(".bin", ignoreCase = true)
}

data class ZipInspectionResult(
    val archiveName: String,
    val tempZipFile: File,
    val isEncrypted: Boolean,
    val suggestedPassword: String?,
    val entries: List<ZipEntryInfo>
) {
    val binEntries: List<ZipEntryInfo>
        get() = entries.filter { it.isBinFile }
}

class WrongZipPasswordException(message: String, cause: Throwable? = null) : Exception(message, cause)

object ZipArchiveHelper {

    private val ZIP_LOCAL_HEADER = byteArrayOf(0x50, 0x4B, 0x03, 0x04)
    private val PASS_HINT_REGEX = Regex("(?i)pass_([^\\s/\\\\._]+)")

    fun isZipFile(context: Context, uri: Uri, displayName: String): Boolean {
        if (displayName.endsWith(".zip", ignoreCase = true)) {
            return true
        }
        val magic = ByteArray(4)
        val read = runCatching {
            context.contentResolver.openInputStream(uri)?.use { input ->
                var total = 0
                while (total < 4) {
                    val n = input.read(magic, total, 4 - total)
                    if (n <= 0) break
                    total += n
                }
                total
            } ?: 0
        }.getOrDefault(0)

        return read == 4 &&
            magic[0] == ZIP_LOCAL_HEADER[0] &&
            magic[1] == ZIP_LOCAL_HEADER[1] &&
            magic[2] == ZIP_LOCAL_HEADER[2] &&
            magic[3] == ZIP_LOCAL_HEADER[3]
    }

    fun extractPasswordHint(fileName: String): String? {
        val withoutExt = fileName.substringBeforeLast('.', fileName)
        return PASS_HINT_REGEX.find(withoutExt)?.groupValues?.getOrNull(1)?.takeIf { it.isNotBlank() }
    }

    fun copyAndInspectZip(
        context: Context,
        uri: Uri,
        displayName: String,
        onProgress: (Float?, String) -> Unit
    ): ZipInspectionResult {
        val dir = FirmwareEngine.workDir(context)
        val tmpZip = File(dir, "temp_archive.zip")
        if (tmpZip.exists()) tmpZip.delete()

        val totalSize = FirmwareEngine.resolveFileSize(context, uri)
        val buffer = ByteArray(FirmwareEngine.STREAM_BUFFER_SIZE)
        var copied = 0L

        onProgress(if (totalSize != null && totalSize > 0L) 0f else null, "Копирование ZIP-архива…")

        try {
            context.contentResolver.openInputStream(uri)?.use { input ->
                tmpZip.outputStream().use { out ->
                    while (true) {
                        val read = input.read(buffer)
                        if (read <= 0) break
                        out.write(buffer, 0, read)
                        copied += read.toLong()
                        val fraction = if (totalSize != null && totalSize > 0L) {
                            (copied.toFloat() / totalSize.toFloat()).coerceIn(0f, 1f)
                        } else {
                            null
                        }
                        onProgress(fraction, "Копирование ZIP: ${copied / (1024 * 1024)} МБ")
                    }
                }
            } ?: error("Не удалось открыть ZIP-архив")

            val zipFile = ZipFile(tmpZip)
            val encrypted = zipFile.isEncrypted
            val headers = zipFile.fileHeaders
                .filter { !it.isDirectory }
                .map { h ->
                    ZipEntryInfo(
                        fileName = h.fileName,
                        uncompressedSize = h.uncompressedSize.coerceAtLeast(0L),
                        isEncrypted = h.isEncrypted
                    )
                }
                .sortedWith(
                    compareByDescending<ZipEntryInfo> { it.isBinFile }
                        .thenByDescending { it.uncompressedSize }
                )

            require(headers.isNotEmpty()) { "ZIP-архив не содержит файлов" }

            return ZipInspectionResult(
                archiveName = displayName,
                tempZipFile = tmpZip,
                isEncrypted = encrypted || headers.any { it.isEncrypted },
                suggestedPassword = extractPasswordHint(displayName),
                entries = headers
            )
        } catch (t: Throwable) {
            if (tmpZip.exists()) tmpZip.delete()
            throw t
        }
    }

    fun extractEntryToTempFile(
        context: Context,
        tempZipFile: File,
        entry: ZipEntryInfo,
        password: String?,
        onProgress: (Float?, String) -> Unit
    ): File {
        require(tempZipFile.exists()) { "Временный ZIP-архив не найден" }

        val zipFile = if (!password.isNullOrEmpty()) {
            ZipFile(tempZipFile, password.toCharArray())
        } else {
            ZipFile(tempZipFile)
        }

        val header = zipFile.getFileHeader(entry.fileName)
            ?: error("Файл ${entry.fileName} не найден в архиве")

        val extractedTmp = File(FirmwareEngine.workDir(context), "extracted_from_zip.bin")
        if (extractedTmp.exists()) extractedTmp.delete()

        val buffer = ByteArray(FirmwareEngine.STREAM_BUFFER_SIZE)
        val totalSize = header.uncompressedSize.coerceAtLeast(0L)
        var extracted = 0L

        onProgress(if (totalSize > 0L) 0f else null, "Распаковка ${entry.displayName}…")

        try {
            zipFile.getInputStream(header).use { zipIn ->
                extractedTmp.outputStream().use { out ->
                    while (true) {
                        val read = zipIn.read(buffer)
                        if (read <= 0) break
                        out.write(buffer, 0, read)
                        extracted += read.toLong()
                        val fraction = if (totalSize > 0L) {
                            (extracted.toFloat() / totalSize.toFloat()).coerceIn(0f, 1f)
                        } else {
                            null
                        }
                        val pct = fraction?.let { " (${(it * 100).toInt()}%)" }.orEmpty()
                        onProgress(fraction, "Распаковка ${entry.displayName}$pct")
                    }
                }
            }
            return extractedTmp
        } catch (e: ZipException) {
            if (extractedTmp.exists()) extractedTmp.delete()
            if (isWrongPasswordError(e)) {
                throw WrongZipPasswordException("Неверный пароль архива", e)
            }
            throw e
        } catch (t: Throwable) {
            if (extractedTmp.exists()) extractedTmp.delete()
            if (isWrongPasswordThrowable(t)) {
                throw WrongZipPasswordException("Неверный пароль архива", t)
            }
            throw t
        }
    }

    fun deleteTempZip(context: Context, file: File? = null) {
        runCatching { file?.delete() }
        val defaultTmp = File(FirmwareEngine.workDir(context), "temp_archive.zip")
        if (defaultTmp.exists()) {
            runCatching { defaultTmp.delete() }
        }
    }

    private fun isWrongPasswordError(e: ZipException): Boolean {
        if (e.type == ZipException.Type.WRONG_PASSWORD) return true
        val msg = e.message.orEmpty().lowercase()
        return msg.contains("wrong password") ||
            msg.contains("incorrect password") ||
            msg.contains("empty or null password") ||
            msg.contains("invalid password")
    }

    private fun isWrongPasswordThrowable(t: Throwable): Boolean {
        var cur: Throwable? = t
        while (cur != null) {
            if (cur is ZipException && isWrongPasswordError(cur)) return true
            val msg = cur.message.orEmpty().lowercase()
            if (msg.contains("wrong password") || msg.contains("incorrect password")) return true
            cur = cur.cause
        }
        return false
    }
}
