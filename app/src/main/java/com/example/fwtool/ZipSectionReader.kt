package com.example.fwtool

import android.content.Context
import android.net.Uri
import net.lingala.zip4j.ZipFile
import net.lingala.zip4j.model.ZipParameters
import net.lingala.zip4j.model.enums.CompressionLevel
import net.lingala.zip4j.model.enums.CompressionMethod
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.InputStream
import java.io.OutputStream
import java.io.RandomAccessFile
import java.nio.charset.StandardCharsets
import java.util.Locale
import java.util.zip.GZIPInputStream
import java.util.zip.Inflater
import java.util.zip.InflaterInputStream

enum class ArchiveContainerType {
    ZIP,
    TAR,
    GZIP
}

data class ZipSectionEntry(
    val fileName: String,
    val compressedSize: Long,
    val uncompressedSize: Long,
    val compressionMethod: Int,
    val localHeaderOffset: Long,
    val isEncrypted: Boolean,
    val roleHint: String,
    val isTextPreviewable: Boolean,
    val containerType: ArchiveContainerType = ArchiveContainerType.ZIP,
    val isNestedArchive: Boolean = false
) {
    val displayName: String
        get() = fileName.substringAfterLast('/')
}

data class EntryPreviewData(
    val textContent: String,
    val hexRows: List<HexRow>,
    val sampledBytes: Int,
    val totalUncompressedSize: Long,
    val detectedNestedArchive: Boolean
)

object ZipSectionReader {

    const val MAX_TEXT_PREVIEW_BYTES = 64 * 1024 // 64 КБ
    const val MAX_TEXT_EDIT_BYTES = 512 * 1024   // 512 КБ
    const val MAX_HEX_PREVIEW_BYTES = 16 * 1024  // 16 КБ
    const val BROKEN_ZIP_FRAGMENT_ERROR =
        "Фрагмент не является самостоятельным ZIP-архивом (используйте HEX)"

    private const val EOCD_SIGNATURE = 0x06054B50L
    private const val CD_SIGNATURE = 0x02014B50L
    private const val LOCAL_SIGNATURE = 0x04034B50L

    private val ZIP_MAGIC = byteArrayOf(0x50, 0x4B, 0x03, 0x04)
    private val GZIP_MAGIC = byteArrayOf(0x1F, 0x8B.toByte(), 0x08)

    private val TEXT_EXTENSIONS = setOf(
        "txt", "md", "log", "lst", "list", "csv", "tsv",
        "sh", "bash", "rc", "script",
        "cfg", "ini", "xml", "json", "prop", "properties", "conf", "yaml", "yml",
        "md5", "sha", "sha1", "sha256", "sha512", "sfv", "sum",
        "manifest", "version", "ver", "pem", "crt"
    )

    private val TEXT_EXACT_NAMES = setOf(
        "updater-script", "update-binary", "build.prop", "manifest",
        "checksum", "checksums", "version", "readme", "changelog"
    )

    fun describeFileRole(fileName: String): String {
        val baseName = fileName.substringAfterLast('/').lowercase(Locale.US)
        val ext = baseName.substringAfterLast('.', "")

        return when {
            baseName == "payload.bin" -> "Контейнер разделов Android OTA (CrAU)"

            baseName == "cert" || baseName == "sign" ||
                baseName.startsWith("cert.") || baseName.startsWith("sign.") ||
                ext in setOf("sig", "pem", "cert", "crt", "der", "rsa", "key", "p7b") ->
                "Цифровая подпись / сертификат"

            ext in setOf("md5", "sha", "sha1", "sha256", "sha512", "sfv", "sum") ||
                baseName.contains("checksum") -> "Контрольная сумма"

            ext in setOf("sh", "bash") ||
                baseName.contains("updater-script") ||
                baseName.contains("update-binary") -> "Скрипт установки"

            ext in setOf("cfg", "ini", "xml", "json", "prop", "conf", "yaml", "yml", "rc") ->
                "Настройки"

            ext in setOf("apk", "dex") -> "Приложение Android"

            ext == "ko" -> "Модуль драйвера ядра"

            ext == "dtb" -> "Конфигурация железа (DTB)"

            ext == "kzb" -> "Заголовок Kanzi Studio (KZB)"

            ext in setOf("ifs", "qfs") || baseName.contains("qnx") -> "Образ QNX IFS / QFS"

            ext in setOf("zip", "tar", "gz", "tgz") -> "Вложенный архив"

            ext in setOf("png", "jpg", "jpeg", "bmp", "webp", "gif") -> "Графика / логотип"

            ext in setOf("bin", "img", "elf", "raw", "fw") -> "Бинарный образ"

            ext in setOf("txt", "log", "md", "lst", "csv") ||
                baseName in TEXT_EXACT_NAMES -> "Текстовый документ"

            else -> "Файл раздела"
        }
    }

    fun isArchiveFileName(fileName: String): Boolean {
        val lower = fileName.lowercase(Locale.US)
        return lower.endsWith(".zip") ||
            lower.endsWith(".tar") ||
            lower.endsWith(".gz") ||
            lower.endsWith(".tgz")
    }

    fun isTextFileCandidate(fileName: String, uncompressedSize: Long): Boolean {
        if (uncompressedSize < 0L || uncompressedSize > MAX_TEXT_PREVIEW_BYTES.toLong()) {
            return false
        }
        return hasTextFileName(fileName)
    }

    fun isTextEditableCandidate(fileName: String, uncompressedSize: Long): Boolean {
        if (uncompressedSize < 0L || uncompressedSize > MAX_TEXT_EDIT_BYTES.toLong()) {
            return false
        }
        return hasTextFileName(fileName)
    }

    private fun hasTextFileName(fileName: String): Boolean {
        val baseName = fileName.substringAfterLast('/').lowercase(Locale.US)
        val ext = baseName.substringAfterLast('.', "")
        return ext in TEXT_EXTENSIONS ||
            baseName in TEXT_EXACT_NAMES ||
            baseName.contains("manifest") ||
            baseName.contains("checksum")
    }

    fun listEntries(
        raf: RandomAccessFile,
        baseOffset: Long,
        sectionSize: Long
    ): List<ZipSectionEntry> {
        val fileLen = raf.length()
        if (baseOffset < 0L || sectionSize <= 22L || baseOffset + 22L > fileLen) {
            return emptyList()
        }
        val clampedSize = minOf(sectionSize, fileLen - baseOffset)
        val tailSearchSize = minOf(clampedSize, 65536L + 22L).toInt()
        val tailStart = baseOffset + clampedSize - tailSearchSize.toLong()
        val tailBuf = ByteArray(tailSearchSize)

        raf.seek(tailStart)
        readFully(raf, tailBuf, tailSearchSize)

        var eocdPosInTail = -1
        for (i in (tailSearchSize - 22) downTo 0) {
            if (readU32LE(tailBuf, i) == EOCD_SIGNATURE) {
                eocdPosInTail = i
                break
            }
        }
        if (eocdPosInTail == -1) return emptyList()

        val totalEntries = readU16LE(tailBuf, eocdPosInTail + 10)
        val cdSize = readU32LE(tailBuf, eocdPosInTail + 12)
        val cdOffset = readU32LE(tailBuf, eocdPosInTail + 16)

        if (totalEntries <= 0 || cdSize <= 0L || cdOffset == 0xFFFFFFFFL || cdOffset + cdSize > clampedSize) {
            return emptyList()
        }

        val maxCdRead = minOf(cdSize, 8L * 1024L * 1024L).toInt()
        val cdBuf = ByteArray(maxCdRead)
        raf.seek(baseOffset + cdOffset)
        readFully(raf, cdBuf, maxCdRead)

        val entries = ArrayList<ZipSectionEntry>(minOf(totalEntries, 2048))
        var cursor = 0
        while (cursor + 46 <= maxCdRead && entries.size < totalEntries) {
            if (readU32LE(cdBuf, cursor) != CD_SIGNATURE) break

            val flags = readU16LE(cdBuf, cursor + 8)
            val method = readU16LE(cdBuf, cursor + 10)
            val compSize = readU32LE(cdBuf, cursor + 20)
            val uncompSize = readU32LE(cdBuf, cursor + 24)
            val nameLen = readU16LE(cdBuf, cursor + 28)
            val extraLen = readU16LE(cdBuf, cursor + 30)
            val commentLen = readU16LE(cdBuf, cursor + 32)
            val localOffset = readU32LE(cdBuf, cursor + 42)

            val nameStart = cursor + 46
            val nextRecord = nameStart + nameLen + extraLen + commentLen
            if (nextRecord > maxCdRead) break

            val charset = if ((flags and 0x0800) != 0) StandardCharsets.UTF_8 else StandardCharsets.ISO_8859_1
            val name = String(cdBuf, nameStart, nameLen, charset)
            if (!name.endsWith("/")) {
                entries.add(
                    ZipSectionEntry(
                        fileName = name,
                        compressedSize = compSize,
                        uncompressedSize = uncompSize,
                        compressionMethod = method,
                        localHeaderOffset = localOffset,
                        isEncrypted = (flags and 0x0001) != 0,
                        roleHint = describeFileRole(name),
                        isTextPreviewable = isTextFileCandidate(name, uncompSize),
                        containerType = ArchiveContainerType.ZIP,
                        isNestedArchive = isArchiveFileName(name)
                    )
                )
            }
            cursor = nextRecord
        }
        return entries
    }

    fun listEntriesFromPartFile(partFile: File): List<ZipSectionEntry> {
        if (!partFile.exists() || partFile.length() <= 22L) return emptyList()
        val fromRaf = runCatching {
            RandomAccessFile(partFile, "r").use { raf ->
                listEntries(raf, 0L, partFile.length())
            }
        }.getOrDefault(emptyList())
        if (fromRaf.isNotEmpty()) return fromRaf

        return runCatching {
            ZipFile(partFile).fileHeaders
                .filter { !it.isDirectory }
                .map { h ->
                    ZipSectionEntry(
                        fileName = h.fileName,
                        compressedSize = h.compressedSize.coerceAtLeast(0L),
                        uncompressedSize = h.uncompressedSize.coerceAtLeast(0L),
                        compressionMethod = h.compressionMethod.code,
                        localHeaderOffset = h.offsetLocalHeader,
                        isEncrypted = h.isEncrypted,
                        roleHint = describeFileRole(h.fileName),
                        isTextPreviewable = isTextFileCandidate(h.fileName, h.uncompressedSize),
                        containerType = ArchiveContainerType.ZIP,
                        isNestedArchive = isArchiveFileName(h.fileName)
                    )
                }
        }.getOrDefault(emptyList())
    }

    fun listTarEntries(tarFile: File): List<ZipSectionEntry> {
        if (!tarFile.exists() || tarFile.length() < 512L) return emptyList()
        val entries = mutableListOf<ZipSectionEntry>()
        val hdr = ByteArray(512)
        RandomAccessFile(tarFile, "r").use { raf ->
            val fileLen = raf.length()
            var pos = 0L
            while (pos + 512L <= fileLen && entries.size < 4096) {
                raf.seek(pos)
                val read = readUpTo(raf, hdr, 512)
                if (read < 512) break
                if (hdr.all { it == 0.toByte() }) break

                val name = parseTarString(hdr, 0, 100)
                val prefix = parseTarString(hdr, 345, 155)
                val fullName = if (prefix.isNotEmpty()) "$prefix/$name" else name
                val size = parseTarOctal(hdr, 124, 12)
                val typeFlag = hdr[156].toInt().toChar()
                val dataOffset = pos + 512L

                if (fullName.isNotBlank() && typeFlag != '5' && !fullName.endsWith("/")) {
                    entries.add(
                        ZipSectionEntry(
                            fileName = fullName,
                            compressedSize = size,
                            uncompressedSize = size,
                            compressionMethod = 0,
                            localHeaderOffset = dataOffset,
                            isEncrypted = false,
                            roleHint = describeFileRole(fullName),
                            isTextPreviewable = isTextFileCandidate(fullName, size),
                            containerType = ArchiveContainerType.TAR,
                            isNestedArchive = isArchiveFileName(fullName)
                        )
                    )
                }
                val paddedSize = ((size + 511L) / 512L) * 512L
                pos = dataOffset + paddedSize
            }
        }
        return entries
    }

    fun inspectArchiveFile(file: File, fileName: String): Pair<ArchiveContainerType, List<ZipSectionEntry>> {
        val lower = fileName.lowercase(Locale.US)
        val header = ByteArray(4)
        val hdrRead = runCatching {
            RandomAccessFile(file, "r").use { it.read(header) }
        }.getOrDefault(0)

        if (hdrRead >= 4 && header.contentEquals(ZIP_MAGIC)) {
            return ArchiveContainerType.ZIP to listEntriesFromPartFile(file)
        }
        if (hdrRead >= 3 && header[0] == GZIP_MAGIC[0] && header[1] == GZIP_MAGIC[1] && header[2] == GZIP_MAGIC[2]) {
            val innerProbe = runCatching {
                file.inputStream().use { fis ->
                    GZIPInputStream(fis, 8192).use { gz ->
                        readLimited(gz, 2048)
                    }
                }
            }.getOrNull()

            val innerDetectedSuffixAndRole: Pair<String, String?> = if (innerProbe != null && innerProbe.size >= 4) {
                val b0 = innerProbe[0].toInt() and 0xFF
                val b1 = innerProbe[1].toInt() and 0xFF
                val b2 = innerProbe[2].toInt() and 0xFF
                val b3 = innerProbe[3].toInt() and 0xFF
                when {
                    (b0 == 0xEB && b1 == 0x7E && b2 == 0xFF && b3 == 0x00) ||
                        (b0 == 0x00 && b1 == 0xFF && b2 == 0x7E && b3 == 0xEB) ->
                        ".ifs" to "QNX IFS Startup (0x00FF7EEB) внутри GZIP"
                    (b0 == 0x22 && b1 == 0x11 && b2 == 0x19 && b3 == 0x68) ||
                        (b0 == 0x68 && b1 == 0x19 && b2 == 0x11 && b3 == 0x22) ->
                        ".qfs" to "QNX6 Superblock (QFS) внутри GZIP"
                    b0 == 'K'.code && b1 == 'Z'.code && b2 == 'B'.code && (b3 in 0x00..0x0F || b3 == 'F'.code) ->
                        ".kzb" to "Заголовок Kanzi Studio (KZB) внутри GZIP"
                    innerProbe.size >= 263 && String(innerProbe, 257, 5, StandardCharsets.US_ASCII) == "ustar" ->
                        ".tar" to "TAR-контейнер внутри GZIP"
                    else -> ".bin" to null
                }
            } else {
                ".bin" to null
            }

            val innerName = when {
                lower.endsWith(".tar.gz") -> fileName.dropLast(3)
                lower.endsWith(".tgz") -> fileName.dropLast(4) + ".tar"
                lower.endsWith(".gz") -> {
                    val stem = fileName.dropLast(3).ifBlank { "payload" }
                    if (stem.contains('.')) stem else "$stem${innerDetectedSuffixAndRole.first}"
                }
                else -> "${fileName}_unpacked${innerDetectedSuffixAndRole.first}"
            }
            return ArchiveContainerType.GZIP to listOf(
                ZipSectionEntry(
                    fileName = innerName,
                    compressedSize = file.length(),
                    uncompressedSize = file.length(),
                    compressionMethod = -1,
                    localHeaderOffset = 0L,
                    isEncrypted = false,
                    roleHint = innerDetectedSuffixAndRole.second ?: if (innerName.endsWith(".tar", ignoreCase = true)) {
                        "TAR-контейнер внутри GZIP"
                    } else {
                        describeFileRole(innerName)
                    },
                    isTextPreviewable = isTextFileCandidate(innerName, file.length()),
                    containerType = ArchiveContainerType.GZIP,
                    isNestedArchive = isArchiveFileName(innerName)
                )
            )
        }
        if (lower.endsWith(".tar") || hasTarUstarMagic(file)) {
            return ArchiveContainerType.TAR to listTarEntries(file)
        }
        return ArchiveContainerType.ZIP to listEntriesFromPartFile(file)
    }

    fun readEntryPreview(
        sourceFile: File,
        baseOffset: Long,
        sectionSize: Long,
        entry: ZipSectionEntry
    ): EntryPreviewData {
        require(!entry.isEncrypted) { "Файл зашифрован паролем — предварительный просмотр недоступен" }

        val sample = openEntryInputStream(sourceFile, baseOffset, sectionSize, entry) { input ->
            readLimited(input, MAX_TEXT_PREVIEW_BYTES)
        }

        val textContent = decodeReadableText(sample)
        val hexLen = minOf(sample.size, MAX_HEX_PREVIEW_BYTES)
        val hexRows = formatBytesToHexRows(sample, hexLen)
        val isZipOrGzMagic = (sample.size >= 4 && sample.sliceArray(0 until 4).contentEquals(ZIP_MAGIC)) ||
            (sample.size >= 3 && sample[0] == GZIP_MAGIC[0] && sample[1] == GZIP_MAGIC[1] && sample[2] == GZIP_MAGIC[2])

        return EntryPreviewData(
            textContent = textContent,
            hexRows = hexRows,
            sampledBytes = sample.size,
            totalUncompressedSize = entry.uncompressedSize,
            detectedNestedArchive = entry.isNestedArchive || isZipOrGzMagic
        )
    }

    fun readEntryTextForEdit(
        sourceFile: File,
        baseOffset: Long,
        sectionSize: Long,
        entry: ZipSectionEntry
    ): String {
        require(!entry.isEncrypted) { "Зашифрованный файл нельзя редактировать" }
        require(entry.uncompressedSize <= MAX_TEXT_EDIT_BYTES.toLong()) {
            "Файл превышает лимит редактирования (512 КБ)"
        }
        val bytes = openEntryInputStream(sourceFile, baseOffset, sectionSize, entry) { input ->
            readLimited(input, MAX_TEXT_EDIT_BYTES + 1)
        }
        require(bytes.size <= MAX_TEXT_EDIT_BYTES) {
            "Файл превышает лимит редактирования (512 КБ)"
        }
        return String(bytes, StandardCharsets.UTF_8)
    }

    fun replaceOrAddEntryFromStream(
        zipFile: File,
        entryPath: String,
        input: InputStream,
        compressionMethodCode: Int?
    ) {
        require(zipFile.exists()) { "Файл архива ${zipFile.name} не найден" }
        val normalizedPath = entryPath.trim().trimStart('/').replace('\\', '/')
        require(normalizedPath.isNotBlank() && !normalizedPath.contains("..")) {
            "Некорректный путь файла в ZIP: $entryPath"
        }

        val zip = ZipFile(zipFile)
        val existingMethodCode = compressionMethodCode ?: runCatching {
            zip.getFileHeader(normalizedPath)?.compressionMethod?.code
        }.getOrNull()

        val useStore = when {
            existingMethodCode != null -> existingMethodCode == 0
            else -> shouldStoreNewEntry(normalizedPath)
        }

        val params = ZipParameters().apply {
            fileNameInZip = normalizedPath
            isOverrideExistingFilesInZip = true
            compressionMethod = if (useStore) CompressionMethod.STORE else CompressionMethod.DEFLATE
            if (!useStore) {
                compressionLevel = CompressionLevel.NORMAL
            }
        }
        zip.addStream(input, params)
    }

    fun replaceEntryText(
        zipFile: File,
        entryPath: String,
        newText: String,
        compressionMethodCode: Int
    ) {
        val bytes = newText.toByteArray(StandardCharsets.UTF_8)
        require(bytes.size <= MAX_TEXT_EDIT_BYTES) {
            "Текст превышает допустимый лимит 512 КБ"
        }
        ByteArrayInputStream(bytes).use { stream ->
            replaceOrAddEntryFromStream(
                zipFile = zipFile,
                entryPath = entryPath,
                input = stream,
                compressionMethodCode = compressionMethodCode
            )
        }
    }

    fun deleteEntry(zipFile: File, entryPath: String) {
        require(zipFile.exists()) { "Файл архива ${zipFile.name} не найден" }
        val zip = ZipFile(zipFile)
        val header = zip.getFileHeader(entryPath)
            ?: error("Файл $entryPath не найден внутри архива")
        zip.removeFile(header)
    }

    private fun shouldStoreNewEntry(entryPath: String): Boolean {
        val base = entryPath.substringAfterLast('/').lowercase(Locale.US)
        val ext = base.substringAfterLast('.', "")
        return base == "payload.bin" ||
            ext in setOf("bin", "img", "zip", "apk", "gz", "tgz", "xz", "bz2", "png", "jpg", "jpeg", "webp")
    }

    fun inspectFragmentArchiveStrict(
        file: File,
        isGzip: Boolean,
        suggestedName: String
    ): Pair<ArchiveContainerType, List<ZipSectionEntry>> {
        if (!file.exists() || file.length() < 18L) {
            throw IllegalStateException(BROKEN_ZIP_FRAGMENT_ERROR)
        }
        if (isGzip) {
            val validGz = runCatching {
                RandomAccessFile(file, "r").use { raf ->
                    isValidGzipStreamAt(raf, 0L, file.length())
                }
            }.getOrDefault(false)
            if (!validGz) {
                throw IllegalStateException(BROKEN_ZIP_FRAGMENT_ERROR)
            }
            val (cType, entries) = inspectArchiveFile(file, suggestedName)
            if (entries.isEmpty()) {
                throw IllegalStateException(BROKEN_ZIP_FRAGMENT_ERROR)
            }
            return cType to entries
        }

        // Проверяем целостность ZIP через zip4j и собственный парсер Central Directory
        val zip4jObj = ZipFile(file)
        val entriesFromZip4j = runCatching {
            if (!zip4jObj.isValidZipFile) {
                emptyList()
            } else {
                zip4jObj.fileHeaders
                    .filter { !it.isDirectory }
                    .map { h ->
                        ZipSectionEntry(
                            fileName = h.fileName,
                            compressedSize = h.compressedSize.coerceAtLeast(0L),
                            uncompressedSize = h.uncompressedSize.coerceAtLeast(0L),
                            compressionMethod = h.compressionMethod.code,
                            localHeaderOffset = h.offsetLocalHeader,
                            isEncrypted = h.isEncrypted,
                            roleHint = describeFileRole(h.fileName),
                            isTextPreviewable = isTextFileCandidate(h.fileName, h.uncompressedSize),
                            containerType = ArchiveContainerType.ZIP,
                            isNestedArchive = isArchiveFileName(h.fileName)
                        )
                    }
            }
        }.getOrDefault(emptyList())

        if (entriesFromZip4j.isNotEmpty()) {
            return ArchiveContainerType.ZIP to entriesFromZip4j
        }

        val entriesFromRaf = runCatching {
            RandomAccessFile(file, "r").use { raf ->
                val list = listEntries(raf, 0L, file.length())
                if (list.isNotEmpty()) {
                    val first = list.first()
                    if (first.localHeaderOffset + 4L <= file.length()) {
                        val hdr = ByteArray(4)
                        raf.seek(first.localHeaderOffset)
                        readFully(raf, hdr, 4)
                        if (readU32LE(hdr, 0) == LOCAL_SIGNATURE) list else emptyList()
                    } else {
                        emptyList()
                    }
                } else {
                    emptyList()
                }
            }
        }.getOrDefault(emptyList())

        if (entriesFromRaf.isEmpty()) {
            throw IllegalStateException(BROKEN_ZIP_FRAGMENT_ERROR)
        }
        return ArchiveContainerType.ZIP to entriesFromRaf
    }

    fun isValidGzipStreamAt(
        raf: RandomAccessFile,
        gzipStart: Long,
        availLen: Long
    ): Boolean {
        if (gzipStart < 0L || availLen < 18L || gzipStart + 18L > raf.length()) return false
        return runCatching {
            val hdr = ByteArray(10)
            raf.seek(gzipStart)
            if (readUpTo(raf, hdr, 10) < 10) return@runCatching false
            if (hdr[0] != GZIP_MAGIC[0] || hdr[1] != GZIP_MAGIC[1] || hdr[2] != GZIP_MAGIC[2]) {
                return@runCatching false
            }
            val flags = hdr[3].toInt() and 0xFF
            if ((flags and 0xE0) != 0) return@runCatching false
            val osByte = hdr[9].toInt() and 0xFF
            if (osByte > 13 && osByte != 255) return@runCatching false

            raf.seek(gzipStart)
            val probeLimit = minOf(availLen, 64L * 1024L)
            val bounded = BoundedRafInputStream(raf, probeLimit)
            val gz = GZIPInputStream(bounded, 4096)
            val tmp = ByteArray(256)
            val n = gz.read(tmp)
            n >= 0
        }.getOrDefault(false)
    }

    fun readEntryBytesLimitedFromRaf(
        raf: RandomAccessFile,
        baseOffset: Long,
        sectionSize: Long,
        entry: ZipSectionEntry,
        maxBytes: Int
    ): ByteArray {
        require(!entry.isEncrypted)
        return openEntryInputStreamFromRaf(raf, baseOffset, sectionSize, entry) { input ->
            readLimited(input, maxBytes)
        }
    }

    fun exportEntryToUri(
        context: Context,
        sourceFile: File,
        baseOffset: Long,
        sectionSize: Long,
        entry: ZipSectionEntry,
        outputUri: Uri
    ): Long {
        require(!entry.isEncrypted) { "Файл зашифрован паролем" }
        val buffer = ByteArray(FirmwareEngine.STREAM_BUFFER_SIZE)
        var written = 0L
        openEntryInputStream(sourceFile, baseOffset, sectionSize, entry) { input ->
            context.contentResolver.openOutputStream(outputUri)?.use { out ->
                written = copyStreamWithCount(input, out, buffer)
            } ?: error("Не удалось сохранить файл ${entry.displayName}")
        }
        return written
    }

    fun extractEntryToTempFile(
        sourceFile: File,
        baseOffset: Long,
        sectionSize: Long,
        entry: ZipSectionEntry,
        destFile: File
    ): Long {
        require(!entry.isEncrypted) { "Файл зашифрован паролем" }
        destFile.parentFile?.mkdirs()
        if (destFile.exists()) destFile.delete()
        val buffer = ByteArray(FirmwareEngine.STREAM_BUFFER_SIZE)
        return openEntryInputStream(sourceFile, baseOffset, sectionSize, entry) { input ->
            destFile.outputStream().use { out ->
                copyStreamWithCount(input, out, buffer)
            }
        }
    }

    internal fun <T> openEntryInputStream(
        sourceFile: File,
        baseOffset: Long,
        sectionSize: Long,
        entry: ZipSectionEntry,
        block: (InputStream) -> T
    ): T {
        RandomAccessFile(sourceFile, "r").use { raf ->
            return openEntryInputStreamFromRaf(raf, baseOffset, sectionSize, entry, block)
        }
    }

    internal fun <T> openEntryInputStreamFromRaf(
        raf: RandomAccessFile,
        baseOffset: Long,
        sectionSize: Long,
        entry: ZipSectionEntry,
        block: (InputStream) -> T
    ): T {
        val fileLen = raf.length()
        val clampedEnd = minOf(baseOffset + sectionSize, fileLen)

        when (entry.containerType) {
            ArchiveContainerType.TAR -> {
                val dataPos = baseOffset + entry.localHeaderOffset
                val maxAvail = (clampedEnd - dataPos).coerceAtLeast(0L)
                val limit = minOf(entry.uncompressedSize, maxAvail)
                raf.seek(dataPos)
                val bounded = BoundedRafInputStream(raf, limit)
                return block(bounded)
            }

            ArchiveContainerType.GZIP -> {
                val maxAvail = (clampedEnd - baseOffset).coerceAtLeast(0L)
                raf.seek(baseOffset)
                val bounded = BoundedRafInputStream(raf, maxAvail)
                return GZIPInputStream(bounded, 64 * 1024).use(block)
            }

            ArchiveContainerType.ZIP -> {
                val localPos = baseOffset + entry.localHeaderOffset
                require(localPos + 30L <= clampedEnd) { "Некорректное смещение заголовка файла в ZIP" }

                val localHdr = ByteArray(30)
                raf.seek(localPos)
                readFully(raf, localHdr, 30)
                require(readU32LE(localHdr, 0) == LOCAL_SIGNATURE) {
                    "Повреждённый локальный заголовок ZIP"
                }

                val nameLen = readU16LE(localHdr, 26)
                val extraLen = readU16LE(localHdr, 28)
                val dataOffset = localPos + 30L + nameLen.toLong() + extraLen.toLong()
                val maxAvail = (clampedEnd - dataOffset).coerceAtLeast(0L)
                val readLimit = minOf(entry.compressedSize, maxAvail)
                raf.seek(dataOffset)

                val bounded = BoundedRafInputStream(raf, readLimit)
                return when (entry.compressionMethod) {
                    0 -> block(bounded)
                    8 -> {
                        val inflater = Inflater(true)
                        try {
                            InflaterInputStream(bounded, inflater, 64 * 1024).use(block)
                        } finally {
                            inflater.end()
                        }
                    }
                    else -> error("Метод сжатия ZIP (${entry.compressionMethod}) не поддерживается")
                }
            }
        }
    }

    private fun decodeReadableText(bytes: ByteArray): String {
        if (bytes.isEmpty()) return ""
        val raw = String(bytes, StandardCharsets.UTF_8)
        val sb = StringBuilder(raw.length)
        for (ch in raw) {
            when {
                ch == '\n' || ch == '\r' || ch == '\t' -> sb.append(ch)
                ch.code in 0x20..0x7E || ch.code >= 0xA0 -> sb.append(ch)
                else -> sb.append('.')
            }
        }
        return sb.toString()
    }

    private fun formatBytesToHexRows(bytes: ByteArray, length: Int): List<HexRow> {
        val rows = ArrayList<HexRow>((length + 15) / 16)
        var rowStart = 0
        while (rowStart < length) {
            val rowEnd = minOf(rowStart + 16, length)
            val hexList = ArrayList<String>(rowEnd - rowStart)
            val ascii = StringBuilder(rowEnd - rowStart)
            for (i in rowStart until rowEnd) {
                val b = bytes[i]
                hexList.add("%02X".format(Locale.US, b))
                val v = b.toInt() and 0xFF
                ascii.append(if (v in 0x20..0x7E) v.toChar() else '.')
            }
            rows.add(HexRow(offset = rowStart.toLong(), hexBytes = hexList, ascii = ascii.toString()))
            rowStart += 16
        }
        return rows
    }

    private fun hasTarUstarMagic(file: File): Boolean {
        if (file.length() < 265L) return false
        val magic = ByteArray(5)
        return runCatching {
            RandomAccessFile(file, "r").use { raf ->
                raf.seek(257L)
                readUpTo(raf, magic, 5) == 5 &&
                    String(magic, StandardCharsets.US_ASCII) == "ustar"
            }
        }.getOrDefault(false)
    }

    private fun parseTarString(buf: ByteArray, offset: Int, maxLen: Int): String {
        var end = offset
        val limit = minOf(buf.size, offset + maxLen)
        while (end < limit && buf[end] != 0.toByte()) end++
        return String(buf, offset, end - offset, StandardCharsets.UTF_8).trim()
    }

    private fun parseTarOctal(buf: ByteArray, offset: Int, maxLen: Int): Long {
        val str = parseTarString(buf, offset, maxLen).trim()
        if (str.isEmpty()) return 0L
        return str.toLongOrNull(8) ?: 0L
    }

    private fun copyStreamWithCount(input: InputStream, output: OutputStream, buffer: ByteArray): Long {
        var total = 0L
        while (true) {
            val read = input.read(buffer)
            if (read <= 0) break
            output.write(buffer, 0, read)
            total += read.toLong()
        }
        return total
    }

    private fun readLimited(input: InputStream, maxBytes: Int): ByteArray {
        val out = ByteArrayOutputStream(minOf(maxBytes, 16 * 1024))
        val buf = ByteArray(8192)
        var total = 0
        while (total < maxBytes) {
            val toRead = minOf(buf.size, maxBytes - total)
            val n = input.read(buf, 0, toRead)
            if (n <= 0) break
            out.write(buf, 0, n)
            total += n
        }
        return out.toByteArray()
    }

    private fun readFully(raf: RandomAccessFile, buf: ByteArray, len: Int) {
        var total = 0
        while (total < len) {
            val n = raf.read(buf, total, len - total)
            if (n < 0) break
            total += n
        }
    }

    private fun readUpTo(raf: RandomAccessFile, buf: ByteArray, len: Int): Int {
        var total = 0
        while (total < len) {
            val n = raf.read(buf, total, len - total)
            if (n < 0) break
            total += n
        }
        return total
    }

    private fun readU16LE(buf: ByteArray, offset: Int): Int =
        (buf[offset].toInt() and 0xFF) or ((buf[offset + 1].toInt() and 0xFF) shl 8)

    private fun readU32LE(buf: ByteArray, offset: Int): Long {
        val b0 = buf[offset].toLong() and 0xFFL
        val b1 = buf[offset + 1].toLong() and 0xFFL
        val b2 = buf[offset + 2].toLong() and 0xFFL
        val b3 = buf[offset + 3].toLong() and 0xFFL
        return b0 or (b1 shl 8) or (b2 shl 16) or (b3 shl 24)
    }

    private class BoundedRafInputStream(
        private val raf: RandomAccessFile,
        private var remaining: Long
    ) : InputStream() {
        override fun read(): Int {
            if (remaining <= 0L) return -1
            val b = raf.read()
            if (b >= 0) remaining--
            return b
        }

        override fun read(b: ByteArray, off: Int, len: Int): Int {
            if (remaining <= 0L) return -1
            val toRead = minOf(len.toLong(), remaining).toInt()
            val n = raf.read(b, off, toRead)
            if (n > 0) remaining -= n.toLong()
            return n
        }
    }
}
