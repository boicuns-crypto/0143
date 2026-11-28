package com.example.fwtool

import net.lingala.zip4j.ZipFile
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.InputStream
import java.io.RandomAccessFile
import java.nio.charset.StandardCharsets
import java.util.Locale
import java.util.zip.Inflater
import java.util.zip.InflaterInputStream

data class ZipSectionEntry(
    val fileName: String,
    val compressedSize: Long,
    val uncompressedSize: Long,
    val compressionMethod: Int,
    val localHeaderOffset: Long,
    val isEncrypted: Boolean,
    val roleHint: String,
    val isTextPreviewable: Boolean
) {
    val displayName: String
        get() = fileName.substringAfterLast('/')
}

object ZipSectionReader {

    const val MAX_TEXT_PREVIEW_BYTES = 256 * 1024 // 256 КБ

    private const val EOCD_SIGNATURE = 0x06054B50L
    private const val CD_SIGNATURE = 0x02014B50L
    private const val LOCAL_SIGNATURE = 0x04034B50L

    private val TEXT_EXTENSIONS = setOf(
        "txt", "md", "log", "lst", "csv", "tsv",
        "sh", "bash", "rc", "script",
        "cfg", "ini", "xml", "json", "prop", "conf", "yaml", "yml",
        "md5", "sha", "sha1", "sha256", "sha512", "sfv", "sum",
        "manifest", "version", "ver"
    )

    private val TEXT_EXACT_NAMES = setOf(
        "updater-script", "update-binary", "build.prop", "manifest",
        "checksum", "checksums", "version", "readme", "changelog"
    )

    fun describeFileRole(fileName: String): String {
        val baseName = fileName.substringAfterLast('/').lowercase(Locale.US)
        val ext = baseName.substringAfterLast('.', "")

        return when {
            ext in setOf("md5", "sha", "sha1", "sha256", "sha512", "sfv", "sum") ||
                baseName.contains("checksum") -> "Контрольная сумма"

            ext in setOf("sig", "pem", "cert", "crt", "der", "rsa", "key", "p7b") ->
                "Цифровая подпись"

            ext in setOf("sh", "bash") ||
                baseName.contains("updater-script") ||
                baseName.contains("update-binary") -> "Скрипт установки"

            ext in setOf("cfg", "ini", "xml", "json", "prop", "conf", "yaml", "yml", "rc") ->
                "Настройки"

            ext in setOf("apk", "dex") -> "Приложение Android"

            ext == "ko" -> "Модуль драйвера ядра"

            ext == "dtb" -> "Конфигурация железа (DTB)"

            ext in setOf("png", "jpg", "jpeg", "bmp", "webp", "gif") -> "Графика / логотип"

            ext in setOf("bin", "img", "elf", "raw", "fw") -> "Бинарный образ"

            ext in setOf("txt", "log", "md", "lst", "csv") ||
                baseName in TEXT_EXACT_NAMES -> "Текстовый документ"

            else -> "Файл раздела"
        }
    }

    fun isTextFileCandidate(fileName: String, uncompressedSize: Long): Boolean {
        if (uncompressedSize < 0L || uncompressedSize > MAX_TEXT_PREVIEW_BYTES.toLong()) {
            return false
        }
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

        // Ограничение на чтение только Central Directory (без загрузки данных файлов)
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
                        isTextPreviewable = isTextFileCandidate(name, uncompSize)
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
                        isTextPreviewable = isTextFileCandidate(h.fileName, h.uncompressedSize)
                    )
                }
        }.getOrDefault(emptyList())
    }

    fun readEntryTextPreview(
        sourceFile: File,
        baseOffset: Long,
        sectionSize: Long,
        entry: ZipSectionEntry
    ): String {
        require(!entry.isEncrypted) { "Файл зашифрован паролем — предварительный просмотр недоступен" }
        require(entry.uncompressedSize <= MAX_TEXT_PREVIEW_BYTES.toLong()) {
            "Файл превышает лимит просмотра (256 КБ)"
        }

        RandomAccessFile(sourceFile, "r").use { raf ->
            val fileLen = raf.length()
            val clampedEnd = minOf(baseOffset + sectionSize, fileLen)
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

            val boundedStream = object : InputStream() {
                private var remaining = readLimit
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

            val decodedBytes = when (entry.compressionMethod) {
                0 -> readLimited(boundedStream, MAX_TEXT_PREVIEW_BYTES)
                8 -> {
                    val inflater = Inflater(true)
                    try {
                        InflaterInputStream(boundedStream, inflater).use { infIn ->
                            readLimited(infIn, MAX_TEXT_PREVIEW_BYTES)
                        }
                    } finally {
                        inflater.end()
                    }
                }
                else -> error("Метод сжатия ZIP (${entry.compressionMethod}) не поддерживается для просмотра")
            }

            return String(decodedBytes, StandardCharsets.UTF_8)
        }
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

    private fun readU16LE(buf: ByteArray, offset: Int): Int =
        (buf[offset].toInt() and 0xFF) or ((buf[offset + 1].toInt() and 0xFF) shl 8)

    private fun readU32LE(buf: ByteArray, offset: Int): Long {
        val b0 = buf[offset].toLong() and 0xFFL
        val b1 = buf[offset + 1].toLong() and 0xFFL
        val b2 = buf[offset + 2].toLong() and 0xFFL
        val b3 = buf[offset + 3].toLong() and 0xFFL
        return b0 or (b1 shl 8) or (b2 shl 16) or (b3 shl 24)
    }
}
