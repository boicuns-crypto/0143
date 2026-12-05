package com.example.fwtool

import android.content.Context
import android.net.Uri
import java.io.BufferedInputStream
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.InputStream
import java.io.OutputStream
import java.io.RandomAccessFile
import java.nio.charset.StandardCharsets
import java.util.Locale
import java.util.zip.GZIPInputStream

data class BootImgHeaderInfo(
    val headerVersion: Int,
    val kernelSize: Long,
    val kernelOffset: Long,
    val ramdiskSize: Long,
    val ramdiskOffset: Long,
    val secondSize: Long,
    val secondOffset: Long,
    val pageSize: Int,
    val osVersionLabel: String,
    val name: String,
    val cmdline: String,
    val fileSize: Long,
    val baseOffset: Long = 0L
)

data class RamdiskCpioEntry(
    val path: String,
    val size: Long,
    val mode: Int,
    val isDir: Boolean,
    val isSymlink: Boolean
) {
    val displayName: String
        get() = path.substringAfterLast('/')

    val isTextCandidate: Boolean
        get() {
            if (isDir || isSymlink) return false
            val lower = displayName.lowercase(Locale.US)
            val ext = lower.substringAfterLast('.', "")
            return lower.startsWith("init") ||
                lower.startsWith("default.prop") ||
                lower.startsWith("fstab") ||
                lower == "ueventd.rc" ||
                ext in setOf("rc", "prop", "sh", "cfg", "conf", "txt", "xml", "json", "policy", "contexts")
        }
}

object BootImgEngine {

    private val BOOT_MAGIC = "ANDROID!".toByteArray(StandardCharsets.US_ASCII)
    private val GZIP_MAGIC = byteArrayOf(0x1F, 0x8B.toByte())
    private val CPIO_NEWC_MAGIC = "070701".toByteArray(StandardCharsets.US_ASCII)
    private val CPIO_CRC_MAGIC = "070702".toByteArray(StandardCharsets.US_ASCII)

    fun isBootImage(file: File, baseOffset: Long = 0L): Boolean {
        if (!file.exists() || baseOffset < 0L || file.length() < baseOffset + 64L) return false
        return runCatching {
            val magic = ByteArray(8)
            RandomAccessFile(file, "r").use { raf ->
                raf.seek(baseOffset)
                raf.readFully(magic)
            }
            magic.contentEquals(BOOT_MAGIC)
        }.getOrDefault(false)
    }

    fun parseHeader(file: File, baseOffset: Long = 0L): BootImgHeaderInfo {
        require(file.exists() && baseOffset >= 0L && file.length() >= baseOffset + 1660L) {
            "Файл слишком мал для заголовка Android Boot (.img)"
        }
        return RandomAccessFile(file, "r").use { raf ->
            val available = (file.length() - baseOffset).coerceAtMost(2048L).toInt()
            val hdr = ByteArray(available)
            raf.seek(baseOffset)
            raf.readFully(hdr)
            require(hdr.sliceArray(0 until 8).contentEquals(BOOT_MAGIC)) {
                "Сигнатура ANDROID! не найдена"
            }

            val headerVersionCandidate = readU32LE(hdr, 40).toInt()
            // v3/v4 distinguish via unused/header_version fields: in v0..v2 offset 36 is page_size (>= 2048),
            // whereas in v3/v4 offset 36 is reserved (0) and offset 40 is header_version (3 or 4).
            val rawPageSize = readU32LE(hdr, 36).toInt()
            val isV3OrV4 = rawPageSize == 0 && headerVersionCandidate in 3..4

            if (isV3OrV4) {
                val kernelSize = readU32LE(hdr, 8)
                val ramdiskSize = readU32LE(hdr, 12)
                val osVersionRaw = readU32LE(hdr, 16)
                val pageSize = 4096
                val cmdline = readCString(hdr, 44, minOf(1536, hdr.size - 44))
                val kernelOffset = baseOffset + pageSize.toLong()
                val ramdiskOffset = kernelOffset + alignUp(kernelSize, pageSize.toLong())
                BootImgHeaderInfo(
                    headerVersion = headerVersionCandidate,
                    kernelSize = kernelSize,
                    kernelOffset = kernelOffset,
                    ramdiskSize = ramdiskSize,
                    ramdiskOffset = ramdiskOffset,
                    secondSize = 0L,
                    secondOffset = ramdiskOffset + alignUp(ramdiskSize, pageSize.toLong()),
                    pageSize = pageSize,
                    osVersionLabel = decodeOsVersion(osVersionRaw),
                    name = "",
                    cmdline = cmdline,
                    fileSize = raf.length(),
                    baseOffset = baseOffset
                )
            } else {
                val kernelSize = readU32LE(hdr, 8)
                val ramdiskSize = readU32LE(hdr, 16)
                val secondSize = readU32LE(hdr, 24)
                val pageSize = if (rawPageSize in 512..65536) rawPageSize else 2048
                val headerVersion = if (headerVersionCandidate in 0..2) headerVersionCandidate else 0
                val osVersionRaw = readU32LE(hdr, 44)
                val name = readCString(hdr, 48, 16)
                val cmdline = readCString(hdr, 64, minOf(512, hdr.size - 64))
                val kernelOffset = baseOffset + pageSize.toLong()
                val ramdiskOffset = kernelOffset + alignUp(kernelSize, pageSize.toLong())
                val secondOffset = ramdiskOffset + alignUp(ramdiskSize, pageSize.toLong())
                BootImgHeaderInfo(
                    headerVersion = headerVersion,
                    kernelSize = kernelSize,
                    kernelOffset = kernelOffset,
                    ramdiskSize = ramdiskSize,
                    ramdiskOffset = ramdiskOffset,
                    secondSize = secondSize,
                    secondOffset = secondOffset,
                    pageSize = pageSize,
                    osVersionLabel = decodeOsVersion(osVersionRaw),
                    name = name,
                    cmdline = cmdline,
                    fileSize = raf.length(),
                    baseOffset = baseOffset
                )
            }
        }
    }

    fun exportRangeToUri(
        context: Context,
        bootImgFile: File,
        offset: Long,
        size: Long,
        outputUri: Uri,
        label: String
    ): Long {
        require(size > 0L) { "$label отсутствует (размер 0 байт)" }
        require(offset >= 0L && offset + size <= bootImgFile.length()) {
            "Смещение $label выходит за пределы файла"
        }
        val buffer = ByteArray(FirmwareEngine.STREAM_BUFFER_SIZE)
        var written = 0L
        RandomAccessFile(bootImgFile, "r").use { raf ->
            raf.seek(offset)
            context.contentResolver.openOutputStream(outputUri)?.use { out ->
                var remaining = size
                while (remaining > 0L) {
                    val toRead = minOf(remaining, buffer.size.toLong()).toInt()
                    val r = raf.read(buffer, 0, toRead)
                    if (r <= 0) break
                    out.write(buffer, 0, r)
                    written += r.toLong()
                    remaining -= r.toLong()
                }
            } ?: error("Не удалось сохранить $label")
        }
        return written
    }

    fun listRamdiskCpioEntries(
        bootImgFile: File,
        info: BootImgHeaderInfo
    ): List<RamdiskCpioEntry> {
        require(info.ramdiskSize > 0L) { "Ramdisk отсутствует в образе" }
        require(info.ramdiskOffset + info.ramdiskSize <= bootImgFile.length()) {
            "Ramdisk выходит за пределы файла"
        }
        val entries = mutableListOf<RamdiskCpioEntry>()
        openRamdiskCpioStream(bootImgFile, info) { cpioIn ->
            parseCpioNewcStream(cpioIn) { entry, dataSize ->
                entries.add(entry)
                skipFully(cpioIn, dataSize)
            }
        }
        return entries.sortedWith(compareBy<RamdiskCpioEntry> { !it.isDir }.thenBy { it.path.lowercase(Locale.US) })
    }

    fun readRamdiskTextEntry(
        bootImgFile: File,
        info: BootImgHeaderInfo,
        targetPath: String,
        maxBytes: Int = 512 * 1024
    ): Pair<String, Boolean> {
        var result: Pair<String, Boolean>? = null
        openRamdiskCpioStream(bootImgFile, info) { cpioIn ->
            parseCpioNewcStream(cpioIn) { entry, dataSize ->
                if (entry.path == targetPath) {
                    val toRead = minOf(dataSize, maxBytes.toLong()).toInt()
                    val baos = ByteArrayOutputStream(toRead)
                    val buf = ByteArray(64 * 1024)
                    var rem = toRead
                    while (rem > 0) {
                        val r = cpioIn.read(buf, 0, minOf(buf.size, rem))
                        if (r <= 0) break
                        baos.write(buf, 0, r)
                        rem -= r
                    }
                    result = String(baos.toByteArray(), StandardCharsets.UTF_8) to (dataSize > maxBytes.toLong())
                    // Don't need to continue reading remaining CPIO entries
                    throw StopCpioTraversalException()
                } else {
                    skipFully(cpioIn, dataSize)
                }
            }
        }
        return result ?: error("Файл $targetPath не найден в ramdisk")
    }

    fun exportRamdiskEntryToUri(
        context: Context,
        bootImgFile: File,
        info: BootImgHeaderInfo,
        targetPath: String,
        outputUri: Uri
    ): Long {
        var written = -1L
        openRamdiskCpioStream(bootImgFile, info) { cpioIn ->
            parseCpioNewcStream(cpioIn) { entry, dataSize ->
                if (entry.path == targetPath) {
                    context.contentResolver.openOutputStream(outputUri)?.use { out ->
                        written = copyBounded(cpioIn, out, dataSize)
                    } ?: error("Не удалось сохранить $targetPath")
                    throw StopCpioTraversalException()
                } else {
                    skipFully(cpioIn, dataSize)
                }
            }
        }
        if (written < 0L) error("Файл $targetPath не найден в ramdisk")
        return written
    }

    fun isCpioStreamFile(file: File, baseOffset: Long = 0L): Boolean {
        if (!file.exists() || !file.isFile || file.length() < baseOffset + 6L) return false
        return runCatching {
            val magic = ByteArray(6)
            RandomAccessFile(file, "r").use { raf ->
                raf.seek(baseOffset)
                raf.readFully(magic)
            }
            magic.contentEquals(CPIO_NEWC_MAGIC) || magic.contentEquals(CPIO_CRC_MAGIC)
        }.getOrDefault(false)
    }

    fun extractCpioArchiveToDir(
        cpioFile: File,
        outDir: File,
        baseOffset: Long = 0L,
        maxEntryBytes: Long = 192L * 1024L * 1024L,
        maxEntries: Int = 20_000
    ): List<Pair<RamdiskCpioEntry, File?>> {
        val results = mutableListOf<Pair<RamdiskCpioEntry, File?>>()
        if (!isCpioStreamFile(cpioFile, baseOffset)) return results
        outDir.mkdirs()
        val buf = ByteArray(64 * 1024)
        RandomAccessFile(cpioFile, "r").use { raf ->
            raf.seek(baseOffset)
            val bounded = BufferedInputStream(BoundedRafInputStream(raf, cpioFile.length() - baseOffset), 64 * 1024)
            runCatching {
                parseCpioNewcStream(bounded) { entry, dataSize ->
                    if (results.size >= maxEntries) throw StopCpioTraversalException()
                    if (entry.isDir || entry.isSymlink || dataSize <= 0L || dataSize > maxEntryBytes) {
                        results.add(entry to null)
                        skipFully(bounded, dataSize)
                    } else {
                        val rel = entry.path.replace('\\', '/').trimStart('/').ifBlank { "file_${results.size}" }
                        val safeRel = rel.split('/').filter { it.isNotBlank() && it != "." && it != ".." }.joinToString("/")
                        val target = File(outDir, safeRel.ifBlank { "entry_${results.size}" })
                        target.parentFile?.mkdirs()
                        target.outputStream().use { out ->
                            var rem = dataSize
                            while (rem > 0L) {
                                val r = bounded.read(buf, 0, minOf(buf.size.toLong(), rem).toInt())
                                if (r <= 0) break
                                out.write(buf, 0, r)
                                rem -= r.toLong()
                            }
                        }
                        results.add(entry to target)
                    }
                }
            }
        }
        return results
    }

    private class StopCpioTraversalException : RuntimeException()

    private fun openRamdiskCpioStream(
        bootImgFile: File,
        info: BootImgHeaderInfo,
        block: (InputStream) -> Unit
    ) {
        RandomAccessFile(bootImgFile, "r").use { raf ->
            raf.seek(info.ramdiskOffset)
            val magic = ByteArray(6)
            val probe = raf.read(magic)
            raf.seek(info.ramdiskOffset)

            val bounded = BoundedRafInputStream(raf, info.ramdiskSize)
            val stream: InputStream = when {
                probe >= 2 && magic[0] == GZIP_MAGIC[0] && magic[1] == GZIP_MAGIC[1] -> {
                    GZIPInputStream(BufferedInputStream(bounded, 64 * 1024))
                }
                probe >= 6 && (magic.contentEquals(CPIO_NEWC_MAGIC) || magic.contentEquals(CPIO_CRC_MAGIC)) -> {
                    BufferedInputStream(bounded, 64 * 1024)
                }
                else -> {
                    error("Неподдерживаемый формат сжатия ramdisk (ожидался GZIP или CPIO)")
                }
            }
            try {
                stream.use(block)
            } catch (_: StopCpioTraversalException) {
                // Early exit when requested target entry was read
            }
        }
    }

    private fun parseCpioNewcStream(
        cpioIn: InputStream,
        onEntry: (entry: RamdiskCpioEntry, dataSize: Long) -> Unit
    ) {
        val hdr = ByteArray(110)
        while (true) {
            val readHdr = readFullyCount(cpioIn, hdr, 110)
            if (readHdr == 0) break
            require(readHdr == 110) { "Неожиданный конец CPIO-заголовка" }
            val magic = hdr.sliceArray(0 until 6)
            require(magic.contentEquals(CPIO_NEWC_MAGIC) || magic.contentEquals(CPIO_CRC_MAGIC)) {
                "Некорректная сигнатура CPIO (ожидалась 070701/070702)"
            }

            val mode = parseHexField(hdr, 14, 8).toInt()
            val fileSize = parseHexField(hdr, 54, 8)
            val nameSize = parseHexField(hdr, 94, 8).toInt()
            require(nameSize in 1..4096) { "Некорректная длина имени CPIO: $nameSize" }

            val nameBytes = ByteArray(nameSize)
            require(readFullyCount(cpioIn, nameBytes, nameSize) == nameSize) {
                "Неожиданный конец имени файла CPIO"
            }
            val namePad = (4 - ((110 + nameSize) % 4)) % 4
            if (namePad > 0) skipFully(cpioIn, namePad.toLong())

            val rawName = String(nameBytes, 0, (nameSize - 1).coerceAtLeast(0), StandardCharsets.UTF_8)
            if (rawName == "TRAILER!!!") break

            val normPath = rawName.trimStart('.', '/').ifEmpty { rawName }
            val isDir = (mode and 0xF000) == 0x4000
            val isSymlink = (mode and 0xF000) == 0xA000
            val entry = RamdiskCpioEntry(
                path = normPath,
                size = fileSize,
                mode = mode,
                isDir = isDir,
                isSymlink = isSymlink
            )

            onEntry(entry, fileSize)

            val dataPad = ((4L - (fileSize % 4L)) % 4L)
            if (dataPad > 0L) skipFully(cpioIn, dataPad)
        }
    }

    private fun decodeOsVersion(packed: Long): String {
        if (packed == 0L) return "Не указана"
        val osVer = (packed ushr 11).toInt()
        val patch = (packed and 0x7FFL).toInt()
        val a = (osVer ushr 14) and 0x7F
        val b = (osVer ushr 7) and 0x7F
        val c = osVer and 0x7F
        val year = 2000 + ((patch ushr 4) and 0x7F)
        val month = patch and 0x0F
        val verStr = if (c > 0) "$a.$b.$c" else "$a.$b"
        val patchStr = if (month in 1..12) "%04d-%02d".format(Locale.US, year, month) else "—"
        return "Android $verStr (патч $patchStr)"
    }

    private fun alignUp(value: Long, alignment: Long): Long {
        if (alignment <= 1L) return value
        val rem = value % alignment
        return if (rem == 0L) value else value + (alignment - rem)
    }

    private fun parseHexField(buf: ByteArray, offset: Int, len: Int): Long {
        val s = String(buf, offset, len, StandardCharsets.US_ASCII).trim()
        return s.toLongOrNull(16) ?: 0L
    }

    private fun readCString(buf: ByteArray, offset: Int, maxLen: Int): String {
        if (offset >= buf.size || maxLen <= 0) return ""
        val end = minOf(buf.size, offset + maxLen)
        var len = 0
        while (offset + len < end && buf[offset + len].toInt() != 0) {
            len++
        }
        return String(buf, offset, len, StandardCharsets.UTF_8).trim()
    }

    private fun readU32LE(buf: ByteArray, offset: Int): Long {
        val b0 = buf[offset].toLong() and 0xFFL
        val b1 = buf[offset + 1].toLong() and 0xFFL
        val b2 = buf[offset + 2].toLong() and 0xFFL
        val b3 = buf[offset + 3].toLong() and 0xFFL
        return b0 or (b1 shl 8) or (b2 shl 16) or (b3 shl 24)
    }

    private fun readFullyCount(input: InputStream, buf: ByteArray, target: Int): Int {
        var total = 0
        while (total < target) {
            val r = input.read(buf, total, target - total)
            if (r <= 0) break
            total += r
        }
        return total
    }

    private fun skipFully(input: InputStream, count: Long) {
        var rem = count
        val discard = ByteArray(64 * 1024)
        while (rem > 0L) {
            val toRead = minOf(rem, discard.size.toLong()).toInt()
            val r = input.read(discard, 0, toRead)
            if (r <= 0) break
            rem -= r.toLong()
        }
    }

    private fun copyBounded(input: InputStream, out: OutputStream, count: Long): Long {
        val buf = ByteArray(64 * 1024)
        var rem = count
        var written = 0L
        while (rem > 0L) {
            val toRead = minOf(rem, buf.size.toLong()).toInt()
            val r = input.read(buf, 0, toRead)
            if (r <= 0) break
            out.write(buf, 0, r)
            written += r.toLong()
            rem -= r.toLong()
        }
        return written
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
