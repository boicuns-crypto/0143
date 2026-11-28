package com.example.fwtool

import android.content.Context
import android.net.Uri
import org.apache.commons.compress.compressors.bzip2.BZip2CompressorInputStream
import org.tukaani.xz.XZInputStream
import java.io.BufferedInputStream
import java.io.File
import java.io.InputStream
import java.io.RandomAccessFile
import java.nio.charset.StandardCharsets
import java.security.MessageDigest
import java.util.Locale

enum class PayloadOpType(val code: Int, val label: String) {
    REPLACE(0, "REPLACE"),
    REPLACE_BZ(1, "REPLACE_BZ"),
    ZERO(6, "ZERO"),
    REPLACE_XZ(8, "REPLACE_XZ"),
    OTHER(-1, "OTHER");

    companion object {
        fun fromCode(code: Int): PayloadOpType = when (code) {
            0 -> REPLACE
            1 -> REPLACE_BZ
            6 -> ZERO
            8 -> REPLACE_XZ
            else -> OTHER
        }
    }
}

data class PayloadExtent(
    val startBlock: Long,
    val numBlocks: Long
)

data class PayloadInstallOperation(
    val type: PayloadOpType,
    val rawTypeCode: Int,
    val dataOffset: Long,
    val dataLength: Long,
    val dstExtents: List<PayloadExtent>
)

data class PayloadPartition(
    val name: String,
    val sizeBytes: Long,
    val expectedSha256Hex: String?,
    val operations: List<PayloadInstallOperation>,
    val category: PartCategory,
    val risk: PartRisk,
    val summary: String
) {
    val imgFileName: String
        get() = "$name.img"
}

data class PayloadManifestInfo(
    val fileFormatVersion: Long,
    val manifestSize: Long,
    val metadataSignatureSize: Int,
    val dataOffset: Long,
    val blockSize: Int,
    val partitions: List<PayloadPartition>
)

data class PayloadExtractionResult(
    val partitionName: String,
    val imgFileName: String,
    val bytesWritten: Long,
    val actualSha256: String,
    val expectedSha256: String?,
    val sha256Matched: Boolean?
)

object PayloadEngine {

    private val CRAU_MAGIC = byteArrayOf(0x43, 0x72, 0x41, 0x55) // "CrAU"
    private const val MAX_MANIFEST_BYTES = 64L * 1024L * 1024L

    fun isCrAuMagic(bytes: ByteArray, length: Int = bytes.size): Boolean {
        return length >= 4 &&
            bytes[0] == CRAU_MAGIC[0] &&
            bytes[1] == CRAU_MAGIC[1] &&
            bytes[2] == CRAU_MAGIC[2] &&
            bytes[3] == CRAU_MAGIC[3]
    }

    fun isCrAuFile(file: File): Boolean {
        if (!file.exists() || file.length() < 20L) return false
        val magic = ByteArray(4)
        return runCatching {
            RandomAccessFile(file, "r").use { raf ->
                raf.seek(0L)
                readFullyUpTo(raf, magic, 4) == 4 && isCrAuMagic(magic, 4)
            }
        }.getOrDefault(false)
    }

    fun parseManifestIfPresent(payloadFile: File): PayloadManifestInfo? {
        if (!payloadFile.exists() || payloadFile.length() < 20L) return null

        return RandomAccessFile(payloadFile, "r").use { raf ->
            val fileLen = raf.length()
            val magic = ByteArray(4)
            raf.seek(0L)
            if (readFullyUpTo(raf, magic, 4) != 4 || !isCrAuMagic(magic, 4)) {
                return@use null
            }

            val headerTail = ByteArray(20)
            val needHeaderTail = if (fileLen >= 24L) 20 else 16
            if (readFullyUpTo(raf, headerTail, needHeaderTail) < 16) {
                return@use null
            }

            val version = readUInt64BE(headerTail, 0)
            val manifestSize = readUInt64BE(headerTail, 8)
            val metadataSigSize: Int
            val manifestOffset: Long

            if (version >= 2L) {
                if (needHeaderTail < 20) return@use null
                metadataSigSize = readUInt32BE(headerTail, 16).toInt().coerceAtLeast(0)
                manifestOffset = 24L
            } else {
                metadataSigSize = 0
                manifestOffset = 20L
            }

            require(manifestSize in 1L..MAX_MANIFEST_BYTES) {
                "Некорректный размер манифеста CrAU: $manifestSize байт"
            }
            val dataOffset = manifestOffset + manifestSize + metadataSigSize.toLong()
            require(dataOffset <= fileLen) {
                "Манифест CrAU выходит за пределы файла ($dataOffset > $fileLen)"
            }

            val manifestBytes = ByteArray(manifestSize.toInt())
            raf.seek(manifestOffset)
            raf.readFully(manifestBytes)

            parseDeltaArchiveManifest(
                manifestBytes = manifestBytes,
                fileFormatVersion = version,
                manifestSize = manifestSize,
                metadataSignatureSize = metadataSigSize,
                dataOffset = dataOffset
            )
        }
    }

    fun parseDeltaArchiveManifest(
        manifestBytes: ByteArray,
        fileFormatVersion: Long = 2L,
        manifestSize: Long = manifestBytes.size.toLong(),
        metadataSignatureSize: Int = 0,
        dataOffset: Long = 24L + manifestSize + metadataSignatureSize.toLong()
    ): PayloadManifestInfo {
        var blockSize = 4096
        val partitions = mutableListOf<PayloadPartition>()

        val reader = ProtoWireReader(manifestBytes, 0, manifestBytes.size)
        while (!reader.isAtEnd()) {
            val tag = reader.readVarint32()
            val fieldNumber = tag ushr 3
            val wireType = tag and 0x07
            when (fieldNumber) {
                3 if wireType == 0 -> {
                    val parsedBlock = reader.readVarint32()
                    if (parsedBlock > 0) blockSize = parsedBlock
                }
                13 if wireType == 2 -> {
                    val len = reader.readLengthBounded()
                    val sub = ProtoWireReader(manifestBytes, reader.position, reader.position + len)
                    reader.skipBytes(len)
                    partitions.add(parsePartitionUpdate(sub, blockSize))
                }
                else -> reader.skipField(wireType)
            }
        }

        return PayloadManifestInfo(
            fileFormatVersion = fileFormatVersion,
            manifestSize = manifestSize,
            metadataSignatureSize = metadataSignatureSize,
            dataOffset = dataOffset,
            blockSize = blockSize,
            partitions = partitions
        )
    }

    private fun parsePartitionUpdate(reader: ProtoWireReader, blockSize: Int): PayloadPartition {
        var name = ""
        var parsedSize = 0L
        var hashHex: String? = null
        val operations = mutableListOf<PayloadInstallOperation>()

        while (!reader.isAtEnd()) {
            val tag = reader.readVarint32()
            val fieldNumber = tag ushr 3
            val wireType = tag and 0x07
            when (fieldNumber) {
                1 if wireType == 2 -> {
                    name = reader.readString()
                }
                7 if wireType == 2 -> {
                    val len = reader.readLengthBounded()
                    val sub = ProtoWireReader(reader.buffer, reader.position, reader.position + len)
                    reader.skipBytes(len)
                    val (sz, hash) = parsePartitionInfo(sub)
                    parsedSize = sz
                    hashHex = hash
                }
                8 if wireType == 2 -> {
                    val len = reader.readLengthBounded()
                    val sub = ProtoWireReader(reader.buffer, reader.position, reader.position + len)
                    reader.skipBytes(len)
                    operations.add(parseInstallOperation(sub))
                }
                else -> reader.skipField(wireType)
            }
        }

        val totalBlocks = operations.sumOf { op -> op.dstExtents.sumOf { it.numBlocks } }
        val finalSize = if (parsedSize > 0L) parsedSize else totalBlocks * blockSize.toLong()
        val safeName = name.ifBlank { "partition" }
        val (category, risk, summary) = classifyPayloadPartition(safeName)

        return PayloadPartition(
            name = safeName,
            sizeBytes = finalSize,
            expectedSha256Hex = hashHex,
            operations = operations,
            category = category,
            risk = risk,
            summary = summary
        )
    }

    private fun parsePartitionInfo(reader: ProtoWireReader): Pair<Long, String?> {
        var size = 0L
        var hashHex: String? = null
        while (!reader.isAtEnd()) {
            val tag = reader.readVarint32()
            val fieldNumber = tag ushr 3
            val wireType = tag and 0x07
            when (fieldNumber) {
                1 if wireType == 0 -> size = reader.readVarint64()
                2 if wireType == 2 -> {
                    val bytes = reader.readBytes()
                    if (bytes.isNotEmpty()) {
                        hashHex = bytes.joinToString("") { "%02x".format(Locale.US, it) }
                    }
                }
                else -> reader.skipField(wireType)
            }
        }
        return size to hashHex
    }

    private fun parseInstallOperation(reader: ProtoWireReader): PayloadInstallOperation {
        var rawType = 0
        var dataOffset = 0L
        var dataLength = 0L
        val extents = mutableListOf<PayloadExtent>()

        while (!reader.isAtEnd()) {
            val tag = reader.readVarint32()
            val fieldNumber = tag ushr 3
            val wireType = tag and 0x07
            when (fieldNumber) {
                1 if wireType == 0 -> rawType = reader.readVarint32()
                2 if wireType == 0 -> dataOffset = reader.readVarint64()
                3 if wireType == 0 -> dataLength = reader.readVarint64()
                6 if wireType == 2 -> {
                    val len = reader.readLengthBounded()
                    val sub = ProtoWireReader(reader.buffer, reader.position, reader.position + len)
                    reader.skipBytes(len)
                    extents.add(parseExtent(sub))
                }
                else -> reader.skipField(wireType)
            }
        }

        return PayloadInstallOperation(
            type = PayloadOpType.fromCode(rawType),
            rawTypeCode = rawType,
            dataOffset = dataOffset,
            dataLength = dataLength,
            dstExtents = extents
        )
    }

    private fun parseExtent(reader: ProtoWireReader): PayloadExtent {
        var startBlock = 0L
        var numBlocks = 0L
        while (!reader.isAtEnd()) {
            val tag = reader.readVarint32()
            val fieldNumber = tag ushr 3
            val wireType = tag and 0x07
            when (fieldNumber) {
                1 if wireType == 0 -> startBlock = reader.readVarint64()
                2 if wireType == 0 -> numBlocks = reader.readVarint64()
                else -> reader.skipField(wireType)
            }
        }
        return PayloadExtent(startBlock = startBlock, numBlocks = numBlocks)
    }

    fun classifyPayloadPartition(partitionName: String): Triple<PartCategory, PartRisk, String> {
        val lower = partitionName.lowercase(Locale.US)
        return when {
            lower == "vbmeta" || lower.startsWith("vbmeta_") -> Triple(
                PartCategory.BOOTLOADER,
                PartRisk.CRITICAL,
                "Метаданные Verified Boot (криптографическая проверка целостности разделов)."
            )
            lower in setOf(
                "aboot", "xbl", "xbl_config", "abl", "sbl1", "tz", "hyp", "devcfg",
                "keymaster", "km4", "aop", "pmic", "shrm", "cpucp", "featenabler",
                "imagefv", "uefi", "uefisecapp", "qupfw", "storsec", "multiimgoem",
                "sec", "preloader", "lk", "md1img", "spmfw", "scp", "sspm", "mcupm",
                "dpm", "tee", "misc", "frp", "persist"
            ) || lower.contains("bootload") || lower.contains("xbl") || lower.contains("abl") -> Triple(
                PartCategory.BOOTLOADER,
                PartRisk.CRITICAL,
                "Загрузчик и доверенная среда выполнения (TEE / ключи). Ошибка приведёт к «кирпичу»."
            )
            lower == "boot" || lower == "init_boot" || lower == "vendor_boot" || lower == "recovery" -> Triple(
                PartCategory.OS_KERNEL,
                PartRisk.CAUTION,
                "Образ ядра Linux/Android и стартового ramdisk для запуска системы."
            )
            lower == "system" || lower == "system_ext" || lower == "product" ||
                lower == "odm" || lower == "super" || lower == "userdata" -> Triple(
                PartCategory.OS_KERNEL,
                PartRisk.CAUTION,
                "Основная файловая система Android (системные приложения, фреймворк, библиотеки)."
            )
            lower == "vendor" || lower == "vendor_dlkm" || lower == "odm_dlkm" || lower == "system_dlkm" -> Triple(
                PartCategory.DRIVERS,
                PartRisk.CAUTION,
                "Раздел производителя: драйвера оборудования, HAL-библиотеки и сервисы."
            )
            lower == "dtbo" || lower == "dtb" -> Triple(
                PartCategory.DRIVERS,
                PartRisk.CAUTION,
                "Таблица конфигурации оборудования Device Tree (экран, звук, шины, датчики)."
            )
            lower == "modem" || lower == "dsp" || lower == "adsp" || lower == "cdsp" ||
                lower == "slpi" || lower == "bluetooth" || lower == "btfm" ||
                lower == "radio" || lower == "wifi" || lower == "firmware" -> Triple(
                PartCategory.DRIVERS,
                PartRisk.CAUTION,
                "Микропрограммы и драйвера радиомодема, DSP, Wi-Fi и Bluetooth."
            )
            else -> Triple(
                PartCategory.DATA_UNKNOWN,
                PartRisk.CAUTION,
                "Служебный или платформенный раздел A/B OTA ($partitionName.img)."
            )
        }
    }

    fun extractPartition(
        context: Context,
        payloadFile: File,
        dataOffset: Long,
        partition: PayloadPartition,
        blockSize: Int,
        outputUri: Uri,
        onProgress: (Float) -> Unit
    ): PayloadExtractionResult {
        require(payloadFile.exists()) { "Файл payload.bin не найден" }
        val safeName = partition.name.replace(Regex("[^a-zA-Z0-9._-]"), "_").ifBlank { "part" }
        val cacheDir = File(context.cacheDir, "payload_extract").apply { mkdirs() }
        val tempImg = File(cacheDir, "${safeName}_${System.currentTimeMillis()}.img")

        try {
            val outSize = buildPartitionImageToTempFile(
                payloadFile = payloadFile,
                dataOffset = dataOffset,
                partition = partition,
                blockSize = blockSize,
                outImgFile = tempImg
            ) { fraction ->
                onProgress(fraction * 0.90f)
            }

            val buffer = ByteArray(FirmwareEngine.STREAM_BUFFER_SIZE)
            val digest = MessageDigest.getInstance("SHA-256")
            var copied = 0L

            tempImg.inputStream().use { input ->
                context.contentResolver.openOutputStream(outputUri)?.use { out ->
                    while (true) {
                        val read = input.read(buffer)
                        if (read <= 0) break
                        out.write(buffer, 0, read)
                        digest.update(buffer, 0, read)
                        copied += read.toLong()
                        val copyFrac = if (outSize > 0L) (copied.toFloat() / outSize.toFloat()).coerceIn(0f, 1f) else 1f
                        onProgress((0.90f + 0.10f * copyFrac).coerceIn(0f, 1f))
                    }
                } ?: error("Не удалось открыть выходной файл для ${partition.imgFileName}")
            }

            val actualSha = digest.digest().joinToString("") { "%02x".format(Locale.US, it) }
            val matched = partition.expectedSha256Hex?.let { expected ->
                actualSha.equals(expected, ignoreCase = true)
            }

            return PayloadExtractionResult(
                partitionName = partition.name,
                imgFileName = partition.imgFileName,
                bytesWritten = copied,
                actualSha256 = actualSha,
                expectedSha256 = partition.expectedSha256Hex,
                sha256Matched = matched
            )
        } finally {
            if (tempImg.exists()) {
                tempImg.delete()
            }
        }
    }

    fun extractPartitionToFile(
        payloadFile: File,
        dataOffset: Long,
        partition: PayloadPartition,
        blockSize: Int,
        outImgFile: File,
        onProgress: (Float) -> Unit = {}
    ): PayloadExtractionResult {
        val outSize = buildPartitionImageToTempFile(
            payloadFile = payloadFile,
            dataOffset = dataOffset,
            partition = partition,
            blockSize = blockSize,
            outImgFile = outImgFile
        ) { f -> onProgress(f * 0.90f) }

        val buffer = ByteArray(FirmwareEngine.STREAM_BUFFER_SIZE)
        val digest = MessageDigest.getInstance("SHA-256")
        var hashed = 0L
        outImgFile.inputStream().use { input ->
            while (true) {
                val read = input.read(buffer)
                if (read <= 0) break
                digest.update(buffer, 0, read)
                hashed += read.toLong()
                val frac = if (outSize > 0L) (hashed.toFloat() / outSize.toFloat()).coerceIn(0f, 1f) else 1f
                onProgress((0.90f + 0.10f * frac).coerceIn(0f, 1f))
            }
        }
        val actualSha = digest.digest().joinToString("") { "%02x".format(Locale.US, it) }
        val matched = partition.expectedSha256Hex?.let { expected ->
            actualSha.equals(expected, ignoreCase = true)
        }
        return PayloadExtractionResult(
            partitionName = partition.name,
            imgFileName = partition.imgFileName,
            bytesWritten = outSize,
            actualSha256 = actualSha,
            expectedSha256 = partition.expectedSha256Hex,
            sha256Matched = matched
        )
    }

    private fun buildPartitionImageToTempFile(
        payloadFile: File,
        dataOffset: Long,
        partition: PayloadPartition,
        blockSize: Int,
        outImgFile: File,
        onProgress: (Float) -> Unit
    ): Long {
        require(blockSize > 0) { "Некорректный размер блока: $blockSize" }
        outImgFile.parentFile?.mkdirs()
        if (outImgFile.exists()) outImgFile.delete()

        val blockSizeLong = blockSize.toLong()
        val maxExtentEnd = partition.operations
            .flatMap { it.dstExtents }
            .maxOfOrNull { (it.startBlock + it.numBlocks) * blockSizeLong }
            ?: 0L
        val targetFileSize = if (partition.sizeBytes > 0L) partition.sizeBytes else maxExtentEnd

        val totalExtentBytes = partition.operations
            .sumOf { op -> op.dstExtents.sumOf { it.numBlocks * blockSizeLong } }
            .coerceAtLeast(1L)

        val buffer = ByteArray(FirmwareEngine.STREAM_BUFFER_SIZE)
        val zeroBuf = ByteArray(minOf(FirmwareEngine.STREAM_BUFFER_SIZE, 256 * 1024))
        var processedExtentBytes = 0L

        onProgress(0f)

        RandomAccessFile(payloadFile, "r").use { inRaf ->
            val payloadLen = inRaf.length()
            RandomAccessFile(outImgFile, "rw").use { outRaf ->
                if (targetFileSize > 0L) {
                    outRaf.setLength(targetFileSize)
                }

                for (op in partition.operations) {
                    val writer = ExtentWriter(
                        outRaf = outRaf,
                        extents = op.dstExtents,
                        blockSize = blockSizeLong
                    )
                    val opExtentBytes = op.dstExtents.sumOf { it.numBlocks * blockSizeLong }

                    when (op.type) {
                        PayloadOpType.ZERO -> {
                            writer.writeZeros(opExtentBytes, zeroBuf)
                        }

                        PayloadOpType.REPLACE -> {
                            val absOffset = dataOffset + op.dataOffset
                            require(absOffset >= 0L && absOffset + op.dataLength <= payloadLen) {
                                "Операция REPLACE выходит за пределы payload.bin"
                            }
                            inRaf.seek(absOffset)
                            var remaining = op.dataLength
                            while (remaining > 0L) {
                                val toRead = minOf(remaining, buffer.size.toLong()).toInt()
                                val read = readFullyUpTo(inRaf, buffer, toRead)
                                if (read <= 0) break
                                writer.write(buffer, 0, read)
                                remaining -= read.toLong()
                            }
                        }

                        PayloadOpType.REPLACE_BZ -> {
                            val absOffset = dataOffset + op.dataOffset
                            require(absOffset >= 0L && absOffset + op.dataLength <= payloadLen) {
                                "Операция REPLACE_BZ выходит за пределы payload.bin"
                            }
                            inRaf.seek(absOffset)
                            val bounded = BoundedRafInputStream(inRaf, op.dataLength)
                            BZip2CompressorInputStream(BufferedInputStream(bounded, 64 * 1024)).use { bzIn ->
                                while (true) {
                                    val read = bzIn.read(buffer)
                                    if (read <= 0) break
                                    writer.write(buffer, 0, read)
                                }
                            }
                        }

                        PayloadOpType.REPLACE_XZ -> {
                            val absOffset = dataOffset + op.dataOffset
                            require(absOffset >= 0L && absOffset + op.dataLength <= payloadLen) {
                                "Операция REPLACE_XZ выходит за пределы payload.bin"
                            }
                            inRaf.seek(absOffset)
                            val bounded = BoundedRafInputStream(inRaf, op.dataLength)
                            XZInputStream(BufferedInputStream(bounded, 64 * 1024)).use { xzIn ->
                                while (true) {
                                    val read = xzIn.read(buffer)
                                    if (read <= 0) break
                                    writer.write(buffer, 0, read)
                                }
                            }
                        }

                        PayloadOpType.OTHER -> {
                            error(
                                "Раздел ${partition.name} содержит неподдерживаемую операцию " +
                                    "(type=${op.rawTypeCode}), возможно инкрементальный патч."
                            )
                        }
                    }

                    processedExtentBytes += opExtentBytes
                    onProgress((processedExtentBytes.toFloat() / totalExtentBytes.toFloat()).coerceIn(0f, 1f))
                }

                if (partition.sizeBytes > 0L && outRaf.length() != partition.sizeBytes) {
                    outRaf.setLength(partition.sizeBytes)
                }
            }
        }

        return outImgFile.length()
    }

    private class ExtentWriter(
        private val outRaf: RandomAccessFile,
        private val extents: List<PayloadExtent>,
        private val blockSize: Long
    ) {
        private var extentIndex = 0
        private var posInExtent = 0L
        private var currentRafPos = -1L

        fun write(buf: ByteArray, offset: Int, length: Int) {
            var curOff = offset
            var remaining = length
            while (remaining > 0 && extentIndex < extents.size) {
                val ext = extents[extentIndex]
                val extBytes = ext.numBlocks * blockSize
                val avail = extBytes - posInExtent
                if (avail <= 0L) {
                    extentIndex++
                    posInExtent = 0L
                    continue
                }
                val toWrite = minOf(remaining.toLong(), avail).toInt()
                val targetPos = ext.startBlock * blockSize + posInExtent
                if (currentRafPos != targetPos) {
                    outRaf.seek(targetPos)
                    currentRafPos = targetPos
                }
                outRaf.write(buf, curOff, toWrite)
                currentRafPos += toWrite.toLong()
                posInExtent += toWrite.toLong()
                curOff += toWrite
                remaining -= toWrite
            }
        }

        fun writeZeros(totalBytes: Long, zeroBuf: ByteArray) {
            var remaining = totalBytes
            while (remaining > 0L && extentIndex < extents.size) {
                val chunk = minOf(remaining, zeroBuf.size.toLong()).toInt()
                write(zeroBuf, 0, chunk)
                remaining -= chunk.toLong()
            }
        }
    }

    private class ProtoWireReader(
        val buffer: ByteArray,
        start: Int,
        private val end: Int
    ) {
        var position: Int = start
            private set

        fun isAtEnd(): Boolean = position >= end

        fun readVarint32(): Int = readVarint64().toInt()

        fun readVarint64(): Long {
            var result = 0L
            var shift = 0
            while (shift < 64) {
                if (position >= end) error("Неожиданный конец Protobuf-манифеста")
                val b = buffer[position++].toInt() and 0xFF
                result = result or ((b and 0x7F).toLong() shl shift)
                if ((b and 0x80) == 0) return result
                shift += 7
            }
            error("Некорректный varint в Protobuf-манифесте")
        }

        fun readLengthBounded(): Int {
            val len = readVarint64()
            require(len >= 0L && position.toLong() + len <= end.toLong()) {
                "Длина поля Protobuf выходит за границы ($len)"
            }
            return len.toInt()
        }

        fun readString(): String {
            val len = readLengthBounded()
            val s = String(buffer, position, len, StandardCharsets.UTF_8)
            position += len
            return s
        }

        fun readBytes(): ByteArray {
            val len = readLengthBounded()
            val copy = ByteArray(len)
            System.arraycopy(buffer, position, copy, 0, len)
            position += len
            return copy
        }

        fun skipBytes(len: Int) {
            require(len >= 0 && position + len <= end) { "Некорректный пропуск байтов Protobuf" }
            position += len
        }

        fun skipField(wireType: Int) {
            when (wireType) {
                0 -> readVarint64()
                1 -> skipBytes(8)
                2 -> {
                    val len = readLengthBounded()
                    skipBytes(len)
                }
                5 -> skipBytes(4)
                else -> error("Неподдерживаемый wireType Protobuf: $wireType")
            }
        }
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

    private fun readFullyUpTo(raf: RandomAccessFile, buf: ByteArray, target: Int): Int {
        var total = 0
        while (total < target) {
            val read = raf.read(buf, total, target - total)
            if (read <= 0) break
            total += read
        }
        return total
    }

    private fun readUInt32BE(buf: ByteArray, offset: Int): Long {
        val b0 = buf[offset].toLong() and 0xFFL
        val b1 = buf[offset + 1].toLong() and 0xFFL
        val b2 = buf[offset + 2].toLong() and 0xFFL
        val b3 = buf[offset + 3].toLong() and 0xFFL
        return (b0 shl 24) or (b1 shl 16) or (b2 shl 8) or b3
    }

    private fun readUInt64BE(buf: ByteArray, offset: Int): Long {
        var value = 0L
        for (i in 0 until 8) {
            value = (value shl 8) or (buf[offset + i].toLong() and 0xFFL)
        }
        return value
    }
}
