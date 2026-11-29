package com.example.fwtool

import android.os.StatFs
import net.lingala.zip4j.ZipFile
import net.lingala.zip4j.model.enums.CompressionMethod
import org.tukaani.xz.LZMA2Options
import org.tukaani.xz.XZ
import org.tukaani.xz.XZOutputStream
import java.io.BufferedOutputStream
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.FileOutputStream
import java.io.OutputStream
import java.io.RandomAccessFile
import java.nio.charset.StandardCharsets
import java.security.MessageDigest
import java.util.Locale
import java.util.zip.CRC32
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream

data class PayloadProps(
    val fileSize: Long,
    val fileHashBase64: String,
    val metadataSize: Long,
    val metadataHashBase64: String,
    val fileCrc32: Long = 0L
) {
    fun toPropertiesText(): String = buildString {
        append("FILE_HASH=").append(fileHashBase64).append('\n')
        append("FILE_SIZE=").append(fileSize).append('\n')
        append("METADATA_HASH=").append(metadataHashBase64).append('\n')
        append("METADATA_SIZE=").append(metadataSize).append('\n')
    }
}

object PayloadRepackEngine {

    const val MIN_REQUIRED_FREE_BYTES: Long = 2_500_000_000L // 2.5 ГБ
    private const val MAX_MANIFEST_BYTES = 64L * 1024L * 1024L
    private const val XZ_PRESET = 2
    private val CRAU_MAGIC = byteArrayOf(0x43, 0x72, 0x41, 0x55)

    private val STREAMING_STORE_NAMES = setOf(
        "payload.bin",
        "payload_properties.txt",
        "care_map.txt",
        "care_map.pb",
        "compatibility.zip",
        "apex_info.pb",
        "META-INF/com/android/metadata"
    )

    fun getAvailableBytes(dir: File): Long {
        val target = if (dir.exists()) dir else (dir.parentFile ?: dir)
        return runCatching {
            val stat = StatFs(target.absolutePath)
            stat.availableBytes
        }.getOrElse { target.usableSpace }
    }

    fun checkFreeSpaceForAutoRepack(dir: File, minBytes: Long = MIN_REQUIRED_FREE_BYTES) {
        val avail = getAvailableBytes(dir)
        if (avail in 1L until minBytes) {
            val availGb = avail / (1024.0 * 1024.0 * 1024.0)
            val reqGb = minBytes / (1024.0 * 1024.0 * 1024.0)
            error(
                String.format(
                    Locale.US,
                    "Недостаточно свободного места на диске: доступно %.2f ГБ, требуется минимум %.2f ГБ.",
                    availGb,
                    reqGb
                )
            )
        }
    }

    fun repackPartitionIntoPayload(
        origPayload: File,
        patchedImg: File,
        partitionName: String,
        modifiedBlockOffsets: Set<Long>,
        outPayload: File,
        onProgress: (String, Float) -> Unit = { _, _ -> }
    ): PayloadProps {
        require(origPayload.exists() && origPayload.length() >= 24L) {
            "Исходный файл payload.bin не найден или повреждён"
        }
        require(patchedImg.exists() && patchedImg.length() > 0L) {
            "Изменённый образ $partitionName.img не найден"
        }

        outPayload.parentFile?.mkdirs()
        if (outPayload.exists()) outPayload.delete()

        val tempDir = outPayload.parentFile ?: origPayload.parentFile ?: File(".")
        val opsDataTemp = File(tempDir, "payload_ops_data_${System.nanoTime()}.tmp")
        val opXzTemp = File(tempDir, "payload_op_xz_${System.nanoTime()}.tmp")

        try {
            onProgress("Чтение заголовка и Protobuf-манифеста CrAU…", 0.02f)

            val parsedHeader = readCrAuManifest(origPayload)
            val manifest = parseEditableManifest(parsedHeader.manifestBytes)
            val targetPartition = manifest.partitions.firstOrNull {
                it.name.equals(partitionName, ignoreCase = true)
            } ?: error("Раздел '$partitionName' не найден в payload.bin")

            onProgress("Расчёт SHA-256 для $partitionName.img…", 0.06f)
            val patchedImgSha256 = computeFileSha256Bytes(patchedImg) { frac ->
                onProgress(
                    "Расчёт SHA-256 $partitionName.img (${(frac * 100).toInt()}%)…",
                    0.06f + frac * 0.16f
                )
            }
            targetPartition.newSize = patchedImg.length()
            targetPartition.newHash = patchedImgSha256
            targetPartition.hasNewPartitionInfo = true

            val blockSizeLong = manifest.blockSize.coerceAtLeast(512).toLong()
            val normalizedModifiedBlocks = modifiedBlockOffsets
                .map { off -> (off / blockSizeLong) * blockSizeLong }
                .toHashSet()

            val totalOps = manifest.partitions.sumOf { it.operations.size }.coerceAtLeast(1)
            var processedOps = 0
            var nextDataOffset = 0L
            var recompressedOpsCount = 0
            val copyBuffer = ByteArray(FirmwareEngine.STREAM_BUFFER_SIZE)

            RandomAccessFile(origPayload, "r").use { origRaf ->
                RandomAccessFile(patchedImg, "r").use { imgRaf ->
                    BufferedOutputStream(FileOutputStream(opsDataTemp), FirmwareEngine.STREAM_BUFFER_SIZE).use { dataOut ->
                        for (part in manifest.partitions) {
                            val isTargetPart = part.name.equals(partitionName, ignoreCase = true)
                            for (op in part.operations) {
                                val touchesModified = isTargetPart &&
                                    normalizedModifiedBlocks.isNotEmpty() &&
                                    op.dstExtents.any { ext ->
                                        val startByte = ext.startBlock * blockSizeLong
                                        val endByte = (ext.startBlock + ext.numBlocks) * blockSizeLong
                                        normalizedModifiedBlocks.any { modOff ->
                                            modOff >= startByte && modOff < endByte
                                        }
                                    }

                                if (touchesModified) {
                                    recompressedOpsCount++
                                    if (opXzTemp.exists()) opXzTemp.delete()
                                    val opDigest = MessageDigest.getInstance("SHA-256")
                                    var compressedLen = 0L

                                    BufferedOutputStream(FileOutputStream(opXzTemp), 64 * 1024).use { rawTmpOut ->
                                        val digestCountOut = object : OutputStream() {
                                            override fun write(b: Int) {
                                                rawTmpOut.write(b)
                                                opDigest.update(b.toByte())
                                                compressedLen++
                                            }

                                            override fun write(b: ByteArray, off: Int, len: Int) {
                                                rawTmpOut.write(b, off, len)
                                                opDigest.update(b, off, len)
                                                compressedLen += len.toLong()
                                            }
                                        }
                                        XZOutputStream(
                                            digestCountOut,
                                            LZMA2Options(XZ_PRESET),
                                            XZ.CHECK_CRC32
                                        ).use { xzOut ->
                                            streamExtentsFromImg(
                                                imgRaf = imgRaf,
                                                extents = op.dstExtents,
                                                blockSizeLong = blockSizeLong,
                                                buffer = copyBuffer,
                                                out = xzOut
                                            )
                                        }
                                    }

                                    opXzTemp.inputStream().use { tmpIn ->
                                        copyStream(tmpIn, dataOut, copyBuffer)
                                    }
                                    if (opXzTemp.exists()) opXzTemp.delete()

                                    op.typeCode = PayloadOpType.REPLACE_XZ.code
                                    op.dataOffset = nextDataOffset
                                    op.dataLength = compressedLen
                                    op.hasDataOffset = true
                                    op.hasDataLength = true
                                    if (op.hadDataSha256) {
                                        op.dataSha256 = opDigest.digest()
                                    }
                                    nextDataOffset += compressedLen
                                } else {
                                    if (op.dataLength > 0L) {
                                        val absOffset = parsedHeader.dataOffset + op.dataOffset
                                        require(absOffset >= 0L && absOffset + op.dataLength <= origRaf.length()) {
                                            "Операция в разделе ${part.name} выходит за пределы origPayload"
                                        }
                                        copyRangeFromRaf(
                                            raf = origRaf,
                                            offset = absOffset,
                                            length = op.dataLength,
                                            out = dataOut,
                                            buffer = copyBuffer
                                        )
                                        op.dataOffset = nextDataOffset
                                        op.hasDataOffset = true
                                        op.hasDataLength = true
                                        nextDataOffset += op.dataLength
                                    } else {
                                        if (op.hasDataOffset) op.dataOffset = 0L
                                        if (op.hasDataLength) op.dataLength = 0L
                                    }
                                }

                                processedOps++
                                if (processedOps % 32 == 0 || processedOps == totalOps || touchesModified) {
                                    val frac = processedOps.toFloat() / totalOps.toFloat()
                                    onProgress(
                                        "Упаковка операций CrAU ($processedOps/$totalOps, пережато блоков: $recompressedOpsCount)…",
                                        0.22f + frac * 0.60f
                                    )
                                }
                            }
                        }
                        dataOut.flush()
                    }
                }
            }

            onProgress("Сборка Protobuf-манифеста и запись payload.bin…", 0.84f)
            val newManifestBytes = serializeEditableManifest(manifest)
            val newManifestSize = newManifestBytes.size.toLong()
            val metadataSize = 24L + newManifestSize

            val headerBytes = ByteArray(24)
            System.arraycopy(CRAU_MAGIC, 0, headerBytes, 0, 4)
            writeUInt64BE(headerBytes, 4, 2L)
            writeUInt64BE(headerBytes, 12, newManifestSize)
            writeUInt32BE(headerBytes, 20, 0L) // metadataSignatureSize = 0

            val metadataDigest = MessageDigest.getInstance("SHA-256")
            metadataDigest.update(headerBytes)
            metadataDigest.update(newManifestBytes)
            val metadataHashBase64 = encodeBase64(metadataDigest.digest())

            val fileDigest = MessageDigest.getInstance("SHA-256")
            val fileCrc = CRC32()
            var totalWritten = 0L
            val opsTotalBytes = opsDataTemp.length().coerceAtLeast(1L)

            BufferedOutputStream(FileOutputStream(outPayload), FirmwareEngine.STREAM_BUFFER_SIZE).use { out ->
                out.write(headerBytes)
                fileDigest.update(headerBytes)
                fileCrc.update(headerBytes)
                totalWritten += headerBytes.size

                out.write(newManifestBytes)
                fileDigest.update(newManifestBytes)
                fileCrc.update(newManifestBytes)
                totalWritten += newManifestBytes.size

                var opsCopied = 0L
                opsDataTemp.inputStream().use { opsIn ->
                    while (true) {
                        val read = opsIn.read(copyBuffer)
                        if (read <= 0) break
                        out.write(copyBuffer, 0, read)
                        fileDigest.update(copyBuffer, 0, read)
                        fileCrc.update(copyBuffer, 0, read)
                        totalWritten += read.toLong()
                        opsCopied += read.toLong()
                        val frac = (opsCopied.toFloat() / opsTotalBytes.toFloat()).coerceIn(0f, 1f)
                        onProgress(
                            "Запись payload.bin (${(frac * 100).toInt()}%)…",
                            0.84f + frac * 0.16f
                        )
                    }
                }
                out.flush()
            }

            val fileHashBase64 = encodeBase64(fileDigest.digest())
            onProgress("Новый payload.bin готов", 1f)

            return PayloadProps(
                fileSize = totalWritten,
                fileHashBase64 = fileHashBase64,
                metadataSize = metadataSize,
                metadataHashBase64 = metadataHashBase64,
                fileCrc32 = fileCrc.value
            )
        } finally {
            runCatching { if (opsDataTemp.exists()) opsDataTemp.delete() }
            runCatching { if (opXzTemp.exists()) opXzTemp.delete() }
        }
    }

    fun repackOtaZip(
        origZip: File,
        newPayload: File,
        props: PayloadProps,
        outZip: File,
        onProgress: (String, Float) -> Unit = { _, _ -> }
    ) {
        require(origZip.exists() && origZip.length() > 22L) {
            "Исходный OTA ZIP ($origZip) не найден"
        }
        require(newPayload.exists() && newPayload.length() > 0L) {
            "Новый файл payload.bin не найден"
        }

        outZip.parentFile?.mkdirs()
        if (outZip.exists()) outZip.delete()

        val tempDir = outZip.parentFile ?: origZip.parentFile ?: File(".")
        val entryTemp = File(tempDir, "zip_entry_copy_${System.nanoTime()}.tmp")
        val buffer = ByteArray(FirmwareEngine.STREAM_BUFFER_SIZE)

        val propText = props.toPropertiesText()
        val propBytes = propText.toByteArray(StandardCharsets.UTF_8)
        val payloadCrc = if (props.fileCrc32 != 0L) props.fileCrc32 else computeFileCrc32(newPayload, buffer)

        val zip4j = ZipFile(origZip)
        val headers = zip4j.fileHeaders.filter { !it.isDirectory }
        var origMetadataText: String? = null
        val otherHeaders = headers.filter { h ->
            val norm = h.fileName.trimStart('/')
            when {
                norm.equals("payload.bin", ignoreCase = true) -> false
                norm.equals("payload_properties.txt", ignoreCase = true) -> false
                norm.equals("META-INF/com/android/metadata", ignoreCase = true) -> {
                    origMetadataText = zip4j.getInputStream(h).use { input ->
                        input.readBytes().toString(StandardCharsets.UTF_8)
                    }
                    false
                }
                else -> true
            }
        }

        val recordedOffsets = LinkedHashMap<String, Pair<Long, Long>>()
        var payloadDataOffset = 0L

        try {
            val countingOut = CountingOutputStream(
                BufferedOutputStream(FileOutputStream(outZip), FirmwareEngine.STREAM_BUFFER_SIZE)
            )
            ZipOutputStream(countingOut).use { zos ->
                // 1. Записываем вспомогательные файлы (care_map.txt, compatibility.zip, META-INF/... кроме metadata)
                val totalOther = otherHeaders.size.coerceAtLeast(1)
                otherHeaders.forEachIndexed { idx, header ->
                    val name = header.fileName
                    onProgress(
                        "Копирование $name в OTA ZIP…",
                        0.05f + (idx.toFloat() / totalOther.toFloat()) * 0.25f
                    )
                    val forceStore = shouldStoreEntry(name, header.compressionMethod)
                    if (forceStore) {
                        var size = header.uncompressedSize
                        var crc = header.crc
                        val needsRecompute = header.compressionMethod != CompressionMethod.STORE ||
                            size < 0L || (crc == 0L && size > 0L)
                        if (needsRecompute) {
                            if (entryTemp.exists()) entryTemp.delete()
                            val crc32 = CRC32()
                            var copied = 0L
                            zip4j.getInputStream(header).use { input ->
                                entryTemp.outputStream().use { tmpOut ->
                                    while (true) {
                                        val r = input.read(buffer)
                                        if (r <= 0) break
                                        tmpOut.write(buffer, 0, r)
                                        crc32.update(buffer, 0, r)
                                        copied += r.toLong()
                                    }
                                }
                            }
                            size = copied
                            crc = crc32.value
                            val ze = ZipEntry(name).apply {
                                method = ZipEntry.STORED
                                this.size = size
                                compressedSize = size
                                this.crc = crc
                            }
                            zos.putNextEntry(ze)
                            zos.flush()
                            val dataOff = countingOut.bytesWritten
                            entryTemp.inputStream().use { tmpIn ->
                                copyStream(tmpIn, zos, buffer)
                            }
                            zos.closeEntry()
                            if (entryTemp.exists()) entryTemp.delete()
                            recordedOffsets[name] = dataOff to size
                        } else {
                            val ze = ZipEntry(name).apply {
                                method = ZipEntry.STORED
                                this.size = size
                                compressedSize = size
                                this.crc = crc
                            }
                            zos.putNextEntry(ze)
                            zos.flush()
                            val dataOff = countingOut.bytesWritten
                            zip4j.getInputStream(header).use { input ->
                                copyStream(input, zos, buffer)
                            }
                            zos.closeEntry()
                            recordedOffsets[name] = dataOff to size
                        }
                    } else {
                        val ze = ZipEntry(name).apply {
                            method = ZipEntry.DEFLATED
                        }
                        zos.putNextEntry(ze)
                        zos.flush()
                        val dataOff = countingOut.bytesWritten
                        zip4j.getInputStream(header).use { input ->
                            copyStream(input, zos, buffer)
                        }
                        zos.closeEntry()
                        recordedOffsets[name] = dataOff to header.compressedSize.coerceAtLeast(0L)
                    }
                }

                // 2. Записываем payload.bin строго STORE
                val payloadSize = newPayload.length()
                val payloadEntry = ZipEntry("payload.bin").apply {
                    method = ZipEntry.STORED
                    size = payloadSize
                    compressedSize = payloadSize
                    crc = payloadCrc
                }
                zos.putNextEntry(payloadEntry)
                zos.flush()
                payloadDataOffset = countingOut.bytesWritten
                var payloadCopied = 0L
                newPayload.inputStream().use { pIn ->
                    while (true) {
                        val r = pIn.read(buffer)
                        if (r <= 0) break
                        zos.write(buffer, 0, r)
                        payloadCopied += r.toLong()
                        val frac = (payloadCopied.toFloat() / payloadSize.coerceAtLeast(1L).toFloat()).coerceIn(0f, 1f)
                        onProgress("Запись payload.bin (STORE, ${(frac * 100).toInt()}%)…", 0.30f + frac * 0.65f)
                    }
                }
                zos.closeEntry()
                recordedOffsets["payload.bin"] = payloadDataOffset to payloadSize

                // 3. Записываем payload_properties.txt строго STORE
                val propCrc = CRC32().apply { update(propBytes) }.value
                val propsEntry = ZipEntry("payload_properties.txt").apply {
                    method = ZipEntry.STORED
                    size = propBytes.size.toLong()
                    compressedSize = propBytes.size.toLong()
                    crc = propCrc
                }
                zos.putNextEntry(propsEntry)
                zos.flush()
                val propsDataOffset = countingOut.bytesWritten
                zos.write(propBytes)
                zos.closeEntry()
                recordedOffsets["payload_properties.txt"] = propsDataOffset to propBytes.size.toLong()

                // 4. Записываем META-INF/com/android/metadata ПОСЛЕДНИМ (STORE), чтобы все смещения выше были 100% точными
                origMetadataText?.let { rawMeta ->
                    onProgress("Обновление META-INF/com/android/metadata (STORE)…", 0.96f)
                    val updatedMeta = updateOtaMetadataText(
                        originalText = rawMeta,
                        recordedOffsets = recordedOffsets,
                        payloadDataOffset = payloadDataOffset,
                        metadataSize = props.metadataSize
                    )
                    val metaBytes = updatedMeta.toByteArray(StandardCharsets.UTF_8)
                    val metaCrc = CRC32().apply { update(metaBytes) }.value
                    val metaEntry = ZipEntry("META-INF/com/android/metadata").apply {
                        method = ZipEntry.STORED
                        size = metaBytes.size.toLong()
                        compressedSize = metaBytes.size.toLong()
                        crc = metaCrc
                    }
                    zos.putNextEntry(metaEntry)
                    zos.flush()
                    zos.write(metaBytes)
                    zos.closeEntry()
                }
                zos.finish()
            }
            onProgress("Архив OTA ZIP пересобран", 1f)
        } finally {
            runCatching { if (entryTemp.exists()) entryTemp.delete() }
        }
    }

    internal fun updateOtaMetadataText(
        originalText: String,
        recordedOffsets: Map<String, Pair<Long, Long>>,
        payloadDataOffset: Long,
        metadataSize: Long
    ): String {
        val lineSep = if (originalText.contains("\r\n")) "\r\n" else "\n"
        val hadTrailingNewline = originalText.endsWith("\n")
        val lines = originalText.split(Regex("\\r?\\n")).toMutableList()
        if (hadTrailingNewline && lines.isNotEmpty() && lines.last().isEmpty()) {
            lines.removeAt(lines.lastIndex)
        }

        fun lookupEntry(tokenName: String): Pair<Long, Long>? {
            if (tokenName == "payload_metadata.bin") {
                return payloadDataOffset to metadataSize
            }
            recordedOffsets[tokenName]?.let { return it }
            return recordedOffsets.entries.firstOrNull {
                it.key.substringAfterLast('/').equals(tokenName, ignoreCase = true)
            }?.value
        }

        val propLineIdx = lines.indexOfFirst { it.startsWith("ota-streaming-property-files=") }
        val updatedPropertyValue: String = if (propLineIdx >= 0) {
            val rawVal = lines[propLineIdx].substringAfter("ota-streaming-property-files=")
            val tokens = rawVal.split(',').map { it.trim() }.filter { it.isNotEmpty() }
            val updatedTokens = LinkedHashMap<String, Pair<Long, Long>>()
            for (tok in tokens) {
                val parts = tok.split(':')
                val name = parts.getOrNull(0)?.trim().orEmpty()
                if (name.isEmpty()) continue
                val resolved = lookupEntry(name)
                if (resolved != null) {
                    updatedTokens[name] = resolved
                } else if (parts.size >= 3) {
                    val off = parts[1].toLongOrNull() ?: 0L
                    val sz = parts[2].toLongOrNull() ?: 0L
                    updatedTokens[name] = off to sz
                }
            }
            // Гарантируем наличие ключевых потоковых файлов
            if ("payload_metadata.bin" !in updatedTokens) {
                updatedTokens["payload_metadata.bin"] = payloadDataOffset to metadataSize
            }
            listOf("payload.bin", "payload_properties.txt", "care_map.txt", "compatibility.zip").forEach { reqName ->
                if (reqName !in updatedTokens) {
                    lookupEntry(reqName)?.let { updatedTokens[reqName] = it }
                }
            }
            updatedTokens.entries.joinToString(",") { (k, v) -> "$k:${v.first}:${v.second}" }
        } else {
            val defaultTokens = mutableListOf<String>()
            defaultTokens.add("payload_metadata.bin:$payloadDataOffset:$metadataSize")
            listOf("payload.bin", "payload_properties.txt", "care_map.txt", "compatibility.zip").forEach { reqName ->
                lookupEntry(reqName)?.let { defaultTokens.add("$reqName:${it.first}:${it.second}") }
            }
            defaultTokens.joinToString(",")
        }

        val newPropLine = "ota-streaming-property-files=$updatedPropertyValue"
        if (propLineIdx >= 0) {
            lines[propLineIdx] = newPropLine
        } else {
            lines.add(newPropLine)
        }

        val joined = lines.joinToString(lineSep)
        return if (hadTrailingNewline) joined + lineSep else joined
    }

    private fun shouldStoreEntry(fileName: String, origMethod: CompressionMethod): Boolean {
        val norm = fileName.trimStart('/')
        val base = norm.substringAfterLast('/').lowercase(Locale.US)
        if (norm in STREAMING_STORE_NAMES || base in STREAMING_STORE_NAMES) return true
        return origMethod == CompressionMethod.STORE
    }

    // ==================== Protobuf Wire Parsing / Serialization ====================

    private data class CrAuHeaderRead(
        val version: Long,
        val manifestSize: Long,
        val metadataSignatureSize: Int,
        val dataOffset: Long,
        val manifestBytes: ByteArray
    )

    private data class RawProtoField(
        val fieldNumber: Int,
        val wireType: Int,
        val rawFieldBytes: ByteArray
    )

    private class EditableOperation(
        var typeCode: Int,
        var dataOffset: Long,
        var dataLength: Long,
        var hasDataOffset: Boolean,
        var hasDataLength: Boolean,
        val dstExtents: List<PayloadExtent>,
        var dataSha256: ByteArray?,
        val hadDataSha256: Boolean,
        val rawFields: List<RawProtoField>
    )

    private class EditablePartition(
        var name: String,
        var newSize: Long,
        var newHash: ByteArray?,
        var hasNewPartitionInfo: Boolean,
        val operations: List<EditableOperation>,
        val rawFields: List<RawProtoField>
    )

    private class EditableManifest(
        val blockSize: Int,
        val partitions: List<EditablePartition>,
        val rawFields: List<RawProtoField>
    )

    private fun readCrAuManifest(payloadFile: File): CrAuHeaderRead {
        return RandomAccessFile(payloadFile, "r").use { raf ->
            val fileLen = raf.length()
            val magic = ByteArray(4)
            raf.seek(0L)
            raf.readFully(magic)
            require(magic.contentEquals(CRAU_MAGIC)) {
                "Файл не является контейнером CrAU (payload.bin)"
            }
            val headerTail = ByteArray(20)
            val tailNeed = if (fileLen >= 24L) 20 else 16
            raf.readFully(headerTail, 0, tailNeed)

            val version = readUInt64BE(headerTail, 0)
            val manifestSize = readUInt64BE(headerTail, 8)
            val metadataSigSize: Int
            val manifestOffset: Long
            if (version >= 2L) {
                require(tailNeed >= 20) { "Повреждённый заголовок CrAU v2" }
                metadataSigSize = readUInt32BE(headerTail, 16).toInt().coerceAtLeast(0)
                manifestOffset = 24L
            } else {
                metadataSigSize = 0
                manifestOffset = 20L
            }
            require(manifestSize in 1L..MAX_MANIFEST_BYTES) {
                "Некорректный размер манифеста CrAU: $manifestSize"
            }
            val dataOffset = manifestOffset + manifestSize + metadataSigSize.toLong()
            require(dataOffset <= fileLen) {
                "Манифест CrAU выходит за границы файла"
            }
            val manifestBytes = ByteArray(manifestSize.toInt())
            raf.seek(manifestOffset)
            raf.readFully(manifestBytes)
            CrAuHeaderRead(
                version = version,
                manifestSize = manifestSize,
                metadataSignatureSize = metadataSigSize,
                dataOffset = dataOffset,
                manifestBytes = manifestBytes
            )
        }
    }

    private fun parseRawFields(buf: ByteArray, start: Int = 0, end: Int = buf.size): List<RawProtoField> {
        val fields = mutableListOf<RawProtoField>()
        val r = WireCursor(buf, start, end)
        while (!r.isAtEnd()) {
            val fieldStart = r.pos
            val tag = r.readVarint32()
            val fieldNum = tag ushr 3
            val wireType = tag and 0x07
            when (wireType) {
                0 -> r.readVarint64()
                1 -> r.skip(8)
                2 -> {
                    val len = r.readVarint32()
                    r.skip(len)
                }
                5 -> r.skip(4)
                else -> error("Неподдерживаемый Protobuf wireType=$wireType (field=$fieldNum)")
            }
            val raw = buf.copyOfRange(fieldStart, r.pos)
            fields.add(RawProtoField(fieldNum, wireType, raw))
        }
        return fields
    }

    private fun extractLengthDelimitedContent(rawField: ByteArray): ByteArray {
        val r = WireCursor(rawField, 0, rawField.size)
        r.readVarint32() // tag
        val len = r.readVarint32()
        return rawField.copyOfRange(r.pos, r.pos + len)
    }

    private fun readVarintValueFromField(rawField: ByteArray): Long {
        val r = WireCursor(rawField, 0, rawField.size)
        r.readVarint32() // tag
        return r.readVarint64()
    }

    private fun parseEditableManifest(manifestBytes: ByteArray): EditableManifest {
        val topFields = parseRawFields(manifestBytes)
        var blockSize = 4096
        val partitions = mutableListOf<EditablePartition>()

        for (f in topFields) {
            when {
                f.fieldNumber == 3 && f.wireType == 0 -> {
                    val parsed = readVarintValueFromField(f.rawFieldBytes).toInt()
                    if (parsed > 0) blockSize = parsed
                }
                f.fieldNumber == 13 && f.wireType == 2 -> {
                    val partBytes = extractLengthDelimitedContent(f.rawFieldBytes)
                    partitions.add(parseEditablePartition(partBytes))
                }
            }
        }
        return EditableManifest(
            blockSize = blockSize,
            partitions = partitions,
            rawFields = topFields
        )
    }

    private fun parseEditablePartition(bytes: ByteArray): EditablePartition {
        val fields = parseRawFields(bytes)
        var name = ""
        var newSize = 0L
        var newHash: ByteArray? = null
        var hasNewPartitionInfo = false
        val operations = mutableListOf<EditableOperation>()

        for (f in fields) {
            when {
                f.fieldNumber == 1 && f.wireType == 2 -> {
                    name = String(extractLengthDelimitedContent(f.rawFieldBytes), StandardCharsets.UTF_8)
                }
                f.fieldNumber == 7 && f.wireType == 2 -> {
                    hasNewPartitionInfo = true
                    val infoBytes = extractLengthDelimitedContent(f.rawFieldBytes)
                    val infoFields = parseRawFields(infoBytes)
                    for (inf in infoFields) {
                        when {
                            inf.fieldNumber == 1 && inf.wireType == 0 ->
                                newSize = readVarintValueFromField(inf.rawFieldBytes)
                            inf.fieldNumber == 2 && inf.wireType == 2 ->
                                newHash = extractLengthDelimitedContent(inf.rawFieldBytes)
                        }
                    }
                }
                f.fieldNumber == 8 && f.wireType == 2 -> {
                    val opBytes = extractLengthDelimitedContent(f.rawFieldBytes)
                    operations.add(parseEditableOperation(opBytes))
                }
            }
        }

        return EditablePartition(
            name = name.ifBlank { "partition" },
            newSize = newSize,
            newHash = newHash,
            hasNewPartitionInfo = hasNewPartitionInfo,
            operations = operations,
            rawFields = fields
        )
    }

    private fun parseEditableOperation(bytes: ByteArray): EditableOperation {
        val fields = parseRawFields(bytes)
        var typeCode = 0
        var dataOffset = 0L
        var dataLength = 0L
        var hasDataOffset = false
        var hasDataLength = false
        val extents = mutableListOf<PayloadExtent>()
        var dataSha256: ByteArray? = null
        var hadDataSha256 = false

        for (f in fields) {
            when {
                f.fieldNumber == 1 && f.wireType == 0 ->
                    typeCode = readVarintValueFromField(f.rawFieldBytes).toInt()
                f.fieldNumber == 2 && f.wireType == 0 -> {
                    hasDataOffset = true
                    dataOffset = readVarintValueFromField(f.rawFieldBytes)
                }
                f.fieldNumber == 3 && f.wireType == 0 -> {
                    hasDataLength = true
                    dataLength = readVarintValueFromField(f.rawFieldBytes)
                }
                f.fieldNumber == 6 && f.wireType == 2 -> {
                    val extBytes = extractLengthDelimitedContent(f.rawFieldBytes)
                    val extFields = parseRawFields(extBytes)
                    var startBlock = 0L
                    var numBlocks = 0L
                    for (ef in extFields) {
                        when {
                            ef.fieldNumber == 1 && ef.wireType == 0 ->
                                startBlock = readVarintValueFromField(ef.rawFieldBytes)
                            ef.fieldNumber == 2 && ef.wireType == 0 ->
                                numBlocks = readVarintValueFromField(ef.rawFieldBytes)
                        }
                    }
                    extents.add(PayloadExtent(startBlock = startBlock, numBlocks = numBlocks))
                }
                f.fieldNumber == 8 && f.wireType == 2 -> {
                    hadDataSha256 = true
                    dataSha256 = extractLengthDelimitedContent(f.rawFieldBytes)
                }
            }
        }

        return EditableOperation(
            typeCode = typeCode,
            dataOffset = dataOffset,
            dataLength = dataLength,
            hasDataOffset = hasDataOffset,
            hasDataLength = hasDataLength,
            dstExtents = extents,
            dataSha256 = dataSha256,
            hadDataSha256 = hadDataSha256,
            rawFields = fields
        )
    }

    private fun serializeEditableManifest(manifest: EditableManifest): ByteArray {
        val out = ByteArrayOutputStream(maxOf(4096, manifest.partitions.size * 512))
        var partIdx = 0
        for (f in manifest.rawFields) {
            when {
                // Обнуляем signatures_offset (4) и signatures_size (5), чтобы не было рассинхрона подписи
                (f.fieldNumber == 4 || f.fieldNumber == 5) && f.wireType == 0 -> Unit
                f.fieldNumber == 13 && f.wireType == 2 -> {
                    val part = manifest.partitions[partIdx++]
                    val serializedPart = serializeEditablePartition(part)
                    writeLengthDelimitedField(out, 13, serializedPart)
                }
                else -> out.write(f.rawFieldBytes)
            }
        }
        return out.toByteArray()
    }

    private fun serializeEditablePartition(part: EditablePartition): ByteArray {
        val out = ByteArrayOutputStream(maxOf(512, part.operations.size * 32))
        var opIdx = 0
        var wroteInfo = false
        for (f in part.rawFields) {
            when {
                f.fieldNumber == 7 && f.wireType == 2 -> {
                    val origInfoFields = parseRawFields(extractLengthDelimitedContent(f.rawFieldBytes))
                    val infoBytes = serializePartitionInfo(part.newSize, part.newHash, origInfoFields)
                    writeLengthDelimitedField(out, 7, infoBytes)
                    wroteInfo = true
                }
                f.fieldNumber == 8 && f.wireType == 2 -> {
                    val op = part.operations[opIdx++]
                    writeLengthDelimitedField(out, 8, serializeEditableOperation(op))
                }
                else -> out.write(f.rawFieldBytes)
            }
        }
        if (!wroteInfo && part.hasNewPartitionInfo) {
            val infoBytes = serializePartitionInfo(part.newSize, part.newHash, emptyList())
            writeLengthDelimitedField(out, 7, infoBytes)
        }
        return out.toByteArray()
    }

    private fun serializePartitionInfo(
        size: Long,
        hash: ByteArray?,
        origFields: List<RawProtoField>
    ): ByteArray {
        val out = ByteArrayOutputStream(64)
        var wroteSize = false
        var wroteHash = false
        for (f in origFields) {
            when {
                f.fieldNumber == 1 && f.wireType == 0 -> {
                    writeVarintField(out, 1, size)
                    wroteSize = true
                }
                f.fieldNumber == 2 && f.wireType == 2 -> {
                    if (hash != null) {
                        writeLengthDelimitedField(out, 2, hash)
                    } else {
                        out.write(f.rawFieldBytes)
                    }
                    wroteHash = true
                }
                else -> out.write(f.rawFieldBytes)
            }
        }
        if (!wroteSize) writeVarintField(out, 1, size)
        if (!wroteHash && hash != null) writeLengthDelimitedField(out, 2, hash)
        return out.toByteArray()
    }

    private fun serializeEditableOperation(op: EditableOperation): ByteArray {
        val out = ByteArrayOutputStream(64)
        var wroteType = false
        var wroteOffset = false
        var wroteLength = false
        var wroteSha = false

        for (f in op.rawFields) {
            when {
                f.fieldNumber == 1 && f.wireType == 0 -> {
                    writeVarintField(out, 1, op.typeCode.toLong())
                    wroteType = true
                }
                f.fieldNumber == 2 && f.wireType == 0 -> {
                    if (op.hasDataOffset) writeVarintField(out, 2, op.dataOffset)
                    wroteOffset = true
                }
                f.fieldNumber == 3 && f.wireType == 0 -> {
                    if (op.hasDataLength) writeVarintField(out, 3, op.dataLength)
                    wroteLength = true
                }
                f.fieldNumber == 8 && f.wireType == 2 -> {
                    val sha = op.dataSha256
                    if (sha != null) writeLengthDelimitedField(out, 8, sha) else out.write(f.rawFieldBytes)
                    wroteSha = true
                }
                else -> out.write(f.rawFieldBytes)
            }
        }
        if (!wroteType) writeVarintField(out, 1, op.typeCode.toLong())
        if (!wroteOffset && op.hasDataOffset) writeVarintField(out, 2, op.dataOffset)
        if (!wroteLength && op.hasDataLength) writeVarintField(out, 3, op.dataLength)
        if (!wroteSha && op.dataSha256 != null) writeLengthDelimitedField(out, 8, op.dataSha256!!)
        return out.toByteArray()
    }

    private fun writeVarintField(out: ByteArrayOutputStream, fieldNumber: Int, value: Long) {
        writeRawVarint64(out, ((fieldNumber shl 3) or 0).toLong())
        writeRawVarint64(out, value)
    }

    private fun writeLengthDelimitedField(out: ByteArrayOutputStream, fieldNumber: Int, bytes: ByteArray) {
        writeRawVarint64(out, ((fieldNumber shl 3) or 2).toLong())
        writeRawVarint64(out, bytes.size.toLong())
        out.write(bytes)
    }

    private fun writeRawVarint64(out: ByteArrayOutputStream, v: Long) {
        var value = v
        while ((value and 0x7FL.inv()) != 0L) {
            out.write(((value.toInt() and 0x7F) or 0x80))
            value = value ushr 7
        }
        out.write(value.toInt() and 0x7F)
    }

    private class WireCursor(
        private val buf: ByteArray,
        start: Int,
        private val end: Int
    ) {
        var pos: Int = start
            private set

        fun isAtEnd(): Boolean = pos >= end

        fun readVarint32(): Int = readVarint64().toInt()

        fun readVarint64(): Long {
            var res = 0L
            var shift = 0
            while (shift < 64) {
                if (pos >= end) error("Неожиданный конец Protobuf")
                val b = buf[pos++].toInt() and 0xFF
                res = res or ((b and 0x7F).toLong() shl shift)
                if ((b and 0x80) == 0) return res
                shift += 7
            }
            error("Некорректный varint в Protobuf")
        }

        fun skip(len: Int) {
            require(len >= 0 && pos + len <= end) { "Protobuf field выходит за границы ($len)" }
            pos += len
        }
    }

    // ==================== Streaming I/O & Crypto Helpers ====================

    private fun streamExtentsFromImg(
        imgRaf: RandomAccessFile,
        extents: List<PayloadExtent>,
        blockSizeLong: Long,
        buffer: ByteArray,
        out: OutputStream
    ) {
        val imgLen = imgRaf.length()
        for (ext in extents) {
            var remaining = ext.numBlocks * blockSizeLong
            var diskPos = ext.startBlock * blockSizeLong
            while (remaining > 0L) {
                val chunk = minOf(remaining, buffer.size.toLong()).toInt()
                if (diskPos >= imgLen) {
                    java.util.Arrays.fill(buffer, 0, chunk, 0)
                    out.write(buffer, 0, chunk)
                    remaining -= chunk.toLong()
                    diskPos += chunk.toLong()
                } else {
                    val avail = minOf(chunk.toLong(), imgLen - diskPos).toInt()
                    imgRaf.seek(diskPos)
                    val read = readFullyUpTo(imgRaf, buffer, avail)
                    if (read > 0) {
                        out.write(buffer, 0, read)
                        remaining -= read.toLong()
                        diskPos += read.toLong()
                    } else {
                        java.util.Arrays.fill(buffer, 0, chunk, 0)
                        out.write(buffer, 0, chunk)
                        remaining -= chunk.toLong()
                        diskPos += chunk.toLong()
                    }
                }
            }
        }
    }

    private fun copyRangeFromRaf(
        raf: RandomAccessFile,
        offset: Long,
        length: Long,
        out: OutputStream,
        buffer: ByteArray
    ) {
        raf.seek(offset)
        var remaining = length
        while (remaining > 0L) {
            val toRead = minOf(remaining, buffer.size.toLong()).toInt()
            val r = raf.read(buffer, 0, toRead)
            if (r <= 0) break
            out.write(buffer, 0, r)
            remaining -= r.toLong()
        }
    }

    private fun copyStream(input: java.io.InputStream, output: OutputStream, buffer: ByteArray): Long {
        var total = 0L
        while (true) {
            val r = input.read(buffer)
            if (r <= 0) break
            output.write(buffer, 0, r)
            total += r.toLong()
        }
        return total
    }

    private fun computeFileSha256Bytes(
        file: File,
        onProgress: (Float) -> Unit = {}
    ): ByteArray {
        val digest = MessageDigest.getInstance("SHA-256")
        val buffer = ByteArray(FirmwareEngine.STREAM_BUFFER_SIZE)
        val total = file.length().coerceAtLeast(1L)
        var hashed = 0L
        file.inputStream().use { input ->
            while (true) {
                val r = input.read(buffer)
                if (r <= 0) break
                digest.update(buffer, 0, r)
                hashed += r.toLong()
                onProgress((hashed.toFloat() / total.toFloat()).coerceIn(0f, 1f))
            }
        }
        return digest.digest()
    }

    private fun computeFileCrc32(file: File, buffer: ByteArray): Long {
        val crc = CRC32()
        file.inputStream().use { input ->
            while (true) {
                val r = input.read(buffer)
                if (r <= 0) break
                crc.update(buffer, 0, r)
            }
        }
        return crc.value
    }

    private fun readFullyUpTo(raf: RandomAccessFile, buf: ByteArray, target: Int): Int {
        var total = 0
        while (total < target) {
            val r = raf.read(buf, total, target - total)
            if (r <= 0) break
            total += r
        }
        return total
    }

    private fun readUInt32BE(buf: ByteArray, offset: Int): Long {
        return ((buf[offset].toLong() and 0xFFL) shl 24) or
            ((buf[offset + 1].toLong() and 0xFFL) shl 16) or
            ((buf[offset + 2].toLong() and 0xFFL) shl 8) or
            (buf[offset + 3].toLong() and 0xFFL)
    }

    private fun readUInt64BE(buf: ByteArray, offset: Int): Long {
        var v = 0L
        for (i in 0 until 8) {
            v = (v shl 8) or (buf[offset + i].toLong() and 0xFFL)
        }
        return v
    }

    private fun writeUInt32BE(buf: ByteArray, offset: Int, value: Long) {
        buf[offset] = ((value ushr 24) and 0xFFL).toByte()
        buf[offset + 1] = ((value ushr 16) and 0xFFL).toByte()
        buf[offset + 2] = ((value ushr 8) and 0xFFL).toByte()
        buf[offset + 3] = (value and 0xFFL).toByte()
    }

    private fun writeUInt64BE(buf: ByteArray, offset: Int, value: Long) {
        for (i in 0 until 8) {
            buf[offset + i] = ((value ushr (56 - i * 8)) and 0xFFL).toByte()
        }
    }

    private class CountingOutputStream(private val delegate: OutputStream) : OutputStream() {
        var bytesWritten: Long = 0L
            private set

        override fun write(b: Int) {
            delegate.write(b)
            bytesWritten++
        }

        override fun write(b: ByteArray) {
            delegate.write(b)
            bytesWritten += b.size.toLong()
        }

        override fun write(b: ByteArray, off: Int, len: Int) {
            delegate.write(b, off, len)
            bytesWritten += len.toLong()
        }

        override fun flush() {
            delegate.flush()
        }

        override fun close() {
            delegate.close()
        }
    }

    fun encodeBase64(input: ByteArray): String {
        if (input.isEmpty()) return ""
        val table = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
        val sb = StringBuilder(((input.size + 2) / 3) * 4)
        var i = 0
        while (i < input.size) {
            val b0 = input[i].toInt() and 0xFF
            val hasB1 = i + 1 < input.size
            val hasB2 = i + 2 < input.size
            val b1 = if (hasB1) input[i + 1].toInt() and 0xFF else 0
            val b2 = if (hasB2) input[i + 2].toInt() and 0xFF else 0

            val triple = (b0 shl 16) or (b1 shl 8) or b2
            sb.append(table[(triple ushr 18) and 0x3F])
            sb.append(table[(triple ushr 12) and 0x3F])
            sb.append(if (hasB1) table[(triple ushr 6) and 0x3F] else '=')
            sb.append(if (hasB2) table[triple and 0x3F] else '=')
            i += 3
        }
        return sb.toString()
    }
}
