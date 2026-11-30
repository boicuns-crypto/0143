package com.example

import com.example.fwtool.PartCategory
import com.example.fwtool.PartClassifier
import com.example.fwtool.ZipArchiveHelper
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class ExampleUnitTest {

    @Test
    fun `extracts password hint from pass_XXX filename`() {
        assertEquals("123456", ZipArchiveHelper.extractPasswordHint("firmware_pass_123456.zip"))
        assertEquals("Admin99", ZipArchiveHelper.extractPasswordHint("headunit_PASS_Admin99_v2.zip"))
        assertNull(ZipArchiveHelper.extractPasswordHint("plain_firmware.zip"))
    }

    @Test
    fun `classifies bootloader os drivers apps and unknown samples`() {
        val uboot = byteArrayOf(0x27, 0x05, 0x19, 0x56, 0x00, 0x01)
        assertEquals(PartCategory.BOOTLOADER, PartClassifier.classifySample(uboot, uboot.size).category)

        val gpt = "EFI PART\u0000\u0000\u0001\u0000".toByteArray()
        assertEquals(PartCategory.BOOTLOADER, PartClassifier.classifySample(gpt, gpt.size).category)

        val androidBoot = "ANDROID!kernel_data".toByteArray()
        assertEquals(PartCategory.OS_KERNEL, PartClassifier.classifySample(androidBoot, androidBoot.size).category)

        val dtb = byteArrayOf(0xD0.toByte(), 0x0D, 0xFE.toByte(), 0xED.toByte(), 0x00)
        assertEquals(PartCategory.DRIVERS, PartClassifier.classifySample(dtb, dtb.size).category)

        val vendorDrivers = "path=/vendor/lib/modules/wifi.ko canbus_mcu".toByteArray()
        assertEquals(PartCategory.DRIVERS, PartClassifier.classifySample(vendorDrivers, vendorDrivers.size).category)

        val apkSample = "PK\u0003\u0004AndroidManifest.xml classes.dex".toByteArray()
        assertEquals(PartCategory.APPS, PartClassifier.classifySample(apkSample, apkSample.size).category)

        val elfSample = byteArrayOf(0x7F, 'E'.code.toByte(), 'L'.code.toByte(), 'F'.code.toByte(), 0x02)
        assertEquals(PartCategory.APPS, PartClassifier.classifySample(elfSample, elfSample.size).category)

        val raw = ByteArray(128) { 0x55 }
        assertEquals(PartCategory.DATA_UNKNOWN, PartClassifier.classifySample(raw, raw.size).category)
    }

    @Test
    fun `parses and validates DESA header structure and LE uint32 values`() {
        val tmpDir = kotlin.io.path.createTempDirectory("desa_test").toFile()
        try {
            val part0Payload = byteArrayOf(0x50, 0x4B, 0x03, 0x04, 0x14, 0x00, 0x00, 0x00)
            val part1Payload = byteArrayOf(0x27, 0x05, 0x19, 0x56, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66)
            val tableEnd = 0x0C + 2 * 16 // 0x2C
            val postBytes = byteArrayOf(0xDE.toByte(), 0xAD.toByte(), 0xBE.toByte(), 0xEF.toByte())
            val part0Offset = tableEnd + 4 // 0x30
            val part1Offset = part0Offset + part0Payload.size // 0x38
            val totalSize = part1Offset + part1Payload.size

            val image = ByteArray(totalSize)
            "DESA".toByteArray().copyInto(image, 0)
            putUInt32LE(image, 4, 2L) // partCount
            putUInt32LE(image, 8, 5L) // version
            // Entry 0
            putUInt32LE(image, 0x0C, 1L)
            putUInt32LE(image, 0x10, 0x10L)
            putUInt32LE(image, 0x14, part0Offset.toLong())
            putUInt32LE(image, 0x18, part0Payload.size.toLong())
            // Entry 1
            putUInt32LE(image, 0x1C, 2L)
            putUInt32LE(image, 0x20, 0x20L)
            putUInt32LE(image, 0x24, part1Offset.toLong())
            putUInt32LE(image, 0x28, part1Payload.size.toLong())

            postBytes.copyInto(image, tableEnd)
            part0Payload.copyInto(image, part0Offset)
            part1Payload.copyInto(image, part1Offset)

            val file = java.io.File(tmpDir, "desa.bin").apply { writeBytes(image) }
            val info = com.example.fwtool.FirmwareEngine.parseDesaInfoIfPresent(file)!!
            assertEquals(2L, info.partCount)
            assertEquals(5L, info.version)
            assertEquals(0x2CL, info.postTableOffset)
            assertEquals("DE AD BE EF", info.postTableHex)
            assertEquals("desa_part_0.zip", info.entries[0].fileName)
            assertEquals("desa_part_1.bin", info.entries[1].fileName)
            assertEquals(part1Offset.toLong(), info.entries[1].offset)
            assertEquals(part1Payload.size.toLong(), info.entries[1].size)
        } finally {
            tmpDir.deleteRecursively()
        }
    }

    @Test
    fun `inspects embedded zip section via RandomAccessFile and previews text entry`() {
        val tmpDir = kotlin.io.path.createTempDirectory("zip_section_test").toFile()
        try {
            val zipBytes = java.io.ByteArrayOutputStream().use { baos ->
                java.util.zip.ZipOutputStream(baos).use { zos ->
                    zos.putNextEntry(java.util.zip.ZipEntry("META-INF/checksum.md5"))
                    zos.write("d41d8cd98f00b204e9800998ecf8427e  system.img\n".toByteArray())
                    zos.closeEntry()
                    zos.putNextEntry(java.util.zip.ZipEntry("update.sh"))
                    zos.write("#!/bin/sh\necho ok\n".toByteArray())
                    zos.closeEntry()
                }
                baos.toByteArray()
            }

            // Помещаем ZIP по смещению 64 внутри бинарника
            val padded = ByteArray(64 + zipBytes.size + 32)
            zipBytes.copyInto(padded, 64)
            val containerFile = java.io.File(tmpDir, "container.bin").apply { writeBytes(padded) }

            val entries = java.io.RandomAccessFile(containerFile, "r").use { raf ->
                com.example.fwtool.ZipSectionReader.listEntries(raf, 64L, zipBytes.size.toLong())
            }
            assertEquals(2, entries.size)
            assertEquals("Контрольная сумма", entries[0].roleHint)
            assertEquals("Скрипт установки", entries[1].roleHint)

            val preview = com.example.fwtool.ZipSectionReader.readEntryPreview(
                sourceFile = containerFile,
                baseOffset = 64L,
                sectionSize = zipBytes.size.toLong(),
                entry = entries[0]
            )
            assertEquals("d41d8cd98f00b204e9800998ecf8427e  system.img\n", preview.textContent)
            org.junit.Assert.assertTrue(preview.hexRows.isNotEmpty())

            val cls = com.example.fwtool.PartClassifier.classifyZipEntries(entries)
            assertEquals(com.example.fwtool.PartRisk.CAUTION, cls.risk)
        } finally {
            tmpDir.deleteRecursively()
        }
    }

    @Test
    fun `classifies zip containing cert or sign files as critical bootloader signature`() {
        val tmpDir = kotlin.io.path.createTempDirectory("sig_zip_test").toFile()
        try {
            val zipFile = java.io.File(tmpDir, "signed.zip")
            java.util.zip.ZipOutputStream(zipFile.outputStream()).use { zos ->
                zos.putNextEntry(java.util.zip.ZipEntry("cert"))
                zos.write(byteArrayOf(0x30, 0x82.toByte(), 0x01, 0x0A))
                zos.closeEntry()
                zos.putNextEntry(java.util.zip.ZipEntry("sign"))
                zos.write(byteArrayOf(0xAA.toByte(), 0xBB.toByte(), 0xCC.toByte(), 0xDD.toByte()))
                zos.closeEntry()
            }
            val entries = com.example.fwtool.ZipSectionReader.listEntriesFromPartFile(zipFile)
            assertEquals(2, entries.size)
            assertEquals("Цифровая подпись / сертификат", entries[0].roleHint)
            assertEquals("Цифровая подпись / сертификат", entries[1].roleHint)

            val cls = com.example.fwtool.PartClassifier.classifyZipEntries(entries)
            assertEquals(PartCategory.BOOTLOADER, cls.category)
            assertEquals("Загрузчик / Подпись", cls.category.displayName)
            assertEquals(com.example.fwtool.PartRisk.CRITICAL, cls.risk)
            assertEquals(
                "Содержит криптографическую подпись и сертификат производителя. Изменение прошивки без приватного ключа нарушит проверку подписи.",
                cls.summary
            )
        } finally {
            tmpDir.deleteRecursively()
        }
    }

    @Test
    fun `inspects nested tar gz archive and previews entries`() {
        val tmpDir = kotlin.io.path.createTempDirectory("nested_tar_gz_test").toFile()
        try {
            val tarFile = java.io.File(tmpDir, "inner.tar")
            val payload = "hello-from-tar\n".toByteArray()
            val header = ByteArray(512)
            "config.cfg".toByteArray().copyInto(header, 0)
            "%07o\u0000".format(java.util.Locale.US, 0b110100100).toByteArray().copyInto(header, 100)
            "%07o\u0000".format(java.util.Locale.US, 0).toByteArray().copyInto(header, 108)
            "%07o\u0000".format(java.util.Locale.US, 0).toByteArray().copyInto(header, 116)
            "%011o\u0000".format(java.util.Locale.US, payload.size).toByteArray().copyInto(header, 124)
            "00000000000\u0000".toByteArray().copyInto(header, 136)
            header[156] = '0'.code.toByte()
            "ustar".toByteArray().copyInto(header, 257)
            tarFile.outputStream().use { out ->
                out.write(header)
                out.write(payload)
                val pad = 512 - (payload.size % 512)
                if (pad in 1 until 512) out.write(ByteArray(pad))
                out.write(ByteArray(1024))
            }

            val tarGzFile = java.io.File(tmpDir, "inner.tar.gz")
            java.util.zip.GZIPOutputStream(tarGzFile.outputStream()).use { gz ->
                tarFile.inputStream().use { it.copyTo(gz) }
            }

            val (gzType, gzEntries) = com.example.fwtool.ZipSectionReader.inspectArchiveFile(tarGzFile, "inner.tar.gz")
            assertEquals(com.example.fwtool.ArchiveContainerType.GZIP, gzType)
            assertEquals(1, gzEntries.size)
            assertEquals("inner.tar", gzEntries[0].displayName)
            org.junit.Assert.assertTrue(gzEntries[0].isNestedArchive)

            val extractedTar = java.io.File(tmpDir, "extracted.tar")
            com.example.fwtool.ZipSectionReader.extractEntryToTempFile(
                sourceFile = tarGzFile,
                baseOffset = 0L,
                sectionSize = tarGzFile.length(),
                entry = gzEntries[0],
                destFile = extractedTar
            )

            val (tarType, tarEntries) = com.example.fwtool.ZipSectionReader.inspectArchiveFile(extractedTar, "inner.tar")
            assertEquals(com.example.fwtool.ArchiveContainerType.TAR, tarType)
            assertEquals(1, tarEntries.size)
            assertEquals("config.cfg", tarEntries[0].displayName)

            val preview = com.example.fwtool.ZipSectionReader.readEntryPreview(
                sourceFile = extractedTar,
                baseOffset = 0L,
                sectionSize = extractedTar.length(),
                entry = tarEntries[0]
            )
            assertEquals("hello-from-tar\n", preview.textContent)
            org.junit.Assert.assertTrue(preview.hexRows.isNotEmpty())
        } finally {
            tmpDir.deleteRecursively()
        }
    }

    @Test
    fun `deepScanFileRange discovers embedded images and classifies categories`() {
        val tmpDir = kotlin.io.path.createTempDirectory("deep_scan_test").toFile()
        try {
            val section = ByteArray(16 * 1024)
            // 0x0200: Android Boot
            "ANDROID!".toByteArray().copyInto(section, 0x0200)
            // 0x1000: Device Tree (DTB)
            byteArrayOf(0xD0.toByte(), 0x0D, 0xFE.toByte(), 0xED.toByte()).copyInto(section, 0x1000)
            // 0x2000: ELF Binary
            byteArrayOf(0x7F, 'E'.code.toByte(), 'L'.code.toByte(), 'F'.code.toByte(), 0x02).copyInto(section, 0x2000)
            // 0x3000: Valid EXT4 superblock at +0x400 (+0x438 magic 0x53 0xEF)
            putUInt32LE(section, 0x3400 + 0x00, 1024L) // inodes
            putUInt32LE(section, 0x3400 + 0x04, 4096L) // blocks
            putUInt32LE(section, 0x3400 + 0x18, 2L)    // log block size (4K)
            section[0x3400 + 0x38] = 0x53
            section[0x3400 + 0x39] = 0xEF.toByte()
            putUInt32LE(section, 0x3400 + 0x4C, 1L)    // rev level

            val binFile = java.io.File(tmpDir, "section.bin").apply { writeBytes(section) }
            val hits = com.example.fwtool.FirmwareEngine.deepScanFileRange(
                file = binFile,
                scanStart = 0L,
                scanLength = binFile.length(),
                baseAbsoluteOffset = 0x10000L
            )

            assertEquals(4, hits.size)
            assertEquals("Android Boot", hits[0].signatureType)
            assertEquals(PartCategory.OS_KERNEL, hits[0].classification.category)
            assertEquals(0x10200L, hits[0].absoluteOffset)

            assertEquals("Device Tree (DTB)", hits[1].signatureType)
            assertEquals(PartCategory.DRIVERS, hits[1].classification.category)

            assertEquals("ELF Binary", hits[2].signatureType)
            assertEquals(PartCategory.APPS, hits[2].classification.category)

            assertEquals("EXT4", hits[3].signatureType)
            assertEquals(PartCategory.OS_KERNEL, hits[3].classification.category)
        } finally {
            tmpDir.deleteRecursively()
        }
    }

    @Test
    fun `parses CrAU v2 manifest and extracts partitions with REPLACE BZ XZ ZERO and SHA256 verification`() {
        val tmpDir = kotlin.io.path.createTempDirectory("crau_test").toFile()
        try {
            val blockSize = 4096
            val bootBlock0 = ByteArray(blockSize) { i -> ((i * 7) and 0xFF).toByte() }
            val bootBlock1 = ByteArray(blockSize) { i -> ((i * 13 + 5) and 0xFF).toByte() }
            val expectedBoot = bootBlock0 + bootBlock1
            val bootSha256 = sha256Bytes(expectedBoot)

            val sysBlock0 = ByteArray(blockSize) { i -> ((i * 3 + 11) and 0xFF).toByte() }
            val sysBlock1 = ByteArray(blockSize) // ZERO
            val expectedSystem = sysBlock0 + sysBlock1
            val systemSha256 = sha256Bytes(expectedSystem)

            // Compress bootBlock1 via BZip2 and sysBlock0 via XZ
            val bzCompressed = java.io.ByteArrayOutputStream().use { baos ->
                org.apache.commons.compress.compressors.bzip2.BZip2CompressorOutputStream(baos).use { bz ->
                    bz.write(bootBlock1)
                }
                baos.toByteArray()
            }
            val xzCompressed = java.io.ByteArrayOutputStream().use { baos ->
                org.tukaani.xz.XZOutputStream(baos, org.tukaani.xz.LZMA2Options(1)).use { xz ->
                    xz.write(sysBlock0)
                }
                baos.toByteArray()
            }

            // Concatenate payload data blobs
            val dataStream = java.io.ByteArrayOutputStream()
            val bootOp0Offset = 0L
            dataStream.write(bootBlock0)
            val bootOp1Offset = dataStream.size().toLong()
            dataStream.write(bzCompressed)
            val sysOp0Offset = dataStream.size().toLong()
            dataStream.write(xzCompressed)
            val dataBytes = dataStream.toByteArray()

            // Encode DeltaArchiveManifest protobuf
            val bootProto = encodePartitionUpdate(
                name = "boot",
                size = expectedBoot.size.toLong(),
                sha256 = bootSha256,
                operations = listOf(
                    encodeInstallOp(0, bootOp0Offset, bootBlock0.size.toLong(), listOf(0L to 1L)),
                    encodeInstallOp(1, bootOp1Offset, bzCompressed.size.toLong(), listOf(1L to 1L))
                )
            )
            val systemProto = encodePartitionUpdate(
                name = "system",
                size = expectedSystem.size.toLong(),
                sha256 = systemSha256,
                operations = listOf(
                    encodeInstallOp(8, sysOp0Offset, xzCompressed.size.toLong(), listOf(0L to 1L)),
                    encodeInstallOp(6, 0L, 0L, listOf(1L to 1L))
                )
            )
            val vendorProto = encodePartitionUpdate(
                name = "vendor",
                size = 4096L,
                sha256 = ByteArray(32),
                operations = listOf(encodeInstallOp(6, 0L, 0L, listOf(0L to 1L)))
            )
            val vbmetaProto = encodePartitionUpdate(
                name = "vbmeta",
                size = 4096L,
                sha256 = ByteArray(32),
                operations = listOf(encodeInstallOp(6, 0L, 0L, listOf(0L to 1L)))
            )

            val manifestBytes = java.io.ByteArrayOutputStream().use { m ->
                writeProtoVarintField(m, 3, blockSize.toLong()) // block_size = 4096
                writeProtoBytesField(m, 13, bootProto)
                writeProtoBytesField(m, 13, systemProto)
                writeProtoBytesField(m, 13, vendorProto)
                writeProtoBytesField(m, 13, vbmetaProto)
                m.toByteArray()
            }

            val metadataSigSize = 8
            val metadataSigBytes = ByteArray(metadataSigSize) { 0x5A }

            val payloadFile = java.io.File(tmpDir, "payload.bin")
            payloadFile.outputStream().use { out ->
                out.write("CrAU".toByteArray())
                writeUInt64BE(out, 2L) // version = 2
                writeUInt64BE(out, manifestBytes.size.toLong())
                writeUInt32BE(out, metadataSigSize.toLong())
                out.write(manifestBytes)
                out.write(metadataSigBytes)
                out.write(dataBytes)
            }

            val info = com.example.fwtool.PayloadEngine.parseManifestIfPresent(payloadFile)!!
            assertEquals(2L, info.fileFormatVersion)
            assertEquals(manifestBytes.size.toLong(), info.manifestSize)
            assertEquals(metadataSigSize, info.metadataSignatureSize)
            assertEquals(24L + manifestBytes.size + metadataSigSize, info.dataOffset)
            assertEquals(4096, info.blockSize)
            assertEquals(4, info.partitions.size)

            val bootPart = info.partitions[0]
            val systemPart = info.partitions[1]
            val vendorPart = info.partitions[2]
            val vbmetaPart = info.partitions[3]

            assertEquals("boot", bootPart.name)
            assertEquals("boot.img", bootPart.imgFileName)
            assertEquals(PartCategory.OS_KERNEL, bootPart.category)
            assertEquals(PartCategory.OS_KERNEL, systemPart.category)
            assertEquals(PartCategory.DRIVERS, vendorPart.category)
            assertEquals(PartCategory.BOOTLOADER, vbmetaPart.category)
            assertEquals(com.example.fwtool.PartRisk.CRITICAL, vbmetaPart.risk)

            val outBootFile = java.io.File(tmpDir, "boot.img")
            val bootRes = com.example.fwtool.PayloadEngine.extractPartitionToFile(
                payloadFile = payloadFile,
                dataOffset = info.dataOffset,
                partition = bootPart,
                blockSize = info.blockSize,
                outImgFile = outBootFile
            )
            assertEquals(true, bootRes.sha256Matched)
            assertEquals(expectedBoot.size.toLong(), bootRes.bytesWritten)
            org.junit.Assert.assertArrayEquals(expectedBoot, outBootFile.readBytes())

            val outSystemFile = java.io.File(tmpDir, "system.img")
            val sysRes = com.example.fwtool.PayloadEngine.extractPartitionToFile(
                payloadFile = payloadFile,
                dataOffset = info.dataOffset,
                partition = systemPart,
                blockSize = info.blockSize,
                outImgFile = outSystemFile
            )
            assertEquals(true, sysRes.sha256Matched)
            assertEquals(expectedSystem.size.toLong(), sysRes.bytesWritten)
            org.junit.Assert.assertArrayEquals(expectedSystem, outSystemFile.readBytes())
        } finally {
            tmpDir.deleteRecursively()
        }
    }

    private fun sha256Bytes(data: ByteArray): ByteArray =
        java.security.MessageDigest.getInstance("SHA-256").digest(data)

    private fun encodePartitionUpdate(
        name: String,
        size: Long,
        sha256: ByteArray,
        operations: List<ByteArray>
    ): ByteArray {
        val partInfo = java.io.ByteArrayOutputStream().use { pi ->
            writeProtoVarintField(pi, 1, size)
            writeProtoBytesField(pi, 2, sha256)
            pi.toByteArray()
        }
        return java.io.ByteArrayOutputStream().use { pu ->
            writeProtoBytesField(pu, 1, name.toByteArray())
            writeProtoBytesField(pu, 7, partInfo)
            operations.forEach { op -> writeProtoBytesField(pu, 8, op) }
            pu.toByteArray()
        }
    }

    private fun encodeInstallOp(
        type: Int,
        dataOffset: Long,
        dataLength: Long,
        dstExtents: List<Pair<Long, Long>>
    ): ByteArray {
        return java.io.ByteArrayOutputStream().use { op ->
            writeProtoVarintField(op, 1, type.toLong())
            if (dataOffset > 0L) writeProtoVarintField(op, 2, dataOffset)
            if (dataLength > 0L) writeProtoVarintField(op, 3, dataLength)
            dstExtents.forEach { (start, count) ->
                val extBytes = java.io.ByteArrayOutputStream().use { ex ->
                    writeProtoVarintField(ex, 1, start)
                    writeProtoVarintField(ex, 2, count)
                    ex.toByteArray()
                }
                writeProtoBytesField(op, 6, extBytes)
            }
            op.toByteArray()
        }
    }

    private fun writeProtoVarintField(out: java.io.ByteArrayOutputStream, fieldNumber: Int, value: Long) {
        writeVarint(out, (fieldNumber shl 3).toLong())
        writeVarint(out, value)
    }

    private fun writeProtoBytesField(out: java.io.ByteArrayOutputStream, fieldNumber: Int, bytes: ByteArray) {
        writeVarint(out, ((fieldNumber shl 3) or 2).toLong())
        writeVarint(out, bytes.size.toLong())
        out.write(bytes)
    }

    private fun writeVarint(out: java.io.ByteArrayOutputStream, value: Long) {
        var v = value
        while (true) {
            if ((v and 0x7FL.inv()) == 0L) {
                out.write(v.toInt())
                return
            }
            out.write(((v.toInt() and 0x7F) or 0x80))
            v = v ushr 7
        }
    }

    private fun writeUInt32BE(out: java.io.OutputStream, value: Long) {
        out.write(((value ushr 24) and 0xFF).toInt())
        out.write(((value ushr 16) and 0xFF).toInt())
        out.write(((value ushr 8) and 0xFF).toInt())
        out.write((value and 0xFF).toInt())
    }

    private fun writeUInt64BE(out: java.io.OutputStream, value: Long) {
        for (shift in 56 downTo 0 step 8) {
            out.write(((value ushr shift) and 0xFF).toInt())
        }
    }

    private fun putUInt32LE(buf: ByteArray, offset: Int, value: Long) {
        buf[offset] = (value and 0xFF).toByte()
        buf[offset + 1] = ((value ushr 8) and 0xFF).toByte()
        buf[offset + 2] = ((value ushr 16) and 0xFF).toByte()
        buf[offset + 3] = ((value ushr 24) and 0xFF).toByte()
    }

    @Test
    fun `deepScanFileRange finds exact ZIP size including EOCD comment and skips internal local headers`() {
        val tmpDir = kotlin.io.path.createTempDirectory("deep_zip_eocd_test").toFile()
        try {
            val zipBytes = java.io.ByteArrayOutputStream().use { baos ->
                java.util.zip.ZipOutputStream(baos).use { zos ->
                    zos.setComment("DESA!")
                    zos.putNextEntry(java.util.zip.ZipEntry("META-INF/config.ini"))
                    zos.write("baud=115200\n".toByteArray())
                    zos.closeEntry()
                    zos.putNextEntry(java.util.zip.ZipEntry("update.sh"))
                    zos.write("echo test\n".toByteArray())
                    zos.closeEntry()
                }
                baos.toByteArray()
            }

            val prefixLen = 128
            val trailingOffset = prefixLen + zipBytes.size + 64
            val container = ByteArray(trailingOffset + 256)
            zipBytes.copyInto(container, prefixLen)
            byteArrayOf(0xD0.toByte(), 0x0D, 0xFE.toByte(), 0xED.toByte()).copyInto(container, trailingOffset)

            val binFile = java.io.File(tmpDir, "fw_with_zip.bin").apply { writeBytes(container) }
            val hits = com.example.fwtool.FirmwareEngine.deepScanFileRange(
                file = binFile,
                scanStart = 0L,
                scanLength = container.size.toLong(),
                baseAbsoluteOffset = 0x2000L
            )

            val zipHits = hits.filter { it.signatureType == "ZIP" || it.signatureType == "APK" }
            assertEquals(1, zipHits.size)
            val hit = zipHits[0]
            assertEquals("ZIP", hit.signatureType)
            assertEquals(true, hit.isExactSize)
            assertEquals(zipBytes.size.toLong(), hit.estimatedSize)
            assertEquals(0x2000L + prefixLen.toLong(), hit.absoluteOffset)

            // Вырезаем фрагмент по exactSize и проверяем строгим инспектором
            val sliced = java.io.File(tmpDir, "sliced.zip").apply {
                writeBytes(container.copyOfRange(prefixLen, prefixLen + zipBytes.size))
            }
            val (cType, entries) = com.example.fwtool.ZipSectionReader.inspectFragmentArchiveStrict(
                file = sliced,
                isGzip = false,
                suggestedName = hit.suggestedExportFileName
            )
            assertEquals(com.example.fwtool.ArchiveContainerType.ZIP, cType)
            assertEquals(2, entries.size)
        } finally {
            tmpDir.deleteRecursively()
        }
    }

    @Test
    fun `deepScanFileRange detects APK, parses binary AXML packageName and appLabel, and classifies as APPS`() {
        val tmpDir = kotlin.io.path.createTempDirectory("deep_apk_test").toFile()
        try {
            val axmlBytes = buildSyntheticBinaryAxml(
                packageName = "com.syu.carlauncher",
                appLabel = "CarLauncher",
                versionName = "2.4.1"
            )
            val apkBytes = java.io.ByteArrayOutputStream().use { baos ->
                java.util.zip.ZipOutputStream(baos).use { zos ->
                    zos.putNextEntry(java.util.zip.ZipEntry("AndroidManifest.xml"))
                    zos.write(axmlBytes)
                    zos.closeEntry()
                    zos.putNextEntry(java.util.zip.ZipEntry("classes.dex"))
                    zos.write("dex\n035\u0000".toByteArray())
                    zos.closeEntry()
                    zos.putNextEntry(java.util.zip.ZipEntry("META-INF/CERT.RSA"))
                    zos.write(byteArrayOf(0x30, 0x82.toByte(), 0x01, 0x00))
                    zos.closeEntry()
                }
                baos.toByteArray()
            }

            val container = ByteArray(256 + apkBytes.size + 128)
            apkBytes.copyInto(container, 256)
            val binFile = java.io.File(tmpDir, "system_part.bin").apply { writeBytes(container) }

            val hits = com.example.fwtool.FirmwareEngine.deepScanFileRange(
                file = binFile,
                scanStart = 0L,
                scanLength = container.size.toLong(),
                baseAbsoluteOffset = 0L
            )

            assertEquals(1, hits.size)
            val apkHit = hits[0]
            assertEquals("APK", apkHit.signatureType)
            assertEquals(true, apkHit.isApk)
            assertEquals(true, apkHit.isExactSize)
            assertEquals(apkBytes.size.toLong(), apkHit.estimatedSize)
            assertEquals("com.syu.carlauncher", apkHit.packageName)
            assertEquals("CarLauncher", apkHit.appLabel)
            assertEquals(PartCategory.APPS, apkHit.classification.category)
            assertEquals(com.example.fwtool.PartRisk.SAFE, apkHit.classification.risk)
            assertEquals("com.syu.carlauncher.apk", apkHit.suggestedExportFileName)
        } finally {
            tmpDir.deleteRecursively()
        }
    }

    @Test
    fun `deepScanFileRange validates GZIP and strict inspector rejects truncated ZIP fragment`() {
        val tmpDir = kotlin.io.path.createTempDirectory("deep_broken_zip_gz_test").toFile()
        try {
            val validGzBytes = java.io.ByteArrayOutputStream().use { baos ->
                java.util.zip.GZIPOutputStream(baos).use { gz ->
                    gz.write("init_script=true\n".toByteArray())
                }
                baos.toByteArray()
            }
            val bin = ByteArray(2048)
            // Ложная сигнатура GZIP в 0x0040 (невалидный deflate)
            bin[0x40] = 0x1F
            bin[0x41] = 0x8B.toByte()
            bin[0x42] = 0x08
            bin[0x43] = 0xFF.toByte()
            // Обрезанный ZIP в 0x0200 (PK\x03\x04 без EOCD)
            bin[0x200] = 0x50
            bin[0x201] = 0x4B
            bin[0x202] = 0x03
            bin[0x203] = 0x04
            // Валидный GZIP в 0x0400
            validGzBytes.copyInto(bin, 0x400)

            val binFile = java.io.File(tmpDir, "mixed.bin").apply { writeBytes(bin) }
            val hits = com.example.fwtool.FirmwareEngine.deepScanFileRange(
                file = binFile,
                scanStart = 0L,
                scanLength = bin.size.toLong(),
                baseAbsoluteOffset = 0L
            )

            assertEquals(2, hits.size)
            assertEquals("ZIP", hits[0].signatureType)
            assertEquals(0x200L, hits[0].absoluteOffset)
            assertEquals(false, hits[0].isExactSize)
            assertEquals("GZIP", hits[1].signatureType)
            assertEquals(0x400L, hits[1].absoluteOffset)

            // Строгий инспектор должен отклонить обрезанный ZIP нужным сообщением
            val brokenSlice = java.io.File(tmpDir, "broken.zip").apply {
                writeBytes(bin.copyOfRange(0x200, 0x400))
            }
            val ex = org.junit.Assert.assertThrows(IllegalStateException::class.java) {
                com.example.fwtool.ZipSectionReader.inspectFragmentArchiveStrict(
                    file = brokenSlice,
                    isGzip = false,
                    suggestedName = "broken.zip"
                )
            }
            assertEquals(com.example.fwtool.ZipSectionReader.BROKEN_ZIP_FRAGMENT_ERROR, ex.message)
        } finally {
            tmpDir.deleteRecursively()
        }
    }

    private fun buildSyntheticBinaryAxml(
        packageName: String,
        appLabel: String,
        versionName: String
    ): ByteArray {
        val strings = listOf(
            "manifest",     // 0
            "package",      // 1
            packageName,    // 2
            "versionName",  // 3
            versionName,    // 4
            "application",  // 5
            "label",        // 6
            appLabel        // 7
        )
        val poolData = java.io.ByteArrayOutputStream()
        val offsets = IntArray(strings.size)
        for (i in strings.indices) {
            offsets[i] = poolData.size()
            val utf8 = strings[i].toByteArray(java.nio.charset.StandardCharsets.UTF_8)
            poolData.write(strings[i].length and 0x7F)
            poolData.write(utf8.size and 0x7F)
            poolData.write(utf8)
            poolData.write(0)
        }
        while (poolData.size() % 4 != 0) poolData.write(0)
        val poolBytes = poolData.toByteArray()

        val stringPoolHeaderSize = 28
        val stringOffsetsSize = strings.size * 4
        val stringsStartRel = stringPoolHeaderSize + stringOffsetsSize
        val stringPoolChunkSize = stringsStartRel + poolBytes.size
        val stringPoolChunk = ByteArray(stringPoolChunkSize)
        putUInt16LE(stringPoolChunk, 0, 0x0001) // RES_STRING_POOL_TYPE
        putUInt16LE(stringPoolChunk, 2, stringPoolHeaderSize)
        putUInt32LE(stringPoolChunk, 4, stringPoolChunkSize.toLong())
        putUInt32LE(stringPoolChunk, 8, strings.size.toLong())
        putUInt32LE(stringPoolChunk, 12, 0L)
        putUInt32LE(stringPoolChunk, 16, 0x0100L) // UTF8_FLAG
        putUInt32LE(stringPoolChunk, 20, stringsStartRel.toLong())
        putUInt32LE(stringPoolChunk, 24, 0L)
        for (i in offsets.indices) {
            putUInt32LE(stringPoolChunk, stringPoolHeaderSize + i * 4, offsets[i].toLong())
        }
        poolBytes.copyInto(stringPoolChunk, stringsStartRel)

        val manifestEl = buildStartElementChunk(
            tagIdx = 0,
            attrs = listOf(
                1 to 2, // package
                3 to 4  // versionName
            )
        )
        val appEl = buildStartElementChunk(
            tagIdx = 5,
            attrs = listOf(
                6 to 7  // label
            )
        )

        val totalSize = 8 + stringPoolChunk.size + manifestEl.size + appEl.size
        val out = ByteArray(totalSize)
        putUInt16LE(out, 0, 0x0003) // RES_XML_TYPE
        putUInt16LE(out, 2, 8)
        putUInt32LE(out, 4, totalSize.toLong())
        stringPoolChunk.copyInto(out, 8)
        manifestEl.copyInto(out, 8 + stringPoolChunk.size)
        appEl.copyInto(out, 8 + stringPoolChunk.size + manifestEl.size)
        return out
    }

    private fun buildStartElementChunk(tagIdx: Int, attrs: List<Pair<Int, Int>>): ByteArray {
        val chunkSize = 36 + attrs.size * 20
        val buf = ByteArray(chunkSize)
        putUInt16LE(buf, 0, 0x0102) // RES_XML_START_ELEMENT_TYPE
        putUInt16LE(buf, 2, 16)
        putUInt32LE(buf, 4, chunkSize.toLong())
        putUInt32LE(buf, 8, 1L)
        putUInt32LE(buf, 12, 0xFFFFFFFFL)
        putUInt32LE(buf, 16, 0xFFFFFFFFL)
        putUInt32LE(buf, 20, tagIdx.toLong())
        putUInt16LE(buf, 24, 20) // attributeStart
        putUInt16LE(buf, 26, 20) // attributeSize
        putUInt16LE(buf, 28, attrs.size)
        for (i in attrs.indices) {
            val (nameIdx, valIdx) = attrs[i]
            val off = 36 + i * 20
            putUInt32LE(buf, off + 0, 0xFFFFFFFFL)
            putUInt32LE(buf, off + 4, nameIdx.toLong())
            putUInt32LE(buf, off + 8, valIdx.toLong())
            putUInt16LE(buf, off + 12, 8)
            buf[off + 14] = 0
            buf[off + 15] = 0x03 // TYPE_STRING
            putUInt32LE(buf, off + 16, valIdx.toLong())
        }
        return buf
    }

    private fun putUInt16LE(buf: ByteArray, offset: Int, value: Int) {
        buf[offset] = (value and 0xFF).toByte()
        buf[offset + 1] = ((value ushr 8) and 0xFF).toByte()
    }

    @Test
    fun `apkSigner strips old META-INF, replaces asset, and signs APK with v1 and v2`() {
        val tmpDir = kotlin.io.path.createTempDirectory("apk_sign_test").toFile()
        try {
            val keyDir = java.io.File(tmpDir, "keys")
            val apkFile = java.io.File(tmpDir, "sample_app.apk")

            val axmlBytes = buildSyntheticBinaryAxml(
                packageName = "com.syu.radio",
                appLabel = "RadioApp",
                versionName = "1.0.0"
            )
            java.util.zip.ZipOutputStream(apkFile.outputStream()).use { zos ->
                zos.putNextEntry(java.util.zip.ZipEntry("AndroidManifest.xml"))
                zos.write(axmlBytes)
                zos.closeEntry()
                zos.putNextEntry(java.util.zip.ZipEntry("classes.dex"))
                zos.write("dex\n035\u0000".toByteArray())
                zos.closeEntry()
                zos.putNextEntry(java.util.zip.ZipEntry("assets/config.json"))
                zos.write("{\"volume\": 15}".toByteArray())
                zos.closeEntry()
                zos.putNextEntry(java.util.zip.ZipEntry("META-INF/MANIFEST.MF"))
                zos.write("Manifest-Version: 1.0\r\n\r\n".toByteArray())
                zos.closeEntry()
                zos.putNextEntry(java.util.zip.ZipEntry("META-INF/OLDKEY.SF"))
                zos.write("Signature-Version: 1.0\r\n".toByteArray())
                zos.closeEntry()
                zos.putNextEntry(java.util.zip.ZipEntry("META-INF/OLDKEY.RSA"))
                zos.write(byteArrayOf(0x30, 0x82.toByte(), 0x01, 0x00))
                zos.closeEntry()
            }

            // Заменяем конфиг внутри APK через ZipSectionReader (как в редакторе APK)
            com.example.fwtool.ZipSectionReader.replaceEntryText(
                zipFile = apkFile,
                entryPath = "assets/config.json",
                newText = "{\"volume\": 25}",
                compressionMethodCode = 8
            )

            // Переподписываем v1 + v2
            val signResult = com.example.fwtool.ApkSigner.signApkFile(
                keyDir = keyDir,
                apkFile = apkFile,
                minSdk = 14
            )
            assertEquals("[OK] APK успешно переподписан (v1 + v2)", signResult.statusMessage)
            org.junit.Assert.assertTrue(signResult.sha256.length == 64)

            // Проверяем подпись через официальный com.android.apksig.ApkVerifier
            val verification = com.android.apksig.ApkVerifier.Builder(apkFile).build().verify()
            val errDetail = (verification.errors +
                verification.v1SchemeSigners.flatMap { it.errors } +
                verification.v2SchemeSigners.flatMap { it.errors })
                .joinToString("; ") { "${it.issue}: ${it}" }
            org.junit.Assert.assertTrue("APK должен пройти проверку ApkVerifier ($errDetail)", verification.isVerified)
            org.junit.Assert.assertTrue("Должна присутствовать v1 подпись ($errDetail)", verification.isVerifiedUsingV1Scheme)
            org.junit.Assert.assertTrue("Должна присутствовать v2 подпись ($errDetail)", verification.isVerifiedUsingV2Scheme)

            // Проверяем, что старый OLDKEY.* удалён и обновлённый config.json читается
            val entries = com.example.fwtool.ZipSectionReader.listEntriesFromPartFile(apkFile)
            org.junit.Assert.assertFalse(entries.any { it.fileName.equals("META-INF/OLDKEY.RSA", ignoreCase = true) })
            val cfgEntry = entries.first { it.fileName == "assets/config.json" }
            val updatedText = com.example.fwtool.ZipSectionReader.readEntryTextForEdit(
                sourceFile = apkFile,
                baseOffset = 0L,
                sectionSize = apkFile.length(),
                entry = cfgEntry
            )
            assertEquals("{\"volume\": 25}", updatedText)
        } finally {
            tmpDir.deleteRecursively()
        }
    }

    @Test
    fun `zipSectionReader edits and deletes entries while preserving STORE vs DEFLATE`() {
        val tmpDir = kotlin.io.path.createTempDirectory("zip_edit_test").toFile()
        try {
            val zipFile = java.io.File(tmpDir, "section.zip")
            val storePayload = "STORE_DATA_PAYLOAD".toByteArray()
            val crc = java.util.zip.CRC32().apply { update(storePayload) }.value

            java.util.zip.ZipOutputStream(zipFile.outputStream()).use { zos ->
                val stored = java.util.zip.ZipEntry("raw/flag.txt").apply {
                    method = java.util.zip.ZipEntry.STORED
                    size = storePayload.size.toLong()
                    compressedSize = storePayload.size.toLong()
                    this.crc = crc
                }
                zos.putNextEntry(stored)
                zos.write(storePayload)
                zos.closeEntry()

                zos.putNextEntry(java.util.zip.ZipEntry("temp/remove.txt"))
                zos.write("remove me".toByteArray())
                zos.closeEntry()
            }

            com.example.fwtool.ZipSectionReader.replaceEntryText(
                zipFile = zipFile,
                entryPath = "raw/flag.txt",
                newText = "UPDATED_STORE",
                compressionMethodCode = 0
            )
            com.example.fwtool.ZipSectionReader.deleteEntry(zipFile, "temp/remove.txt")

            val entries = com.example.fwtool.ZipSectionReader.listEntriesFromPartFile(zipFile)
            assertEquals(1, entries.size)
            assertEquals("raw/flag.txt", entries[0].fileName)
            assertEquals(0, entries[0].compressionMethod)
            val txt = com.example.fwtool.ZipSectionReader.readEntryTextForEdit(
                sourceFile = zipFile,
                baseOffset = 0L,
                sectionSize = zipFile.length(),
                entry = entries[0]
            )
            assertEquals("UPDATED_STORE", txt)
        } finally {
            tmpDir.deleteRecursively()
        }
    }

    @Test
    fun `desayPacker crc32Mpeg2 matches standard test vector`() {
        val vector = "123456789".toByteArray(java.nio.charset.StandardCharsets.US_ASCII)
        assertEquals(0x0376E6E7L, com.example.fwtool.DesayPacker.computeCrc32Mpeg2(vector))
    }

    @Test
    fun `desayPacker auto-detects and reapplies DESA checksum across ranges algorithms endianness and body fallback`() {
        val tmpDir = kotlin.io.path.createTempDirectory("desay_crc_test").toFile()
        try {
            fun buildFivePartDesa(
                checksumWriter: (header92: ByteArray, body: ByteArray) -> Pair<Long, Boolean>
            ): Triple<java.io.File, java.io.File, com.example.fwtool.DesaInfo> {
                val body = ByteArray(256) { idx -> ((idx * 17 + 3) and 0xFF).toByte() }
                val header96 = ByteArray(96)
                "DESA".toByteArray().copyInto(header96, 0)
                putUInt32LE(header96, 4, 5L) // partCount = 5 -> tableEnd = 0x5C (92)
                putUInt32LE(header96, 8, 2L) // version
                for (i in 0 until 5) {
                    val base = 0x0C + i * 16
                    putUInt32LE(header96, base + 0, (i + 1).toLong())
                    putUInt32LE(header96, base + 4, 0x10L)
                    putUInt32LE(header96, base + 8, 96L + i * 32L)
                    putUInt32LE(header96, base + 12, 32L)
                }
                val (chkVal, isBe) = checksumWriter(header96.copyOfRange(0, 92), body)
                if (isBe) {
                    header96[92] = ((chkVal ushr 24) and 0xFF).toByte()
                    header96[93] = ((chkVal ushr 16) and 0xFF).toByte()
                    header96[94] = ((chkVal ushr 8) and 0xFF).toByte()
                    header96[95] = (chkVal and 0xFF).toByte()
                } else {
                    putUInt32LE(header96, 92, chkVal)
                }

                val orig = java.io.File(tmpDir, "orig_${System.nanoTime()}.bin")
                orig.outputStream().use {
                    it.write(header96)
                    it.write(body)
                }
                // Modified target: change part 3 size from 32 -> 64 and mutate body byte
                val target = java.io.File(tmpDir, "target_${System.nanoTime()}.bin")
                val modHeader96 = header96.copyOf()
                putUInt32LE(modHeader96, 0x0C + 3 * 16 + 12, 64L)
                val modBody = body.copyOf().apply { this[10] = (this[10].toInt() xor 0x55).toByte() }
                target.outputStream().use {
                    it.write(modHeader96)
                    it.write(modBody)
                }
                val info = com.example.fwtool.FirmwareEngine.parseDesaInfoIfPresent(orig)!!
                return Triple(orig, target, info)
            }

            // 1. CRC32(0x04..0x5B) Little-Endian
            run {
                val (orig, target, info) = buildFivePartDesa { h, _ ->
                    val c = java.util.zip.CRC32().apply { update(h, 0x04, 92 - 0x04) }.value
                    c to false
                }
                val res = java.io.RandomAccessFile(target, "rw").use { raf ->
                    com.example.fwtool.DesayPacker.detectAndApplyDesaChecksum(orig, raf, info)!!
                }
                org.junit.Assert.assertTrue(res.crcUpdated)
                assertEquals("[OK] Найден алгоритм DESA CRC: CRC32(0x04..0x5B) Little-Endian", res.formulaLog)
                val targetBytes = target.readBytes()
                val expectedNew = java.util.zip.CRC32().apply { update(targetBytes, 0x04, 92 - 0x04) }.value
                assertEquals("0x%08X".format(java.util.Locale.US, expectedNew), res.newWrittenHex)
            }

            // 2. JAMCRC(0x08..0x5B) Big-Endian
            run {
                val (orig, target, info) = buildFivePartDesa { h, _ ->
                    val c = java.util.zip.CRC32().apply { update(h, 0x08, 92 - 0x08) }.value xor 0xFFFFFFFFL
                    c to true
                }
                val res = java.io.RandomAccessFile(target, "rw").use { raf ->
                    com.example.fwtool.DesayPacker.detectAndApplyDesaChecksum(orig, raf, info)!!
                }
                org.junit.Assert.assertTrue(res.crcUpdated)
                assertEquals("[OK] Найден алгоритм DESA CRC: JAMCRC(0x08..0x5B) Big-Endian", res.formulaLog)
            }

            // 3. CRC-32/MPEG-2(0x00..0x5B) Big-Endian
            run {
                val (orig, target, info) = buildFivePartDesa { h, _ ->
                    com.example.fwtool.DesayPacker.computeCrc32Mpeg2(h, 0x00, 92) to true
                }
                val res = java.io.RandomAccessFile(target, "rw").use { raf ->
                    com.example.fwtool.DesayPacker.detectAndApplyDesaChecksum(orig, raf, info)!!
                }
                org.junit.Assert.assertTrue(res.crcUpdated)
                assertEquals("[OK] Найден алгоритм DESA CRC: CRC-32/MPEG-2(0x00..0x5B) Big-Endian", res.formulaLog)
            }

            // 4. Adler32(0x0C..0x5B) Little-Endian
            run {
                val (orig, target, info) = buildFivePartDesa { h, _ ->
                    val a = java.util.zip.Adler32().apply { update(h, 0x0C, 92 - 0x0C) }.value
                    a to false
                }
                val res = java.io.RandomAccessFile(target, "rw").use { raf ->
                    com.example.fwtool.DesayPacker.detectAndApplyDesaChecksum(orig, raf, info)!!
                }
                org.junit.Assert.assertTrue(res.crcUpdated)
                assertEquals("[OK] Найден алгоритм DESA CRC: Adler32(0x0C..0x5B) Little-Endian", res.formulaLog)
            }

            // 5. Sum8(0x10..0x5B) Little-Endian
            run {
                val (orig, target, info) = buildFivePartDesa { h, _ ->
                    var s = 0L
                    for (i in 0x10 until 92) s = (s + (h[i].toLong() and 0xFFL)) and 0xFFFFFFFFL
                    s to false
                }
                val res = java.io.RandomAccessFile(target, "rw").use { raf ->
                    com.example.fwtool.DesayPacker.detectAndApplyDesaChecksum(orig, raf, info)!!
                }
                org.junit.Assert.assertTrue(res.crcUpdated)
                assertEquals("[OK] Найден алгоритм DESA CRC: Sum8(0x10..0x5B) Little-Endian", res.formulaLog)
            }

            // 6. Fallback streaming CRC32(0x0060..EOF) Little-Endian
            run {
                val (orig, target, info) = buildFivePartDesa { _, body ->
                    java.util.zip.CRC32().apply { update(body) }.value to false
                }
                val res = java.io.RandomAccessFile(target, "rw").use { raf ->
                    com.example.fwtool.DesayPacker.detectAndApplyDesaChecksum(orig, raf, info)!!
                }
                org.junit.Assert.assertTrue(res.crcUpdated)
                assertEquals("[OK] Найден алгоритм DESA CRC: CRC32(0x0060..EOF) Little-Endian", res.formulaLog)
                val modBody = target.readBytes().copyOfRange(96, target.length().toInt())
                val expectedBodyCrc = java.util.zip.CRC32().apply { update(modBody) }.value
                assertEquals("0x%08X".format(java.util.Locale.US, expectedBodyCrc), res.newWrittenHex)
            }
        } finally {
            tmpDir.deleteRecursively()
        }
    }

    @Test
    fun `desayPacker identifies signed targets, detects custom vs testkey cert, and updates sign in desa_part_0`() {
        val tmpDir = kotlin.io.path.createTempDirectory("desay_sig_test").toFile()
        try {
            val kpg = java.security.KeyPairGenerator.getInstance("RSA").apply { initialize(2048) }
            val testKeyPair = kpg.generateKeyPair()
            val otherKeyPair = kpg.generateKeyPair()
            val privPk8File = java.io.File(tmpDir, "testkey.pk8").apply {
                writeBytes(testKeyPair.private.encoded)
            }

            fun signBytes(data: ByteArray, priv: java.security.PrivateKey): ByteArray {
                return java.security.Signature.getInstance("SHA256withRSA").run {
                    initSign(priv)
                    update(data)
                    sign()
                }
            }

            fun buildZipBytes(entries: List<Pair<String, ByteArray>>): ByteArray {
                return java.io.ByteArrayOutputStream().use { baos ->
                    java.util.zip.ZipOutputStream(baos).use { zos ->
                        entries.forEach { (name, content) ->
                            zos.putNextEntry(java.util.zip.ZipEntry(name))
                            zos.write(content)
                            zos.closeEntry()
                        }
                    }
                    baos.toByteArray()
                }
            }

            fun buildSyntheticDesaWithSignedPart3(signInsidePayload: Boolean): Triple<java.io.File, java.io.File, com.example.fwtool.DesaInfo> {
                val payloadOrig = "CrAU_ORIG_PAYLOAD_BYTES".toByteArray()
                val part1 = "PART_1_BOOT".toByteArray()
                val part2 = "PART_2_RECOVERY".toByteArray()
                val part3Orig = buildZipBytes(
                    listOf(
                        "payload.bin" to payloadOrig,
                        "payload_properties.txt" to "FILE_HASH=abc\n".toByteArray()
                    )
                )
                val part4 = "PART_4_FOOTER".toByteArray()

                val dataToSign = if (signInsidePayload) payloadOrig else part3Orig
                val part0Orig = buildZipBytes(
                    listOf(
                        "cert" to testKeyPair.public.encoded,
                        "sign" to signBytes(dataToSign, testKeyPair.private)
                    )
                )

                val sections = listOf(part0Orig, part1, part2, part3Orig, part4)
                val header96 = ByteArray(96)
                "DESA".toByteArray().copyInto(header96, 0)
                putUInt32LE(header96, 4, 5L)
                putUInt32LE(header96, 8, 1L)
                var curOff = 96L
                sections.forEachIndexed { idx, bytes ->
                    val base = 0x0C + idx * 16
                    putUInt32LE(header96, base + 0, (idx + 1).toLong())
                    putUInt32LE(header96, base + 4, 0L)
                    putUInt32LE(header96, base + 8, curOff)
                    putUInt32LE(header96, base + 12, bytes.size.toLong())
                    curOff += bytes.size
                }

                val origFile = java.io.File(tmpDir, "orig_${System.nanoTime()}.bin")
                origFile.outputStream().use { out ->
                    out.write(header96)
                    sections.forEach { out.write(it) }
                }
                val partsDir = java.io.File(tmpDir, "parts_${System.nanoTime()}").apply { mkdirs() }
                // Модифицируем desa_part_3.zip (новый payload.bin)
                val payloadMod = "CrAU_MODIFIED_PAYLOAD_BYTES".toByteArray()
                val part3Mod = buildZipBytes(
                    listOf(
                        "payload.bin" to payloadMod,
                        "payload_properties.txt" to "FILE_HASH=def\n".toByteArray()
                    )
                )
                java.io.File(partsDir, "desa_part_3.zip").writeBytes(part3Mod)
                val info = com.example.fwtool.FirmwareEngine.parseDesaInfoIfPresent(origFile)!!
                return Triple(origFile, partsDir, info)
            }

            // Case A: sign covers payload.bin inside desa_part_3.zip -> matched + re-signed
            run {
                val (origFile, partsDir, info) = buildSyntheticDesaWithSignedPart3(signInsidePayload = true)
                val testModulus = (testKeyPair.public as java.security.interfaces.RSAPublicKey).modulus
                val report = com.example.fwtool.DesayPacker.inspectAndUpdateDesaSignature(
                    context = null,
                    origFile = origFile,
                    partsDir = partsDir,
                    desaInfo = info,
                    overrideTestkeyPk8File = privPk8File,
                    extraTestkeyPublicModulus = testModulus
                )
                org.junit.Assert.assertTrue(report.hasPart0Signature)
                org.junit.Assert.assertTrue(report.isAospTestkey)
                assertEquals("Сертификат: AOSP testkey (совпадает)", report.certStatusLabel)
                assertEquals(com.example.fwtool.DesaSignedTarget.PAYLOAD_BIN_IN_PART_3, report.matchedTarget)
                org.junit.Assert.assertTrue(report.signUpdated)
                assertEquals("[OK] Подпись desa_part_0.zip (sign) успешно обновлена ключом testkey", report.statusBanner)

                // Проверяем, что обновлённый sign в workspace/parts/desa_part_0.zip реально верифицирует новый payload.bin
                val updatedPart0 = java.io.File(partsDir, "desa_part_0.zip")
                val part0Entries = com.example.fwtool.ZipSectionReader.listEntriesFromPartFile(updatedPart0)
                val signEntry = part0Entries.first { it.fileName == "sign" }
                val newSignBytes = java.io.RandomAccessFile(updatedPart0, "r").use { raf ->
                    com.example.fwtool.ZipSectionReader.readEntryBytesLimitedFromRaf(
                        raf,
                        0L,
                        updatedPart0.length(),
                        signEntry,
                        1024
                    )
                }
                val verified = java.security.Signature.getInstance("SHA256withRSA").run {
                    initVerify(testKeyPair.public)
                    update("CrAU_MODIFIED_PAYLOAD_BYTES".toByteArray())
                    verify(newSignBytes)
                }
                org.junit.Assert.assertTrue(verified)
            }

            // Case B: sign covers desa_part_3.zip целиком + custom vendor cert (modulus != AOSP reference)
            run {
                val (origFile, partsDir, info) = buildSyntheticDesaWithSignedPart3(signInsidePayload = false)
                val otherModulus = (otherKeyPair.public as java.security.interfaces.RSAPublicKey).modulus
                val report = com.example.fwtool.DesayPacker.inspectAndUpdateDesaSignature(
                    context = null,
                    origFile = origFile,
                    partsDir = partsDir,
                    desaInfo = info,
                    overrideTestkeyPk8File = privPk8File,
                    extraTestkeyPublicModulus = otherModulus
                )
                org.junit.Assert.assertTrue(report.hasPart0Signature)
                org.junit.Assert.assertFalse(report.isAospTestkey)
                assertEquals("Сертификат: кастомный ключ производителя", report.certStatusLabel)
                assertEquals(com.example.fwtool.DesaSignedTarget.PART_3_ZIP, report.matchedTarget)
                org.junit.Assert.assertFalse(report.signUpdated)
            }

            // Case C: AOSP cert constants format check
            assertEquals(64, com.example.fwtool.DesayPacker.AOSP_TESTKEY_CERT_SHA256.length)
            assertEquals(40, com.example.fwtool.DesayPacker.AOSP_TESTKEY_CERT_SHA1.length)
        } finally {
            tmpDir.deleteRecursively()
        }
    }
}
