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

    private fun putUInt32LE(buf: ByteArray, offset: Int, value: Long) {
        buf[offset] = (value and 0xFF).toByte()
        buf[offset + 1] = ((value ushr 8) and 0xFF).toByte()
        buf[offset + 2] = ((value ushr 16) and 0xFF).toByte()
        buf[offset + 3] = ((value ushr 24) and 0xFF).toByte()
    }
}
