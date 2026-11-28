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

            val preview = com.example.fwtool.ZipSectionReader.readEntryTextPreview(
                sourceFile = containerFile,
                baseOffset = 64L,
                sectionSize = zipBytes.size.toLong(),
                entry = entries[0]
            )
            assertEquals("d41d8cd98f00b204e9800998ecf8427e  system.img\n", preview)

            val cls = com.example.fwtool.PartClassifier.classifyZipEntries(entries)
            assertEquals(com.example.fwtool.PartRisk.CAUTION, cls.risk)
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
