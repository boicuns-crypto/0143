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
}
