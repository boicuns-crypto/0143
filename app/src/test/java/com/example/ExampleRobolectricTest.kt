package com.example

import android.content.Context
import android.net.Uri
import androidx.test.core.app.ApplicationProvider
import com.example.fwtool.FirmwareEngine
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import java.io.File

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36])
class ExampleRobolectricTest {

    @Test
    fun `read string from context`() {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val appName = context.getString(R.string.app_name)
        assertEquals("Firmware Bin Tool", appName)
    }

    @Test
    fun `analyze unpack and repack binary firmware round trip`() {
        val context = ApplicationProvider.getApplicationContext<Context>()
        FirmwareEngine.clearWorkspace(context)

        val sampleBytes = ByteArray(512) { (it % 251).toByte() }
        // Embed SquashFS (LE) signature at offset 128
        "hsqs".toByteArray().copyInto(sampleBytes, destinationOffset = 128)
        // Embed GZIP signature at offset 256
        byteArrayOf(0x1F, 0x8B.toByte(), 0x08).copyInto(sampleBytes, destinationOffset = 256)

        val inputFile = File(context.cacheDir, "sample_fw.bin").apply { writeBytes(sampleBytes) }
        val analysis = FirmwareEngine.analyzeAndSaveOriginal(context, Uri.fromFile(inputFile), "sample_fw.bin")

        assertEquals("sample_fw.bin", analysis.fileName)
        assertEquals(512L, analysis.size)
        assertTrue(analysis.signatures.any { it.first == 128 && it.second == "SquashFS (LE)" })
        assertTrue(analysis.signatures.any { it.first == 256 && it.second == "GZIP" })

        val extracted = FirmwareEngine.unpackParts(context)
        assertEquals(1, extracted.size)

        val outputFile = File(context.cacheDir, "repacked_fw.bin")
        val summary = FirmwareEngine.repackToUri(context, Uri.fromFile(outputFile))
        assertTrue(summary.contains("Собрано: 512 байт"))
        assertArrayEquals(sampleBytes, outputFile.readBytes())
    }
}
