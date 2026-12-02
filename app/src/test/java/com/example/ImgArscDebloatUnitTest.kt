package com.example

import com.example.fwtool.ApkInspector
import com.example.fwtool.ArscSourceLanguage
import com.example.fwtool.ArscStringItem
import com.example.fwtool.ArscTranslateSettings
import com.example.fwtool.ArscTranslatorEngine
import com.example.fwtool.AssistantCategory
import com.example.fwtool.AssistantSourceType
import com.example.fwtool.AssistantsAuditEngine
import com.example.fwtool.AssistantsAuditSummary
import com.example.fwtool.AutoChineseGlossary
import com.example.fwtool.BatchAuditAppRecord
import com.example.fwtool.BatchAuditDocument
import com.example.fwtool.BatchAuditEngine
import com.example.fwtool.BatchAuditStringRecord
import com.example.fwtool.BinarySearchEncoding
import com.example.fwtool.BinarySearchEngine
import com.example.fwtool.BinarySearchMode
import com.example.fwtool.BinarySearchTargetDescriptor
import com.example.fwtool.BootImgEngine
import com.example.fwtool.ClimateAppFinderEngine
import com.example.fwtool.ClimateMatchConfidence
import com.example.fwtool.DebloatAnalyzer
import com.example.fwtool.DebloatAppItem
import com.example.fwtool.DebloatRisk
import com.example.fwtool.DisabledAppRecord
import com.example.fwtool.Ext4Engine
import com.example.fwtool.Ext4Entry
import com.example.fwtool.FirmwareDetectedType
import com.example.fwtool.FirmwareEngine
import com.example.fwtool.FirmwareFullMapper
import com.example.fwtool.FullFirmwareUnpacker
import com.example.fwtool.KnownAutoAppsDict
import com.example.fwtool.ManifestPart
import com.example.fwtool.McuCanCategory
import com.example.fwtool.McuCanConfidence
import com.example.fwtool.McuCanFinderEngine
import com.example.fwtool.PayloadEngine
import com.example.fwtool.PayloadRepackEngine
import com.example.fwtool.SafeDisableEngine
import com.example.fwtool.ZipSectionEntry
import com.example.fwtool.ZipSectionReader
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import org.tukaani.xz.LZMA2Options
import org.tukaani.xz.XZ
import org.tukaani.xz.XZOutputStream
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.RandomAccessFile
import java.io.StringWriter
import java.nio.charset.StandardCharsets
import java.security.MessageDigest
import java.util.zip.CRC32
import java.util.zip.GZIPOutputStream
import java.util.zip.ZipEntry
import java.util.zip.ZipFile
import java.util.zip.ZipOutputStream

class ImgArscDebloatUnitTest {

    @get:Rule
    val tmpDir = TemporaryFolder()

    // ==================== EXT4 Engine Tests ====================

    @Test
    fun ext4Engine_parsesSuperblock_navigatesExtentTrees_findsAndExtractsApks() {
        val imgFile = tmpDir.newFile("system_test.img")
        val buildPropText = "ro.build.display.id=TestGU_v1.0\nro.product.locale=ru-RU\n"
        val apkFakePayload = byteArrayOf(0x50, 0x4B, 0x03, 0x04, 0x14, 0x00, 0x00, 0x00) +
            "META-INF/TEST".toByteArray(StandardCharsets.US_ASCII)

        buildSyntheticExt4Image(
            outFile = imgFile,
            volumeName = "system",
            buildPropBytes = buildPropText.toByteArray(StandardCharsets.UTF_8),
            apkBytes = apkFakePayload
        )

        assertTrue(Ext4Engine.isExt4Image(imgFile))
        assertFalse(Ext4Engine.isSparseImage(imgFile))

        val sb = Ext4Engine.parseSuperblock(imgFile)
        assertEquals(4096L, sb.blockSize)
        assertTrue(sb.is64Bit)
        assertEquals("system", sb.volumeName)

        val quick = Ext4Engine.findExistingQuickPaths(imgFile, sb)
        assertTrue(quick.contains("/system/app"))
        assertTrue(quick.contains("/system/build.prop"))

        val rootEntries = Ext4Engine.listDirectory(imgFile, sb, "/")
        assertTrue(rootEntries.any { it.name == "system" && it.isDir })

        val sysEntries = Ext4Engine.listDirectory(imgFile, sb, "/system")
        val propEntry = sysEntries.firstOrNull { it.name == "build.prop" }
        assertNotNull(propEntry)

        val (propRead, truncated) = Ext4Engine.readTextLimited(imgFile, sb, propEntry!!)
        assertFalse(truncated)
        assertEquals(buildPropText, propRead)

        val allApks = Ext4Engine.findAllApks(imgFile, sb)
        assertEquals(1, allApks.size)
        assertEquals("/system/app/AmapAuto/AmapAuto.apk", allApks[0].fullPath)

        val debloatCandidates = Ext4Engine.findDebloatCandidateApks(imgFile, sb)
        assertEquals(1, debloatCandidates.size)
        assertEquals("/system/app/AmapAuto", debloatCandidates[0].parentDirPath)

        val extracted = tmpDir.newFile("extracted.apk")
        val written = Ext4Engine.extractEntryToTempFile(imgFile, sb, allApks[0], extracted)
        assertEquals(apkFakePayload.size.toLong(), written)
        assertTrue(extracted.readBytes().contentEquals(apkFakePayload))
    }

    // ==================== Android Boot + Ramdisk CPIO Tests ====================

    @Test
    fun bootImgEngine_parsesHeader_andReadsGzipCpioRamdisk() {
        val bootImg = tmpDir.newFile("boot_test.img")
        val pageSize = 2048
        val kernelBytes = "ANDROID_KERNEL_TEST_BYTES".toByteArray(StandardCharsets.US_ASCII)
        val initRcContent = "on early-init\n    start ueventd\n"
        val propContent = "ro.debuggable=0\n"

        val cpioBytes = buildCpioNewcArchive(
            listOf(
                Triple("sbin", 0x41ED, ByteArray(0)),
                Triple("init.rc", 0x81A4, initRcContent.toByteArray(StandardCharsets.UTF_8)),
                Triple("default.prop", 0x81A4, propContent.toByteArray(StandardCharsets.UTF_8))
            )
        )
        val ramdiskGz = ByteArrayOutputStream().use { baos ->
            GZIPOutputStream(baos).use { gz -> gz.write(cpioBytes) }
            baos.toByteArray()
        }

        val totalSize = pageSize * 4
        val image = ByteArray(totalSize)
        System.arraycopy("ANDROID!".toByteArray(StandardCharsets.US_ASCII), 0, image, 0, 8)
        putU32LE(image, 8, kernelBytes.size.toLong())
        putU32LE(image, 16, ramdiskGz.size.toLong())
        putU32LE(image, 36, pageSize.toLong())
        putU32LE(image, 40, 2L) // header version v2
        // os_version: Android 13.0 (13 << 14), patch 2024-06 ((24 << 4) | 6 = 390)
        val packedOs = (((13 shl 14) or (0 shl 7)) shl 11).toLong() or 390L
        putU32LE(image, 44, packedOs)
        val nameBytes = "car_hu_boot".toByteArray(StandardCharsets.US_ASCII)
        System.arraycopy(nameBytes, 0, image, 48, nameBytes.size)
        val cmdlineBytes = "androidboot.hardware=mt8678 console=ttyS0".toByteArray(StandardCharsets.US_ASCII)
        System.arraycopy(cmdlineBytes, 0, image, 64, cmdlineBytes.size)

        System.arraycopy(kernelBytes, 0, image, pageSize, kernelBytes.size)
        val ramdiskOffset = pageSize + alignUp(kernelBytes.size, pageSize)
        System.arraycopy(ramdiskGz, 0, image, ramdiskOffset, ramdiskGz.size)
        bootImg.writeBytes(image)

        assertTrue(BootImgEngine.isBootImage(bootImg))
        val info = BootImgEngine.parseHeader(bootImg)
        assertEquals(2, info.headerVersion)
        assertEquals(pageSize, info.pageSize)
        assertEquals(kernelBytes.size.toLong(), info.kernelSize)
        assertEquals(ramdiskGz.size.toLong(), info.ramdiskSize)
        assertTrue(info.osVersionLabel.contains("13"))
        assertTrue(info.cmdline.contains("mt8678"))

        val entries = BootImgEngine.listRamdiskCpioEntries(bootImg, info)
        assertEquals(3, entries.size)
        assertTrue(entries.any { it.path == "init.rc" && !it.isDir })
        assertTrue(entries.any { it.path == "default.prop" && !it.isDir })

        val (readInit, trunc) = BootImgEngine.readRamdiskTextEntry(bootImg, info, "init.rc")
        assertFalse(trunc)
        assertEquals(initRcContent, readInit)
    }

    // ==================== ARSC Translator Tests ====================

    @Test
    fun arscTranslator_parsesAndRebuildsUtf8AndUtf16_masksPlaceholders_andStoresUncompressed() {
        // 1. Technical filter & placeholder masking checks
        assertTrue(ArscTranslatorEngine.isTechnicalString("res/drawable/ic_car.png"))
        assertTrue(ArscTranslatorEngine.isTechnicalString("com.android.systemui"))
        assertTrue(ArscTranslatorEngine.isTechnicalString("ic_settings_icon"))
        assertFalse(ArscTranslatorEngine.isTechnicalString("Connect Bluetooth device %1\$s"))

        val (masked, tokens) = ArscTranslatorEngine.maskPlaceholders("Speed: %1\$d km/h\\nDevice: %s")
        assertTrue(masked.contains("[[PH0]]"))
        assertTrue(masked.contains("[[PH1]]"))
        assertTrue(masked.contains("[[PH2]]"))
        val restored = ArscTranslatorEngine.restorePlaceholders(
            "Скорость: [[PH0]] км/ч[[PH1]]Устройство: [[PH2]]",
            tokens
        )
        assertEquals("Скорость: %1\$d км/ч\\nУстройство: %s", restored)

        // 2. UTF-8 resources.arsc roundtrip with style span clamping & trailing package chunk
        val origStrings = listOf("Settings", "res/drawable/bg.png", "Bluetooth Audio %s")
        val tailBytes = byteArrayOf(0x00, 0x02, 0x20, 0x01, 0x10, 0x00, 0x00, 0x00) // mock trailing ResTable_package
        val utf8Arsc = buildSyntheticArsc(origStrings, isUtf8 = true, includeStyleOnFirst = true, tailBytes = tailBytes)
        val parsedUtf8 = ArscTranslatorEngine.parseResourcesArsc(utf8Arsc)
        assertTrue(parsedUtf8.isUtf8)
        assertEquals(3, parsedUtf8.entries.size)
        assertEquals("Settings", parsedUtf8.entries[0].original)
        assertTrue(parsedUtf8.entries[1].isTechnical)
        assertFalse(parsedUtf8.entries[2].isTechnical)

        val rebuiltUtf8 = ArscTranslatorEngine.rebuildResourcesArsc(
            utf8Arsc,
            mapOf(0 to "Настройки", 2 to "Bluetooth аудио %s")
        )
        val reparsedUtf8 = ArscTranslatorEngine.parseResourcesArsc(rebuiltUtf8)
        assertEquals("Настройки", reparsedUtf8.entries[0].original)
        assertEquals("res/drawable/bg.png", reparsedUtf8.entries[1].original)
        assertEquals("Bluetooth аудио %s", reparsedUtf8.entries[2].original)
        assertTrue(rebuiltUtf8.takeLast(tailBytes.size).toByteArray().contentEquals(tailBytes))

        // 3. UTF-16LE resources.arsc roundtrip
        val utf16Arsc = buildSyntheticArsc(origStrings, isUtf8 = false, includeStyleOnFirst = false, tailBytes = ByteArray(0))
        val parsedUtf16 = ArscTranslatorEngine.parseResourcesArsc(utf16Arsc)
        assertFalse(parsedUtf16.isUtf8)
        val rebuiltUtf16 = ArscTranslatorEngine.rebuildResourcesArsc(
            utf16Arsc,
            mapOf(0 to "Параметры")
        )
        val reparsedUtf16 = ArscTranslatorEngine.parseResourcesArsc(rebuiltUtf16)
        assertEquals("Параметры", reparsedUtf16.entries[0].original)

        // 4. Dictionary JSON export / import roundtrip
        val itemsWithTrans = listOf(
            ArscStringItem(0, "Settings", "Настройки", isTechnical = false),
            ArscStringItem(1, "res/drawable/bg.png", "", isTechnical = true),
            ArscStringItem(2, "Radio", "Радио", isTechnical = false)
        )
        val json = ArscTranslatorEngine.exportDictionaryJson(itemsWithTrans)
        val imported = ArscTranslatorEngine.importDictionaryJson(
            json,
            listOf(
                ArscStringItem(0, "Settings"),
                ArscStringItem(1, "res/drawable/bg.png", isTechnical = true),
                ArscStringItem(2, "Radio")
            )
        )
        assertEquals("Настройки", imported[0])
        assertEquals("Радио", imported[2])

        // 5. Replacing resources.arsc inside APK/ZIP MUST store uncompressed (method == 0)
        val apkZip = tmpDir.newFile("sample_translate.apk")
        ZipOutputStream(apkZip.outputStream()).use { zos ->
            zos.putNextEntry(ZipEntry("AndroidManifest.xml"))
            zos.write("manifest".toByteArray())
            zos.closeEntry()
            zos.putNextEntry(ZipEntry("resources.arsc"))
            zos.write(utf8Arsc)
            zos.closeEntry()
        }
        rebuiltUtf8.inputStream().use { input ->
            ZipSectionReader.replaceOrAddEntryFromStream(
                zipFile = apkZip,
                entryPath = "resources.arsc",
                input = input,
                compressionMethodCode = 0
            )
        }
        ZipFile(apkZip).use { zf ->
            val entry = zf.getEntry("resources.arsc")
            assertNotNull(entry)
            assertEquals(ZipEntry.STORED, entry!!.method)
        }
    }

    @Test
    fun arscSmartTranslator_filtersTechnicalJunk_repairsAndFlagsPlaceholders_parsesAiAndFallbackJson() {
        // 1. Smart UI vs technical string classification
        assertTrue(ArscTranslatorEngine.isTechnicalString("https://api.amap.com/v3"))
        assertTrue(ArscTranslatorEngine.isTechnicalString("amap.com"))
        assertTrue(ArscTranslatorEngine.isTechnicalString("/mnt/sdcard/music/track.mp3"))
        assertTrue(ArscTranslatorEngine.isTechnicalString("/system/priv-app"))
        assertTrue(ArscTranslatorEngine.isTechnicalString("WIFI_MODE_AP"))
        assertTrue(ArscTranslatorEngine.isTechnicalString("KEY_1"))
        assertTrue(ArscTranslatorEngine.isTechnicalString("btnConfirmOk"))
        assertTrue(ArscTranslatorEngine.isTechnicalString("© 2024 AutoNavi Co., Ltd."))
        assertTrue(ArscTranslatorEngine.isTechnicalString("Copyright (C) 2024 AOSP"))
        assertTrue(ArscTranslatorEngine.isTechnicalString("高德软件有限公司"))
        assertTrue(ArscTranslatorEngine.isTechnicalString("@string/app_name"))
        assertTrue(ArscTranslatorEngine.isTechnicalString("0xFF00AA"))

        assertFalse(ArscTranslatorEngine.isTechnicalString("地图模式"))
        assertFalse(ArscTranslatorEngine.isTechnicalString("导航设置"))
        assertFalse(ArscTranslatorEngine.isTechnicalString("On/Off"))
        assertFalse(ArscTranslatorEngine.isTechnicalString("Navigation Settings"))

        // 2. Placeholder repair and mismatch warning
        val (repairedOk, warnOk) = ArscTranslatorEngine.repairPlaceholders(
            "Connected to %1\$s\\nSpeed: %d",
            "Подключено к %1\$S\nСкорость: % d"
        )
        assertFalse(warnOk)
        assertEquals("Подключено к %1\$s\\nСкорость: %d", repairedOk)

        val (_, warnMissing) = ArscTranslatorEngine.repairPlaceholders(
            "Connected to %1\$s (%d)",
            "Подключено к устройству"
        )
        assertTrue(warnMissing)

        // 3. AI batch JSON payload + markdown fence stripping + Gemini/OpenAI response parsing
        val batchItems = listOf(
            ArscStringItem(10, "地图模式"),
            ArscStringItem(11, "Speed: %d km/h")
        )
        val batchJson = ArscTranslatorEngine.buildBatchJsonPayload(batchItems)
        assertTrue(batchJson.contains("\"10\":\"地图模式\""))
        assertTrue(batchJson.contains("\"11\":\"Speed: %d km/h\""))

        val aiMarkdownResp = """
            ```json
            {
              "10": "Режим карты",
              "11": "Скорость: %d км/ч"
            }
            ```
        """.trimIndent()
        val parsedBatch = ArscTranslatorEngine.parseAiBatchJsonResponse(aiMarkdownResp)
        assertEquals("Режим карты", parsedBatch[10])
        assertEquals("Скорость: %d км/ч", parsedBatch[11])

        val geminiResp = """{"candidates":[{"content":{"parts":[{"text":"{\"10\":\"Режим карты\"}"}]}}]}"""
        assertEquals("Режим карты", ArscTranslatorEngine.parseGeminiResponseJson(geminiResp)[10])

        val openAiResp = """{"choices":[{"message":{"content":"```json\n{\"10\":\"Режим карты\"}\n```"}}]}"""
        assertEquals("Режим карты", ArscTranslatorEngine.parseOpenAiResponseJson(openAiResp)[10])

        assertEquals(
            "https://api.deepseek.com/v1/chat/completions",
            ArscTranslatorEngine.resolveOpenAiCompletionsUrl("https://api.deepseek.com")
        )
        assertEquals(
            "https://api.openai.com/v1/chat/completions",
            ArscTranslatorEngine.resolveOpenAiCompletionsUrl("https://api.openai.com/v1/")
        )

        // 4. Fallback free endpoint JSON parsers
        val gtxJson = """[[["Режим карты","地图模式",null,null,1]],null,"zh-CN"]"""
        assertEquals("Режим карты", ArscTranslatorEngine.parseGoogleGtxResponseJson(gtxJson, "地图模式"))

        val myMemoryJson = """{"responseData":{"translatedText":"Режим карты"}}"""
        assertEquals("Режим карты", ArscTranslatorEngine.parseMyMemoryResponseJson(myMemoryJson, "地图模式"))

        val lingvaJson = """{"translation":"Режим карты"}"""
        assertEquals("Режим карты", ArscTranslatorEngine.parseLingvaResponseJson(lingvaJson, "地图模式"))

        // 5. Network error diagnostics
        val dnsHostErr = ArscTranslatorEngine.classifyNetworkError(
            java.net.UnknownHostException("Unable to resolve host \"translate.googleapis.com\""),
            "translate.googleapis.com",
            hasDeviceInternet = true
        )
        assertTrue(dnsHostErr.contains("Unable to resolve host"))

        val offlineErr = ArscTranslatorEngine.classifyNetworkError(
            java.net.UnknownHostException("translate.googleapis.com"),
            "translate.googleapis.com",
            hasDeviceInternet = false
        )
        assertTrue(offlineErr.contains("Нет подключения к интернету"))
    }

    @Test
    fun arscChineseToRussian_glossary_cjkFilter_explicitLangPairs_andLongStringArscRebuild() {
        // 1. CJK detection (\u4E00..\u9FFF and \u3400..\u4DBF)
        assertTrue(ArscTranslatorEngine.containsChinese("设置"))
        assertTrue(ArscTranslatorEngine.containsChinese("地图模式 Map"))
        assertTrue(ArscTranslatorEngine.containsChinese("\u3401"))
        assertFalse(ArscTranslatorEngine.containsChinese("Настройки"))
        assertFalse(ArscTranslatorEngine.containsChinese("Settings 123"))

        // 2. Offline AutoChineseGlossary (80..120 entries)
        assertTrue(AutoChineseGlossary.entries.size in 80..120)
        assertEquals("Настройки", AutoChineseGlossary.lookup("设置"))
        assertEquals("Режим карты", AutoChineseGlossary.lookup("地图模式"))
        assertEquals("В путь", AutoChineseGlossary.lookup("开始导航"))
        assertEquals("По ходу", AutoChineseGlossary.lookup("车头向上"))
        assertEquals("Север сверху", AutoChineseGlossary.lookup("正北向上"))

        // Instant offline batch translation when all items are in glossary (no network needed)
        val offlineItems = listOf(
            ArscStringItem(0, "设置"),
            ArscStringItem(1, "蓝牙"),
            ArscStringItem(2, "避开拥堵")
        )
        val offlineBatch = ArscTranslatorEngine.autoTranslateBatch(
            items = offlineItems,
            settings = ArscTranslateSettings(sourceLanguage = ArscSourceLanguage.ZH_CN),
            context = null
        )
        assertEquals("Настройки", offlineBatch.translations[0])
        assertEquals("Bluetooth", offlineBatch.translations[1])
        assertEquals("Без пробок", offlineBatch.translations[2])

        // 3. Explicit zh-CN -> ru AI prompt & fallback URLs + Chinese punctuation cleanup
        val geminiZhReq = ArscTranslatorEngine.buildGeminiRequestJson(
            batchJsonText = "{\"0\":\"测试\"}",
            sourceLanguage = ArscSourceLanguage.ZH_CN
        )
        assertTrue(geminiZhReq.contains("профессиональный локализатор интерфейсов китайских автомагнитол"))
        assertTrue(geminiZhReq.contains("zh-CN"))

        val openAiZhReq = ArscTranslatorEngine.buildOpenAiRequestJson(
            model = "gpt-4o-mini",
            batchJsonText = "{\"0\":\"测试\"}",
            sourceLanguage = ArscSourceLanguage.ZH_CN
        )
        assertTrue(openAiZhReq.contains("профессиональный локализатор интерфейсов китайских автомагнитол"))

        val gtxUrl = ArscTranslatorEngine.buildGoogleGtxUrl("测试", ArscSourceLanguage.ZH_CN)
        assertTrue(gtxUrl.contains("sl=zh-CN&tl=ru"))

        val myMemUrl = ArscTranslatorEngine.buildMyMemoryUrl("测试", "测试", ArscSourceLanguage.ZH_CN)
        assertTrue(myMemUrl.contains("langpair=zh-CN%7Cru"))

        assertEquals(
            "Режим: Авто, без пробок(трасса).",
            ArscTranslatorEngine.normalizeChinesePunctuation("Режим：Авто，без пробок（трасса）。")
        )
        assertEquals(
            "Режим: Авто, без пробок (трасса).",
            ArscTranslatorEngine.normalizeChinesePunctuation("Режим： Авто， без пробок （трасса）。")
        )

        // 4. Short 2-4 char Chinese -> Long >127 byte & >127 char Russian ARSC rebuild (UTF-8 + UTF-16)
        val longRussian1 = "Внимание: навигационный модуль автомагнитолы выполняет пересчёт оптимального маршрута с учётом дорожных пробок и платных участков дороги в реальном времени."
        val longRussian2 = "Подробное предупреждение о превышении допустимой скорости движения на выбранном участке автомагистрали с автоматическим голосовым оповещением водителя (%s)."
        assertTrue(longRussian1.length > 127)
        assertTrue(longRussian1.toByteArray(StandardCharsets.UTF_8).size > 200)

        val origStrings = listOf("设置", "路线", "提示%s")
        val tailBytes = byteArrayOf(0x00, 0x02, 0x20, 0x01, 0x10, 0x00, 0x00, 0x00)

        val utf8Orig = buildSyntheticArsc(origStrings, isUtf8 = true, includeStyleOnFirst = false, tailBytes = tailBytes)
        val utf8Rebuilt = ArscTranslatorEngine.rebuildResourcesArsc(
            utf8Orig,
            mapOf(0 to "Настройки", 1 to longRussian1, 2 to longRussian2)
        )
        assertEquals(0, utf8Rebuilt.size % 4)
        val utf8Parsed = ArscTranslatorEngine.parseResourcesArsc(utf8Rebuilt)
        assertEquals("Настройки", utf8Parsed.entries[0].original)
        assertEquals(longRussian1, utf8Parsed.entries[1].original)
        assertEquals(longRussian2, utf8Parsed.entries[2].original)
        assertTrue(utf8Rebuilt.takeLast(tailBytes.size).toByteArray().contentEquals(tailBytes))

        val utf16Orig = buildSyntheticArsc(origStrings, isUtf8 = false, includeStyleOnFirst = false, tailBytes = tailBytes)
        val utf16Rebuilt = ArscTranslatorEngine.rebuildResourcesArsc(
            utf16Orig,
            mapOf(0 to "Настройки", 1 to longRussian1, 2 to longRussian2)
        )
        assertEquals(0, utf16Rebuilt.size % 4)
        val utf16Parsed = ArscTranslatorEngine.parseResourcesArsc(utf16Rebuilt)
        assertEquals("Настройки", utf16Parsed.entries[0].original)
        assertEquals(longRussian1, utf16Parsed.entries[1].original)
        assertEquals(longRussian2, utf16Parsed.entries[2].original)
        assertTrue(utf16Rebuilt.takeLast(tailBytes.size).toByteArray().contentEquals(tailBytes))
    }

    // ==================== DebloatAnalyzer Tests ====================

    @Test
    fun debloatAnalyzer_classifiesRisksCorrectly_andGeneratesNoAdbOutputs() {
        val (safeRisk, _) = DebloatAnalyzer.classifyApp(
            packageName = "com.autonavi.amapauto",
            fileName = "AmapAuto.apk",
            fullPath = "/system/app/AmapAuto/AmapAuto.apk",
            sharedUserId = null
        )
        assertEquals(DebloatRisk.SAFE, safeRisk)

        val (txzRisk, _) = DebloatAnalyzer.classifyApp(
            packageName = "com.txznet.adapter.voice",
            fileName = "TXZVoice.apk",
            fullPath = "/system/app/TXZVoice/TXZVoice.apk",
            sharedUserId = null
        )
        assertEquals(DebloatRisk.SAFE, txzRisk)

        val (cautionRisk, _) = DebloatAnalyzer.classifyApp(
            packageName = "com.xyauto.radio",
            fileName = "XyRadio.apk",
            fullPath = "/system/priv-app/XyRadio/XyRadio.apk",
            sharedUserId = null
        )
        assertEquals(DebloatRisk.CAUTION, cautionRisk)

        val (critByUid, _) = DebloatAnalyzer.classifyApp(
            packageName = "com.vendor.customhelper",
            fileName = "Helper.apk",
            fullPath = "/vendor/app/Helper/Helper.apk",
            sharedUserId = "android.uid.system"
        )
        assertEquals(DebloatRisk.CRITICAL, critByUid)

        val (critCanbus, _) = DebloatAnalyzer.classifyApp(
            packageName = "com.raise.canbus.service",
            fileName = "CanbusService.apk",
            fullPath = "/system/priv-app/CanbusService/CanbusService.apk",
            sharedUserId = null
        )
        assertEquals(DebloatRisk.CRITICAL, critCanbus)

        val selected = listOf(
            DebloatAppItem(
                ext4Entry = Ext4Entry(
                    inodeNumber = 15L,
                    name = "AmapAuto.apk",
                    fullPath = "/system/app/AmapAuto/AmapAuto.apk",
                    parentDirPath = "/system/app/AmapAuto",
                    size = 15 * 1024 * 1024L,
                    mode = 0x81A4,
                    isDir = false,
                    isSymlink = false
                ),
                appName = "AutoNavi Map",
                packageName = "com.autonavi.amapauto",
                sharedUserId = null,
                sizeBytes = 15 * 1024 * 1024L,
                risk = DebloatRisk.SAFE,
                explanation = "Safe"
            )
        )

        val sh = DebloatAnalyzer.buildHeadUnitTerminalScript(selected)
        assertTrue(sh.contains("pm disable-user --user 0 com.autonavi.amapauto"))
        assertTrue(sh.contains("pm uninstall -k --user 0 com.autonavi.amapauto"))
        assertTrue(sh.contains("pm enable com.autonavi.amapauto"))
        assertFalse(sh.contains("adb shell"))

        val manual = DebloatAnalyzer.buildManualDisableGuide(selected)
        assertTrue(manual.contains("AutoNavi Map | com.autonavi.amapauto | 15.00 МБ |"))

        val paths = DebloatAnalyzer.buildSystemImgRemovalPaths(selected)
        assertTrue(paths.contains("/system/app/AmapAuto"))
    }

    // ==================== SafeDisableEngine Tests ====================

    @Test
    fun safeDisableEngine_blocksCriticalPackagesAndSystemUid_validatesNames_generatesNoAdbScript_andPersistsJournal() {
        val criticalCases = listOf(
            "android" to null,
            "com.android.systemui" to null,
            "com.android.settings" to null,
            "com.android.packageinstaller" to null,
            "com.android.providers.media" to null,
            "com.vendor.mcu.service" to null,
            "com.xy.canbus" to null,
            "com.desay.audio" to null,
            "com.car.carservice" to null,
            "com.oem.vehicle" to null,
            "com.auto.hvac" to null,
            "com.custom.helper" to "android.uid.system"
        )
        criticalCases.forEach { (pkg, uid) ->
            val assessment = SafeDisableEngine.assessSafety(packageName = pkg, sharedUserId = uid)
            assertTrue("Expected critical block for $pkg ($uid)", assessment.isCriticalBlocked)
            assertEquals(DebloatRisk.CRITICAL, assessment.risk)
            assertEquals(SafeDisableEngine.CRITICAL_BLOCK_MESSAGE, assessment.blockReason)
        }

        val safeAssessment = SafeDisableEngine.assessSafety(
            packageName = "com.autonavi.amapauto",
            sharedUserId = null,
            fileName = "AmapAuto.apk",
            fullPath = "/system/app/AmapAuto/AmapAuto.apk"
        )
        assertFalse(safeAssessment.isCriticalBlocked)
        assertEquals(DebloatRisk.SAFE, safeAssessment.risk)
        assertEquals(null, safeAssessment.blockReason)

        assertTrue(SafeDisableEngine.isValidPackageName("com.autonavi.amapauto"))
        assertFalse(SafeDisableEngine.isValidPackageName("com.bad;rm -rf /"))
        assertFalse(SafeDisableEngine.isValidPackageName("Не определён"))
        assertFalse(SafeDisableEngine.isValidPackageName(""))

        val script = SafeDisableEngine.buildSafeDisableScript("AutoNavi", "com.autonavi.amapauto")
        assertTrue(script.contains("pm disable-user --user 0 com.autonavi.amapauto"))
        assertTrue(script.contains("pm enable com.autonavi.amapauto"))
        assertFalse(script.contains("adb shell"))

        val records = listOf(
            DisabledAppRecord("com.autonavi.amapauto", "AutoNavi \"Car\"", 1700000000000L),
            DisabledAppRecord("com.txznet.adapter", "TXZ Voice", 1700000500000L)
        )
        val json = SafeDisableEngine.serializeDisabledAppsJson(records)
        val parsed = SafeDisableEngine.parseDisabledAppsJson(json)
        assertEquals(records, parsed)
    }

    // ==================== Synthetic Test Builders ====================

    private fun buildSyntheticExt4Image(
        outFile: File,
        volumeName: String,
        buildPropBytes: ByteArray,
        apkBytes: ByteArray
    ) {
        val blockSize = 4096
        val totalBlocks = 32
        val image = ByteArray(totalBlocks * blockSize)

        // Superblock at offset 0x400 (block 0)
        val sbOff = 0x400
        putU32LE(image, sbOff + 0x00, 32L) // inodesCount
        putU32LE(image, sbOff + 0x04, totalBlocks.toLong()) // blocksCountLo
        putU32LE(image, sbOff + 0x18, 2L) // logBlockSize -> 4096
        putU32LE(image, sbOff + 0x20, 8192L) // blocksPerGroup
        putU32LE(image, sbOff + 0x28, 32L) // inodesPerGroup
        putU16LE(image, sbOff + 0x38, 0xEF53) // EXT4 magic
        putU32LE(image, sbOff + 0x4C, 1L) // revLevel
        putU16LE(image, sbOff + 0x58, 256) // inodeSize
        putU32LE(image, sbOff + 0x60, 0x80L) // featureIncompat = 64bit
        val volBytes = volumeName.toByteArray(StandardCharsets.US_ASCII)
        System.arraycopy(volBytes, 0, image, sbOff + 0x78, volBytes.size.coerceAtMost(16))
        putU16LE(image, sbOff + 0xFE, 64) // descSize = 64

        // BGDT at block 1 (offset 4096) -> inode table starts at block 2
        val bgdtOff = blockSize
        putU32LE(image, bgdtOff + 0x08, 2L) // bg_inode_table_lo = block 2

        val inodeTableOff = 2 * blockSize
        val inodeSize = 256

        fun writeInode(
            inodeNum: Int,
            mode: Int,
            size: Long,
            extentDataBlock: Int
        ) {
            val off = inodeTableOff + (inodeNum - 1) * inodeSize
            putU16LE(image, off + 0x00, mode)
            putU32LE(image, off + 0x04, size and 0xFFFFFFFFL)
            putU32LE(image, off + 0x20, 0x80000L) // EXT4_EXTENTS_FL
            putU32LE(image, off + 0x6C, size ushr 32)
            // Extent header inside i_block (off + 0x28)
            val eb = off + 0x28
            putU16LE(image, eb + 0, 0xF30A) // magic
            putU16LE(image, eb + 2, 1) // entries = 1
            putU16LE(image, eb + 4, 4) // max
            putU16LE(image, eb + 6, 0) // depth = 0 (leaf)
            // Extent leaf
            putU32LE(image, eb + 12, 0L) // ee_block = 0
            putU16LE(image, eb + 16, 1) // ee_len = 1
            putU16LE(image, eb + 18, 0) // ee_start_hi = 0
            putU32LE(image, eb + 20, extentDataBlock.toLong()) // ee_start_lo
        }

        fun writeDirBlock(blockNum: Int, entries: List<Triple<Int, Int, String>>) {
            var pos = blockNum * blockSize
            entries.forEachIndexed { idx, (inode, fileType, name) ->
                val nameBytes = name.toByteArray(StandardCharsets.UTF_8)
                val rawRecLen = ((8 + nameBytes.size + 3) / 4) * 4
                val recLen = if (idx == entries.lastIndex) {
                    (blockNum + 1) * blockSize - pos
                } else {
                    rawRecLen
                }
                putU32LE(image, pos + 0, inode.toLong())
                putU16LE(image, pos + 4, recLen)
                image[pos + 6] = nameBytes.size.toByte()
                image[pos + 7] = fileType.toByte()
                System.arraycopy(nameBytes, 0, image, pos + 8, nameBytes.size)
                pos += recLen
            }
        }

        // Inodes: 2 = "/", 11 = "/system", 12 = "/system/app", 13 = "/system/app/AmapAuto",
        // 14 = "/system/build.prop", 15 = "/system/app/AmapAuto/AmapAuto.apk"
        // Data blocks: 5="/", 6="/system", 7="/system/app", 8="/system/app/AmapAuto", 9=build.prop, 10=AmapAuto.apk
        writeInode(2, 0x41ED, blockSize.toLong(), 5)
        writeDirBlock(5, listOf(Triple(2, 2, "."), Triple(2, 2, ".."), Triple(11, 2, "system")))

        writeInode(11, 0x41ED, blockSize.toLong(), 6)
        writeDirBlock(
            6,
            listOf(
                Triple(11, 2, "."),
                Triple(2, 2, ".."),
                Triple(12, 2, "app"),
                Triple(14, 1, "build.prop")
            )
        )

        writeInode(12, 0x41ED, blockSize.toLong(), 7)
        writeDirBlock(7, listOf(Triple(12, 2, "."), Triple(11, 2, ".."), Triple(13, 2, "AmapAuto")))

        writeInode(13, 0x41ED, blockSize.toLong(), 8)
        writeDirBlock(8, listOf(Triple(13, 2, "."), Triple(12, 2, ".."), Triple(15, 1, "AmapAuto.apk")))

        writeInode(14, 0x81A4, buildPropBytes.size.toLong(), 9)
        System.arraycopy(buildPropBytes, 0, image, 9 * blockSize, buildPropBytes.size)

        // Test extent depth=1 index block on inode 15 (root extent index -> block 11 -> data block 10)
        val ino15Off = inodeTableOff + (15 - 1) * inodeSize
        putU16LE(image, ino15Off + 0x00, 0x81A4)
        putU32LE(image, ino15Off + 0x04, apkBytes.size.toLong())
        putU32LE(image, ino15Off + 0x20, 0x80000L)
        val eb15 = ino15Off + 0x28
        putU16LE(image, eb15 + 0, 0xF30A)
        putU16LE(image, eb15 + 2, 1)
        putU16LE(image, eb15 + 4, 4)
        putU16LE(image, eb15 + 6, 1) // depth = 1 index node
        putU32LE(image, eb15 + 12, 0L) // ei_block
        putU32LE(image, eb15 + 16, 11L) // ei_leaf_lo = block 11
        putU16LE(image, eb15 + 20, 0) // ei_leaf_hi

        // Child extent leaf block at block 11
        val b11 = 11 * blockSize
        putU16LE(image, b11 + 0, 0xF30A)
        putU16LE(image, b11 + 2, 1)
        putU16LE(image, b11 + 4, 340)
        putU16LE(image, b11 + 6, 0) // depth = 0 leaf
        putU32LE(image, b11 + 12, 0L)
        putU16LE(image, b11 + 16, 1)
        putU16LE(image, b11 + 18, 0)
        putU32LE(image, b11 + 20, 10L) // physical block 10

        System.arraycopy(apkBytes, 0, image, 10 * blockSize, apkBytes.size)
        outFile.writeBytes(image)
    }

    private fun buildCpioNewcArchive(entries: List<Triple<String, Int, ByteArray>>): ByteArray {
        val out = ByteArrayOutputStream()
        fun writeEntry(name: String, mode: Int, data: ByteArray) {
            val nameWithNul = (name + "\u0000").toByteArray(StandardCharsets.UTF_8)
            val hdr = String.format(
                java.util.Locale.US,
                "070701%08X%08X%08X%08X%08X%08X%08X%08X%08X%08X%08X%08X%08X",
                1, mode, 0, 0, 1, 0, data.size, 0, 0, 0, 0, nameWithNul.size, 0
            )
            out.write(hdr.toByteArray(StandardCharsets.US_ASCII))
            out.write(nameWithNul)
            val namePad = (4 - ((110 + nameWithNul.size) % 4)) % 4
            repeat(namePad) { out.write(0) }
            out.write(data)
            val dataPad = (4 - (data.size % 4)) % 4
            repeat(dataPad) { out.write(0) }
        }
        entries.forEach { (name, mode, data) -> writeEntry(name, mode, data) }
        writeEntry("TRAILER!!!", 0, ByteArray(0))
        return out.toByteArray()
    }

    private fun buildSyntheticArsc(
        strings: List<String>,
        isUtf8: Boolean,
        includeStyleOnFirst: Boolean,
        tailBytes: ByteArray
    ): ByteArray {
        val stringsData = ByteArrayOutputStream()
        val offsets = IntArray(strings.size)
        strings.forEachIndexed { idx, text ->
            offsets[idx] = stringsData.size()
            if (isUtf8) {
                val utf8 = text.toByteArray(StandardCharsets.UTF_8)
                stringsData.write(text.length and 0x7F)
                stringsData.write(utf8.size and 0x7F)
                stringsData.write(utf8)
                stringsData.write(0)
            } else {
                writeU16(stringsData, text.length)
                stringsData.write(text.toByteArray(StandardCharsets.UTF_16LE))
                stringsData.write(0)
                stringsData.write(0)
            }
        }
        while (stringsData.size() % 4 != 0) stringsData.write(0)

        val styleCount = if (includeStyleOnFirst) 1 else 0
        val stylesBlock = ByteArrayOutputStream()
        if (includeStyleOnFirst) {
            // ResStringPool_span(name=0, first=0, last=6) + sentinel 0xFFFFFFFF
            writeU32(stylesBlock, 0L)
            writeU32(stylesBlock, 0L)
            writeU32(stylesBlock, 6L)
            writeU32(stylesBlock, 0xFFFFFFFFL)
        }

        val poolHeaderSize = 28
        val offsetsSize = (strings.size + styleCount) * 4
        val stringsStart = poolHeaderSize + offsetsSize
        val stylesStart = if (styleCount > 0) stringsStart + stringsData.size() else 0
        val rawPoolSize = stringsStart + stringsData.size() + stylesBlock.size()
        val pad = (4 - (rawPoolSize % 4)) % 4
        val poolSize = rawPoolSize + pad

        val poolOut = ByteArrayOutputStream()
        writeU16(poolOut, 0x0001) // RES_STRING_POOL_TYPE
        writeU16(poolOut, poolHeaderSize)
        writeU32(poolOut, poolSize.toLong())
        writeU32(poolOut, strings.size.toLong())
        writeU32(poolOut, styleCount.toLong())
        writeU32(poolOut, if (isUtf8) 0x0100L else 0L)
        writeU32(poolOut, stringsStart.toLong())
        writeU32(poolOut, stylesStart.toLong())
        offsets.forEach { writeU32(poolOut, it.toLong()) }
        if (styleCount > 0) writeU32(poolOut, 0L)
        stringsData.writeTo(poolOut)
        stylesBlock.writeTo(poolOut)
        repeat(pad) { poolOut.write(0) }

        val tableHeaderSize = 12
        val totalSize = tableHeaderSize + poolOut.size() + tailBytes.size
        val fullOut = ByteArrayOutputStream()
        writeU16(fullOut, 0x0002) // RES_TABLE_TYPE
        writeU16(fullOut, tableHeaderSize)
        writeU32(fullOut, totalSize.toLong())
        writeU32(fullOut, 1L) // packageCount
        poolOut.writeTo(fullOut)
        fullOut.write(tailBytes)
        return fullOut.toByteArray()
    }

    private fun alignUp(value: Int, align: Int): Int {
        val rem = value % align
        return if (rem == 0) value else value + (align - rem)
    }

    private fun writeU16(out: ByteArrayOutputStream, v: Int) {
        out.write(v and 0xFF)
        out.write((v ushr 8) and 0xFF)
    }

    private fun writeU32(out: ByteArrayOutputStream, v: Long) {
        out.write((v and 0xFFL).toInt())
        out.write(((v ushr 8) and 0xFFL).toInt())
        out.write(((v ushr 16) and 0xFFL).toInt())
        out.write(((v ushr 24) and 0xFFL).toInt())
    }

    private fun putU16LE(buf: ByteArray, off: Int, v: Int) {
        buf[off] = (v and 0xFF).toByte()
        buf[off + 1] = ((v ushr 8) and 0xFF).toByte()
    }

    private fun putU32LE(buf: ByteArray, off: Int, v: Long) {
        buf[off] = (v and 0xFFL).toByte()
        buf[off + 1] = ((v ushr 8) and 0xFFL).toByte()
        buf[off + 2] = ((v ushr 16) and 0xFFL).toByte()
        buf[off + 3] = ((v ushr 24) and 0xFFL).toByte()
    }

    // ==================== EXT4 Toggle & Auto-Repack Tests ====================

    @Test
    fun ext4Engine_toggleApkInExt4_renamesInPlacePreservesDataAndDetectsMetadataCsum() {
        val imgFile = tmpDir.newFile("system_toggle.img")
        val apkFakePayload = byteArrayOf(0x50, 0x4B, 0x03, 0x04, 0x14, 0x00, 0x00, 0x00) +
            "CLASSES_DEX_MOCK_DATA_12345".toByteArray(StandardCharsets.US_ASCII)
        buildSyntheticExt4Image(
            outFile = imgFile,
            volumeName = "system",
            buildPropBytes = "ro.build.id=TEST\n".toByteArray(StandardCharsets.UTF_8),
            apkBytes = apkFakePayload
        )

        val resDisable = Ext4Engine.toggleApkInExt4(imgFile, "/system/app/AmapAuto/AmapAuto.apk", disable = true)
        assertTrue(resDisable.isDisabled)
        assertTrue(resDisable.verifiedOnDisk)
        assertEquals(8L, resDisable.blockNumber)
        assertTrue(resDisable.message.contains("Проверено на диске"))
        assertFalse(resDisable.metadataCsumWarning)
        assertEquals("/system/app/AmapAuto/AmapAuto.apk", resDisable.oldFullPath)
        assertEquals("/system/app/AmapAuto/AmapAuto.bak", resDisable.newFullPath)
        assertEquals("AmapAuto.bak", resDisable.newFileName)

        val sb = Ext4Engine.parseSuperblock(imgFile)
        val dirEntries = Ext4Engine.listDirectory(imgFile, sb, "/system/app/AmapAuto")
        val bakEntry = dirEntries.firstOrNull { it.name == "AmapAuto.bak" }
        assertNotNull(bakEntry)
        assertTrue(bakEntry!!.isBak)
        assertFalse(bakEntry.isApk)
        assertTrue(bakEntry.isApkOrBak)

        assertEquals(0, Ext4Engine.findAllApks(imgFile, sb, includeBak = false).size)
        assertEquals(1, Ext4Engine.findAllApks(imgFile, sb, includeBak = true).size)

        val extractedBak = tmpDir.newFile("extracted_bak.apk")
        Ext4Engine.extractEntryToTempFile(imgFile, sb, bakEntry, extractedBak)
        assertTrue(extractedBak.readBytes().contentEquals(apkFakePayload))

        val resEnable = Ext4Engine.toggleApkInExt4(imgFile, "/system/app/AmapAuto/AmapAuto.bak", disable = false)
        assertFalse(resEnable.isDisabled)
        assertEquals("/system/app/AmapAuto/AmapAuto.apk", resEnable.newFullPath)
        assertEquals(1, Ext4Engine.findAllApks(imgFile, sb, includeBak = false).size)

        // Устанавливаем флаг METADATA_CSUM (0x0400) в суперблоке на смещении 0x464
        RandomAccessFile(imgFile, "rw").use { raf ->
            raf.seek(0x464L)
            raf.write(byteArrayOf(0x00, 0x04, 0x00, 0x00))
        }
        val resWarn = Ext4Engine.toggleApkInExt4(imgFile, "/system/app/AmapAuto/AmapAuto.apk", disable = true)
        assertTrue(resWarn.metadataCsumWarning)
        assertTrue(resWarn.message.contains("METADATA_CSUM"))
    }

    @Test
    fun payloadRepackEngine_repacksModifiedExt4AndOtaZip_withExactStoreOffsets() {
        val systemImg = tmpDir.newFile("system_payload.img")
        val apkBytes = byteArrayOf(0x50, 0x4B, 0x03, 0x04, 0x14, 0x00, 0x00, 0x00) +
            "AMAP_AUTO_APK_CONTENT".toByteArray(StandardCharsets.US_ASCII)
        buildSyntheticExt4Image(
            outFile = systemImg,
            volumeName = "system",
            buildPropBytes = "ro.product.model=TestHU\n".toByteArray(StandardCharsets.UTF_8),
            apkBytes = apkBytes
        )

        val bootImg = tmpDir.newFile("boot_payload.img")
        val bootBytes = ByteArray(16 * 1024) { idx -> ((idx * 31 + 7) and 0xFF).toByte() }
        bootImg.writeBytes(bootBytes)

        val origPayload = tmpDir.newFile("orig_payload.bin")
        buildSyntheticCrAuPayload(
            outFile = origPayload,
            bootBytes = bootBytes,
            systemBytes = systemImg.readBytes()
        )

        val origZip = tmpDir.newFile("orig_ota.zip")
        val origMetaText = "ota-required-cache=0\n" +
            "ota-streaming-property-files=payload_metadata.bin:0:0,payload.bin:0:0,payload_properties.txt:0:0,care_map.txt:0:0,compatibility.zip:0:0\n" +
            "post-timestamp=1700000000\n"
        buildSyntheticOtaZip(
            outZip = origZip,
            payloadFile = origPayload,
            metadataText = origMetaText
        )

        // Точечно отключаем APK внутри system.img
        val toggleRes = Ext4Engine.toggleApkInExt4(systemImg, "/system/app/AmapAuto/AmapAuto.apk", disable = true)
        assertTrue(toggleRes.isDisabled)

        // 1. Точечная пересборка payload.bin
        val repackedPayload = tmpDir.newFile("repacked_payload.bin")
        val props = PayloadRepackEngine.repackPartitionIntoPayload(
            origPayload = origPayload,
            patchedImg = systemImg,
            partitionName = "system",
            modifiedBlockOffsets = setOf(toggleRes.patchedByteOffset),
            outPayload = repackedPayload
        )
        assertEquals(repackedPayload.length(), props.fileSize)
        assertTrue(props.metadataSize > 24L)

        val reparsed = PayloadEngine.parseManifestIfPresent(repackedPayload)
        assertNotNull(reparsed)
        assertEquals(0, reparsed!!.metadataSignatureSize)
        assertEquals(2, reparsed.partitions.size)

        val sysPart = reparsed.partitions.first { it.name == "system" }
        val bootPart = reparsed.partitions.first { it.name == "boot" }

        val extractedSystem = tmpDir.newFile("restored_system.img")
        val sysExtractRes = PayloadEngine.extractPartitionToFile(
            payloadFile = repackedPayload,
            dataOffset = reparsed.dataOffset,
            partition = sysPart,
            blockSize = reparsed.blockSize,
            outImgFile = extractedSystem
        )
        assertEquals(true, sysExtractRes.sha256Matched)
        assertTrue(extractedSystem.readBytes().contentEquals(systemImg.readBytes()))

        val extractedBoot = tmpDir.newFile("restored_boot.img")
        val bootExtractRes = PayloadEngine.extractPartitionToFile(
            payloadFile = repackedPayload,
            dataOffset = reparsed.dataOffset,
            partition = bootPart,
            blockSize = reparsed.blockSize,
            outImgFile = extractedBoot
        )
        assertEquals(true, bootExtractRes.sha256Matched)
        assertTrue(extractedBoot.readBytes().contentEquals(bootBytes))

        // 2. Пересборка OTA ZIP (STORE) + проверка точных смещений в metadata
        val repackedZip = tmpDir.newFile("repacked_ota.zip")
        PayloadRepackEngine.repackOtaZip(
            origZip = origZip,
            newPayload = repackedPayload,
            props = props,
            outZip = repackedZip
        )

        ZipFile(repackedZip).use { zf ->
            val pEntry = zf.getEntry("payload.bin")
            val propEntry = zf.getEntry("payload_properties.txt")
            val metaEntry = zf.getEntry("META-INF/com/android/metadata")
            assertNotNull(pEntry)
            assertNotNull(propEntry)
            assertNotNull(metaEntry)
            assertEquals(ZipEntry.STORED, pEntry!!.method)
            assertEquals(ZipEntry.STORED, propEntry!!.method)
            assertEquals(ZipEntry.STORED, metaEntry!!.method)

            val actualPropText = zf.getInputStream(propEntry).readBytes().toString(StandardCharsets.UTF_8)
            assertEquals(props.toPropertiesText(), actualPropText)

            val actualMetaText = zf.getInputStream(metaEntry).readBytes().toString(StandardCharsets.UTF_8)
            val streamLine = actualMetaText.lines().first { it.startsWith("ota-streaming-property-files=") }
            val tokens = streamLine.substringAfter("ota-streaming-property-files=")
                .split(',')
                .associate { tok ->
                    val parts = tok.split(':')
                    parts[0] to (parts[1].toLong() to parts[2].toLong())
                }

            val (pOff, pLen) = tokens.getValue("payload.bin")
            assertEquals(repackedPayload.length(), pLen)
            val (pmOff, pmLen) = tokens.getValue("payload_metadata.bin")
            assertEquals(pOff, pmOff)
            assertEquals(props.metadataSize, pmLen)
            val (prOff, prLen) = tokens.getValue("payload_properties.txt")
            assertEquals(props.toPropertiesText().length.toLong(), prLen)

            RandomAccessFile(repackedZip, "r").use { raf ->
                val pMagic = ByteArray(4)
                raf.seek(pOff)
                raf.readFully(pMagic)
                assertEquals("CrAU", String(pMagic, StandardCharsets.US_ASCII))

                val prBytes = ByteArray(prLen.toInt())
                raf.seek(prOff)
                raf.readFully(prBytes)
                assertEquals(props.toPropertiesText(), String(prBytes, StandardCharsets.UTF_8))
            }
        }
    }

    @Test
    fun firmwareEngine_verifyAndUpdateDesaHeaderCrc32_updatesMatchingAndWarnsOnMismatch() {
        val part0 = "PART0_DATA".toByteArray(StandardCharsets.US_ASCII)
        val part1 = "PART1_DATA_LONGER".toByteArray(StandardCharsets.US_ASCII)
        val tableEnd = 12 + 2 * 16 // 44 (0x2C)

        fun buildDesaFile(out: File, p0Off: Long, p0Len: Long, p1Off: Long, p1Len: Long, crcOverride: Long?) {
            val buf = ByteArray(tableEnd + 4 + part0.size + part1.size)
            System.arraycopy("DESA".toByteArray(StandardCharsets.US_ASCII), 0, buf, 0, 4)
            putU32LE(buf, 4, 2L) // partCount = 2
            putU32LE(buf, 8, 1L) // version = 1
            // Entry 0
            putU32LE(buf, 12, 0L)
            putU32LE(buf, 16, 0L)
            putU32LE(buf, 20, p0Off)
            putU32LE(buf, 24, p0Len)
            // Entry 1
            putU32LE(buf, 28, 1L)
            putU32LE(buf, 32, 0L)
            putU32LE(buf, 36, p1Off)
            putU32LE(buf, 40, p1Len)
            val crcVal = crcOverride ?: CRC32().apply { update(buf, 0, tableEnd) }.value
            putU32LE(buf, tableEnd, crcVal)
            System.arraycopy(part0, 0, buf, tableEnd + 4, part0.size)
            System.arraycopy(part1, 0, buf, tableEnd + 4 + part0.size, part1.size)
            out.writeBytes(buf)
        }

        // Case A: matching CRC32(0x0000..0x2B) -> automatically updated on target
        val origMatch = tmpDir.newFile("desa_orig_match.bin")
        val targetMatch = tmpDir.newFile("desa_target_match.bin")
        val p0Off = (tableEnd + 4).toLong()
        val p1Off = p0Off + part0.size
        buildDesaFile(origMatch, p0Off, part0.size.toLong(), p1Off, part1.size.toLong(), crcOverride = null)
        buildDesaFile(targetMatch, p0Off, part0.size.toLong() + 128L, p1Off + 128L, part1.size.toLong(), crcOverride = 0L)

        val desaInfo = FirmwareEngine.parseDesaInfoIfPresent(origMatch)
        assertNotNull(desaInfo)
        val resUpdated = RandomAccessFile(targetMatch, "rw").use { raf ->
            FirmwareEngine.verifyAndUpdateDesaHeaderCrc32(origMatch, raf, desaInfo!!)
        }
        assertNotNull(resUpdated)
        assertTrue(resUpdated!!.crcUpdated)
        assertEquals("LE", resUpdated.endian)
        assertNull(resUpdated.warningMessage)

        val targetBytes = targetMatch.readBytes()
        val expectedNewCrc = CRC32().apply { update(targetBytes, 0, tableEnd) }.value
        val actualWrittenCrc = (targetBytes[tableEnd].toLong() and 0xFFL) or
            ((targetBytes[tableEnd + 1].toLong() and 0xFFL) shl 8) or
            ((targetBytes[tableEnd + 2].toLong() and 0xFFL) shl 16) or
            ((targetBytes[tableEnd + 3].toLong() and 0xFFL) shl 24)
        assertEquals(expectedNewCrc, actualWrittenCrc)

        // Case B: non-matching CRC -> leaves bytes untouched and returns warning
        val origMismatch = tmpDir.newFile("desa_orig_mismatch.bin")
        val targetMismatch = tmpDir.newFile("desa_target_mismatch.bin")
        val sentinel = 0xDEADBEEFL
        buildDesaFile(origMismatch, p0Off, part0.size.toLong(), p1Off, part1.size.toLong(), crcOverride = sentinel)
        buildDesaFile(targetMismatch, p0Off, part0.size.toLong() + 64L, p1Off + 64L, part1.size.toLong(), crcOverride = sentinel)

        val desaMismatch = FirmwareEngine.parseDesaInfoIfPresent(origMismatch)!!
        val resWarn = RandomAccessFile(targetMismatch, "rw").use { raf ->
            FirmwareEngine.verifyAndUpdateDesaHeaderCrc32(origMismatch, raf, desaMismatch)
        }
        assertNotNull(resWarn)
        assertFalse(resWarn!!.crcUpdated)
        assertNotNull(resWarn.warningMessage)

        val mismatchBytes = targetMismatch.readBytes()
        val keptVal = (mismatchBytes[tableEnd].toLong() and 0xFFL) or
            ((mismatchBytes[tableEnd + 1].toLong() and 0xFFL) shl 8) or
            ((mismatchBytes[tableEnd + 2].toLong() and 0xFFL) shl 16) or
            ((mismatchBytes[tableEnd + 3].toLong() and 0xFFL) shl 24)
        assertEquals(sentinel, keptVal)
    }

    private fun buildSyntheticCrAuPayload(
        outFile: File,
        bootBytes: ByteArray,
        systemBytes: ByteArray
    ) {
        val blockSize = 4096
        val opsStream = ByteArrayOutputStream()

        fun pbVarint(out: ByteArrayOutputStream, v: Long) {
            var x = v
            while (true) {
                if ((x and 0x7FL.inv()) == 0L) {
                    out.write(x.toInt())
                    return
                }
                out.write(((x.toInt() and 0x7F) or 0x80))
                x = x ushr 7
            }
        }

        fun pbTag(out: ByteArrayOutputStream, field: Int, wire: Int) {
            pbVarint(out, ((field shl 3) or wire).toLong())
        }

        fun pbBytes(out: ByteArrayOutputStream, field: Int, data: ByteArray) {
            pbTag(out, field, 2)
            pbVarint(out, data.size.toLong())
            out.write(data)
        }

        fun encodeExtent(startBlock: Long, numBlocks: Long): ByteArray {
            val b = ByteArrayOutputStream()
            pbTag(b, 1, 0); pbVarint(b, startBlock)
            pbTag(b, 2, 0); pbVarint(b, numBlocks)
            return b.toByteArray()
        }

        fun encodePartitionInfo(data: ByteArray): ByteArray {
            val b = ByteArrayOutputStream()
            pbTag(b, 1, 0); pbVarint(b, data.size.toLong())
            pbBytes(b, 2, MessageDigest.getInstance("SHA-256").digest(data))
            return b.toByteArray()
        }

        fun encodeInstallOp(type: Int, dataOffset: Long, dataBytes: ByteArray, startBlock: Long, numBlocks: Long): ByteArray {
            val b = ByteArrayOutputStream()
            pbTag(b, 1, 0); pbVarint(b, type.toLong())
            pbTag(b, 2, 0); pbVarint(b, dataOffset)
            pbTag(b, 3, 0); pbVarint(b, dataBytes.size.toLong())
            pbBytes(b, 6, encodeExtent(startBlock, numBlocks))
            pbBytes(b, 8, MessageDigest.getInstance("SHA-256").digest(dataBytes))
            return b.toByteArray()
        }

        // Partition 1: boot (1 REPLACE op)
        val bootOff = opsStream.size().toLong()
        opsStream.write(bootBytes)
        val bootOp = encodeInstallOp(0, bootOff, bootBytes, 0L, (bootBytes.size / blockSize).toLong())
        val bootPartPb = ByteArrayOutputStream().apply {
            pbBytes(this, 1, "boot".toByteArray(StandardCharsets.UTF_8))
            pbBytes(this, 7, encodePartitionInfo(bootBytes))
            pbBytes(this, 8, bootOp)
        }.toByteArray()

        // Partition 2: system (4 REPLACE_XZ ops across 32 blocks, 8 blocks each)
        val sysBlocks = systemBytes.size / blockSize
        val chunkBlocks = 8
        val sysOps = mutableListOf<ByteArray>()
        var blk = 0
        while (blk < sysBlocks) {
            val count = minOf(chunkBlocks, sysBlocks - blk)
            val rawChunk = systemBytes.copyOfRange(blk * blockSize, (blk + count) * blockSize)
            val xzChunk = ByteArrayOutputStream().use { baos ->
                XZOutputStream(baos, LZMA2Options(2), XZ.CHECK_CRC32).use { xz -> xz.write(rawChunk) }
                baos.toByteArray()
            }
            val opOff = opsStream.size().toLong()
            opsStream.write(xzChunk)
            sysOps.add(encodeInstallOp(8, opOff, xzChunk, blk.toLong(), count.toLong()))
            blk += count
        }
        val sysPartPb = ByteArrayOutputStream().apply {
            pbBytes(this, 1, "system".toByteArray(StandardCharsets.UTF_8))
            pbBytes(this, 7, encodePartitionInfo(systemBytes))
            sysOps.forEach { pbBytes(this, 8, it) }
        }.toByteArray()

        val manifestBytes = ByteArrayOutputStream().apply {
            pbTag(this, 3, 0); pbVarint(this, blockSize.toLong())
            pbTag(this, 12, 0); pbVarint(this, 2L) // minor_version
            pbBytes(this, 13, bootPartPb)
            pbBytes(this, 13, sysPartPb)
        }.toByteArray()

        val header = ByteArray(24)
        System.arraycopy("CrAU".toByteArray(StandardCharsets.US_ASCII), 0, header, 0, 4)
        fun putU64BE(off: Int, v: Long) {
            for (i in 0 until 8) header[off + i] = ((v ushr (56 - i * 8)) and 0xFFL).toByte()
        }
        putU64BE(4, 2L)
        putU64BE(12, manifestBytes.size.toLong())
        // metadata_signature_size = 0 at offset 20..23

        outFile.outputStream().use { out ->
            out.write(header)
            out.write(manifestBytes)
            opsStream.writeTo(out)
        }
    }

    private fun buildSyntheticOtaZip(
        outZip: File,
        payloadFile: File,
        metadataText: String
    ) {
        fun putStored(zos: ZipOutputStream, name: String, data: ByteArray) {
            val crc = CRC32().apply { update(data) }.value
            val ze = ZipEntry(name).apply {
                method = ZipEntry.STORED
                size = data.size.toLong()
                compressedSize = data.size.toLong()
                this.crc = crc
            }
            zos.putNextEntry(ze)
            zos.write(data)
            zos.closeEntry()
        }

        ZipOutputStream(outZip.outputStream()).use { zos ->
            putStored(zos, "payload.bin", payloadFile.readBytes())
            putStored(zos, "payload_properties.txt", "FILE_HASH=old\nFILE_SIZE=1\n".toByteArray())
            putStored(zos, "care_map.txt", "system\n1,0,32\n".toByteArray())
            putStored(zos, "compatibility.zip", byteArrayOf(0x50, 0x4B, 0x05, 0x06) + ByteArray(18))
            putStored(zos, "META-INF/com/android/metadata", metadataText.toByteArray(StandardCharsets.UTF_8))
        }
    }

    // ==================== ApkInspector Tests ====================

    @Test
    fun apkInspector_dictionaryCjkFormatting_permissionChips_smartDesc_andUiPreviewFilter() {
        // 1. Dictionary matching + CJK label combination
        val kuwo = KnownAutoAppsDict.match(packageName = "cn.kuwo.kwmusiccar", appLabel = "酷我音乐")
        assertNotNull(kuwo)
        assertTrue(kuwo!!.description.contains("Kuwo Music"))
        assertEquals("Kuwo Music (酷我音乐)", KnownAutoAppsDict.formatDisplayTitle("酷我音乐", kuwo))

        val amap = KnownAutoAppsDict.match(packageName = "com.autonavi.amapauto")
        assertNotNull(amap)
        assertTrue(amap!!.description.contains("AutoNavi"))

        val canbus = KnownAutoAppsDict.match(packageName = "com.desay.svauto.mcu")
        assertNotNull(canbus)
        assertTrue(canbus!!.description.contains("Desay SV"))

        val cameras = KnownAutoAppsDict.match(packageName = "com.car.avm360", fileName = "AVM_360.apk")
        assertNotNull(cameras)
        assertTrue(cameras!!.description.contains("360"))

        assertNull(KnownAutoAppsDict.match(packageName = "org.example.customtool", appLabel = "My Utility"))

        // 2. Russian permission chips (7 key permissions + deduplication)
        val chips = ApkInspector.mapPermissionsToRussianChips(
            listOf(
                "android.permission.ACCESS_FINE_LOCATION",
                "android.permission.ACCESS_COARSE_LOCATION",
                "android.permission.INTERNET",
                "android.permission.RECORD_AUDIO",
                "android.permission.BLUETOOTH_CONNECT",
                "android.permission.BLUETOOTH",
                "android.permission.CAMERA",
                "android.permission.RECEIVE_BOOT_COMPLETED",
                "android.permission.SYSTEM_ALERT_WINDOW"
            )
        )
        assertEquals(7, chips.size)
        assertTrue(chips.any { it.label == "📍 GPS / Геолокация" })
        assertTrue(chips.any { it.label == "🌐 Интернет" })
        assertTrue(chips.any { it.label == "🎤 Микрофон" })
        assertTrue(chips.any { it.label == "📶 Bluetooth" })
        assertTrue(chips.any { it.label == "📷 Камера" })
        assertTrue(chips.any { it.label == "🚀 Автозапуск при старте ГУ" })
        assertTrue(chips.any { it.label == "🪟 Поверх других окон" })

        // 3. Smart fallback descriptions
        val gpsDesc = ApkInspector.buildSmartDescription(
            rawPermissions = listOf("android.permission.ACCESS_FINE_LOCATION", "android.permission.INTERNET"),
            activitiesCount = 3,
            isBackgroundService = false
        )
        assertTrue(gpsDesc.contains("GPS"))

        val bgDesc = ApkInspector.buildSmartDescription(
            rawPermissions = listOf("android.permission.RECEIVE_BOOT_COMPLETED"),
            activitiesCount = 0,
            isBackgroundService = true
        )
        assertTrue(bgDesc.contains("Фоновая системная служба"))

        // 4. UI graphics preview candidate filtering (>= 8 KB, no .9.png, sorted desc, top 8)
        fun fakeEntry(path: String, sizeBytes: Long) = ZipSectionEntry(
            fileName = path,
            compressedSize = sizeBytes,
            uncompressedSize = sizeBytes,
            compressionMethod = 0,
            localHeaderOffset = 0L,
            isEncrypted = false,
            roleHint = "Ресурс",
            isTextPreviewable = false
        )
        val candidates = ApkInspector.selectUiPreviewCandidates(
            listOf(
                fakeEntry("res/drawable-xhdpi/tiny_icon.png", 2048L), // < 8 KB -> skip
                fakeEntry("res/drawable-xhdpi/btn_bg.9.png", 50_000L), // 9-patch -> skip
                fakeEntry("META-INF/CERT.RSA", 40_000L), // not res/assets -> skip
                fakeEntry("res/drawable-xxhdpi/bg_1.png", 12_000L),
                fakeEntry("res/drawable-xxhdpi/bg_2.webp", 45_000L),
                fakeEntry("res/mipmap-xxxhdpi/splash.jpg", 90_000L),
                fakeEntry("assets/promo_1.jpeg", 25_000L),
                fakeEntry("res/drawable/card_1.png", 10_000L),
                fakeEntry("res/drawable/card_2.png", 18_000L),
                fakeEntry("res/drawable/card_3.png", 30_000L),
                fakeEntry("res/drawable/card_4.png", 60_000L),
                fakeEntry("res/drawable/card_5.png", 15_000L),
                fakeEntry("res/drawable/card_6.png", 8_192L)
            )
        )
        assertEquals(8, candidates.size)
        assertEquals("res/mipmap-xxxhdpi/splash.jpg", candidates[0].fileName)
        assertEquals("res/drawable/card_4.png", candidates[1].fileName)
        assertFalse(candidates.any { it.fileName.endsWith(".9.png") })
        assertFalse(candidates.any { it.fileName.contains("tiny_icon") })
    }

    // ==================== Filtered JSON Export & Batch Audit Tests ====================

    @Test
    fun arscFilterAndJsonExport_excludesForeignLocalesAndTechnicalStrings_respectsActiveChips() {
        // 1. Строгий фильтр полезных строк интерфейса (ZH / EN)
        assertTrue(ArscTranslatorEngine.isUsefulBatchUiString("系统设置"))
        assertTrue(ArscTranslatorEngine.isUsefulBatchUiString("Navigation Settings"))
        assertTrue(ArscTranslatorEngine.isUsefulBatchUiString("Bluetooth Audio"))
        assertTrue(ArscTranslatorEngine.isUsefulBatchUiString("On/Off"))

        assertFalse(ArscTranslatorEngine.isUsefulBatchUiString("Søgemaskine")) // Датский (диакритика)
        assertFalse(ArscTranslatorEngine.isUsefulBatchUiString("การตั้งค่า")) // Тайский
        assertFalse(ArscTranslatorEngine.isUsefulBatchUiString("الإعدادات")) // Арабский
        assertFalse(ArscTranslatorEngine.isUsefulBatchUiString("सेटिंग्स")) // Хинди
        assertFalse(ArscTranslatorEngine.isUsefulBatchUiString("설정")) // Корейский
        assertFalse(ArscTranslatorEngine.isUsefulBatchUiString("設定した")) // Японская кана
        assertFalse(ArscTranslatorEngine.isUsefulBatchUiString("Настройки")) // Кириллица
        assertFalse(ArscTranslatorEngine.isUsefulBatchUiString("sans-serif-medium"))
        assertFalse(ArscTranslatorEngine.isUsefulBatchUiString("com.desay.settings"))
        assertFalse(ArscTranslatorEngine.isUsefulBatchUiString("WIFI_MODE_AP"))
        assertFalse(ArscTranslatorEngine.isUsefulBatchUiString("SETTINGS"))
        assertFalse(ArscTranslatorEngine.isUsefulBatchUiString("btnConfirmOk"))
        assertFalse(ArscTranslatorEngine.isUsefulBatchUiString("/system/app"))
        assertFalse(ArscTranslatorEngine.isUsefulBatchUiString("https://example.com"))

        val rawItems = listOf(
            ArscStringItem(0, "系统设置"),
            ArscStringItem(1, "Navigation Settings"),
            ArscStringItem(2, "Søgemaskine"),
            ArscStringItem(3, "การตั้งค่า"),
            ArscStringItem(4, "الإعدادات"),
            ArscStringItem(5, "सेटिंग्स"),
            ArscStringItem(6, "sans-serif-medium"),
            ArscStringItem(7, "Настройки", "Настройки")
        )

        // Фильтр «Только интерфейс» + «Только китайский»
        val onlyZhFiltered = ArscTranslatorEngine.filterItemsForDisplayAndExport(
            items = rawItems,
            onlyUiStrings = true,
            onlyChinese = true,
            onlyUntranslated = false
        )
        assertEquals(1, onlyZhFiltered.size)
        assertEquals("系统设置", onlyZhFiltered[0].original)

        val zhJson = ArscTranslatorEngine.exportDictionaryJson(onlyZhFiltered, respectPreFiltered = true)
        assertTrue(zhJson.contains("系统设置"))
        assertFalse(zhJson.contains("Navigation Settings"))
        assertFalse(zhJson.contains("Søgemaskine"))
        assertFalse(zhJson.contains("การตั้งค่า"))
        assertFalse(zhJson.contains("الإعدادات"))
        assertFalse(zhJson.contains("सेटिंग्स"))
        assertFalse(zhJson.contains("sans-serif-medium"))

        // Фильтр «Только интерфейс» + «Непереведённые» (без ограничения на китайский)
        val uiUntranslated = ArscTranslatorEngine.filterItemsForDisplayAndExport(
            items = rawItems,
            onlyUiStrings = true,
            onlyChinese = false,
            onlyUntranslated = true
        )
        assertEquals(listOf("系统设置", "Navigation Settings"), uiUntranslated.map { it.original })
    }

    @Test
    fun batchAuditEngine_streamingJsonRoundtrip_andInPlaceExt4ImportWithCriticalGuard() {
        val doc = BatchAuditDocument(
            format = BatchAuditEngine.FORMAT_V1,
            imageName = "system.img",
            apps = listOf(
                BatchAuditAppRecord(
                    path = "/system/app/AmapAuto/AmapAuto.apk",
                    packageName = "com.autonavi.amapauto",
                    appName = "AutoNavi Map (高德地图)",
                    sharedUserId = null,
                    sizeMb = 14.52,
                    activitiesCount = 4,
                    preliminaryRisk = "SAFE_TO_DISABLE",
                    action = "disable",
                    stringsCount = 1
                ),
                BatchAuditAppRecord(
                    path = "/system/priv-app/SystemUI/SystemUI.apk",
                    packageName = "com.android.systemui",
                    appName = "System UI",
                    sharedUserId = "android.uid.system",
                    sizeMb = 8.10,
                    activitiesCount = 1,
                    preliminaryRisk = "SAFE_TO_DISABLE", // намеренно подменено, но защита CRITICAL должна заблокировать
                    action = "disable",
                    stringsCount = 0
                )
            ),
            strings = listOf(
                BatchAuditStringRecord(
                    packageName = "com.autonavi.amapauto",
                    index = 12,
                    original = "开始导航",
                    translation = ""
                )
            )
        )

        val sw = StringWriter()
        val bytesWritten = BatchAuditEngine.writeBatchAuditJson(doc, sw)
        assertTrue(bytesWritten > 100L)
        val jsonText = sw.toString()
        assertTrue(jsonText.contains(BatchAuditEngine.FORMAT_V1))
        assertTrue(jsonText.contains("\"preliminaryRisk\": \"SAFE_TO_DISABLE\""))
        assertTrue(jsonText.contains("\"sizeMb\": 14.52"))

        val parsed = BatchAuditEngine.parseBatchAuditJson(jsonText)
        assertEquals(BatchAuditEngine.FORMAT_V1, parsed.format)
        assertEquals("system.img", parsed.imageName)
        assertEquals(2, parsed.apps.size)
        assertEquals("com.autonavi.amapauto", parsed.apps[0].packageName)
        assertEquals("disable", parsed.apps[0].action)
        assertEquals(1, parsed.strings.size)
        assertEquals(12, parsed.strings[0].index)
        assertEquals("开始导航", parsed.strings[0].original)

        // Тест пакетного импорта в EXT4: отключение SAFE APK (.apk -> .bak) + блокировка CRITICAL
        val imgFile = tmpDir.newFile("system_batch.img")
        val apkPayload = byteArrayOf(0x50, 0x4B, 0x03, 0x04, 0x14, 0x00, 0x00, 0x00) +
            "BATCH_TEST_APK_DATA".toByteArray(StandardCharsets.US_ASCII)
        buildSyntheticExt4Image(
            outFile = imgFile,
            volumeName = "system",
            buildPropBytes = "ro.build.id=BATCH\n".toByteArray(StandardCharsets.UTF_8),
            apkBytes = apkPayload
        )
        val sb = Ext4Engine.parseSuperblock(imgFile)
        val importRes = BatchAuditEngine.applyBatchImportToExt4(
            context = null,
            imgFile = imgFile,
            superblock = sb,
            doc = parsed,
            translatedOutDirOverride = tmpDir.newFolder("translated_apks_out")
        ) { _, _ -> }

        assertEquals(1, importRes.disabledCount)
        assertEquals(0, importRes.enabledCount)
        assertEquals(1, importRes.skippedCriticalCount)
        assertEquals(1, importRes.patches.size)
        assertEquals("/system/app/AmapAuto/AmapAuto.bak", importRes.patches[0].currentPath)
        assertTrue(importRes.logLines.any { it.contains("ЗАЩИТА CRITICAL") && it.contains("com.android.systemui") })

        val dirAfter = Ext4Engine.listDirectory(imgFile, sb, "/system/app/AmapAuto")
        assertTrue(dirAfter.any { it.name == "AmapAuto.bak" && it.isBak })
    }

    @Test
    fun batchAudit_headunitWhitelistAndAospBlacklist_controlStringExtraction() {
        val whitelist = listOf(
            "com.ebo.settings",
            "com.ebo.dialer",
            "com.ebo.home",
            "com.ebo.tuner",
            "com.ebo.weather",
            "com.ebo.mediacenter",
            "com.ebo.rvc",
            "com.ebo.media",
            "com.ebo.btmusic"
        )
        whitelist.forEach { pkg ->
            val (classifiedRisk, _) = DebloatAnalyzer.classifyApp(
                packageName = pkg,
                fileName = "$pkg.apk",
                fullPath = "/system/priv-app/$pkg/$pkg.apk",
                sharedUserId = "android.uid.system"
            )
            assertEquals(DebloatRisk.CRITICAL, classifiedRisk)
            assertTrue(
                "Whitelisted $pkg must always extract strings even with CRITICAL/system UID",
                BatchAuditEngine.shouldExtractStringsForPackage(pkg, classifiedRisk)
            )
        }

        val blacklist = listOf(
            "com.android.phone",
            "com.android.bluetooth",
            "com.android.settings",
            "com.android.systemui",
            "com.android.webview"
        )
        blacklist.forEach { pkg ->
            assertFalse(
                "Blacklisted $pkg must never extract strings (SAFE check)",
                BatchAuditEngine.shouldExtractStringsForPackage(pkg, DebloatRisk.SAFE)
            )
            assertFalse(
                "Blacklisted $pkg must never extract strings (CRITICAL check)",
                BatchAuditEngine.shouldExtractStringsForPackage(pkg, DebloatRisk.CRITICAL)
            )
        }

        assertTrue(BatchAuditEngine.shouldExtractStringsForPackage("com.autonavi.amapauto", DebloatRisk.SAFE))
        assertFalse(BatchAuditEngine.shouldExtractStringsForPackage("com.desay.canbus", DebloatRisk.CRITICAL))
    }

    @Test
    fun batchApply_ignoresReviewRequirement_skipsDisableAction_fallsBackToBak_andLogsNameSizeCount() {
        val sampleArsc = buildSyntheticArsc(
            strings = listOf("系统设置", "导航"),
            isUtf8 = true,
            includeStyleOnFirst = false,
            tailBytes = byteArrayOf(0x00, 0x02, 0x20, 0x01, 0x10, 0x00, 0x00, 0x00)
        )
        val rawApk = tmpDir.newFile("ebo_settings_raw.apk")
        ZipOutputStream(rawApk.outputStream()).use { zos ->
            val manifest = "manifest".toByteArray(StandardCharsets.UTF_8)
            zos.putNextEntry(ZipEntry("AndroidManifest.xml"))
            zos.write(manifest)
            zos.closeEntry()

            val crc = CRC32().apply { update(sampleArsc) }.value
            val arscEntry = ZipEntry("resources.arsc").apply {
                method = ZipEntry.STORED
                size = sampleArsc.size.toLong()
                compressedSize = sampleArsc.size.toLong()
                this.crc = crc
            }
            zos.putNextEntry(arscEntry)
            zos.write(sampleArsc)
            zos.closeEntry()
        }
        val apkBytes = rawApk.readBytes()
        assertTrue(apkBytes.size <= 4096)

        val imgFile = tmpDir.newFile("system_batch_translate.img")
        buildSyntheticExt4Image(
            outFile = imgFile,
            volumeName = "system",
            buildPropBytes = "ro.build.id=BATCH_TR\n".toByteArray(StandardCharsets.UTF_8),
            apkBytes = apkBytes
        )
        // Переименовываем APK в .bak внутри .img, чтобы проверить fallback-поиск (.apk -> .bak)
        val toggleToBak = Ext4Engine.toggleApkInExt4(imgFile, "/system/app/AmapAuto/AmapAuto.apk", disable = true)
        assertTrue(toggleToBak.isDisabled)

        val sb = Ext4Engine.parseSuperblock(imgFile)
        val outDir = tmpDir.newFolder("translated_apks_ebo")
        val keyDir = tmpDir.newFolder("signing_keys_ebo")

        // 1. Пакет с пустым action = "" (не "review") -> ДОЛЖЕН перевестись даже при .bak в образе
        // 2. Второй пакет с action = "disable" -> НЕ должен переводиться несмотря на непустой translation
        val doc = BatchAuditDocument(
            format = BatchAuditEngine.FORMAT_V1,
            imageName = "system.img",
            apps = listOf(
                BatchAuditAppRecord(
                    path = "/system/app/AmapAuto/AmapAuto.apk",
                    packageName = "com.ebo.settings",
                    appName = "EBO Settings",
                    sharedUserId = "android.uid.system",
                    sizeMb = 0.01,
                    activitiesCount = 2,
                    preliminaryRisk = "CRITICAL",
                    action = "",
                    stringsCount = 2
                ),
                BatchAuditAppRecord(
                    path = "/system/app/DisabledApp/DisabledApp.apk",
                    packageName = "com.example.disabled",
                    appName = "Disabled App",
                    sharedUserId = null,
                    sizeMb = 0.01,
                    activitiesCount = 1,
                    preliminaryRisk = "SAFE_TO_DISABLE",
                    action = "disable",
                    stringsCount = 1
                )
            ),
            strings = listOf(
                BatchAuditStringRecord("com.ebo.settings", 0, "系统设置", "Настройки ГУ"),
                BatchAuditStringRecord("com.ebo.settings", 1, "导航", "Навигация"),
                BatchAuditStringRecord("com.example.disabled", 0, "Music", "Музыка")
            )
        )

        val res = BatchAuditEngine.applyBatchImportToExt4(
            context = null,
            imgFile = imgFile,
            superblock = sb,
            doc = doc,
            translatedOutDirOverride = outDir,
            signingKeyDirOverride = keyDir
        ) { _, _ -> }

        assertEquals(1, res.translatedApkCount)
        assertEquals(2, res.translatedStringsApplied)

        val outApk = File(outDir, "com.ebo.settings_ru.apk")
        assertTrue(outApk.exists() && outApk.length() > 0L)
        assertFalse(File(outDir, "com.example.disabled_ru.apk").exists())

        val okLog = res.logLines.firstOrNull { it.contains("com.ebo.settings_ru.apk") }
        assertNotNull(okLog)
        assertTrue(okLog!!.contains("${outApk.length()} Б"))
        assertTrue(okLog.contains("заменено строк: 2"))

        val reparsedPool = ArscTranslatorEngine.loadStringsFromApk(outApk)
        assertEquals("Настройки ГУ", reparsedPool.entries[0].original)
        assertEquals("Навигация", reparsedPool.entries[1].original)
    }

    @Test
    fun arscGlobalStringPool_overwritesAllConfigs_recalculatesSizesAndOffsets() {
        // Синтетический ResTable_package + 3 ResTable_type (default, en, zh-CN), ссылающиеся на индексы глобального пула 0, 1, 2
        val pkgTail = ByteArrayOutputStream().apply {
            // ResTable_package header mock (type=0x0200, headerSize=288, size=44) with 3 config markers
            writeU16(this, 0x0200)
            writeU16(this, 288)
            writeU32(this, 44L)
            // Config refs (36 bytes -> total 44 bytes, 4-byte aligned): default->idx 0, en->idx 1, zh-CN->idx 2
            write("CFG_DEFAULT_0001CFG_EN_0002CFG_ZHCN_".toByteArray(StandardCharsets.US_ASCII))
        }.toByteArray()

        val strings = listOf("Settings", "Radio", "收音机", "res/drawable/ic.png")
        val utf8Arsc = buildSyntheticArsc(
            strings = strings,
            isUtf8 = true,
            includeStyleOnFirst = false,
            tailBytes = pkgTail
        )

        val rebuildRes = ArscTranslatorEngine.rebuildResourcesArscWithStats(
            originalArscBytes = utf8Arsc,
            translationsByIndex = mapOf(
                0 to "Настройки системы автомобиля",
                1 to "Радиоприёмник FM/AM",
                2 to "Радио (CN)",
                99 to "Несуществующий индекс"
            )
        )
        assertEquals(3, rebuildRes.replacedCount)
        val out = rebuildRes.bytes
        assertEquals(0, out.size % 4)

        // Проверка ResTable_header.size == out.size
        val tableHeaderSize = (out[2].toInt() and 0xFF) or ((out[3].toInt() and 0xFF) shl 8)
        val declaredTableSize = (out[4].toLong() and 0xFFL) or
            ((out[5].toLong() and 0xFFL) shl 8) or
            ((out[6].toLong() and 0xFFL) shl 16) or
            ((out[7].toLong() and 0xFFL) shl 24)
        assertEquals(out.size.toLong(), declaredTableSize)

        val parsed = ArscTranslatorEngine.parseResourcesArsc(out)
        assertEquals(tableHeaderSize, parsed.poolChunkOffset)
        assertEquals(out.size, parsed.poolChunkOffset + parsed.poolChunkSize + pkgTail.size)
        assertEquals("Настройки системы автомобиля", parsed.entries[0].original)
        assertEquals("Радиоприёмник FM/AM", parsed.entries[1].original)
        assertEquals("Радио (CN)", parsed.entries[2].original)
        assertEquals("res/drawable/ic.png", parsed.entries[3].original)
        assertTrue(out.takeLast(pkgTail.size).toByteArray().contentEquals(pkgTail))
    }

    @Test
    fun climateFinder_detectsEmbeddedHvacInSystemUiAndIgnoresWeatherApp() {
        // 1. Кастомный SystemUI со встроенным климатом (разметка + ARSC + маркеры в classes.dex)
        val systemUiApk = tmpDir.newFile("EBOSystemui.apk")
        val sysUiArsc = buildSyntheticArsc(
            strings = listOf("空调", "前除霜", "内循环", "座椅加热", "A/C", "音量"),
            isUtf8 = true,
            includeStyleOnFirst = false,
            tailBytes = ByteArray(0)
        )
        ZipOutputStream(systemUiApk.outputStream()).use { zos ->
            zos.putNextEntry(ZipEntry("AndroidManifest.xml"))
            zos.write("""<manifest package="com.android.systemui" android:label="SystemUI"/>""".toByteArray(StandardCharsets.UTF_8))
            zos.closeEntry()

            zos.putNextEntry(ZipEntry("res/layout/hvac_panel.xml"))
            zos.write("<LinearLayout/>".toByteArray(StandardCharsets.UTF_8))
            zos.closeEntry()

            zos.putNextEntry(ZipEntry("res/drawable-xhdpi/ic_ac_defrost.png"))
            zos.write(byteArrayOf(1, 2, 3, 4))
            zos.closeEntry()

            zos.putNextEntry(ZipEntry("classes.dex"))
            zos.write("dex\n035\u0000CarHvacManager\u0000HVAC_TEMPERATURE_SET\u0000".toByteArray(StandardCharsets.US_ASCII))
            zos.closeEntry()

            zos.putNextEntry(ZipEntry("resources.arsc"))
            zos.write(sysUiArsc)
            zos.closeEntry()
        }

        val sysUiEntry = Ext4Entry(
            inodeNumber = 100L,
            name = "EBOSystemui.apk",
            fullPath = "/system/priv-app/EBOSystemui/EBOSystemui.apk",
            parentDirPath = "/system/priv-app/EBOSystemui",
            size = systemUiApk.length(),
            mode = 0x81A4,
            isDir = false,
            isSymlink = false
        )
        val sysUiResult = ClimateAppFinderEngine.analyzeExtractedApkFile(
            context = null,
            apkFile = systemUiApk,
            entry = sysUiEntry
        )
        assertNotNull(sysUiResult)
        assertEquals(ClimateMatchConfidence.HIGH, sysUiResult!!.confidence)
        assertTrue(sysUiResult.matchedStrings.containsAll(listOf("空调", "前除霜", "内循环", "A/C")))
        assertTrue(sysUiResult.matchedResourceFiles.any { it.contains("hvac_panel.xml") })
        assertTrue(sysUiResult.matchedCodeMarkers.containsAll(listOf("CarHvacManager", "HVAC_TEMPERATURE_SET")))

        // 2. Погодное приложение (только общие слова про ветер и температуру) НЕ должно определяться как климат
        val weatherApk = tmpDir.newFile("EBOWeather.apk")
        val weatherArsc = buildSyntheticArsc(
            strings = listOf("无持续风向", "温度", "℃", "扬沙", "星期一"),
            isUtf8 = true,
            includeStyleOnFirst = false,
            tailBytes = ByteArray(0)
        )
        ZipOutputStream(weatherApk.outputStream()).use { zos ->
            zos.putNextEntry(ZipEntry("AndroidManifest.xml"))
            zos.write("""<manifest package="com.ebo.weather" android:label="Weather"/>""".toByteArray(StandardCharsets.UTF_8))
            zos.closeEntry()

            zos.putNextEntry(ZipEntry("res/drawable/weather_sunny.png"))
            zos.write(byteArrayOf(5, 6, 7, 8))
            zos.closeEntry()

            zos.putNextEntry(ZipEntry("resources.arsc"))
            zos.write(weatherArsc)
            zos.closeEntry()
        }
        val weatherEntry = Ext4Entry(
            inodeNumber = 101L,
            name = "EBOWeather.apk",
            fullPath = "/system/priv-app/EBOWeather/EBOWeather.apk",
            parentDirPath = "/system/priv-app/EBOWeather",
            size = weatherApk.length(),
            mode = 0x81A4,
            isDir = false,
            isSymlink = false
        )
        val weatherResult = ClimateAppFinderEngine.analyzeExtractedApkFile(
            context = null,
            apkFile = weatherApk,
            entry = weatherEntry
        )
        assertNull(weatherResult)

        // 3. Системный сервис авто без явных строк климата попадает в LOW (ручной fallback-кандидат)
        val carSvcApk = tmpDir.newFile("EBOGeneralcarservice.apk")
        ZipOutputStream(carSvcApk.outputStream()).use { zos ->
            zos.putNextEntry(ZipEntry("AndroidManifest.xml"))
            zos.write("""<manifest package="com.ebo.generalcarservice" android:label="aipush"/>""".toByteArray(StandardCharsets.UTF_8))
            zos.closeEntry()
        }
        val carSvcEntry = Ext4Entry(
            inodeNumber = 102L,
            name = "EBOGeneralcarservice.apk",
            fullPath = "/system/priv-app/EBOGeneralcarservice/EBOGeneralcarservice.apk",
            parentDirPath = "/system/priv-app/EBOGeneralcarservice",
            size = carSvcApk.length(),
            mode = 0x81A4,
            isDir = false,
            isSymlink = false
        )
        val carSvcResult = ClimateAppFinderEngine.analyzeExtractedApkFile(
            context = null,
            apkFile = carSvcApk,
            entry = carSvcEntry
        )
        assertNotNull(carSvcResult)
        assertEquals(ClimateMatchConfidence.LOW, carSvcResult!!.confidence)

        // 4. Навигатор/сторонний APK с fragment_activation.xml и общим SDK-классом AirCondition в classes.dex НЕ должен считаться климатом
        val naviApk = tmpDir.newFile("EBONAVI.bak")
        ZipOutputStream(naviApk.outputStream()).use { zos ->
            zos.putNextEntry(ZipEntry("AndroidManifest.xml"))
            zos.write("""<manifest package="com.ebo.mxnavi" android:label="Jetta Navigation"/>""".toByteArray(StandardCharsets.UTF_8))
            zos.closeEntry()

            zos.putNextEntry(ZipEntry("res/layout/fragment_activation.xml"))
            zos.write("<FrameLayout/>".toByteArray(StandardCharsets.UTF_8))
            zos.closeEntry()

            zos.putNextEntry(ZipEntry("classes.dex"))
            zos.write("dex\n035\u0000AirCondition\u0000CarHvacManager\u0000".toByteArray(StandardCharsets.US_ASCII))
            zos.closeEntry()
        }
        val naviEntry = Ext4Entry(
            inodeNumber = 103L,
            name = "EBONAVI.bak",
            fullPath = "/system/priv-app/EBONAVI/EBONAVI.bak",
            parentDirPath = "/system/priv-app/EBONAVI",
            size = naviApk.length(),
            mode = 0x81A4,
            isDir = false,
            isSymlink = false
        )
        val naviResult = ClimateAppFinderEngine.analyzeExtractedApkFile(
            context = null,
            apkFile = naviApk,
            entry = naviEntry
        )
        assertNull(naviResult)
    }

    // ==================== McuCanFinderEngine Tests ====================

    @Test
    fun mcuCanFinder_detectsHalLibsInitRcAndApkBridge_andRejectsGenericSdkStub() {
        // 1. Синтетический EXT4-образ с /vendor/etc/init/vehicle.rc и /vendor/lib64/hw/vehicle_hal.so
        val imgFile = tmpDir.newFile("vendor_mcu_test.img")
        val blockSize = 4096
        val totalBlocks = 24
        val image = ByteArray(totalBlocks * blockSize)
        val sbOff = 0x400
        putU32LE(image, sbOff + 0x00, 32L)
        putU32LE(image, sbOff + 0x04, totalBlocks.toLong())
        putU32LE(image, sbOff + 0x18, 2L) // 4096
        putU32LE(image, sbOff + 0x20, 8192L)
        putU32LE(image, sbOff + 0x28, 32L)
        putU16LE(image, sbOff + 0x38, 0xEF53)
        putU32LE(image, sbOff + 0x4C, 1L)
        putU16LE(image, sbOff + 0x58, 256)
        putU32LE(image, sbOff + 0x60, 0x80L)
        val vol = "vendor".toByteArray(StandardCharsets.US_ASCII)
        System.arraycopy(vol, 0, image, sbOff + 0x78, vol.size)
        putU16LE(image, sbOff + 0xFE, 64)
        putU32LE(image, blockSize + 0x08, 2L) // bg_inode_table_lo = block 2

        val inodeTableOff = 2 * blockSize
        fun writeLeafInode(inodeNum: Int, mode: Int, size: Long, dataBlock: Int) {
            val off = inodeTableOff + (inodeNum - 1) * 256
            putU16LE(image, off + 0x00, mode)
            putU32LE(image, off + 0x04, size and 0xFFFFFFFFL)
            putU32LE(image, off + 0x20, 0x80000L)
            putU32LE(image, off + 0x6C, size ushr 32)
            val eb = off + 0x28
            putU16LE(image, eb + 0, 0xF30A)
            putU16LE(image, eb + 2, 1)
            putU16LE(image, eb + 4, 4)
            putU16LE(image, eb + 6, 0)
            putU32LE(image, eb + 12, 0L)
            putU16LE(image, eb + 16, 1)
            putU16LE(image, eb + 18, 0)
            putU32LE(image, eb + 20, dataBlock.toLong())
        }
        fun writeDir(blockNum: Int, entries: List<Triple<Int, Int, String>>) {
            var pos = blockNum * blockSize
            entries.forEachIndexed { idx, (ino, ftype, name) ->
                val nb = name.toByteArray(StandardCharsets.UTF_8)
                val rawLen = ((8 + nb.size + 3) / 4) * 4
                val recLen = if (idx == entries.lastIndex) (blockNum + 1) * blockSize - pos else rawLen
                putU32LE(image, pos, ino.toLong())
                putU16LE(image, pos + 4, recLen)
                image[pos + 6] = nb.size.toByte()
                image[pos + 7] = ftype.toByte()
                System.arraycopy(nb, 0, image, pos + 8, nb.size)
                pos += recLen
            }
        }

        // Inodes: 2="/", 11="/vendor", 12="/vendor/etc", 13="/vendor/etc/init",
        // 14="/vendor/etc/init/vehicle.rc", 15="/vendor/lib64", 16="/vendor/lib64/hw",
        // 17="/vendor/lib64/hw/vehicle_hal.so"
        writeLeafInode(2, 0x41ED, blockSize.toLong(), 5)
        writeDir(5, listOf(Triple(2, 2, "."), Triple(2, 2, ".."), Triple(11, 2, "vendor")))

        writeLeafInode(11, 0x41ED, blockSize.toLong(), 6)
        writeDir(6, listOf(Triple(11, 2, "."), Triple(2, 2, ".."), Triple(12, 2, "etc"), Triple(15, 2, "lib64")))

        writeLeafInode(12, 0x41ED, blockSize.toLong(), 7)
        writeDir(7, listOf(Triple(12, 2, "."), Triple(11, 2, ".."), Triple(13, 2, "init")))

        writeLeafInode(13, 0x41ED, blockSize.toLong(), 8)
        writeDir(8, listOf(Triple(13, 2, "."), Triple(12, 2, ".."), Triple(14, 1, "vehicle.rc")))

        writeLeafInode(15, 0x41ED, blockSize.toLong(), 9)
        writeDir(9, listOf(Triple(15, 2, "."), Triple(11, 2, ".."), Triple(16, 2, "hw")))

        writeLeafInode(16, 0x41ED, blockSize.toLong(), 10)
        writeDir(10, listOf(Triple(16, 2, "."), Triple(15, 2, ".."), Triple(17, 1, "vehicle_hal.so")))

        val rcBytes = (
            "service vendor.vehicle-hal /vendor/bin/hw/android.hardware.automotive.vehicle@2.0-service\n" +
                "    # comment ignored\n" +
                "    setenv MCU_SERIAL /dev/ttyS1\n"
            ).toByteArray(StandardCharsets.UTF_8)
        writeLeafInode(14, 0x81A4, rcBytes.size.toLong(), 11)
        System.arraycopy(rcBytes, 0, image, 11 * blockSize, rcBytes.size)

        val soBytes = byteArrayOf(0x7F, 'E'.code.toByte(), 'L'.code.toByte(), 'F'.code.toByte()) +
            "\u0000VehicleProperty\u0000HVAC_TEMPERATURE_SET\u0000/dev/ttyS1\u0000".toByteArray(StandardCharsets.US_ASCII)
        writeLeafInode(17, 0x81A4, soBytes.size.toLong(), 12)
        System.arraycopy(soBytes, 0, image, 12 * blockSize, soBytes.size)

        imgFile.writeBytes(image)
        val sb = Ext4Engine.parseSuperblock(imgFile)
        val walked = Ext4Engine.walkAllFiles(imgFile, sb)
        val rcEntry = walked.firstOrNull { it.fullPath == "/vendor/etc/init/vehicle.rc" }
        val soEntry = walked.firstOrNull { it.fullPath == "/vendor/lib64/hw/vehicle_hal.so" }
        assertNotNull(rcEntry)
        assertNotNull(soEntry)

        val rcFinding = McuCanFinderEngine.analyzeSystemFileInExt4(imgFile, sb, rcEntry!!)
        assertNotNull(rcFinding)
        assertEquals(McuCanCategory.CONFIG_AND_INIT, rcFinding!!.category)
        assertEquals(McuCanConfidence.HIGH, rcFinding.confidence)
        assertTrue(rcFinding.isTextOpenable)
        assertTrue(rcFinding.matchedLinesOrEntries.any { it.contains("/dev/ttyS1") })

        val soFinding = McuCanFinderEngine.analyzeSystemFileInExt4(imgFile, sb, soEntry!!)
        assertNotNull(soFinding)
        assertEquals(McuCanCategory.HAL_AND_NATIVE, soFinding!!.category)
        assertEquals(McuCanConfidence.HIGH, soFinding.confidence)
        assertTrue(soFinding.matchedMarkers.containsAll(listOf("VehicleProperty", "HVAC_TEMPERATURE_SET", "/dev/ttyS")))

        // 2. APK с реальным нативным CAN/MCU-мостом (lib + assets + DEX) -> HIGH
        val canApk = tmpDir.newFile("CanBridgeService.apk")
        ZipOutputStream(canApk.outputStream()).use { zos ->
            zos.putNextEntry(ZipEntry("AndroidManifest.xml"))
            zos.write("""<manifest package="com.ebo.canbridge" android:label="CAN Bridge"/>""".toByteArray(StandardCharsets.UTF_8))
            zos.closeEntry()
            zos.putNextEntry(ZipEntry("lib/armeabi-v7a/libcanbus.so"))
            zos.write(byteArrayOf(0x7F, 'E'.code.toByte(), 'L'.code.toByte(), 'F'.code.toByte()))
            zos.closeEntry()
            zos.putNextEntry(ZipEntry("assets/can_protocol.xml"))
            zos.write("<protocol/>".toByteArray(StandardCharsets.UTF_8))
            zos.closeEntry()
            zos.putNextEntry(ZipEntry("classes.dex"))
            zos.write("dex\n035\u0000McuService\u0000CanProtocol\u0000/dev/ttyS2\u0000".toByteArray(StandardCharsets.US_ASCII))
            zos.closeEntry()
        }
        val canEntry = Ext4Entry(
            inodeNumber = 200L,
            name = "CanBridgeService.apk",
            fullPath = "/system/priv-app/CanBridgeService/CanBridgeService.apk",
            parentDirPath = "/system/priv-app/CanBridgeService",
            size = canApk.length(),
            mode = 0x81A4,
            isDir = false,
            isSymlink = false
        )
        val canApkFinding = McuCanFinderEngine.analyzeApkForMcuCan(null, canApk, canEntry)
        assertNotNull(canApkFinding)
        assertEquals(McuCanCategory.APK_MODULE, canApkFinding!!.category)
        assertEquals(McuCanConfidence.HIGH, canApkFinding.confidence)
        assertTrue(canApkFinding.matchedLinesOrEntries.any { it.contains("libcanbus.so") })
        assertTrue(canApkFinding.matchedLinesOrEntries.any { it.contains("can_protocol.xml") })
        assertTrue(canApkFinding.matchedMarkers.containsAll(listOf("McuService", "CanProtocol", "/dev/ttyS")))

        // 3. Сторонний APK с 1 общим SDK-классом AirCondition и без нативных библиотек -> отсеивается (null)
        val stubApk = tmpDir.newFile("GenericNavi.apk")
        ZipOutputStream(stubApk.outputStream()).use { zos ->
            zos.putNextEntry(ZipEntry("AndroidManifest.xml"))
            zos.write("""<manifest package="com.ebo.mxnavi" android:label="Navi"/>""".toByteArray(StandardCharsets.UTF_8))
            zos.closeEntry()
            zos.putNextEntry(ZipEntry("classes.dex"))
            zos.write("dex\n035\u0000AirCondition\u0000".toByteArray(StandardCharsets.US_ASCII))
            zos.closeEntry()
        }
        val stubEntry = Ext4Entry(
            inodeNumber = 201L,
            name = "GenericNavi.apk",
            fullPath = "/system/app/GenericNavi/GenericNavi.apk",
            parentDirPath = "/system/app/GenericNavi",
            size = stubApk.length(),
            mode = 0x81A4,
            isDir = false,
            isSymlink = false
        )
        assertNull(McuCanFinderEngine.analyzeApkForMcuCan(null, stubApk, stubEntry))
    }

    @Test
    fun mcuCanFinder_scansFirmwareBinSections_zipsAndRawMcuHeaders() {
        val binFile = tmpDir.newFile("firmware_mcu_scan.bin")

        // Part 0: ZIP с файлом mcu_v850.bin и can_config.xml
        val part0ZipBytes = ByteArrayOutputStream().use { baos ->
            ZipOutputStream(baos).use { zos ->
                zos.putNextEntry(ZipEntry("mcu_v850.bin"))
                zos.write("V850_MCU_FW".toByteArray(StandardCharsets.US_ASCII))
                zos.closeEntry()
                zos.putNextEntry(ZipEntry("can_config.xml"))
                zos.write("<can/>".toByteArray(StandardCharsets.US_ASCII))
                zos.closeEntry()
            }
            baos.toByteArray()
        }

        // Part 1: RAW ELF с маркерами MCU/UART
        val part1RawElf = byteArrayOf(0x7F, 'E'.code.toByte(), 'L'.code.toByte(), 'F'.code.toByte()) +
            ByteArray(128) +
            "McuService\u0000/dev/ttyAMA1\u0000VehicleProperty\u0000".toByteArray(StandardCharsets.US_ASCII)

        // Part 2: RAW S-Record с маркером CAN_ID
        val part2Srec = "S00F00006D63752E73313900\nCAN_ID\n".toByteArray(StandardCharsets.US_ASCII)

        val out = ByteArrayOutputStream()
        val off0 = 0L
        out.write(part0ZipBytes)
        val off1 = out.size().toLong()
        out.write(part1RawElf)
        val off2 = out.size().toLong()
        out.write(part2Srec)
        binFile.writeBytes(out.toByteArray())

        val parts = listOf(
            ManifestPart(
                name = "desa_part_0.zip",
                offset = off0,
                size = part0ZipBytes.size.toLong(),
                padByte = 0,
                isZipSection = true,
                isExtracted = false,
                extractedSize = null,
                isModified = false
            ),
            ManifestPart(
                name = "desa_part_1.bin",
                offset = off1,
                size = part1RawElf.size.toLong(),
                padByte = 0,
                isZipSection = false,
                isExtracted = false,
                extractedSize = null,
                isModified = false
            ),
            ManifestPart(
                name = "mcu_fw.s19",
                offset = off2,
                size = part2Srec.size.toLong(),
                padByte = 0,
                isZipSection = false,
                isExtracted = false,
                extractedSize = null,
                isModified = false
            )
        )

        val summary = McuCanFinderEngine.scanFirmwareBinForMcuCan(
            originalFile = binFile,
            parts = parts,
            payloadInfo = null
        ) { _, _, _ -> }

        assertTrue(summary.isContainerBinScan)
        assertEquals(3, summary.scannedItemsCount)
        assertEquals(3, summary.findings.size)
        assertTrue(summary.findings.all { it.category == McuCanCategory.FIRMWARE_SECTION })

        val zipFinding = summary.findings.first { it.title == "desa_part_0.zip" }
        assertEquals(McuCanConfidence.HIGH, zipFinding.confidence)
        assertTrue(zipFinding.matchedLinesOrEntries.any { it.contains("mcu_v850.bin") })

        val elfFinding = summary.findings.first { it.title == "desa_part_1.bin" }
        assertEquals(McuCanConfidence.HIGH, elfFinding.confidence)
        assertTrue(elfFinding.reasons.any { it.contains("ELF") })
        assertTrue(elfFinding.matchedMarkers.containsAll(listOf("McuService", "/dev/ttyAMA", "VehicleProperty")))

        val srecFinding = summary.findings.first { it.title == "mcu_fw.s19" }
        assertEquals(McuCanConfidence.HIGH, srecFinding.confidence)
        assertTrue(srecFinding.reasons.any { it.contains("Motorola S-Record") })
        assertTrue(srecFinding.matchedMarkers.contains("CAN_ID"))

        val report = McuCanFinderEngine.formatReportText(summary)
        assertTrue(report.contains("desa_part_0.zip"))
        assertTrue(report.contains("mcu_v850.bin"))
        assertTrue(report.contains("VehicleProperty"))
    }

    // ==================== AssistantsAuditEngine Tests ====================

    @Test
    fun assistantsAudit_wordBoundariesAndCamelCase_rejectFalsePositivesAndMatchAllCategories() {
        // Ложные срабатывания должны отсеиваться
        val falsePositives = listOf(
            "Accept",
            "Account",
            "Access",
            "ACCESS",
            "Mode",
            "Module",
            "Modern",
            "Planet",
            "Crops",
            "You can change settings"
        )
        for (fp in falsePositives) {
            val hits = AssistantsAuditEngine.matchCategoriesForText(fp, AssistantSourceType.ARSC)
            assertTrue("Expected no match for '$fp', but got $hits", hits.isEmpty())
        }

        // Позитивные совпадения (границы слов, CamelCase, китайские термины)
        val expected = listOf(
            "setAccSpeed" to AssistantCategory.ACC,
            "ACC_ENABLE" to AssistantCategory.ACC,
            "自适应巡航" to AssistantCategory.ACC,
            "AebWarningDialog" to AssistantCategory.AEB,
            "fcw_collision_alert" to AssistantCategory.AEB,
            "主动刹车" to AssistantCategory.AEB,
            "setBsdEnabled" to AssistantCategory.BSD_RCTA,
            "RCTA_ALERT" to AssistantCategory.BSD_RCTA,
            "变道辅助" to AssistantCategory.BSD_RCTA,
            "LkaLaneAssist" to AssistantCategory.LANE,
            "ldw_switch" to AssistantCategory.LANE,
            "偏离预警" to AssistantCategory.LANE,
            "isModEnabled" to AssistantCategory.PARKING_360,
            "avm_360_topview" to AssistantCategory.PARKING_360,
            "getRvcState" to AssistantCategory.PARKING_360,
            "ops_radar_view" to AssistantCategory.PARKING_360,
            "CarHvacManager" to AssistantCategory.CLIMATE_DEFROST,
            "windshield_defrost" to AssistantCategory.CLIMATE_DEFROST,
            "前风挡除霜" to AssistantCategory.CLIMATE_DEFROST,
            "VehicleProperty" to AssistantCategory.CAN_MCU,
            "CarPropertyManager" to AssistantCategory.CAN_MCU,
            "getMcuVersion" to AssistantCategory.CAN_MCU,
            "AdasController" to AssistantCategory.CAN_MCU,
            "can_id=0x2F4" to AssistantCategory.CAN_MCU
        )
        for ((text, expectedCat) in expected) {
            val hits = AssistantsAuditEngine.matchCategoriesForText(text, AssistantSourceType.DEX)
            assertTrue(
                "Expected $expectedCat for '$text', got $hits",
                hits.any { it.first == expectedCat }
            )
        }
    }

    @Test
    fun assistantsAudit_parsesDexStringIds_arsc_apkEntries_configs_capsNoise_andExportsJson() {
        // 1. Синтетический валидный DEX-файл с таблицей string_ids
        val dexStrings = listOf(
            "Accept", // false positive
            "AccountManager", // false positive
            "ModeSelector", // false positive
            "com/ebo/car/AdasAccController",
            "setAccDistanceLevel",
            "CarHvacDefrostController",
            "getMcuCanBusVersion",
            "RctaBsdAlertService",
            "AvmTopviewRenderer"
        )
        val syntheticDex = buildSyntheticDexWithStrings(dexStrings)

        val arscBytes = buildSyntheticArsc(
            strings = listOf(
                "自适应巡航设置",
                "前风挡除霜",
                "主动刹车预警",
                "Accept terms",
                "Account login"
            ),
            isUtf8 = true,
            includeStyleOnFirst = false,
            tailBytes = ByteArray(0)
        )

        val apkFile = tmpDir.newFile("EBOGeneralcarservice.apk")
        ZipOutputStream(apkFile.outputStream()).use { zos ->
            zos.putNextEntry(ZipEntry("AndroidManifest.xml"))
            zos.write("""<manifest package="com.ebo.generalcarservice" android:label="CarService"/>""".toByteArray(StandardCharsets.UTF_8))
            zos.closeEntry()

            zos.putNextEntry(ZipEntry("resources.arsc"))
            zos.write(arscBytes)
            zos.closeEntry()

            zos.putNextEntry(ZipEntry("classes.dex"))
            zos.write(syntheticDex)
            zos.closeEntry()

            zos.putNextEntry(ZipEntry("res/layout/fragment_acc_settings.xml"))
            zos.write("<LinearLayout/>".toByteArray(StandardCharsets.UTF_8))
            zos.closeEntry()

            zos.putNextEntry(ZipEntry("res/xml/car_config_adas.xml"))
            zos.write("<config/>".toByteArray(StandardCharsets.UTF_8))
            zos.closeEntry()

            zos.putNextEntry(ZipEntry("assets/avm_360_calib.json"))
            zos.write("{}".toByteArray(StandardCharsets.UTF_8))
            zos.closeEntry()
        }

        val ext4Entry = Ext4Entry(
            inodeNumber = 300L,
            name = "EBOGeneralcarservice.apk",
            fullPath = "/system/priv-app/EBOGeneralcarservice/EBOGeneralcarservice.apk",
            parentDirPath = "/system/priv-app/EBOGeneralcarservice",
            size = apkFile.length(),
            mode = 0x81A4,
            isDir = false,
            isSymlink = false
        )

        val apkMatches = AssistantsAuditEngine.analyzeExtractedApk(
            context = null,
            apkFile = apkFile,
            ext4Entry = ext4Entry,
            scratchDir = tmpDir.root
        )

        // Все 3 источника APK найдены
        assertTrue(apkMatches.any { it.sourceType == AssistantSourceType.ARSC && it.category == AssistantCategory.ACC })
        assertTrue(apkMatches.any { it.sourceType == AssistantSourceType.ARSC && it.category == AssistantCategory.AEB })
        assertTrue(apkMatches.any { it.sourceType == AssistantSourceType.ARSC && it.category == AssistantCategory.CLIMATE_DEFROST })
        assertTrue(apkMatches.any { it.sourceType == AssistantSourceType.DEX && it.category == AssistantCategory.ACC && it.value == "setAccDistanceLevel" })
        assertTrue(apkMatches.any { it.sourceType == AssistantSourceType.DEX && it.category == AssistantCategory.CAN_MCU && it.value == "getMcuCanBusVersion" })
        assertTrue(apkMatches.any { it.sourceType == AssistantSourceType.DEX && it.category == AssistantCategory.BSD_RCTA })
        assertTrue(apkMatches.any { it.sourceType == AssistantSourceType.DEX && it.category == AssistantCategory.PARKING_360 })
        assertTrue(apkMatches.any { it.sourceType == AssistantSourceType.APK_FILE && it.value == "res/layout/fragment_acc_settings.xml" })
        assertTrue(apkMatches.any { it.sourceType == AssistantSourceType.APK_FILE && it.value == "assets/avm_360_calib.json" })

        // Ложные срабатывания не попали
        assertFalse(apkMatches.any { it.value.contains("Accept") || it.value.contains("Account") || it.value.contains("ModeSelector") })

        // 2. Конфиги (.prop / etc) + проверка лимита 150 на категорию + обрезка до 200 символов
        val noisyConfig = buildString {
            appendLine("# comment with acc hvac")
            appendLine("ro.car.car_type=jetta_vs5")
            appendLine("persist.vendor.lka.enable=1")
            for (i in 1..200) {
                appendLine("persist.test.acc_param_$i=" + "x".repeat(250))
            }
        }
        val cfgMatches = AssistantsAuditEngine.analyzeConfigText("/vendor/build.prop", noisyConfig)
        val accCfgCount = cfgMatches.count { it.category == AssistantCategory.ACC }
        assertEquals(AssistantsAuditEngine.MAX_MATCHES_PER_CATEGORY_PER_SOURCE, accCfgCount)
        assertTrue(cfgMatches.all { it.value.length <= AssistantsAuditEngine.MAX_VALUE_LENGTH })
        assertTrue(cfgMatches.any { it.category == AssistantCategory.CAN_MCU && it.value.contains("car_type") })
        assertTrue(cfgMatches.any { it.category == AssistantCategory.LANE && it.value.contains("lka") })

        // 3. Проверка фильтра целевых путей конфигов
        val propEntry = Ext4Entry(1L, "build.prop", "/vendor/build.prop", "/vendor", 1024L, 0x81A4, false, false)
        val etcXmlEntry = Ext4Entry(2L, "car_config.xml", "/vendor/etc/car_config.xml", "/vendor/etc", 2048L, 0x81A4, false, false)
        val binEntry = Ext4Entry(3L, "random.so", "/vendor/etc/random.so", "/vendor/etc", 2048L, 0x81A4, false, false)
        assertTrue(AssistantsAuditEngine.isTargetConfigFile(propEntry))
        assertTrue(AssistantsAuditEngine.isTargetConfigFile(etcXmlEntry))
        assertFalse(AssistantsAuditEngine.isTargetConfigFile(binEntry))

        // 4. Сериализация JSON-отчёта
        val all = apkMatches + cfgMatches
        val summary = AssistantsAuditSummary(
            imageName = "system.img",
            imagePath = "/tmp/system.img",
            generatedAtIso = "2026-12-01T10:00:00Z",
            scannedApksCount = 1,
            scannedConfigFilesCount = 1,
            totalMatches = all.size,
            categoryCounts = AssistantCategory.entries.associateWith { cat -> all.count { it.category == cat } },
            findings = all
        )
        val json = AssistantsAuditEngine.serializeReportJson(summary)
        assertTrue(json.contains("\"imageName\": \"system.img\""))
        assertTrue(json.contains("\"sourceType\": \"dex\""))
        assertTrue(json.contains("\"sourceType\": \"arsc\""))
        assertTrue(json.contains("\"sourceType\": \"apk_file\""))
        assertTrue(json.contains("\"sourceType\": \"prop_etc\""))
        assertTrue(json.contains("\"setAccDistanceLevel\""))
    }

    private fun buildSyntheticDexWithStrings(strings: List<String>): ByteArray {
        val headerSize = 0x70
        val stringIdsOff = headerSize
        val stringDataStart = stringIdsOff + strings.size * 4
        val dataOut = ByteArrayOutputStream()
        val offsets = IntArray(strings.size)

        strings.forEachIndexed { idx, s ->
            offsets[idx] = stringDataStart + dataOut.size()
            // ULEB128 utf16 length
            var rem = s.length
            do {
                var b = rem and 0x7F
                rem = rem ushr 7
                if (rem != 0) b = b or 0x80
                dataOut.write(b)
            } while (rem != 0)
            dataOut.write(s.toByteArray(StandardCharsets.UTF_8))
            dataOut.write(0)
        }

        val dataBytes = dataOut.toByteArray()
        val totalSize = stringDataStart + dataBytes.size
        val dex = ByteArray(totalSize)
        val magic = byteArrayOf('d'.code.toByte(), 'e'.code.toByte(), 'x'.code.toByte(), '\n'.code.toByte(), '0'.code.toByte(), '3'.code.toByte(), '5'.code.toByte(), 0)
        System.arraycopy(magic, 0, dex, 0, 8)
        putU32LE(dex, 0x20, totalSize.toLong()) // file_size
        putU32LE(dex, 0x24, headerSize.toLong()) // header_size
        putU32LE(dex, 0x28, 0x12345678L) // endian_tag
        putU32LE(dex, 0x38, strings.size.toLong()) // string_ids_size
        putU32LE(dex, 0x3C, stringIdsOff.toLong()) // string_ids_off
        offsets.forEachIndexed { idx, off ->
            putU32LE(dex, stringIdsOff + idx * 4, off.toLong())
        }
        System.arraycopy(dataBytes, 0, dex, stringDataStart, dataBytes.size)
        return dex
    }

    // ==================== BinarySearchEngine Tests ====================

    @Test
    fun binarySearch_rawScan_matchesUtf8AndUtf16LeCaseInsensitiveAcross4MbOverlapBoundary() = runBlocking {
        // Файл > 4 МБ (4_194_304 + 4096 байт), чтобы реально проверить стык чанков и overlap 256 байт
        val fileSize = BinarySearchEngine.CHUNK_SIZE_BYTES + 4096
        val bigFile = tmpDir.newFile("firmware_4mb_overlap.bin")
        val data = ByteArray(fileSize)

        // 1) UTF-8 строка в смешанном регистре прямо на границе 4 МБ (4_194_304 - 10)
        val boundaryOffset = BinarySearchEngine.CHUNK_SIZE_BYTES - 10
        val utf8BoundaryBytes = "air Conditioning Control".toByteArray(StandardCharsets.UTF_8)
        System.arraycopy(utf8BoundaryBytes, 0, data, boundaryOffset, utf8BoundaryBytes.size)

        // 2) UTF-16LE строка "Front Assist" + контекст вокруг 0x001000
        val utf16AsciiOffset = 0x1000
        val utf16AsciiWithContext = "ADAS: front assist Enabled".toByteArray(StandardCharsets.UTF_16LE)
        System.arraycopy(utf16AsciiWithContext, 0, data, utf16AsciiOffset, utf16AsciiWithContext.size)

        // 3) UTF-16LE CJK строка "疲劳驾驶" и UTF-8 "空调控制"
        val utf16CjkOffset = 0x2200
        val utf16CjkBytes = "提示:疲劳驾驶提醒".toByteArray(StandardCharsets.UTF_16LE)
        System.arraycopy(utf16CjkBytes, 0, data, utf16CjkOffset, utf16CjkBytes.size)

        val utf8CjkOffset = BinarySearchEngine.CHUNK_SIZE_BYTES + 1200
        val utf8CjkBytes = "module=空调控制_panel".toByteArray(StandardCharsets.UTF_8)
        System.arraycopy(utf8CjkBytes, 0, data, utf8CjkOffset, utf8CjkBytes.size)

        bigFile.writeBytes(data)

        var lastFraction: Float? = null
        val summary = BinarySearchEngine.search(
            context = null,
            targets = listOf(BinarySearchTargetDescriptor(bigFile, "firmware_4mb_overlap.bin")),
            rawQueryInput = "AIR CONDITIONING CONTROL, Front Assist, 疲劳驾驶, 空调控制",
            mode = BinarySearchMode.RAW
        ) { frac, _, _, _, _ ->
            lastFraction = frac
        }

        assertEquals(1, summary.scannedFilesCount)
        assertEquals(fileSize.toLong(), summary.scannedBytes)
        assertEquals(1.0f, lastFraction ?: 0f, 0.01f)
        assertEquals(4, summary.totalMatches)
        assertFalse(summary.truncatedByLimit)

        val hitBoundary = summary.hits.firstOrNull { it.offsetBytes == boundaryOffset.toLong() }
        assertNotNull(hitBoundary)
        assertEquals(BinarySearchEncoding.UTF_8, hitBoundary!!.encoding)
        assertEquals("AIR CONDITIONING CONTROL", hitBoundary.matchedQuery)
        assertEquals("0x%08X".format(java.util.Locale.US, boundaryOffset.toLong()), hitBoundary.offsetHex)
        assertTrue(hitBoundary.contextSnippet.contains("air Conditioning Control"))

        val hitUtf16Ascii = summary.hits.firstOrNull {
            it.matchedQuery == "Front Assist" && it.encoding == BinarySearchEncoding.UTF_16LE
        }
        assertNotNull(hitUtf16Ascii)
        assertTrue(hitUtf16Ascii!!.contextSnippet.contains("front assist"))

        val hitUtf16Cjk = summary.hits.firstOrNull {
            it.matchedQuery == "疲劳驾驶" && it.encoding == BinarySearchEncoding.UTF_16LE
        }
        assertNotNull(hitUtf16Cjk)
        assertTrue(hitUtf16Cjk!!.contextSnippet.contains("疲劳驾驶"))

        val hitUtf8Cjk = summary.hits.firstOrNull {
            it.matchedQuery == "空调控制" && it.encoding == BinarySearchEncoding.UTF_8
        }
        assertNotNull(hitUtf8Cjk)
        assertTrue(hitUtf8Cjk!!.contextSnippet.contains("空调控制"))

        val reportJson = BinarySearchEngine.serializeReportJson(summary)
        assertTrue(reportJson.contains("\"schemaVersion\": 1"))
        assertTrue(reportJson.contains("\"offsetHex\": \"${hitBoundary.offsetHex}\""))
        assertTrue(reportJson.contains("\"encoding\": \"UTF-16LE\""))
        assertTrue(reportJson.contains("\"matchedQuery\": \"疲劳驾驶\""))
    }

    @Test
    fun binarySearch_deepScan_inspectsDesaZipApkAssetsAndExt4EntriesAndEnforcesLimit() = runBlocking {
        // 1. Синтетический .bin с ZIP-секцией desa_part_1.zip -> CarCluster.apk -> assets/scene.kzb & res/xml/hvac.xml
        val apkBytes = ByteArrayOutputStream().use { baos ->
            ZipOutputStream(baos).use { zos ->
                zos.putNextEntry(ZipEntry("AndroidManifest.xml"))
                zos.write("""<manifest package="com.ebo.cluster"/>""".toByteArray(StandardCharsets.UTF_8))
                zos.closeEntry()

                zos.putNextEntry(ZipEntry("assets/scene.kzb"))
                zos.write(
                    ("KZB\u0000" + "\u0000").toByteArray(StandardCharsets.US_ASCII) +
                        "UI_STR:Fatigue Reminder".toByteArray(StandardCharsets.UTF_16LE)
                )
                zos.closeEntry()

                zos.putNextEntry(ZipEntry("res/xml/hvac_cfg.xml"))
                zos.write("<hvac name=\"空调控制\"/>".toByteArray(StandardCharsets.UTF_8))
                zos.closeEntry()
            }
            baos.toByteArray()
        }

        val desaPartZipBytes = ByteArrayOutputStream().use { baos ->
            ZipOutputStream(baos).use { zos ->
                zos.putNextEntry(ZipEntry("priv-app/CarCluster/CarCluster.apk"))
                zos.write(apkBytes)
                zos.closeEntry()
            }
            baos.toByteArray()
        }

        val binFile = tmpDir.newFile("firmware_deep.bin")
        val padding = ByteArray(128)
        binFile.writeBytes(padding + desaPartZipBytes)

        val parts = listOf(
            ManifestPart(
                name = "desa_part_1.zip",
                offset = padding.size.toLong(),
                size = desaPartZipBytes.size.toLong(),
                padByte = 0,
                isZipSection = true,
                isExtracted = false,
                extractedSize = null,
                isModified = false
            )
        )

        // 2. Синтетический EXT4-образ с тем же CarCluster.apk внутри /system/app/AmapAuto/AmapAuto.apk
        val imgFile = tmpDir.newFile("system_deep_search.img")
        assertTrue(apkBytes.size <= 4096)
        buildSyntheticExt4Image(
            outFile = imgFile,
            volumeName = "system",
            buildPropBytes = "ro.adas.feature=前部辅助\n".toByteArray(StandardCharsets.UTF_8),
            apkBytes = apkBytes
        )

        val summary = BinarySearchEngine.search(
            context = null,
            targets = listOf(
                BinarySearchTargetDescriptor(binFile, "firmware_deep.bin", parts),
                BinarySearchTargetDescriptor(imgFile, "system_deep_search.img")
            ),
            rawQueryInput = "Fatigue Reminder, 空调控制, 前部辅助",
            mode = BinarySearchMode.DEEP
        ) { _, _, _, _, _ -> }

        assertTrue(summary.scannedFilesCount >= 4)
        assertTrue(summary.hits.any {
            it.filePath == "firmware_deep.bin -> desa_part_1.zip -> priv-app/CarCluster/CarCluster.apk -> assets/scene.kzb" &&
                it.encoding == BinarySearchEncoding.UTF_16LE &&
                it.matchedQuery == "Fatigue Reminder"
        })
        assertTrue(summary.hits.any {
            it.filePath == "firmware_deep.bin -> desa_part_1.zip -> priv-app/CarCluster/CarCluster.apk -> res/xml/hvac_cfg.xml" &&
                it.encoding == BinarySearchEncoding.UTF_8 &&
                it.matchedQuery == "空调控制"
        })
        assertTrue(summary.hits.any {
            it.filePath == "system_deep_search.img -> /system/app/AmapAuto/AmapAuto.apk -> assets/scene.kzb" &&
                it.matchedQuery == "Fatigue Reminder"
        })
        assertTrue(summary.hits.any {
            it.filePath == "system_deep_search.img -> /system/build.prop" &&
                it.matchedQuery == "前部辅助"
        })

        // Проверка ограничения выдачи maxResults
        val cappedFile = tmpDir.newFile("many_hits.bin")
        cappedFile.writeText("Front Assist ".repeat(30), StandardCharsets.UTF_8)
        val cappedSummary = BinarySearchEngine.search(
            context = null,
            targets = listOf(BinarySearchTargetDescriptor(cappedFile, "many_hits.bin")),
            rawQueryInput = "Front Assist",
            mode = BinarySearchMode.RAW,
            maxResults = 5
        ) { _, _, _, _, _ -> }
        assertEquals(5, cappedSummary.totalMatches)
        assertTrue(cappedSummary.truncatedByLimit)
    }

    // ==================== FirmwareFullMapper Tests ====================

    @Test
    fun firmwareFullMapper_mapsDesaContainerNestedZipTarGzPayloadAndRawSignaturesAcross4Mb() = runBlocking {
        // Проверка точности маркеров VAG/HMI (без ложных срабатываний на card/repair/review)
        assertTrue(FirmwareFullMapper.findVagHmiMarkers("card_repair_review_airport.png").isEmpty())
        val all17 = FirmwareFullMapper.findVagHmiMarkers(
            "CarService_AirCondition_VagJetta_oem_product_odm_preload_kanzi_qnx_mcu_autosar_adas_hvac_climate_hmi_vw.apk"
        )
        assertEquals(17, all17.size)

        // 1. Вложенный payload.bin (CrAU v2 с разделами system, vendor, boot, product, odm, preload)
        val payloadManifest = ByteArrayOutputStream().apply {
            fun ByteArrayOutputStream.writeFieldBytes(fieldNum: Int, data: ByteArray) {
                write((fieldNum shl 3) or 2)
                var rem = data.size
                do {
                    var b = rem and 0x7F
                    rem = rem ushr 7
                    if (rem != 0) b = b or 0x80
                    write(b)
                } while (rem != 0)
                write(data)
            }
            fun buildPart(name: String, size: Long): ByteArray {
                val pInfo = ByteArrayOutputStream().apply {
                    write((1 shl 3) or 0) // size varint
                    var r = size
                    do {
                        var b = (r and 0x7FL).toInt()
                        r = r ushr 7
                        if (r != 0L) b = b or 0x80
                        write(b)
                    } while (r != 0L)
                }.toByteArray()
                return ByteArrayOutputStream().apply {
                    writeFieldBytes(1, name.toByteArray(StandardCharsets.UTF_8))
                    writeFieldBytes(7, pInfo)
                }.toByteArray()
            }
            write((3 shl 3) or 0); write(0x80); write(0x20) // block_size = 4096
            listOf("system", "vendor", "boot", "product", "odm", "preload").forEach { pName ->
                writeFieldBytes(13, buildPart(pName, 64L * 1024L * 1024L))
            }
        }.toByteArray()

        val payloadBinBytes = ByteArrayOutputStream().apply {
            write("CrAU".toByteArray(StandardCharsets.US_ASCII))
            // version = 2 (uint64 BE)
            write(byteArrayOf(0, 0, 0, 0, 0, 0, 0, 2))
            // manifestSize (uint64 BE)
            val mLen = payloadManifest.size.toLong()
            for (shift in 56 downTo 0 step 8) write(((mLen ushr shift) and 0xFFL).toInt())
            // metadataSignatureSize = 0 (uint32 BE)
            write(byteArrayOf(0, 0, 0, 0))
            write(payloadManifest)
            write(ByteArray(64))
        }.toByteArray()

        // 2. Вложенный ZIP (ota_bundle.zip) -> kanzi_ui.kzb
        val nestedZipBytes = ByteArrayOutputStream().use { baos ->
            ZipOutputStream(baos).use { zos ->
                zos.putNextEntry(ZipEntry("ui/kanzi_ui.kzb"))
                zos.write(byteArrayOf('K'.code.toByte(), 'Z'.code.toByte(), 'B'.code.toByte(), 0x01, 0, 0, 0, 0))
                zos.closeEntry()
            }
            baos.toByteArray()
        }

        // 3. Вложенный .tar.gz -> ifs-qnx-car.bin (QNX IFS magic) + adas_service.elf (ELF64)
        val tarGzBytes = ByteArrayOutputStream().use { gzOut ->
            GZIPOutputStream(gzOut).use { gzos ->
                fun writeTarEntry(name: String, content: ByteArray) {
                    val hdr = ByteArray(512)
                    val nb = name.toByteArray(StandardCharsets.UTF_8)
                    System.arraycopy(nb, 0, hdr, 0, minOf(nb.size, 100))
                    val sizeOctal = "%011o".format(java.util.Locale.US, content.size)
                    System.arraycopy(sizeOctal.toByteArray(StandardCharsets.US_ASCII), 0, hdr, 124, 11)
                    hdr[156] = '0'.code.toByte()
                    System.arraycopy("ustar".toByteArray(StandardCharsets.US_ASCII), 0, hdr, 257, 5)
                    gzos.write(hdr)
                    gzos.write(content)
                    val rem = (512 - (content.size % 512)) % 512
                    if (rem > 0) gzos.write(ByteArray(rem))
                }
                writeTarEntry("qnx/ifs-qnx-car.bin", byteArrayOf(0xEB.toByte(), 0x7E, 0xFF.toByte(), 0x00, 1, 2, 3, 4))
                val elfHdr = ByteArray(32).apply {
                    this[0] = 0x7F; this[1] = 'E'.code.toByte(); this[2] = 'L'.code.toByte(); this[3] = 'F'.code.toByte()
                    this[4] = 2; this[5] = 1; this[6] = 1
                }
                writeTarEntry("bin/adas_service.elf", elfHdr)
                gzos.write(ByteArray(1024))
            }
            gzOut.toByteArray()
        }

        // 4. Внешний ZIP (desa_part_0.zip)
        val desaPart0Zip = ByteArrayOutputStream().use { baos ->
            ZipOutputStream(baos).use { zos ->
                zos.putNextEntry(ZipEntry("vag_hmi_config.xml"))
                zos.write("<hmi/>".toByteArray(StandardCharsets.UTF_8))
                zos.closeEntry()

                zos.putNextEntry(ZipEntry("priv-app/CarCluster.apk"))
                zos.write(byteArrayOf(0x50, 0x4B, 0x03, 0x04, 20, 0, 0, 0))
                zos.closeEntry()

                zos.putNextEntry(ZipEntry("ota_bundle.zip"))
                zos.write(nestedZipBytes)
                zos.closeEntry()

                zos.putNextEntry(ZipEntry("qnx_ifs_bundle.tar.gz"))
                zos.write(tarGzBytes)
                zos.closeEntry()

                zos.putNextEntry(ZipEntry("payload.bin"))
                zos.write(payloadBinBytes)
                zos.closeEntry()
            }
            baos.toByteArray()
        }

        // 5. Сырая секция (desa_part_1.bin) > 4 МБ со всеми встроенными сигнатурами, включая EXT4 на стыке 4 МБ
        val rawPartLen = FirmwareFullMapper.STREAM_CHUNK_SIZE + 8192
        val rawPartBytes = ByteArray(rawPartLen)

        // EXT4 на границе 4 МБ: start = STREAM_CHUNK_SIZE - 0x430 => magic 0xEF53 окажется на +0x438 (STREAM_CHUNK_SIZE + 8)
        val ext4Start = FirmwareFullMapper.STREAM_CHUNK_SIZE - 0x430
        val sbOff = ext4Start + 0x400
        putU32LE(rawPartBytes, sbOff + 0x00, 128L)
        putU32LE(rawPartBytes, sbOff + 0x04, 4096L)
        putU32LE(rawPartBytes, sbOff + 0x18, 2L) // 4096-byte blocks -> 16 MB
        putU32LE(rawPartBytes, sbOff + 0x20, 8192L)
        putU32LE(rawPartBytes, sbOff + 0x28, 128L)
        putU16LE(rawPartBytes, sbOff + 0x38, 0xEF53)
        putU32LE(rawPartBytes, sbOff + 0x4C, 1L)
        putU16LE(rawPartBytes, sbOff + 0x58, 256)
        val vol = "oem_vag".toByteArray(StandardCharsets.US_ASCII)
        System.arraycopy(vol, 0, rawPartBytes, sbOff + 0x78, vol.size)

        // Остальные сигнатуры в начале сырого раздела:
        // Android Sparse @ 0x0100
        putU32LE(rawPartBytes, 0x0100, 0xED26FF3AL)
        putU16LE(rawPartBytes, 0x0104, 1) // major
        putU16LE(rawPartBytes, 0x0108, 28) // file_hdr_sz
        putU16LE(rawPartBytes, 0x010A, 12) // chunk_hdr_sz
        putU32LE(rawPartBytes, 0x010C, 4096L) // blk_sz
        putU32LE(rawPartBytes, 0x0110, 100L) // total_blks

        // SquashFS @ 0x0200
        System.arraycopy("hsqs".toByteArray(StandardCharsets.US_ASCII), 0, rawPartBytes, 0x0200, 4)
        putU32LE(rawPartBytes, 0x020C, 131072L)
        putU16LE(rawPartBytes, 0x021C, 4)
        rawPartBytes[0x0228] = 0x00; rawPartBytes[0x0229] = 0x20 // bytes_used

        // UBIFS / UBI# @ 0x0300
        System.arraycopy("UBI#".toByteArray(StandardCharsets.US_ASCII), 0, rawPartBytes, 0x0300, 4)

        // QNX IFS @ 0x0400
        rawPartBytes[0x0400] = 0xEB.toByte(); rawPartBytes[0x0401] = 0x7E
        rawPartBytes[0x0402] = 0xFF.toByte(); rawPartBytes[0x0403] = 0x00

        // Android Boot @ 0x0500
        System.arraycopy("ANDROID!".toByteArray(StandardCharsets.US_ASCII), 0, rawPartBytes, 0x0500, 8)
        putU32LE(rawPartBytes, 0x0508, 16384L)
        putU32LE(rawPartBytes, 0x0524, 4096L)

        // GZIP @ 0x0600
        rawPartBytes[0x0600] = 0x1F; rawPartBytes[0x0601] = 0x8B.toByte(); rawPartBytes[0x0602] = 0x08

        // LZ4 @ 0x0700
        rawPartBytes[0x0700] = 0x04; rawPartBytes[0x0701] = 0x22; rawPartBytes[0x0702] = 0x4D; rawPartBytes[0x0703] = 0x18
        rawPartBytes[0x0704] = 0x60 // version bits == 01

        // ELF @ 0x0800
        rawPartBytes[0x0800] = 0x7F; rawPartBytes[0x0801] = 'E'.code.toByte()
        rawPartBytes[0x0802] = 'L'.code.toByte(); rawPartBytes[0x0803] = 'F'.code.toByte()
        rawPartBytes[0x0804] = 2; rawPartBytes[0x0805] = 1; rawPartBytes[0x0806] = 1

        // Kanzi Binary @ 0x0900
        rawPartBytes[0x0900] = 'K'.code.toByte(); rawPartBytes[0x0901] = 'Z'.code.toByte()
        rawPartBytes[0x0902] = 'B'.code.toByte(); rawPartBytes[0x0903] = 0x02

        // 6. Собираем DESA контейнер с 2 секциями
        val desaFile = tmpDir.newFile("update_jetta_map_test.bin")
        val headerAndTableSize = 12 + 2 * 16 + 4 // +4 байта postTable
        val part0Off = headerAndTableSize.toLong()
        val part1Off = part0Off + desaPart0Zip.size.toLong()

        val desaOut = ByteArrayOutputStream()
        val hdr = ByteArray(headerAndTableSize)
        System.arraycopy("DESA".toByteArray(StandardCharsets.US_ASCII), 0, hdr, 0, 4)
        putU32LE(hdr, 4, 2L) // partCount
        putU32LE(hdr, 8, 1L) // version
        // entry 0
        putU32LE(hdr, 12, 1L); putU32LE(hdr, 16, 0L); putU32LE(hdr, 20, part0Off); putU32LE(hdr, 24, desaPart0Zip.size.toLong())
        // entry 1
        putU32LE(hdr, 28, 2L); putU32LE(hdr, 32, 0L); putU32LE(hdr, 36, part1Off); putU32LE(hdr, 40, rawPartBytes.size.toLong())
        // postTable bytes
        hdr[44] = 0xAA.toByte(); hdr[45] = 0xBB.toByte(); hdr[46] = 0xCC.toByte(); hdr[47] = 0xDD.toByte()
        desaOut.write(hdr)
        desaOut.write(desaPart0Zip)
        desaOut.write(rawPartBytes)
        desaFile.writeBytes(desaOut.toByteArray())

        val map = FirmwareFullMapper.mapFirmwareFile(desaFile, "update_jetta_map_test.bin")

        assertEquals(2L, map.desaPartCount)
        assertEquals(2, map.totalPartsCount)
        assertEquals("0x%08X".format(java.util.Locale.US, 44L), map.postTableOffsetHex)

        // Проверка части 0 (ZIP + payload.bin + nested ZIP + .tar.gz)
        val p0 = map.parts[0]
        assertEquals("desa_part_0.zip", p0.name)
        assertEquals("0x%08X".format(java.util.Locale.US, part0Off), p0.offsetHex)
        assertTrue(p0.isZipContainer)
        assertEquals(5, p0.zipEntries.size)

        val hmiEntry = p0.zipEntries.first { it.name == "vag_hmi_config.xml" }
        assertTrue(hmiEntry.vagHmiMarkers.containsAll(listOf("vag", "hmi")))

        val apkEntry = p0.zipEntries.first { it.name == "CarCluster.apk" }
        assertEquals(FirmwareDetectedType.ZIP_APK, apkEntry.detectedType)
        assertTrue(apkEntry.vagHmiMarkers.contains("car"))

        val nestedZipNode = p0.zipEntries.first { it.name == "ota_bundle.zip" }
        assertTrue(nestedZipNode.children.any {
            it.name == "kanzi_ui.kzb" &&
                it.detectedType == FirmwareDetectedType.KANZI_BINARY &&
                it.vagHmiMarkers.contains("kanzi")
        })

        val tarGzNode = p0.zipEntries.first { it.name == "qnx_ifs_bundle.tar.gz" }
        assertEquals(FirmwareDetectedType.GZIP, tarGzNode.detectedType)
        assertTrue(tarGzNode.children.any {
            it.name == "ifs-qnx-car.bin" &&
                it.detectedType == FirmwareDetectedType.QNX_IFS &&
                it.vagHmiMarkers.containsAll(listOf("qnx", "car"))
        })
        assertTrue(tarGzNode.children.any {
            it.name == "adas_service.elf" &&
                it.detectedType == FirmwareDetectedType.ELF &&
                it.vagHmiMarkers.contains("adas")
        })

        val payloadNode = p0.zipEntries.first { it.name == "payload.bin" }
        assertEquals(FirmwareDetectedType.CRAU_PAYLOAD, payloadNode.detectedType)
        assertEquals(6, payloadNode.children.size)
        assertTrue(payloadNode.children.any { it.name == "product.img" && it.vagHmiMarkers.contains("product") })
        assertTrue(payloadNode.children.any { it.name == "odm.img" && it.vagHmiMarkers.contains("odm") })
        assertTrue(payloadNode.children.any { it.name == "preload.img" && it.vagHmiMarkers.contains("preload") })

        // Проверка части 1 (сырой бинарник с 10 сигнатурами, включая EXT4 на границе 4 МБ)
        val p1 = map.parts[1]
        assertEquals("desa_part_1.bin", p1.name)
        assertFalse(p1.isZipContainer)
        assertEquals(FirmwareDetectedType.EXT4, p1.primaryType)
        val expectedRawTypes = setOf(
            FirmwareDetectedType.EXT4,
            FirmwareDetectedType.ANDROID_SPARSE,
            FirmwareDetectedType.SQUASHFS,
            FirmwareDetectedType.UBIFS,
            FirmwareDetectedType.QNX_IFS,
            FirmwareDetectedType.ANDROID_BOOT,
            FirmwareDetectedType.GZIP,
            FirmwareDetectedType.LZ4,
            FirmwareDetectedType.ELF,
            FirmwareDetectedType.KANZI_BINARY
        )
        val actualRawTypes = p1.rawSignatures.map { it.detectedType }.toSet()
        assertTrue("Missing raw types: ${expectedRawTypes - actualRawTypes}", actualRawTypes.containsAll(expectedRawTypes))
        val ext4Hit = p1.rawSignatures.first { it.detectedType == FirmwareDetectedType.EXT4 }
        assertEquals("0x%08X".format(java.util.Locale.US, part1Off + ext4Start.toLong()), ext4Hit.offsetHex)
        assertTrue(ext4Hit.name.contains("oem_vag"))
        assertTrue(ext4Hit.vagHmiMarkers.containsAll(listOf("oem", "vag")))

        // Проверка JSON сериализации для workspace/firmware_full_map.json
        val json = FirmwareFullMapper.serializeMapJson(map)
        assertTrue(json.contains("\"schemaVersion\": 1"))
        assertTrue(json.contains("\"desaPartCount\": 2"))
        assertTrue(json.contains("\"desa_part_0.zip\""))
        assertTrue(json.contains("\"desa_part_1.bin\""))
        assertTrue(json.contains("\"kanzi_ui.kzb\""))
        assertTrue(json.contains("\"product.img\""))
        assertTrue(json.contains("\"QNX IFS / QFS\""))
        assertTrue(json.contains("\"Kanzi Binary\""))
    }

    // ==================== FullFirmwareUnpacker Tests ====================

    @Test
    fun fullFirmwareUnpacker_unpacks5DesaParts_extractsPayloadImages_autosarStrings_andExt4Highlights() = runBlocking {
        // Вспомогательный построитель EXT4 с произвольным деревом каталогов и файлов (blockSize=4096)
        fun buildTreeExt4Bytes(volumeName: String, filePaths: List<String>): ByteArray {
            val blockSize = 4096
            val totalBlocks = 64
            val img = ByteArray(totalBlocks * blockSize)
            val sbOff = 0x400
            putU32LE(img, sbOff + 0x00, 64L)
            putU32LE(img, sbOff + 0x04, totalBlocks.toLong())
            putU32LE(img, sbOff + 0x18, 2L) // 4096-byte blocks
            putU32LE(img, sbOff + 0x20, 8192L)
            putU32LE(img, sbOff + 0x28, 64L)
            putU16LE(img, sbOff + 0x38, 0xEF53)
            putU32LE(img, sbOff + 0x4C, 1L)
            putU16LE(img, sbOff + 0x58, 256)
            putU32LE(img, sbOff + 0x60, 0x80L)
            val volBytes = volumeName.toByteArray(StandardCharsets.US_ASCII)
            System.arraycopy(volBytes, 0, img, sbOff + 0x78, volBytes.size.coerceAtMost(16))
            putU16LE(img, sbOff + 0xFE, 64)

            val bgdtOff = blockSize
            putU32LE(img, bgdtOff + 0x08, 2L) // bg_inode_table_lo = block 2
            val inodeTableOff = 2 * blockSize
            val inodeSize = 256

            var nextInode = 11
            var nextDataBlock = 6

            data class DirNode(
                val inode: Int,
                val parentInode: Int,
                val dataBlock: Int,
                val subDirs: LinkedHashMap<String, DirNode> = LinkedHashMap(),
                val files: LinkedHashMap<String, Int> = LinkedHashMap()
            )

            val rootNode = DirNode(inode = 2, parentInode = 2, dataBlock = nextDataBlock++)
            for (path in filePaths) {
                val segs = path.trim('/').split('/').filter { it.isNotEmpty() }
                var cur = rootNode
                for (i in 0 until segs.size - 1) {
                    val dName = segs[i]
                    cur = cur.subDirs.getOrPut(dName) {
                        DirNode(inode = nextInode++, parentInode = cur.inode, dataBlock = nextDataBlock++)
                    }
                }
                val fName = segs.last()
                if (!cur.files.containsKey(fName)) {
                    cur.files[fName] = nextInode++
                }
            }

            fun writeInode(inodeNum: Int, mode: Int, size: Long, dataBlock: Int) {
                val off = inodeTableOff + (inodeNum - 1) * inodeSize
                putU16LE(img, off + 0x00, mode)
                putU32LE(img, off + 0x04, size and 0xFFFFFFFFL)
                putU32LE(img, off + 0x20, 0x80000L)
                putU32LE(img, off + 0x6C, size ushr 32)
                val eb = off + 0x28
                putU16LE(img, eb + 0, 0xF30A)
                putU16LE(img, eb + 2, 1)
                putU16LE(img, eb + 4, 4)
                putU16LE(img, eb + 6, 0)
                putU32LE(img, eb + 12, 0L)
                putU16LE(img, eb + 16, 1)
                putU16LE(img, eb + 18, 0)
                putU32LE(img, eb + 20, dataBlock.toLong())
            }

            fun writeDir(node: DirNode) {
                writeInode(node.inode, 0x41ED, blockSize.toLong(), node.dataBlock)
                val entries = mutableListOf(
                    Triple(node.inode, 2, "."),
                    Triple(node.parentInode, 2, "..")
                )
                node.subDirs.forEach { (name, sub) -> entries.add(Triple(sub.inode, 2, name)) }
                node.files.forEach { (name, ino) ->
                    entries.add(Triple(ino, 1, name))
                    val fBlock = nextDataBlock++
                    writeInode(ino, 0x81A4, 16L, fBlock)
                    System.arraycopy("DUMMY".toByteArray(StandardCharsets.US_ASCII), 0, img, fBlock * blockSize, 5)
                }

                var pos = node.dataBlock * blockSize
                entries.forEachIndexed { idx, (ino, fType, name) ->
                    val nb = name.toByteArray(StandardCharsets.UTF_8)
                    val rawLen = ((8 + nb.size + 3) / 4) * 4
                    val recLen = if (idx == entries.lastIndex) (node.dataBlock + 1) * blockSize - pos else rawLen
                    putU32LE(img, pos + 0, ino.toLong())
                    putU16LE(img, pos + 4, recLen)
                    img[pos + 6] = nb.size.toByte()
                    img[pos + 7] = fType.toByte()
                    System.arraycopy(nb, 0, img, pos + 8, nb.size)
                    pos += recLen
                }
                node.subDirs.values.forEach { writeDir(it) }
            }

            writeDir(rootNode)
            return img
        }

        // 1. Образы разделов для payload.bin (system EXT4, vendor EXT4, boot ANDROID!, dtb FDT, vbmeta Unknown)
        val systemImgBytes = buildTreeExt4Bytes(
            volumeName = "system",
            filePaths = listOf(
                "/oem/vag_cluster_skin.dat",
                "/preload/JettaGuide.apk",
                "/car/car_theme.res",
                "/hmi/hmi_layout.xml",
                "/system/etc/car_hvac.json",
                "/system/etc/cgroups.json", // стандартный Android-конфиг — должен быть отфильтрован
                "/system/etc/selinux/plat_policy.json", // стандартный Android-конфиг
                "/system/etc/radio_tuner.cfg",
                "/system/lib64/libebo_can.so",
                "/system/lib64/libscan.so", // ложное срабатывание "can" — отфильтровать
                "/system/bin/desay_mcu_svc",
                "/system/bin/reboot", // ложное срабатывание "ebo" — отфильтровать
                "/system/bin/sdcard_helper" // ложное срабатывание "car" — отфильтровать
            )
        )
        val vendorImgBytes = buildTreeExt4Bytes(
            volumeName = "vendor",
            filePaths = listOf(
                "/odm/odm_board.ini",
                "/product/kanzi/cluster_scene.kzb",
                "/vendor/etc/hmi_settings.pak",
                "/vendor/qnx/qnx_bridge.qnx",
                "/vendor/lib64/libcar_air.so",
                "/vendor/bin/rvc_avm_daemon",
                "/vendor/etc/task_profiles.json" // стандартный Android-конфиг — отфильтровать
            )
        )
        val bootImgBytes = ByteArray(4096).apply {
            System.arraycopy("ANDROID!".toByteArray(StandardCharsets.US_ASCII), 0, this, 0, 8)
            putU32LE(this, 8, 2048L)
            putU32LE(this, 36, 4096L)
        }
        val dtbImgBytes = ByteArray(4096).apply {
            // FDT magic 0xD00DFEED big-endian + totalsize=256 big-endian
            this[0] = 0xD0.toByte(); this[1] = 0x0D; this[2] = 0xFE.toByte(); this[3] = 0xED.toByte()
            this[4] = 0; this[5] = 0; this[6] = 1; this[7] = 0
        }
        val vbmetaImgBytes = ByteArray(4096).apply {
            System.arraycopy("AVB0".toByteArray(StandardCharsets.US_ASCII), 0, this, 0, 4)
        }

        // Собираем настоящий payload.bin (CrAU v2 с операциями REPLACE=0 и blob'ом данных)
        val payloadPartDefs = listOf(
            "system" to systemImgBytes,
            "vendor" to vendorImgBytes,
            "boot" to bootImgBytes,
            "dtb" to dtbImgBytes,
            "vbmeta" to vbmetaImgBytes
        )
        val dataBlob = ByteArrayOutputStream()
        val payloadManifest = ByteArrayOutputStream().apply {
            fun ByteArrayOutputStream.writeVarint(v: Long) {
                var r = v
                do {
                    var b = (r and 0x7FL).toInt()
                    r = r ushr 7
                    if (r != 0L) b = b or 0x80
                    write(b)
                } while (r != 0L)
            }
            fun ByteArrayOutputStream.writeFieldBytes(fieldNum: Int, data: ByteArray) {
                write((fieldNum shl 3) or 2)
                writeVarint(data.size.toLong())
                write(data)
            }

            // block_size = 4096
            write((3 shl 3) or 0); writeVarint(4096L)

            for ((pName, rawBytes) in payloadPartDefs) {
                val dataOff = dataBlob.size().toLong()
                dataBlob.write(rawBytes)
                val shaBytes = MessageDigest.getInstance("SHA-256").digest(rawBytes)
                val numBlocks = (rawBytes.size / 4096).toLong()

                val pInfo = ByteArrayOutputStream().apply {
                    write((1 shl 3) or 0); writeVarint(rawBytes.size.toLong())
                    writeFieldBytes(2, shaBytes)
                }.toByteArray()

                val extentBytes = ByteArrayOutputStream().apply {
                    write((1 shl 3) or 0); writeVarint(0L)
                    write((2 shl 3) or 0); writeVarint(numBlocks)
                }.toByteArray()

                val opBytes = ByteArrayOutputStream().apply {
                    write((1 shl 3) or 0); writeVarint(0L) // REPLACE = 0
                    write((2 shl 3) or 0); writeVarint(dataOff)
                    write((3 shl 3) or 0); writeVarint(rawBytes.size.toLong())
                    writeFieldBytes(6, extentBytes)
                }.toByteArray()

                val partUpdateBytes = ByteArrayOutputStream().apply {
                    writeFieldBytes(1, pName.toByteArray(StandardCharsets.UTF_8))
                    writeFieldBytes(7, pInfo)
                    writeFieldBytes(8, opBytes)
                }.toByteArray()

                writeFieldBytes(13, partUpdateBytes)
            }
        }.toByteArray()

        val payloadBinBytes = ByteArrayOutputStream().apply {
            write("CrAU".toByteArray(StandardCharsets.US_ASCII))
            write(byteArrayOf(0, 0, 0, 0, 0, 0, 0, 2)) // version 2
            val mLen = payloadManifest.size.toLong()
            for (s in 56 downTo 0 step 8) write(((mLen ushr s) and 0xFFL).toInt())
            write(byteArrayOf(0, 0, 0, 0)) // metadataSignatureSize = 0
            write(payloadManifest)
            write(dataBlob.toByteArray())
        }.toByteArray()

        // 2. Собираем 5 частей контейнера Desay SV
        val part0Zip = ByteArrayOutputStream().use { baos ->
            ZipOutputStream(baos).use { zos ->
                zos.putNextEntry(ZipEntry("cert")); zos.write("CERT_DATA".toByteArray()); zos.closeEntry()
                zos.putNextEntry(ZipEntry("sign")); zos.write("SIGN_DATA".toByteArray()); zos.closeEntry()
            }
            baos.toByteArray()
        }

        // AUTOSAR.bin с ключевыми словами и ложным шумом
        val autosarLines = listOf(
            "CAN_HVAC_CtrlMsg_0x3A0",
            "VagJettaAdasGateway",
            "DefrostFrontHeatedWindshield",
            "AccSpeedDistanceSet",
            "AebFrontCollisionWarn",
            "BsdLaneChangeAssist",
            "ParkPilotOpsCamera",
            "FatigueDriverAlert",
            "AirConditionClimZone2",
            "VwMqbHmiCarStatus",
            // Ложные срабатывания (должны быть отфильтрованы):
            "cannot_allocate_memory",
            "access_denied_error",
            "sdcard_mount_failed",
            "repair_checksum_ok"
        ) + (1..230).map { idx -> "CAN_Signal_DiagnosticPayloadFrame_Index_$idx" } // > 200 строк для проверки лимита 200

        val autosarBytes = autosarLines.joinToString("\u0000\u0001\u0002").toByteArray(StandardCharsets.US_ASCII)
        val part1Zip = ByteArrayOutputStream().use { baos ->
            ZipOutputStream(baos).use { zos ->
                zos.putNextEntry(ZipEntry("AUTOSAR.bin")); zos.write(autosarBytes); zos.closeEntry()
                zos.putNextEntry(ZipEntry("IPL_VAG_MQB.bin")); zos.write(byteArrayOf(1, 2, 3, 4)); zos.closeEntry()
            }
            baos.toByteArray()
        }

        // part_2: сырой бинарник с несколькими ELF заголовками (НЕ должны раздувать JSON!)
        val part2Raw = ByteArray(16 * 1024).apply {
            for (k in 0 until 20) {
                val off = k * 512
                this[off] = 0x7F; this[off + 1] = 'E'.code.toByte(); this[off + 2] = 'L'.code.toByte(); this[off + 3] = 'F'.code.toByte()
            }
        }

        val part3Zip = ByteArrayOutputStream().use { baos ->
            ZipOutputStream(baos).use { zos ->
                zos.putNextEntry(ZipEntry("payload.bin")); zos.write(payloadBinBytes); zos.closeEntry()
            }
            baos.toByteArray()
        }

        val part4Raw = "FINAL_FOOTER_PART4".toByteArray(StandardCharsets.US_ASCII)

        // Собираем общий DESA контейнер из 5 частей
        val partList = listOf(part0Zip, part1Zip, part2Raw, part3Zip, part4Raw)
        val hdrSize = 12 + partList.size * 16
        val desaFile = tmpDir.newFile("update_jetta_full_unpack.bin")
        ByteArrayOutputStream().use { out ->
            val hdr = ByteArray(hdrSize)
            System.arraycopy("DESA".toByteArray(StandardCharsets.US_ASCII), 0, hdr, 0, 4)
            putU32LE(hdr, 4, partList.size.toLong())
            putU32LE(hdr, 8, 1L)
            var curOff = hdrSize.toLong()
            partList.forEachIndexed { idx, bytes ->
                val eOff = 12 + idx * 16
                putU32LE(hdr, eOff + 0, (idx + 1).toLong())
                putU32LE(hdr, eOff + 4, 0L)
                putU32LE(hdr, eOff + 8, curOff)
                putU32LE(hdr, eOff + 12, bytes.size.toLong())
                curOff += bytes.size.toLong()
            }
            out.write(hdr)
            partList.forEach { out.write(it) }
            desaFile.writeBytes(out.toByteArray())
        }

        val workDir = tmpDir.newFolder("workspace_unpack_test")
        var lastFrac = 0f
        val summary = FullFirmwareUnpacker.unpackAndSummarizeToWorkspace(
            workDir = workDir,
            sourceFile = desaFile,
            displayName = "update_jetta_full_unpack.bin"
        ) { frac, _ ->
            lastFrac = frac
        }

        assertEquals(1.0f, lastFrac, 0.01f)

        // Проверка каталога workspace/unpacked_all/
        val unpackedAll = File(workDir, FullFirmwareUnpacker.UNPACKED_ALL_DIR_NAME)
        assertTrue(File(unpackedAll, "part_0/cert").exists())
        assertTrue(File(unpackedAll, "part_0/sign").exists())
        assertTrue(File(unpackedAll, "part_1/AUTOSAR.bin").exists())
        assertTrue(File(unpackedAll, "part_1/IPL_VAG_MQB.bin").exists())
        assertTrue(File(unpackedAll, "part_2/desa_part_2.bin").exists())
        assertTrue(File(unpackedAll, "part_3_payload/system.img").exists())
        assertTrue(File(unpackedAll, "part_3_payload/vendor.img").exists())
        assertTrue(File(unpackedAll, "part_3_payload/boot.img").exists())
        assertTrue(File(unpackedAll, "part_3_payload/dtb.img").exists())
        assertTrue(File(unpackedAll, "part_3_payload/vbmeta.img").exists())
        assertFalse(File(unpackedAll, "part_3_payload/.payload_tmp.bin").exists())
        assertTrue(File(unpackedAll, "part_4/desa_part_4.bin").exists())

        // Проверка parts в отчёте
        assertEquals(5, summary.parts.size)
        assertEquals(2, summary.parts[0].unpackedFilesCount)
        assertEquals(5, summary.parts[3].unpackedFilesCount)

        // Проверка payloadPartitions и точного определения типов ФС
        assertEquals(5, summary.payloadPartitions.size)
        val byPart = summary.payloadPartitions.associateBy { it.name }
        assertEquals("EXT4", byPart["system"]?.fsType)
        assertEquals(true, byPart["system"]?.sha256Matched)
        assertEquals("EXT4", byPart["vendor"]?.fsType)
        assertEquals("Android Boot", byPart["boot"]?.fsType)
        assertEquals("DTB", byPart["dtb"]?.fsType)
        assertEquals("Unknown", byPart["vbmeta"]?.fsType)

        // Проверка AUTOSAR строк (лимит 200, ключевые слова есть, шум отфильтрован)
        assertEquals(200, summary.autosarStrings.size)
        assertTrue(summary.autosarStringsTotalMatched > 200)
        assertTrue(summary.autosarStrings.contains("CAN_HVAC_CtrlMsg_0x3A0"))
        assertTrue(summary.autosarStrings.contains("VagJettaAdasGateway"))
        assertTrue(summary.autosarStrings.contains("DefrostFrontHeatedWindshield"))
        assertTrue(summary.autosarStrings.contains("AccSpeedDistanceSet"))
        assertTrue(summary.autosarStrings.contains("AebFrontCollisionWarn"))
        assertTrue(summary.autosarStrings.contains("BsdLaneChangeAssist"))
        assertTrue(summary.autosarStrings.contains("ParkPilotOpsCamera"))
        assertTrue(summary.autosarStrings.contains("FatigueDriverAlert"))
        assertFalse(summary.autosarStrings.contains("cannot_allocate_memory"))
        assertFalse(summary.autosarStrings.contains("access_denied_error"))
        assertFalse(summary.autosarStrings.contains("sdcard_mount_failed"))

        // Проверка EXT4 highlights (пункты a, b, c)
        val hl = summary.systemAndVendorHighlights
        assertEquals(listOf("system.img", "vendor.img"), hl.scannedExt4Images)
        assertTrue(hl.customRootDirs.containsAll(
            listOf(
                "system.img:/oem/vag_cluster_skin.dat",
                "system.img:/preload/JettaGuide.apk",
                "system.img:/car/car_theme.res",
                "system.img:/hmi/hmi_layout.xml",
                "vendor.img:/odm/odm_board.ini",
                "vendor.img:/product/kanzi/cluster_scene.kzb"
            )
        ))
        assertTrue(hl.specialAssetsAndConfigs.containsAll(
            listOf(
                "system.img:/system/etc/car_hvac.json",
                "system.img:/system/etc/radio_tuner.cfg",
                "vendor.img:/odm/odm_board.ini",
                "vendor.img:/product/kanzi/cluster_scene.kzb",
                "vendor.img:/vendor/etc/hmi_settings.pak",
                "vendor.img:/vendor/qnx/qnx_bridge.qnx"
            )
        ))
        assertFalse(hl.specialAssetsAndConfigs.contains("system.img:/system/etc/cgroups.json"))
        assertFalse(hl.specialAssetsAndConfigs.contains("system.img:/system/etc/selinux/plat_policy.json"))
        assertFalse(hl.specialAssetsAndConfigs.contains("vendor.img:/vendor/etc/task_profiles.json"))

        assertTrue(hl.automotiveBinariesAndLibs.containsAll(
            listOf(
                "system.img:/system/lib64/libebo_can.so",
                "system.img:/system/bin/desay_mcu_svc",
                "vendor.img:/vendor/lib64/libcar_air.so",
                "vendor.img:/vendor/bin/rvc_avm_daemon"
            )
        ))
        assertFalse(hl.automotiveBinariesAndLibs.contains("system.img:/system/bin/reboot"))
        assertFalse(hl.automotiveBinariesAndLibs.contains("system.img:/system/bin/sdcard_helper"))
        assertFalse(hl.automotiveBinariesAndLibs.contains("system.img:/system/lib64/libscan.so"))

        // Проверка компактного JSON-отчёта workspace/full_unpack_summary.json
        val summaryFile = File(workDir, FullFirmwareUnpacker.SUMMARY_FILE_NAME)
        assertTrue(summaryFile.exists())
        val json = summaryFile.readText(StandardCharsets.UTF_8)
        assertTrue(json.contains("\"payloadPartitions\""))
        assertTrue(json.contains("\"autosarStrings\""))
        assertTrue(json.contains("\"systemAndVendorHighlights\""))
        assertFalse(json.contains("\"rawSignatures\""))
        assertTrue(summaryFile.length() < 64 * 1024L)
    }
}
