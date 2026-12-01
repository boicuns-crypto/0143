package com.example

import com.example.fwtool.ApkInspector
import com.example.fwtool.ArscSourceLanguage
import com.example.fwtool.ArscStringItem
import com.example.fwtool.ArscTranslateSettings
import com.example.fwtool.ArscTranslatorEngine
import com.example.fwtool.AutoChineseGlossary
import com.example.fwtool.BatchAuditAppRecord
import com.example.fwtool.BatchAuditDocument
import com.example.fwtool.BatchAuditEngine
import com.example.fwtool.BatchAuditStringRecord
import com.example.fwtool.BootImgEngine
import com.example.fwtool.ClimateAppFinderEngine
import com.example.fwtool.ClimateMatchConfidence
import com.example.fwtool.DebloatAnalyzer
import com.example.fwtool.DebloatAppItem
import com.example.fwtool.DebloatRisk
import com.example.fwtool.DisabledAppRecord
import com.example.fwtool.Ext4Engine
import com.example.fwtool.Ext4Entry
import com.example.fwtool.FirmwareEngine
import com.example.fwtool.KnownAutoAppsDict
import com.example.fwtool.PayloadEngine
import com.example.fwtool.PayloadRepackEngine
import com.example.fwtool.SafeDisableEngine
import com.example.fwtool.ZipSectionEntry
import com.example.fwtool.ZipSectionReader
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
    }
}
