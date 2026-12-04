package com.example

import com.example.fwtool.AssistantCategory
import com.example.fwtool.AssistantSourceType
import com.example.fwtool.AssistantsAuditEngine
import com.example.fwtool.FirmwareDetectedType
import com.example.fwtool.FirmwareEngine
import com.example.fwtool.FirmwareFullMapper
import com.example.fwtool.FullFirmwareUnpacker
import com.example.fwtool.ManifestPart
import com.example.fwtool.McuCanFinderEngine
import com.example.fwtool.PartCategory
import com.example.fwtool.PartRisk
import com.example.fwtool.TargetPackagesCollector
import com.example.fwtool.UsefulArtifactsCollector
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.File
import java.nio.charset.StandardCharsets
import java.util.Random
import java.util.zip.GZIPOutputStream
import java.util.zip.ZipEntry
import java.util.zip.ZipInputStream
import java.util.zip.ZipOutputStream

class FirmwareEnhancementsUnitTest {

    @get:Rule
    val tmpDir = TemporaryFolder()

    // ==================== 1. Фильтрация шума и реальные авто-маркеры ====================

    @Test
    fun noiseFiltering_blocksShortWordAndStockAndroidNoise_keepsRealAutomotiveMarkers() {
        // Ложные срабатывания по коротким словам (can, acc, mod, ops, park)
        val noisyConfig = """
            <?xml version="1.0" encoding="utf-8"?>
            <permissions>
                <feature name="android.hardware.sensor.accelerometer" />
                <permission name="android.permission.MANAGE_APP_OPS_MODES" />
            </permissions>
            # noise lines
            ro.accessibility.mode=enabled
            sys.account.access.cancelled=true
            ro.kernel.chmod.ops=0644
            ui.theme_park.mode=1
            ro.scan.cannot_connect=true
        """.trimIndent()

        val noisyMatches = AssistantsAuditEngine.analyzeConfigText(
            filePath = "/system/etc/permissions/platform.xml",
            content = noisyConfig
        )
        assertTrue("Expected noisy stock descriptor/short words filtered, got: $noisyMatches", noisyMatches.isEmpty())

        // Реальные автомобильные маркеры
        val realAutoConfig = """
            persist.svadapter.2q0980653.lane=1
            persist.dsvengmode.rvc.enable=true
            ro.generalcarservice.hvac.clima=dual
            ro.carplayapp.defrost.windshield=1
            ro.carlifeapp.adas.front=enabled
        """.trimIndent()

        val realMatches = AssistantsAuditEngine.analyzeConfigText(
            filePath = "/vendor/etc/desay_svadapter_car.prop",
            content = realAutoConfig
        )
        assertTrue(realMatches.isNotEmpty())
        val kws = realMatches.map { it.matchedKeyword.lowercase() }.toSet()
        assertTrue(kws.contains("hvac"))
        assertTrue(kws.contains("clima") || kws.contains("defrost") || kws.contains("windshield"))
        assertTrue(kws.contains("lane"))
        assertTrue(kws.contains("adas"))
        assertTrue(kws.contains("rvc"))

        // Проверка граница/CamelCase в AssistantsAuditEngine
        assertTrue(AssistantsAuditEngine.matchCategoriesForText("canNotConnect", AssistantSourceType.DEX).isEmpty())
        assertTrue(AssistantsAuditEngine.matchCategoriesForText("theme_park_overlay", AssistantSourceType.ARSC).isEmpty())
        assertTrue(AssistantsAuditEngine.matchCategoriesForText("appOpsMode", AssistantSourceType.DEX).isEmpty())
        assertTrue(
            AssistantsAuditEngine.matchCategoriesForText("SvAdapter2Q0980653LaneAssist", AssistantSourceType.DEX)
                .any { it.first == AssistantCategory.LANE }
        )

        // Проверка McuCanFinderEngine на шум vs реальные OEM/авто-сигналы
        assertFalse(McuCanFinderEngine.matchesMcuCanPath("/system/lib64/libscan.so"))
        assertFalse(McuCanFinderEngine.matchesMcuCanPath("/system/bin/sdcard_helper"))
        assertTrue(McuCanFinderEngine.matchesMcuCanPath("/vendor/app/SvAdapter/SvAdapter.apk"))
        assertTrue(McuCanFinderEngine.matchesMcuCanPath("/oem/app/DsvEngMode/DsvEngMode.apk"))
        assertTrue(McuCanFinderEngine.matchesMcuCanPath("/system/priv-app/GeneralCarService/GeneralCarService.apk"))
        assertTrue(McuCanFinderEngine.matchesMcuCanPath("/vendor/etc/2q0980653_adas.xml"))
        assertTrue(McuCanFinderEngine.matchesMcuCanPath("/product/app/CarPlayApp/CarPlayApp.apk"))
        assertTrue(McuCanFinderEngine.matchesMcuCanPath("/product/app/CarLifeApp/CarLifeApp.apk"))

        assertFalse(McuCanFinderEngine.lineContainsMcuCanSignal("cannot_allocate_memory"))
        assertTrue(McuCanFinderEngine.lineContainsMcuCanSignal("svadapter_2q0980653_clima_defrost=1"))
        assertTrue(McuCanFinderEngine.lineContainsMcuCanSignal("generalcarservice.windshield.hvac=on"))

        // UsefulArtifactsCollector.matchAutomotiveMarkers
        assertTrue(UsefulArtifactsCollector.matchAutomotiveMarkers("cannot_accessibility_chmod_appops_theme_park").isEmpty())
        val usefulMatched = UsefulArtifactsCollector.matchAutomotiveMarkers(
            "svadapter_dsvengmode_generalcarservice_2q0980653_carplayapp_carlifeapp_hvac_clima_defrost_windshield_rvc_adas_lane"
        )
        assertTrue(
            usefulMatched.containsAll(
                listOf("svadapter", "dsvengmode", "generalcarservice", "2q0980653", "carplayapp", "carlifeapp", "hvac", "clima", "defrost", "windshield", "rvc", "adas", "lane")
            )
        )
    }

    // ==================== 2. Сбор полезных артефактов + INDEX.json / INDEX.txt ====================

    @Test
    fun usefulArtifactsCollector_collectsOemFilesWithUniqueNames_filtersNoise_skipsEncrypted_writesIndexes() = runBlocking {
        val workDir = tmpDir.newFolder("ws_useful")
        val unpackedAll = File(workDir, FullFirmwareUnpacker.UNPACKED_ALL_DIR_NAME).apply { mkdirs() }
        val part1Dir = File(unpackedAll, "part_1").apply { mkdirs() }
        val part3Dir = File(unpackedAll, "part_3_payload").apply { mkdirs() }
        val partsDir = File(workDir, "parts").apply { mkdirs() }

        // Отчёт в корне рабочей области
        File(workDir, FullFirmwareUnpacker.SUMMARY_FILE_NAME).writeText("{\"schemaVersion\":1}")

        // Ценный актив из part_1
        File(part1Dir, "AUTOSAR.bin").writeBytes("CAN_HVAC_CLIMA_ADAS".toByteArray(StandardCharsets.US_ASCII))

        // Зашифрованный ZIP в parts/ (должен учитываться в skippedEncryptedOrUnextractedCount и не ломаться)
        File(partsDir, "desa_part_locked.zip").writeBytes(
            buildSingleEntryZipWithEncryptionFlag("secret_ecu.bin", byteArrayOf(1, 2, 3, 4), encrypted = true)
        )

        // Высокоэнтропийный неизвестный blob.img (не должен открываться как EXT4)
        val highEntropyImg = File(part3Dir, "encrypted_oem.img")
        val rnd = Random(42L)
        highEntropyImg.writeBytes(ByteArray(4096).also { rnd.nextBytes(it) })

        // Валидный EXT4 system.img с OEM APK/XML/permissions + стоковым мусором/локализациями + коллизией имён
        val sysImg = File(part3Dir, "system.img")
        val filesMap = linkedMapOf(
            "/system/app/SvAdapter/SvAdapter.apk" to "PK\u0003\u0004SVADAPTER".toByteArray(StandardCharsets.US_ASCII),
            "/oem/app/DsvEngMode/DsvEngMode.apk" to "PK\u0003\u0004DSVENG".toByteArray(StandardCharsets.US_ASCII),
            "/system/priv-app/Settings/Settings.apk" to "PK\u0003\u0004STOCKSETTINGS".toByteArray(StandardCharsets.US_ASCII),
            "/system/etc/permissions/platform.xml" to "<permissions><permission name=\"android.permission.INTERNET\"/></permissions>".toByteArray(StandardCharsets.UTF_8),
            "/system/etc/permissions/desay_svadapter_2q0980653.xml" to "<permissions><privapp-permissions package=\"com.desay.svadapter\"/></permissions>".toByteArray(StandardCharsets.UTF_8),
            "/system/etc/car_hvac_clima.xml" to "<config><hvac>clima_defrost_windshield</hvac></config>".toByteArray(StandardCharsets.UTF_8),
            "/vendor/etc/car_hvac_clima.xml" to "<config><vendor>hvac_rvc</vendor></config>".toByteArray(StandardCharsets.UTF_8),
            "/system/res/values-ru/strings.xml" to "<resources><string name=\"can\">Ок</string></resources>".toByteArray(StandardCharsets.UTF_8),
            "/oem/kanzi/cluster_scene.kzb" to "KZB\u0001SCENE".toByteArray(StandardCharsets.US_ASCII)
        )
        sysImg.writeBytes(buildExt4ImageWithContents(volumeName = "system", files = filesMap))

        val summary = UsefulArtifactsCollector.collectFromWorkspace(workDir)

        assertTrue(summary.skippedEncryptedOrUnextractedCount >= 2)
        assertTrue(summary.skippedStockNoiseCount >= 2)

        val copiedNames = summary.items.map { it.copiedRelativePath }
        val sources = summary.items.map { it.originalSourcePath }

        // Реальные полезные артефакты собраны с уникальными именами
        assertEquals("Все пути копирования должны быть уникальны", copiedNames.size, copiedNames.toSet().size)
        assertTrue(sources.any { it.contains("SvAdapter.apk") })
        assertTrue(sources.any { it.contains("DsvEngMode.apk") })
        assertTrue(sources.any { it.contains("desay_svadapter_2q0980653.xml") })
        assertTrue(sources.any { it.contains("/system/etc/car_hvac_clima.xml") })
        assertTrue(sources.any { it.contains("/vendor/etc/car_hvac_clima.xml") })
        assertTrue(sources.any { it.contains("cluster_scene.kzb") })
        assertTrue(sources.any { it.contains("AUTOSAR.bin") })
        assertTrue(sources.any { it.contains(FullFirmwareUnpacker.SUMMARY_FILE_NAME) })

        // Стоковый шум (Settings.apk, platform.xml, values-ru/strings.xml) НЕ должен попасть
        assertFalse(sources.any { it.contains("Settings.apk") })
        assertFalse(sources.any { it.contains("platform.xml") })
        assertFalse(sources.any { it.contains("values-ru/strings.xml") })

        // Проверка INDEX.json и INDEX.txt с причиной отбора
        val indexJson = File(summary.indexJsonFilePath)
        val indexTxt = File(summary.indexTxtFilePath)
        assertTrue(indexJson.exists() && indexTxt.exists())
        val jsonText = indexJson.readText(StandardCharsets.UTF_8)
        assertTrue(jsonText.contains("\"selectionReason\""))
        assertTrue(jsonText.contains("\"skippedStockNoiseCount\""))
        assertTrue(jsonText.contains("\"skippedEncryptedOrUnextractedCount\""))
        assertTrue(jsonText.contains("SvAdapter.apk"))
        val txtText = indexTxt.readText(StandardCharsets.UTF_8)
        assertTrue(txtText.contains("Причина:"))

        // Каждый записанный в индекс файл реально существует на диске
        val targetDir = File(summary.targetDirPath)
        summary.items.forEach { rec ->
            assertTrue("Missing copied artifact ${rec.copiedRelativePath}", File(targetDir, rec.copiedRelativePath).exists())
        }
    }

    // ==================== 3. Шифрованные/нераспакованные секции и блокировка EXT4/Boot ====================

    @Test
    fun encryptedAndUnextractedSections_markedInMapAndUnpacker_andBlockedFromDirectExt4BootOpen() = runBlocking {
        // 3.1 Зашифрованный ZIP + неизвестный высокоэнтропийный бинарник в DESA контейнере
        val encryptedZip = buildSingleEntryZipWithEncryptionFlag("secure_boot.bin", "SECRET".toByteArray(), encrypted = true)
        val rnd = Random(999L)
        val highEntropyBlob = ByteArray(4096).also { rnd.nextBytes(it) }

        val hdrSize = 12 + 2 * 16
        val p0Off = hdrSize.toLong()
        val p1Off = p0Off + encryptedZip.size.toLong()
        val hdr = ByteArray(hdrSize)
        System.arraycopy("DESA".toByteArray(StandardCharsets.US_ASCII), 0, hdr, 0, 4)
        putU32LE(hdr, 4, 2L)
        putU32LE(hdr, 8, 1L)
        putU32LE(hdr, 12, 1L); putU32LE(hdr, 16, 0L); putU32LE(hdr, 20, p0Off); putU32LE(hdr, 24, encryptedZip.size.toLong())
        putU32LE(hdr, 28, 2L); putU32LE(hdr, 32, 0L); putU32LE(hdr, 36, p1Off); putU32LE(hdr, 40, highEntropyBlob.size.toLong())

        val desaBin = tmpDir.newFile("encrypted_test.bin")
        desaBin.writeBytes(hdr + encryptedZip + highEntropyBlob)

        val map = FirmwareFullMapper.mapFirmwareFile(desaBin, "encrypted_test.bin")
        assertTrue(map.parts[0].isEncrypted)
        assertTrue(map.parts[0].zipEntries.any { it.isEncrypted })
        assertTrue(map.parts[1].isEncrypted)

        val jsonMap = FirmwareFullMapper.serializeMapJson(map)
        assertTrue(jsonMap.contains("\"isEncrypted\": true"))

        val workDir = tmpDir.newFolder("ws_enc_unpack")
        val unpack = FullFirmwareUnpacker.unpackAndSummarizeToWorkspace(workDir, desaBin, "encrypted_test.bin")
        assertTrue(unpack.parts[0].isEncryptedSection)
        assertTrue(unpack.parts[0].isUnextractedSection)
        assertTrue(unpack.parts[0].encryptedFiles.any { it.contains("secure_boot.bin") })
        assertTrue(unpack.parts[1].isEncryptedSection)

        val unpackJson = File(workDir, FullFirmwareUnpacker.SUMMARY_FILE_NAME).readText(StandardCharsets.UTF_8)
        assertTrue(unpackJson.contains("\"isEncryptedSection\": true"))

        // 3.2 Блокировка прямого открытия как EXT4/Boot для не-EXT4/Boot и зашифрованных файлов
        assertNotNull(FirmwareEngine.classifyUnopenableAsExt4OrBootReason(desaBin))

        val sparseFile = tmpDir.newFile("sparse.img").apply {
            val b = ByteArray(64)
            putU32LE(b, 0, 0xED26FF3AL)
            putU16LE(b, 4, 1)
            writeBytes(b)
        }
        assertNotNull(FirmwareEngine.classifyUnopenableAsExt4OrBootReason(sparseFile))

        val qnxFile = tmpDir.newFile("ifs_part.bin").apply {
            val b = ByteArray(64)
            b[0] = 0xEB.toByte(); b[1] = 0x7E; b[2] = 0xFF.toByte(); b[3] = 0x00
            writeBytes(b)
        }
        assertNotNull(FirmwareEngine.classifyUnopenableAsExt4OrBootReason(qnxFile))

        val kzbFile = tmpDir.newFile("ui.kzb").apply {
            writeBytes("KZBF".toByteArray(StandardCharsets.US_ASCII) + ByteArray(60))
        }
        assertNotNull(FirmwareEngine.classifyUnopenableAsExt4OrBootReason(kzbFile))

        val encBlobFile = tmpDir.newFile("blob_encrypted.bin").apply {
            writeBytes(highEntropyBlob)
        }
        assertNotNull(FirmwareEngine.classifyUnopenableAsExt4OrBootReason(encBlobFile))

        // Валидные EXT4 и Android Boot ДОЛЖНЫ открываться (classify -> null)
        val validExt4 = tmpDir.newFile("valid_system.img").apply {
            writeBytes(buildExt4ImageWithContents("system", mapOf("/system/build.prop" to "ro.test=1\n".toByteArray())))
        }
        assertNull(FirmwareEngine.classifyUnopenableAsExt4OrBootReason(validExt4))

        val validBoot = tmpDir.newFile("valid_boot.img").apply {
            val b = ByteArray(4096)
            System.arraycopy("ANDROID!".toByteArray(StandardCharsets.US_ASCII), 0, b, 0, 8)
            putU32LE(b, 8, 1024L)
            putU32LE(b, 36, 2048L)
            writeBytes(b)
        }
        assertNull(FirmwareEngine.classifyUnopenableAsExt4OrBootReason(validBoot))
    }

    // ==================== 4. KZB, QNX IFS/QFS, GZIP, усечённые блоки и предупреждения сборки ====================

    @Test
    fun deepScanAndMapper_detectKzbAndQnxAndGzip_handleTruncatedBlocks_extractFragments_emitBuildWarnings() = runBlocking {
        val kzbPayload = ByteArray(128).apply {
            System.arraycopy("KZBF".toByteArray(StandardCharsets.US_ASCII), 0, this, 0, 4)
            putU32LE(this, 4, 16L) // hdrSize
            putU32LE(this, 8, 128L) // totalSize
        }
        val qnxIfs = ByteArray(256).apply {
            this[0] = 0xEB.toByte(); this[1] = 0x7E; this[2] = 0xFF.toByte(); this[3] = 0x00
            putU16LE(this, 4, 256) // hdrSize
            putU32LE(this, 0x20, 64L) // startupSize
            putU32LE(this, 0x24, 256L) // storedSize
        }
        val qnx6Super = ByteArray(128).apply {
            this[0] = 0x22; this[1] = 0x11; this[2] = 0x19; this[3] = 0x68
            putU32LE(this, 0x30, 512L) // blockSize
            putU32LE(this, 0x38, 1L) // numBlocks (512 Б) — обрезано ниже < availLen!
        }
        // GZIP с вложенным QNX IFS, причём хвост GZIP слегка усечён чтобы проверить защиту от EOFException
        val fullGzBytes = ByteArrayOutputStream().use { baos ->
            GZIPOutputStream(baos).use { gz ->
                gz.write(qnxIfs)
                gz.write(ByteArray(1024))
            }
            baos.toByteArray()
        }
        val truncatedGz = fullGzBytes.copyOf((fullGzBytes.size - 8).coerceAtLeast(24))

        // Усечённый QNX IFS заголовок (всего 10 байт в самом конце файла)
        val tailTruncatedQnx = byteArrayOf(0x00, 0xFF.toByte(), 0x7E, 0xEB.toByte(), 0x01, 0x00, 0x00, 0x00, 0x00, 0x00)

        val blob = ByteArrayOutputStream().apply {
            write(kzbPayload) // offset 0
            write(qnxIfs) // offset 128
            write(qnx6Super) // offset 384
            write(truncatedGz) // offset 512
            write(tailTruncatedQnx) // конец файла, меньше 0x30 байт
        }.toByteArray()

        val rawFile = tmpDir.newFile("qnx_kzb_mixed.bin").apply { writeBytes(blob) }

        val hits = FirmwareEngine.deepScanFileRange(
            file = rawFile,
            scanStart = 0L,
            scanLength = rawFile.length(),
            baseAbsoluteOffset = 0L
        )
        val kzbHit = hits.firstOrNull { it.signatureType == "Kanzi Binary (.kzb)" }
        val qnxStartupHit = hits.firstOrNull { it.signatureType == "QNX IFS Startup" }
        val qfsHit = hits.firstOrNull { it.signatureType == "QNX IFS / QFS" }
        val gzHit = hits.firstOrNull { it.signatureType == "GZIP" }
        val truncQnxHit = hits.lastOrNull { it.signatureType == "QNX IFS Startup" }

        assertNotNull(kzbHit)
        assertTrue(kzbHit!!.tags.contains("KANZI"))
        assertEquals(128L, kzbHit.estimatedSize)
        assertTrue(kzbHit.isExactSize)

        assertNotNull(qnxStartupHit)
        assertTrue(qnxStartupHit!!.tags.contains("QNX"))
        assertEquals(256L, qnxStartupHit.estimatedSize)

        assertNotNull(qfsHit)
        assertTrue(qfsHit!!.tags.contains("QNX"))

        assertNotNull(gzHit)
        assertTrue("Expected GZIP inner tag QNX despite truncated trailer, got ${gzHit!!.tags}", gzHit.tags.contains("QNX"))

        // Усечённый QNX в самом конце не уронил сканирование и определился корректно
        assertNotNull(truncQnxHit)
        assertTrue(truncQnxHit!!.estimatedSize <= tailTruncatedQnx.size.toLong())

        // Извлечение ограниченного .kzb-фрагмента и QNX IFS-блока
        val extractedKzb = tmpDir.newFile("extracted_scene.kzb")
        val kzbWritten = FirmwareEngine.extractDeepScanHitToFile(rawFile, 0L, kzbHit, extractedKzb)
        assertEquals(128L, kzbWritten)
        assertTrue(extractedKzb.readBytes().contentEquals(kzbPayload))

        val extractedQnx = tmpDir.newFile("extracted_ifs.ifs")
        val qnxWritten = FirmwareEngine.extractDeepScanHitToFile(rawFile, 0L, qnxStartupHit, extractedQnx)
        assertEquals(256L, qnxWritten)
        assertTrue(extractedQnx.readBytes().contentEquals(qnxIfs))

        // FirmwareFullMapper также корректно читает размер KZBF и QNX stored_size без падения на усечении
        val mapped = FirmwareFullMapper.mapFirmwareFile(rawFile, "qnx_kzb_mixed.bin")
        val mappedKzb = mapped.parts.first().rawSignatures.firstOrNull { it.detectedType == FirmwareDetectedType.KANZI_BINARY }
        val mappedQnx = mapped.parts.first().rawSignatures.firstOrNull { it.detectedType == FirmwareDetectedType.QNX_IFS }
        assertNotNull(mappedKzb)
        assertEquals(128L, mappedKzb!!.sizeBytes)
        assertNotNull(mappedQnx)
        assertEquals(256L, mappedQnx!!.sizeBytes)

        // Контрольные предупреждения сборки (размер, выравнивание, контрольные суммы, подпись RSA)
        val desaParts = listOf(
            ManifestPart(
                name = "desa_part_0.zip",
                offset = 0x60L,
                size = 1024L,
                padByte = 0,
                category = PartCategory.BOOTLOADER,
                isZipSection = true,
                isExtracted = true,
                extractedSize = 1024L,
                isModified = false
            ),
            ManifestPart(
                name = "desa_part_2.bin",
                offset = 0x1000L,
                size = 4096L,
                padByte = 0,
                category = PartCategory.OS_KERNEL,
                isZipSection = false,
                isExtracted = true,
                extractedSize = 4099L, // не кратно 4 байтам и изменён размер!
                isModified = true
            )
        )
        val desaWarnings = FirmwareEngine.computeBuildControlWarnings(
            isDesa = true,
            parts = desaParts,
            oversizedParts = emptyList()
        )
        assertTrue(desaWarnings.any { it.contains("таблица смещений DESA", ignoreCase = true) })
        assertTrue(desaWarnings.any { it.contains("не кратно 4 байтам", ignoreCase = true) })
        assertTrue(desaWarnings.any { it.contains("CRC32") && it.contains("RSA", ignoreCase = true) })

        val fixedOversized = listOf(
            ManifestPart(
                name = "qnx_part.bin",
                offset = 0L,
                size = 4096L,
                padByte = 0,
                isZipSection = false,
                isExtracted = true,
                extractedSize = 8192L,
                isModified = true
            )
        )
        val fixedWarnings = FirmwareEngine.computeBuildControlWarnings(
            isDesa = false,
            parts = fixedOversized,
            oversizedParts = fixedOversized
        )
        assertTrue(fixedWarnings.any { it.contains("Превышение фиксированного размера слота") })
    }

    // ==================== 4. Сбор 7 целевых пакетов (APK + конфиги) с сохранением путей ====================

    @Test
    fun targetPackagesCollector_copiesAll7TargetPackagesPreservingPathsAndCreatesIndexAndZip() = runBlocking {
        val workDir = tmpDir.newFolder("fw_dev_pkg_work")
        val partsDir = File(workDir, "parts").apply { mkdirs() }
        val unpackedPayloadsDir = File(workDir, "unpacked_all/part_3_payload").apply { mkdirs() }

        // Шифрованный ZIP в parts должен учитываться в skippedEncryptedOrUnextractedCount и не падать
        File(partsDir, "encrypted_oem.zip").writeBytes(
            buildSingleEntryZipWithEncryptionFlag("secret.bin", "encrypted".toByteArray(), encrypted = true)
        )

        // Образ system.img: 6 APK + конфиги + шум
        val systemImgBytes = buildExt4ImageWithContents(
            volumeName = "system",
            files = linkedMapOf(
                "system/priv-app/CarService/CarService.apk" to buildSyntheticApkWithPackage("com.android.car"),
                "system/priv-app/SvAdapter/SvAdapter.apk" to buildSyntheticApkWithPackage("com.desaysv.svadapter"),
                "system/app/DsvEngMode/DsvEngMode.apk" to buildSyntheticApkWithPackage("com.desaysv.dsvengmode"),
                "system/priv-app/DriverAssist/DriverAssist.apk" to buildSyntheticApkWithPackage("com.ebo.driverassistance"),
                // Имя APK без 'adasmaster', проверяем распознавание по AndroidManifest.xml внутри APK
                "system/app/EboAdas/EboAdas.apk" to buildSyntheticApkWithPackage("com.ebo.adasmaster"),
                "system/priv-app/GeneralCarService/GeneralCarService.apk" to buildSyntheticApkWithPackage("com.ebo.generalcarservice"),
                // Посторонний AOSP APK (не должен попасть в dev_packages)
                "system/priv-app/Settings/Settings.apk" to buildSyntheticApkWithPackage("com.android.settings"),
                // Связанные XML-конфиги
                "system/etc/permissions/privapp-permissions-ebo.xml" to """
                    <permissions>
                        <privapp-permissions package="com.ebo.driverassistance"><permission name="android.permission.INTERACT_ACROSS_USERS"/></privapp-permissions>
                        <privapp-permissions package="com.ebo.adasmaster"><permission name="android.permission.WRITE_SECURE_SETTINGS"/></privapp-permissions>
                        <privapp-permissions package="com.ebo.generalcarservice"><permission name="android.permission.CAR_CONTROL_AUDIO_VOLUME"/></privapp-permissions>
                    </permissions>
                """.trimIndent().toByteArray(StandardCharsets.UTF_8),
                "system/etc/sysconfig/desaysv_whitelist.xml" to """
                    <config>
                        <allow-in-power-save package="com.desaysv.svadapter" />
                        <allow-in-power-save package="com.desaysv.dsvengmode" />
                    </config>
                """.trimIndent().toByteArray(StandardCharsets.UTF_8),
                // Стоковый шум (не должен попасть)
                "system/etc/permissions/platform.xml" to "<permissions><feature name=\"android.software.webview\"/></permissions>".toByteArray(StandardCharsets.UTF_8)
            )
        )
        val systemImgFile = File(unpackedPayloadsDir, "system.img").apply { writeBytes(systemImgBytes) }

        // Образ vendor.img: com.ebo.mycar + sibling-конфиг + init.rc для com.android.car + values-ru шум
        val vendorImgBytes = buildExt4ImageWithContents(
            volumeName = "vendor",
            files = linkedMapOf(
                "vendor/app/MyCar/MyCar.apk" to buildSyntheticApkWithPackage("com.ebo.mycar"),
                "vendor/app/MyCar/mycar_cfg.json" to """{"hvac":"dual","ui":"kanzi"}""".toByteArray(StandardCharsets.UTF_8),
                "vendor/app/MyCar/res/values-ru/strings.xml" to "<resources><string name=\"app_name\">MyCar</string></resources>".toByteArray(StandardCharsets.UTF_8),
                "vendor/etc/init/carservice.rc" to "service carservice /system/bin/carservice\n    # com.android.car\n".toByteArray(StandardCharsets.UTF_8)
            )
        )
        val vendorImgFile = File(unpackedPayloadsDir, "vendor.img").apply { writeBytes(vendorImgBytes) }

        val summary = TargetPackagesCollector.collectFromWorkspace(
            workDir = workDir,
            additionalExt4Images = listOf(systemImgFile, vendorImgFile)
        )

        assertEquals(7, summary.packageStatuses.size)
        for (pkgId in TargetPackagesCollector.TARGET_PACKAGE_IDS) {
            val st = summary.packageStatuses.firstOrNull { it.packageId == pkgId }
            assertNotNull("Missing status for $pkgId", st)
            assertTrue("Expected APK for $pkgId, got $st", st!!.foundApkCount >= 1)
            assertTrue("Expected config for $pkgId, got $st", st.foundConfigCount >= 1)
        }

        val devDir = File(workDir, TargetPackagesCollector.DEV_PACKAGES_DIR_NAME)
        assertTrue(devDir.exists())
        // Пути сохранены внутри dev_packages/<imgName>/<originalPath>
        assertTrue(File(devDir, "system.img/system/priv-app/CarService/CarService.apk").exists())
        assertTrue(File(devDir, "system.img/system/app/EboAdas/EboAdas.apk").exists())
        assertTrue(File(devDir, "system.img/system/etc/permissions/privapp-permissions-ebo.xml").exists())
        assertTrue(File(devDir, "system.img/system/etc/sysconfig/desaysv_whitelist.xml").exists())
        assertTrue(File(devDir, "vendor.img/vendor/app/MyCar/MyCar.apk").exists())
        assertTrue(File(devDir, "vendor.img/vendor/app/MyCar/mycar_cfg.json").exists())
        assertTrue(File(devDir, "vendor.img/vendor/etc/init/carservice.rc").exists())

        // Посторонний AOSP APK и стоковый шум не скопированы
        assertFalse(File(devDir, "system.img/system/priv-app/Settings/Settings.apk").exists())
        assertFalse(File(devDir, "system.img/system/etc/permissions/platform.xml").exists())
        assertFalse(File(devDir, "vendor.img/vendor/app/MyCar/res/values-ru/strings.xml").exists())

        assertTrue(summary.skippedEncryptedOrUnextractedCount >= 1)

        val indexTxt = File(summary.indexTxtFilePath).readText(StandardCharsets.UTF_8)
        val indexJson = File(summary.indexJsonFilePath).readText(StandardCharsets.UTF_8)
        for (pkgId in TargetPackagesCollector.TARGET_PACKAGE_IDS) {
            assertTrue("INDEX.txt should mention $pkgId", indexTxt.contains(pkgId))
            assertTrue("INDEX.json should mention $pkgId", indexJson.contains(pkgId))
        }
        assertTrue(indexTxt.contains("manifest=com.ebo.adasmaster"))
        assertTrue(indexJson.contains("\"detectedApkPackageName\": \"com.ebo.adasmaster\""))
        assertTrue(indexJson.contains("system.img/system/etc/permissions/privapp-permissions-ebo.xml"))

        // Проверка экспорта папки в ZIP с сохранением путей
        val zipOut = ByteArrayOutputStream()
        val zippedCount = TargetPackagesCollector.exportDirectoryToZip(devDir, zipOut)
        assertTrue(zippedCount >= 13) // 7 APK + 4 конфига + INDEX.txt + INDEX.json
        val zipEntries = mutableSetOf<String>()
        ZipInputStream(ByteArrayInputStream(zipOut.toByteArray())).use { zis ->
            while (true) {
                val e = zis.nextEntry ?: break
                zipEntries.add(e.name)
                zis.closeEntry()
            }
        }
        assertTrue(zipEntries.contains("INDEX.txt"))
        assertTrue(zipEntries.contains("INDEX.json"))
        assertTrue(zipEntries.contains("system.img/system/app/EboAdas/EboAdas.apk"))
        assertTrue(zipEntries.contains("vendor.img/vendor/app/MyCar/mycar_cfg.json"))
    }

    // ==================== Test Helpers ====================

    private fun buildSyntheticApkWithPackage(packageName: String): ByteArray {
        return ByteArrayOutputStream().use { baos ->
            ZipOutputStream(baos).use { zos ->
                zos.putNextEntry(ZipEntry("AndroidManifest.xml"))
                val xml = """<?xml version="1.0" encoding="utf-8"?><manifest package="$packageName" versionName="1.0"/>"""
                zos.write(xml.toByteArray(StandardCharsets.UTF_8))
                zos.closeEntry()
            }
            baos.toByteArray()
        }
    }

    private fun buildSingleEntryZipWithEncryptionFlag(
        entryName: String,
        content: ByteArray,
        encrypted: Boolean
    ): ByteArray {
        val raw = ByteArrayOutputStream().use { baos ->
            ZipOutputStream(baos).use { zos ->
                zos.putNextEntry(ZipEntry(entryName))
                zos.write(content)
                zos.closeEntry()
            }
            baos.toByteArray()
        }
        if (!encrypted) return raw
        // Устанавливаем бит 0 General Purpose Bit Flag в Local File Header (offset 6) и в Central Directory Header (PK\x01\x02 -> +8)
        raw[6] = (raw[6].toInt() or 0x01).toByte()
        for (i in 0..(raw.size - 10)) {
            if (raw[i] == 0x50.toByte() && raw[i + 1] == 0x4B.toByte() &&
                raw[i + 2] == 0x01.toByte() && raw[i + 3] == 0x02.toByte()
            ) {
                raw[i + 8] = (raw[i + 8].toInt() or 0x01).toByte()
            }
        }
        return raw
    }

    private fun buildExt4ImageWithContents(
        volumeName: String,
        files: Map<String, ByteArray>
    ): ByteArray {
        val blockSize = 4096
        val totalBlocks = 96
        val img = ByteArray(totalBlocks * blockSize)
        val sbOff = 0x400
        putU32LE(img, sbOff + 0x00, 96L)
        putU32LE(img, sbOff + 0x04, totalBlocks.toLong())
        putU32LE(img, sbOff + 0x18, 2L) // 4096-byte blocks
        putU32LE(img, sbOff + 0x20, 8192L)
        putU32LE(img, sbOff + 0x28, 96L)
        putU16LE(img, sbOff + 0x38, 0xEF53)
        putU32LE(img, sbOff + 0x4C, 1L)
        putU16LE(img, sbOff + 0x58, 256)
        putU32LE(img, sbOff + 0x60, 0x80L)
        val volBytes = volumeName.toByteArray(StandardCharsets.US_ASCII)
        System.arraycopy(volBytes, 0, img, sbOff + 0x78, volBytes.size.coerceAtMost(16))
        putU16LE(img, sbOff + 0xFE, 96)

        val bgdtOff = blockSize
        putU32LE(img, bgdtOff + 0x08, 2L) // inode table = block 2
        val inodeTableOff = 2 * blockSize
        val inodeSize = 256

        var nextInode = 11
        var nextDataBlock = 7

        data class DirNode(
            val inode: Int,
            val parentInode: Int,
            val dataBlock: Int,
            val subDirs: LinkedHashMap<String, DirNode> = LinkedHashMap(),
            val fileNodes: LinkedHashMap<String, Pair<Int, ByteArray>> = LinkedHashMap()
        )

        val rootNode = DirNode(inode = 2, parentInode = 2, dataBlock = nextDataBlock++)
        for ((path, payload) in files) {
            val segs = path.trim('/').split('/').filter { it.isNotEmpty() }
            var cur = rootNode
            for (i in 0 until segs.size - 1) {
                val dName = segs[i]
                cur = cur.subDirs.getOrPut(dName) {
                    DirNode(inode = nextInode++, parentInode = cur.inode, dataBlock = nextDataBlock++)
                }
            }
            val fName = segs.last()
            if (!cur.fileNodes.containsKey(fName)) {
                cur.fileNodes[fName] = nextInode++ to payload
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
            node.fileNodes.forEach { (name, pair) ->
                val (ino, payload) = pair
                entries.add(Triple(ino, 1, name))
                val fBlock = nextDataBlock++
                val safeLen = payload.size.coerceAtMost(blockSize)
                writeInode(ino, 0x81A4, safeLen.toLong(), fBlock)
                System.arraycopy(payload, 0, img, fBlock * blockSize, safeLen)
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

    private fun putU16LE(buf: ByteArray, offset: Int, value: Int) {
        buf[offset] = (value and 0xFF).toByte()
        buf[offset + 1] = ((value ushr 8) and 0xFF).toByte()
    }

    private fun putU32LE(buf: ByteArray, offset: Int, value: Long) {
        buf[offset] = (value and 0xFFL).toByte()
        buf[offset + 1] = ((value ushr 8) and 0xFFL).toByte()
        buf[offset + 2] = ((value ushr 16) and 0xFFL).toByte()
        buf[offset + 3] = ((value ushr 24) and 0xFFL).toByte()
    }
}
