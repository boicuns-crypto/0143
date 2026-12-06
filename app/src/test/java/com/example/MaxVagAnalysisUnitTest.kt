package com.example

import com.example.fwtool.ApkChainRunnerEngine
import com.example.fwtool.ApkChainWidget
import com.example.fwtool.ApkChainWidgetKind
import com.example.fwtool.ApkComponentDecl
import com.example.fwtool.ApkSigner
import com.example.fwtool.CarAppLaunchEngine
import com.example.fwtool.DexDeepSignals
import com.example.fwtool.FirmwareEngine
import com.example.fwtool.MaxApkDeepParser
import com.example.fwtool.MaxAppFinding
import com.example.fwtool.MaxPartitionScanner
import com.example.fwtool.MaxVagAnalysisEngine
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

class MaxVagAnalysisUnitTest {

    @get:Rule
    val tmpDir = TemporaryFolder()

    @Test
    fun maxVagEngine_endToEndScanAcrossSparseExt4ErofsDtboAndEncrypted_buildsChainsCertGroupsAndExports() = runBlocking {
        val workDir = tmpDir.newFolder("ws_max_vag")
        val partsDir = File(workDir, "parts").apply { mkdirs() }
        val unpackedDir = File(workDir, "unpacked_all").apply { mkdirs() }
        val signingKeyDir = tmpDir.newFolder("apk_signing_key")
        val altKeyDir = tmpDir.newFolder("alt_signing_key")

        // 1. Создаём два целевых VAG/Auto APK, подписанных общим ключом (v1 + v2), и один стоковый APK с другим ключом
        val eboServiceApk = tmpDir.newFile("EBOGeneralcarservice.apk")
        eboServiceApk.writeBytes(
            buildSyntheticApk(
                manifestXml = """
                    <?xml version="1.0" encoding="utf-8"?>
                    <manifest xmlns:android="http://schemas.android.com/apk/res/android"
                        package="com.ebo.generalcarservice"
                        android:versionCode="24"
                        android:versionName="2.4"
                        android:sharedUserId="android.uid.system">
                        <uses-permission android:name="android.permission.RECEIVE_BOOT_COMPLETED" />
                        <permission android:name="com.ebo.permission.CAN_BUS" android:protectionLevel="signature" />
                        <application android:label="EBO Car Service">
                            <activity android:name="com.ebo.generalcarservice.SettingsActivity" />
                            <service android:name="com.ebo.generalcarservice.CarMainService" android:exported="true" />
                            <receiver android:name="com.ebo.generalcarservice.CanReceiver">
                                <intent-filter>
                                    <action android:name="com.ebo.intent.action.CAR_STATE" />
                                </intent-filter>
                            </receiver>
                            <provider android:name="com.ebo.generalcarservice.CarProvider"
                                android:authorities="com.ebo.car.provider" />
                            <meta-data android:name="can.protocol" android:value="mqb_vag" />
                        </application>
                    </manifest>
                """.trimIndent(),
                dexBytes = buildSyntheticDexWithJniLoadLibraryAndSignals(
                    classDescriptor = "Lcom/ebo/generalcarservice/JniBridge;",
                    loadedLibName = "ebocan_jni",
                    extraStrings = listOf(
                        "Lcom/ebo/ICanService\$Stub;",
                        "Landroid/hardware/automotive/vehicle/IVehicle;",
                        "android.net.LocalSocket",
                        "android.serialport.SerialPort",
                        "/dev/ttyS3",
                        "content://com.ebo.car.provider/state",
                        "com.ebo.intent.action.CAN_SIGNAL",
                        "a5_camera_rvc_360_mcu_canbus"
                    )
                )
            )
        )
        ApkSigner.signApkFile(keyDir = signingKeyDir, apkFile = eboServiceApk)

        val vwOverlayApk = tmpDir.newFile("VwHmiOverlay.apk")
        vwOverlayApk.writeBytes(
            buildSyntheticApk(
                manifestXml = """
                    <?xml version="1.0" encoding="utf-8"?>
                    <manifest xmlns:android="http://schemas.android.com/apk/res/android"
                        package="com.vw.vag.overlay"
                        android:versionCode="12"
                        android:versionName="1.2">
                        <application android:label="VW MQB Overlay">
                            <meta-data android:name="vw.brand" android:value="skoda_audi_jetta" />
                        </application>
                    </manifest>
                """.trimIndent(),
                dexBytes = null
            )
        )
        ApkSigner.signApkFile(keyDir = signingKeyDir, apkFile = vwOverlayApk)

        val stockSettingsApk = tmpDir.newFile("Settings.apk")
        stockSettingsApk.writeBytes(
            buildSyntheticApk(
                manifestXml = """
                    <?xml version="1.0" encoding="utf-8"?>
                    <manifest xmlns:android="http://schemas.android.com/apk/res/android"
                        package="com.android.settings"
                        android:versionCode="30"
                        android:versionName="11">
                        <application android:label="Settings" />
                    </manifest>
                """.trimIndent(),
                dexBytes = null
            )
        )
        ApkSigner.signApkFile(keyDir = altKeyDir, apkFile = stockSettingsApk)

        val desayCanJar = buildSyntheticJar(
            buildSyntheticDexWithJniLoadLibraryAndSignals(
                classDescriptor = "Lcom/desaysv/canbus/CanBusManager;",
                loadedLibName = "desaysv_can",
                extraStrings = listOf(
                    "Lcom/desaysv/canbus/ICanHal\$Stub;",
                    "/dev/can0",
                    "com.desaysv.intent.MCU_FRAME"
                )
            )
        )

        // 2. Собираем EXT4 system.img и заворачиваем в Android Sparse для проверки sparse -> EXT4
        val systemRaw = buildExt4ImageWithContents(
            volumeName = "system",
            files = linkedMapOf(
                "/system/priv-app/EBOGeneralcarservice/EBOGeneralcarservice.apk" to eboServiceApk.readBytes(),
                "/system/overlay/VwHmiOverlay/VwHmiOverlay.apk" to vwOverlayApk.readBytes(),
                "/system/priv-app/Settings/Settings.apk" to stockSettingsApk.readBytes(),
                "/system/framework/com.desaysv.canbus.jar" to desayCanJar,
                "/system/etc/permissions/privapp-permissions-ebo.xml" to """
                    <permissions>
                        <privapp-permissions package="com.ebo.generalcarservice">
                            <permission name="android.permission.WRITE_SECURE_SETTINGS"/>
                        </privapp-permissions>
                    </permissions>
                """.trimIndent().toByteArray(StandardCharsets.UTF_8),
                "/system/etc/selinux/plat_seapp_contexts" to """
                    user=_app seinfo=platform name=com.ebo.generalcarservice domain=platform_app type=app_data_file
                    /dev/ttyS3 u:object_r:serial_device:s0
                """.trimIndent().toByteArray(StandardCharsets.UTF_8),
                "/system/lib64/libebocan_jni.so" to ByteArray(64) { 0x7F }
            )
        )
        val systemSparseImg = File(partsDir, "system.img")
        systemSparseImg.writeBytes(wrapAsAndroidSparseImage(systemRaw))

        // 3. Собираем EROFS vendor.img (несжатый EROFS) с HAL .so, .ko, init.rc и build.prop
        val vendorErofsImg = File(partsDir, "vendor.img")
        vendorErofsImg.writeBytes(
            buildErofsImageWithContents(
                volumeName = "vendor",
                files = linkedMapOf(
                    "/vendor/lib64/hw/android.hardware.automotive.vehicle@2.0-impl.so" to ByteArray(64) { 0x45 },
                    "/vendor/lib/modules/desay_mcu_can.ko" to ByteArray(64) { 0x4B },
                    "/vendor/etc/init/init.desay_mcu.rc" to """
                        service mcu_daemon /vendor/bin/mcu_daemon --uart /dev/ttyMSM1
                            user system
                            group system
                            seclabel u:r:mcu_daemon:s0
                        on boot
                            chmod 0666 /dev/can0
                            setprop sys.car.mcu_ready 1
                    """.trimIndent().toByteArray(StandardCharsets.UTF_8),
                    "/vendor/build.prop" to """
                        ro.desaysv.hw=mqb
                        ro.vw.car_type=jetta
                        persist.vendor.ebo.adas=1
                        sys.car.hvac=dual
                    """.trimIndent().toByteArray(StandardCharsets.UTF_8)
                )
            )
        )

        // 4. DTBO образ с устройством UART/MCU
        val dtboImg = File(partsDir, "dtbo.img")
        dtboImg.writeBytes(buildSyntheticDtbo(listOf("desay,mcu-uart", "/dev/ttyHS2", "vag_mqb_can_node")))

        // 5. Зашифрованный ZIP + неизвестный высокоэнтропийный blob (должны явно попасть в partitionStatuses)
        File(unpackedDir, "desa_part_locked.zip").writeBytes(
            buildEncryptedZip("secret.bin", byteArrayOf(1, 2, 3, 4))
        )
        val encryptedBlob = File(partsDir, "encrypted_oem.img")
        val rnd = Random(777L)
        encryptedBlob.writeBytes(ByteArray(4096).also { rnd.nextBytes(it) })

        // 6. Запускаем полный сквозной анализ вкладки «Макс»
        val stages = mutableListOf<String>()
        val report = MaxVagAnalysisEngine.runFullAnalysisInWorkspace(
            workDir = workDir,
            copyCollectedArtifacts = true,
            onProgress = { _, msg -> stages.add(msg) }
        )

        assertTrue(stages.isNotEmpty())

        // Проверка статусов разделов: Sparse->EXT4, EROFS, DTBO и явные ENCRYPTED-блоки
        assertTrue(report.partitionStatuses.any { it.partitionName == "system" && it.status == "SCANNED" })
        assertTrue(report.partitionStatuses.any { it.fsType == "EROFS" && it.status == "SCANNED" })
        assertTrue(report.partitionStatuses.any { it.fsType.contains("DTB") && it.status == "SCANNED" })
        assertTrue(report.partitionStatuses.count { it.status == "ENCRYPTED" } >= 2)

        // Блок А: APK и JAR найдены, а стоковый Settings.apk отфильтрован
        val foundPkgs = report.appFindings.map { it.packageName }.toSet()
        assertTrue("Expected com.ebo.generalcarservice in $foundPkgs", foundPkgs.contains("com.ebo.generalcarservice"))
        assertTrue("Expected com.vw.vag.overlay in $foundPkgs", foundPkgs.contains("com.vw.vag.overlay"))
        assertTrue("Expected JAR finding for com.desaysv.canbus", report.appFindings.any { it.artifactKind == "JAR" && it.fullPath.contains("com.desaysv.canbus.jar") })
        assertFalse("Stock Settings.apk should not match VAG/auto keywords", foundPkgs.contains("com.android.settings"))

        val eboApp = report.appFindings.first { it.packageName == "com.ebo.generalcarservice" }
        assertEquals("2.4", eboApp.versionName)
        assertEquals(24L, eboApp.versionCode)
        assertEquals("android.uid.system", eboApp.sharedUserId)
        assertTrue(eboApp.activities.any { it.name.endsWith("SettingsActivity") })
        assertTrue(eboApp.services.any { it.name.endsWith("CarMainService") })
        assertTrue(eboApp.receivers.any { it.name.endsWith("CanReceiver") })
        assertTrue(eboApp.providers.any { it.authorities == "com.ebo.car.provider" })
        assertTrue(eboApp.metaData.any { it.name == "can.protocol" && it.value == "mqb_vag" })
        assertTrue(eboApp.manifestIntentActions.contains("com.ebo.intent.action.CAR_STATE"))

        // Проверка глубокого анализа DEX
        assertTrue("loadedNativeLibs=${eboApp.dexSignals.loadedNativeLibs}", eboApp.dexSignals.loadedNativeLibs.contains("libebocan_jni.so"))
        assertTrue("jni=${eboApp.dexSignals.jniNativeMethods}", eboApp.dexSignals.jniNativeMethods.any { it.contains("JniBridge") })
        assertTrue("aidl=${eboApp.dexSignals.aidlInterfaces}", eboApp.dexSignals.aidlInterfaces.any { it.contains("ICanService") })
        assertTrue("vhal=${eboApp.dexSignals.vhalReferences}", eboApp.dexSignals.vhalReferences.any { it.contains("IVehicle") })
        assertTrue("sockets=${eboApp.dexSignals.socketsAndSerial}", eboApp.dexSignals.socketsAndSerial.any { it.contains("LocalSocket") || it.contains("SerialPort") })
        assertTrue("dev=${eboApp.dexSignals.deviceNodeRefs}", eboApp.dexSignals.deviceNodeRefs.contains("/dev/ttyS3"))
        assertTrue("uri=${eboApp.dexSignals.contentUris}", eboApp.dexSignals.contentUris.contains("content://com.ebo.car.provider/state"))
        assertTrue("intents=${eboApp.dexSignals.intentActions}", eboApp.dexSignals.intentActions.contains("com.ebo.intent.action.CAN_SIGNAL"))
        assertTrue("cam=${eboApp.dexSignals.cameraAndMcuSignals}", eboApp.dexSignals.cameraAndMcuSignals.any { it.contains("a5_camera") || it.contains("rvc_360") })

        // Блок Б: группировка сертификатов по SHA-256 и метаданные сертификата
        assertTrue(eboApp.certificates.isNotEmpty())
        val sharedGroup = report.certGroups.firstOrNull { grp ->
            grp.packages.contains("com.ebo.generalcarservice") && grp.packages.contains("com.vw.vag.overlay")
        }
        assertNotNull("Expected EBOGeneralcarservice and VwHmiOverlay grouped under same SHA-256, got ${report.certGroups}", sharedGroup)
        assertTrue("sha256=${sharedGroup!!.sha256}", sharedGroup.sha256.replace(":", "").length == 64)
        assertTrue("sha1=${sharedGroup.sha1}", sharedGroup.sha1.replace(":", "").length == 40)
        assertTrue(sharedGroup.subject.contains("Firmware Bin Tool"))
        assertTrue(sharedGroup.issuer.contains("Firmware Bin Tool"))
        assertTrue(sharedGroup.serialNumberHex.isNotBlank())

        assertTrue(report.xmlPrivilegeFindings.any { it.category == "PERMISSIONS" && it.matchedTargets.contains("com.ebo.generalcarservice") })
        assertTrue(report.xmlPrivilegeFindings.any { it.category == "SELINUX" && it.signatureOrPrivilegedFlags.contains("selinux-context") })

        // Блок В: драйверы (.so, .ko, HAL), init-демоны, /dev и системные свойства (включая EROFS + DTBO)
        assertTrue(report.nativeDrivers.any { it.kind == "SO" && it.fileName == "libebocan_jni.so" })
        assertTrue(report.nativeDrivers.any { it.kind == "SO" && it.fileName == "android.hardware.automotive.vehicle@2.0-impl.so" })
        assertTrue(report.nativeDrivers.any { it.kind == "KO" && it.fileName == "desay_mcu_can.ko" })
        assertTrue(report.initDaemons.any { it.serviceName == "mcu_daemon" && it.binaryPath == "/vendor/bin/mcu_daemon" })
        val foundDevNodes = report.devNodes.map { it.deviceNode }.toSet()
        assertTrue(foundDevNodes.contains("/dev/ttyMSM1"))
        assertTrue(foundDevNodes.contains("/dev/can0"))
        assertTrue(foundDevNodes.contains("/dev/ttyHS2"))
        assertTrue(report.properties.any { it.key == "ro.desaysv.hw" && it.value == "mqb" })
        assertTrue(report.properties.any { it.key == "ro.vw.car_type" && it.value == "jetta" })
        assertTrue(report.properties.any { it.key == "persist.vendor.ebo.adas" && it.value == "1" })
        assertTrue(report.properties.any { it.key == "sys.car.hvac" && it.value == "dual" })

        // Проверка сводной цепочки связей
        val eboChain = report.relationChains.firstOrNull { it.packageName == "com.ebo.generalcarservice" }
        assertNotNull(eboChain)
        assertEquals(sharedGroup.sha256, eboChain!!.certSha256)
        assertTrue(eboChain.permissionsAndSelinux.isNotEmpty())
        assertTrue(eboChain.nativeLibs.any { it.contains("libebocan_jni.so") })
        assertTrue(eboChain.deviceNodes.isNotEmpty())
        assertTrue(eboChain.canMcuAndIpc.isNotEmpty())

        // Проверка сохранения INDEX.txt / INDEX.json, копирования с сохранением структуры путей и ZIP-экспорта
        val indexTxtFile = File(report.indexTxtFilePath)
        val indexJsonFile = File(report.indexJsonFilePath)
        assertTrue(indexTxtFile.exists())
        assertTrue(indexJsonFile.exists())
        val txtContent = indexTxtFile.readText(StandardCharsets.UTF_8)
        val jsonContent = indexJsonFile.readText(StandardCharsets.UTF_8)
        assertTrue(txtContent.contains("com.ebo.generalcarservice"))
        assertTrue(txtContent.contains("desay_mcu_can.ko"))
        assertTrue(txtContent.contains("[ENCRYPTED]"))
        assertTrue(jsonContent.contains("\"packageName\": \"com.ebo.generalcarservice\""))
        assertTrue(jsonContent.contains("\"sha256\": \"${sharedGroup.sha256}\""))

        val collectedDir = File(report.collectedFilesDirPath)
        assertTrue(File(collectedDir, "system/system/priv-app/EBOGeneralcarservice/EBOGeneralcarservice.apk").exists())
        assertTrue(File(collectedDir, "system/system/lib64/libebocan_jni.so").exists())
        assertTrue(File(collectedDir, "vendor/vendor/lib/modules/desay_mcu_can.ko").exists())
        assertTrue(File(collectedDir, "vendor/vendor/etc/init/init.desay_mcu.rc").exists())
        assertFalse(File(collectedDir, "system/system/priv-app/Settings/Settings.apk").exists())

        val zipOut = ByteArrayOutputStream()
        val zippedCount = MaxVagAnalysisEngine.exportCollectedFilesToZip(collectedDir, zipOut)
        assertTrue(zippedCount >= 6)
        val zipNames = mutableSetOf<String>()
        ZipInputStream(ByteArrayInputStream(zipOut.toByteArray())).use { zis ->
            while (true) {
                val ze = zis.nextEntry ?: break
                zipNames.add(ze.name)
                zis.closeEntry()
            }
        }
        assertTrue(zipNames.contains("system/system/priv-app/EBOGeneralcarservice/EBOGeneralcarservice.apk"))
        assertTrue(zipNames.contains("vendor/vendor/lib/modules/desay_mcu_can.ko"))
    }

    @Test
    fun maxApkDeepParser_handlesCorruptedOrTruncatedInputsGracefully() = runBlocking {
        val badApk = tmpDir.newFile("broken.apk").apply {
            writeBytes(byteArrayOf(0x50, 0x4B, 0x03, 0x04, 0x00, 0x01, 0x02))
        }
        val scratch = tmpDir.newFolder("scratch")
        val manifest = MaxApkDeepParser.parseFullManifest(badApk.readBytes())
        val certs = MaxApkDeepParser.extractCertificates(badApk)
        val dex = MaxApkDeepParser.analyzeDexArchive(badApk, scratch)

        assertEquals(null, manifest)
        assertTrue(certs.isEmpty())
        assertEquals(0, dex.dexFilesCount)
    }

    @Test
    fun carAppLaunchEngine_detectsCarSettingsApp_excludesMedia_andBuildsFiveSectionReport() = runBlocking {
        val workDir = tmpDir.newFolder("ws_car_settings")
        val partsDir = File(workDir, "parts").apply { mkdirs() }
        val signingKeyDir = tmpDir.newFolder("car_setting_key")

        val carSettingsApk = tmpDir.newFile("OemCarSetting.apk")
        carSettingsApk.writeBytes(
            buildSyntheticApkWithExtras(
                manifestXml = """
                    <?xml version="1.0" encoding="utf-8"?>
                    <manifest xmlns:android="http://schemas.android.com/apk/res/android"
                        package="com.oem.carsetting"
                        android:versionCode="81"
                        android:versionName="8.1"
                        android:sharedUserId="android.uid.system">
                        <uses-sdk android:minSdkVersion="27" android:targetSdkVersion="27" />
                        <uses-permission android:name="android.car.permission.CAR_CONTROL" />
                        <uses-permission android:name="android.permission.WRITE_SECURE_SETTINGS" />
                        <application android:label="Настройки авто">
                            <uses-library android:name="android.car" android:required="true" />
                            <activity android:name=".CarSettingActivity" android:exported="false">
                                <intent-filter>
                                    <action android:name="com.oem.action.OPEN_HVAC" />
                                    <category android:name="android.intent.category.DEFAULT" />
                                </intent-filter>
                            </activity>
                            <receiver android:name=".ClimateBroadcastReceiver" android:exported="true">
                                <intent-filter>
                                    <action android:name="com.oem.action.HVAC_SYNC" />
                                </intent-filter>
                            </receiver>
                        </application>
                    </manifest>
                """.trimIndent(),
                dexBytes = buildSyntheticDexWithJniLoadLibraryAndSignals(
                    classDescriptor = "Lcom/oem/carsetting/HvacController;",
                    loadedLibName = "oem_can_ctrl",
                    extraStrings = listOf(
                        "Landroid/car/hardware/property/CarPropertyManager;",
                        "Lcom/desay_svautomotive/caninfoservice/ICanService\$Stub;",
                        "HVAC_FAN_SPEED",
                        "carsetting_hvac_panel",
                        "setHvacTemperature",
                        "getHvacTemperature",
                        "/dev/ttyS4"
                    )
                ),
                extraEntries = mapOf(
                    "res/layout/dialog_hvac_panel.xml" to "<LinearLayout />".toByteArray(StandardCharsets.UTF_8),
                    "res/layout/fragment_car_comfort.xml" to "<FrameLayout />".toByteArray(StandardCharsets.UTF_8)
                )
            )
        )
        ApkSigner.signApkFile(keyDir = signingKeyDir, apkFile = carSettingsApk)

        val kuwoApk = tmpDir.newFile("KuwoMusic.apk")
        kuwoApk.writeBytes(
            buildSyntheticApk(
                manifestXml = """
                    <?xml version="1.0" encoding="utf-8"?>
                    <manifest xmlns:android="http://schemas.android.com/apk/res/android"
                        package="com.kuwo.player"
                        android:versionCode="10"
                        android:versionName="1.0">
                        <application android:label="Kuwo Player">
                            <activity android:name=".PlayerMainActivity" android:exported="true" />
                        </application>
                    </manifest>
                """.trimIndent(),
                dexBytes = null
            )
        )
        ApkSigner.signApkFile(keyDir = signingKeyDir, apkFile = kuwoApk)

        val systemRaw = buildExt4ImageWithContents(
            volumeName = "system",
            files = linkedMapOf(
                "/system/priv-app/OemCarSetting/OemCarSetting.apk" to carSettingsApk.readBytes(),
                "/system/app/KuwoMusic/KuwoMusic.apk" to kuwoApk.readBytes()
            )
        )
        File(partsDir, "system.img").writeBytes(systemRaw)

        val report = MaxVagAnalysisEngine.runFullAnalysisInWorkspace(workDir = workDir)
        val carApp = report.appFindings.firstOrNull { it.packageName == "com.oem.carsetting" }
        assertNotNull("Expected Car Settings APK com.oem.carsetting to be found", carApp)
        assertFalse("Music player must be excluded", report.appFindings.any { it.packageName == "com.kuwo.player" })

        assertTrue(carApp!!.isCarSettingsApp)
        assertTrue(carApp.carSettingsScore >= 40)
        assertEquals(27, carApp.minSdk)
        assertEquals(27, carApp.targetSdk)
        assertTrue(carApp.usesLibraries.any { it.name == "android.car" && it.required })
        assertTrue(carApp.uiDialogsAndOverlays.contains("dialog_hvac_panel.xml"))
        assertTrue(carApp.activities.first().intentFilters.any { it.actions.contains("com.oem.action.OPEN_HVAC") })

        val passport = CarAppLaunchEngine.buildFiveSectionTechnicalReport(carApp)
        assertTrue(passport.contains("1. ПАСПОРТ ПАКЕТА:"))
        assertTrue(passport.contains("2. ТОЧКИ ВХОДА (AndroidManifest.xml):"))
        assertTrue(passport.contains("3. СВЯЗЬ С АВТОМОБИЛЬНОЙ ШИНОЙ И СЕРВИСАМИ:"))
        assertTrue(passport.contains("4. РЕСУРСЫ И UI-СТРУКТУРА:"))
        assertTrue(passport.contains("5. ИТОГ И КОМАНДЫ ПРОВЕРКИ / ЗАПУСКА:"))
        assertTrue(passport.contains("minSdk / targetSdk: 27 / 27"))
        assertTrue(passport.contains("exported=false"))
        assertTrue(passport.contains("com.oem.action.OPEN_HVAC"))
        assertTrue(passport.contains("dialog_hvac_panel.xml"))
        assertTrue(passport.contains("adb install -r -g"))
        assertTrue(passport.contains("adb shell am start"))
        assertTrue(passport.contains("adb shell am broadcast"))

        // Извлечение одного APK через extractAppArchiveToFile и сборка Sandbox APK
        val extracted = tmpDir.newFile("extracted_car.apk")
        assertTrue(MaxVagAnalysisEngine.extractAppArchiveToFile(workDir, emptyList(), carApp, extracted))
        val sandboxOut = tmpDir.newFile("carsetting_sandbox.apk")
        val sandboxRes = CarAppLaunchEngine.prepareSandboxApk(
            sourceApkFile = extracted,
            outApkFile = sandboxOut,
            keyDir = signingKeyDir,
            app = carApp
        )
        assertTrue(sandboxOut.exists() && sandboxOut.length() > 100L)
        assertTrue(sandboxRes.appliedPatches.any { it.contains("sharedUserId") })
        assertTrue(sandboxRes.appliedPatches.any { it.contains("uses-library") })
        assertTrue(sandboxRes.appliedPatches.any { it.contains("Activity") })
    }

    @Test
    fun carAppLaunchEngine_patchesBinaryAxmlSandboxManifestAndResignsV1V2() {
        val signingKeyDir = tmpDir.newFolder("bin_axml_keys")
        val binaryAxml = buildSyntheticBinaryAxmlManifest(
            packageName = "com.ebo.hvac",
            sharedUserId = "android.uid.system",
            usesLibName = "android.car",
            usesLibRequired = true,
            activityName = ".HvacDialogActivity",
            activityExported = false
        )

        val beforeParsed = MaxApkDeepParser.parseFullManifest(binaryAxml)
        assertNotNull(beforeParsed)
        assertEquals("com.ebo.hvac", beforeParsed!!.packageName)
        assertEquals("android.uid.system", beforeParsed.sharedUserId)
        assertTrue(beforeParsed.usesLibraries.any { it.name == "android.car" && it.required })
        assertTrue(beforeParsed.activities.any { it.name == "com.ebo.hvac.HvacDialogActivity" && it.exported == false })

        val srcApk = tmpDir.newFile("ebo_hvac_bin.apk")
        srcApk.writeBytes(
            ByteArrayOutputStream().use { baos ->
                ZipOutputStream(baos).use { zos ->
                    zos.putNextEntry(ZipEntry("AndroidManifest.xml"))
                    zos.write(binaryAxml)
                    zos.closeEntry()
                }
                baos.toByteArray()
            }
        )

        val stubFinding = MaxAppFinding(
            artifactKind = "APK",
            partition = "system",
            fullPath = "/system/priv-app/EboHvac/EboHvac.apk",
            sizeBytes = srcApk.length(),
            packageName = "com.ebo.hvac",
            versionName = "1.0",
            versionCode = 1L,
            sharedUserId = "android.uid.system",
            appLabel = "EBO HVAC",
            matchedKeywords = listOf("ebo", "hvac"),
            activities = beforeParsed.activities,
            services = emptyList(),
            receivers = emptyList(),
            providers = emptyList(),
            metaData = emptyList(),
            usesPermissions = emptyList(),
            declaredPermissions = emptyList(),
            manifestIntentActions = emptyList(),
            certificates = emptyList(),
            dexSignals = com.example.fwtool.DexDeepSignals(),
            minSdk = 27,
            targetSdk = 27,
            usesLibraries = beforeParsed.usesLibraries,
            isCarSettingsApp = true,
            carSettingsScore = 80
        )

        val outApk = tmpDir.newFile("ebo_hvac_sandbox.apk")
        val res = CarAppLaunchEngine.prepareSandboxApk(
            sourceApkFile = srcApk,
            outApkFile = outApk,
            keyDir = signingKeyDir,
            app = stubFinding
        )

        val patchedManifestBytes = java.util.zip.ZipFile(outApk).use { z ->
            z.getInputStream(z.getEntry("AndroidManifest.xml")).readBytes()
        }
        val afterParsed = MaxApkDeepParser.parseFullManifest(patchedManifestBytes)
        assertNotNull(afterParsed)
        assertEquals("com.ebo.hvac", afterParsed!!.packageName)
        assertNull("sharedUserId must be stripped from binary AXML", afterParsed.sharedUserId)
        assertTrue(afterParsed.usesLibraries.any { it.name == "android.car" && !it.required })
        assertTrue(afterParsed.activities.any { it.name == "com.ebo.hvac.HvacDialogActivity" && it.exported == true })
        assertTrue(res.sha256.isNotBlank())
        assertTrue(MaxApkDeepParser.extractCertificates(outApk).isNotEmpty())
    }

    @Test
    fun apkChainRunner_parsesBinaryArscAndAxmlLayout_buildsMultiSectionChain_andStepsWithMockBus() {
        val arscBytes = buildSyntheticArscWithStrings(
            pkgName = "com.ebo.carsettings",
            typeName = "string",
            entries = listOf(
                "title_hvac" to "Климат-контроль",
                "title_seat_heat" to "Подогрев сиденья",
                "title_ambient" to "Подсветка салона"
            )
        )
        val lookup = ApkChainRunnerEngine.parseArscResourceLookup(arscBytes)
        assertEquals("Климат-контроль", lookup.resIdToString[0x7F010000])
        assertEquals("Подогрев сиденья", lookup.resIdToString[0x7F010001])
        assertEquals("Подсветка салона", lookup.resIdToString[0x7F010002])

        val prefAxml = buildSyntheticBinaryPreferenceAxml(
            navTitleResId = 0x7F010000,
            switchTitleResId = 0x7F010001
        )
        val parsedPref = ApkChainRunnerEngine.parseLayoutOrPreferenceXml(
            zipPath = "res/xml/pref_car_settings.xml",
            bytes = prefAxml,
            lookup = lookup
        )
        assertNotNull(parsedPref)
        assertTrue(parsedPref!!.widgets.any { it.kind == ApkChainWidgetKind.NAV_ITEM && it.label == "Климат-контроль" })
        assertTrue(parsedPref.widgets.any { it.kind == ApkChainWidgetKind.SWITCH && it.label == "Подогрев сиденья" })

        val apkFile = tmpDir.newFile("car_chain_demo.apk")
        apkFile.writeBytes(
            buildSyntheticApkWithExtras(
                manifestXml = "<manifest package=\"com.ebo.carsettings\" />",
                dexBytes = null,
                extraEntries = mapOf(
                    "resources.arsc" to arscBytes,
                    "res/xml/pref_car_settings.xml" to prefAxml,
                    "res/layout/activity_main.xml" to """
                        <LinearLayout xmlns:android="http://schemas.android.com/apk/res/android">
                            <Button android:id="@+id/btn_open_hvac" android:text="Климат и HVAC" />
                            <Button android:id="@+id/btn_open_comfort" android:text="Комфорт и свет" />
                        </LinearLayout>
                    """.trimIndent().toByteArray(StandardCharsets.UTF_8),
                    "res/layout/dialog_hvac_panel.xml" to """
                        <LinearLayout xmlns:android="http://schemas.android.com/apk/res/android">
                            <SeekBar android:id="@+id/sb_temp" android:text="Температура" />
                            <Switch android:id="@+id/sw_defrost" android:text="Обогрев лобового" />
                        </LinearLayout>
                    """.trimIndent().toByteArray(StandardCharsets.UTF_8),
                    "res/layout/fragment_comfort_lights.xml" to """
                        <LinearLayout xmlns:android="http://schemas.android.com/apk/res/android">
                            <SeekBar android:id="@+id/sb_ambient_light" android:text="Подсветка салона" />
                        </LinearLayout>
                    """.trimIndent().toByteArray(StandardCharsets.UTF_8)
                )
            )
        )

        val carSettingsApp = MaxAppFinding(
            artifactKind = "APK",
            partition = "system",
            fullPath = "/system/priv-app/EboCarSettings/EboCarSettings.apk",
            sizeBytes = apkFile.length(),
            packageName = "com.ebo.carsettings",
            versionName = "3.0",
            versionCode = 30L,
            sharedUserId = "android.uid.system",
            appLabel = "Настройки авто EBO",
            matchedKeywords = listOf("ebo", "car", "hvac"),
            activities = listOf(
                ApkComponentDecl(kind = "activity", name = "com.ebo.carsettings.MainActivity", exported = false),
                ApkComponentDecl(kind = "activity", name = "com.ebo.carsettings.HvacActivity", exported = false)
            ),
            services = listOf(
                ApkComponentDecl(kind = "service", name = "com.ebo.carsettings.CarBridgeService", exported = true)
            ),
            receivers = emptyList(),
            providers = emptyList(),
            metaData = emptyList(),
            usesPermissions = listOf("android.car.permission.CAR_CONTROL"),
            declaredPermissions = emptyList(),
            manifestIntentActions = listOf("com.desaysv.action.CAR_BUS_SYNC"),
            certificates = emptyList(),
            dexSignals = DexDeepSignals(
                dexFilesCount = 1,
                aidlInterfaces = listOf("com.desaysv.svadapter.ISvCarAdapter"),
                dexReadOps = listOf("CarHvacManager.getTemp"),
                dexWriteOps = listOf("CarHvacManager.setTemp")
            ),
            isCarSettingsApp = true,
            carSettingsScore = 92,
            carSettingsCategories = listOf("Климат", "Комфорт")
        )
        val svAdapterCompanion = MaxAppFinding(
            artifactKind = "APK",
            partition = "vendor",
            fullPath = "/vendor/app/SvAdapter/SvAdapter.apk",
            sizeBytes = 2048L,
            packageName = "com.desaysv.svadapter",
            versionName = "1.1",
            versionCode = 11L,
            sharedUserId = "android.uid.system",
            appLabel = "SV Adapter",
            matchedKeywords = listOf("svadapter", "desaysv"),
            activities = listOf(ApkComponentDecl(kind = "activity", name = "com.desaysv.svadapter.MainActivity", exported = true)),
            services = emptyList(),
            receivers = emptyList(),
            providers = emptyList(),
            metaData = emptyList(),
            usesPermissions = emptyList(),
            declaredPermissions = emptyList(),
            manifestIntentActions = listOf("com.desaysv.action.CAR_BUS_SYNC"),
            certificates = emptyList(),
            dexSignals = DexDeepSignals()
        )

        var session = ApkChainRunnerEngine.buildChainSession(
            apkFile = apkFile,
            appFinding = carSettingsApp,
            allFirmwareApps = listOf(carSettingsApp, svAdapterCompanion)
        )

        assertTrue("Expected >= 4 chain nodes, got ${session.nodes.size}", session.nodes.size >= 4)
        assertEquals(0, session.currentNodeIndex)
        assertTrue(session.crossAppLinks.any { it.targetPackageName == "com.desaysv.svadapter" })

        val hvacIdx = session.nodes.indexOfFirst { it.sectionTitle.contains("Климат", ignoreCase = true) }
        assertTrue("Expected HVAC node in chain", hvacIdx > 0)

        // Переход по цепочке в раздел климата и интерактивное изменение состояния
        session = ApkChainRunnerEngine.stepToNode(session, hvacIdx, "Переход в Климат")
        assertEquals(hvacIdx, session.currentNodeIndex)
        assertTrue(session.visitedIndices.containsAll(setOf(0, hvacIdx)))
        assertEquals(listOf(0), session.backstack)

        val tempSlider = session.currentNode!!.widgets.firstOrNull { it.kind == ApkChainWidgetKind.SLIDER }
        assertNotNull("Expected temperature slider in HVAC section", tempSlider)
        session = ApkChainRunnerEngine.updateWidgetSlider(session, tempSlider!!, 24.5f)
        assertEquals(24.5f, session.mockBus.leftTempC, 0.01f)
        assertTrue(session.eventLog.any { it.contains("TX CAN") && it.contains("24.5") })

        val sw = session.currentNode!!.widgets.firstOrNull { it.kind == ApkChainWidgetKind.SWITCH }
        if (sw != null) {
            session = ApkChainRunnerEngine.toggleWidgetSwitch(session, sw, true)
            assertEquals(true, session.mockBus.switchStates[sw.id])
        }

        session = ApkChainRunnerEngine.toggleMockIgnition(session)
        assertFalse(session.mockBus.ignitionAccOn)

        // Возврат по цепочке назад
        session = ApkChainRunnerEngine.stepBack(session)
        assertEquals(0, session.currentNodeIndex)
        assertTrue(session.backstack.isEmpty())
    }

    @Test
    fun maxVagEngine_unpacksPaddedGzipStreamsAndCarvesCompositeOriginalBin_findsApksDriversAndSignals() = runBlocking {
        val workDir = tmpDir.newFolder("ws_vw_regio")
        val partsDir = File(workDir, "parts").apply { mkdirs() }
        val rnd = Random(2026L)

        // 1. Создаём GZIP-поток с CPIO-рамдиском (init.rc + .ko + permissions xml) + мусорный хвост padding
        val cpioPayload = buildCpioNewcArchive(
            linkedMapOf(
                "vendor/etc/init/init.vw_can.rc" to """
                    service vw_can_daemon /vendor/bin/vw_can_daemon --uart /dev/ttyS5
                        user system
                        group system
                        seclabel u:r:vw_can:s0
                    on boot
                        chmod 0660 /dev/ttyS5
                        setprop persist.vw.windshield_defrost 1
                """.trimIndent().toByteArray(StandardCharsets.UTF_8),
                "vendor/lib/modules/vw_hvac.ko" to ByteArray(64) { 0x7F },
                "system/etc/permissions/privapp-permissions-vw.xml" to """
                    <permissions>
                        <privapp-permissions package="com.vw.carsettings">
                            <permission name="android.permission.WRITE_SECURE_SETTINGS"/>
                        </privapp-permissions>
                    </permissions>
                """.trimIndent().toByteArray(StandardCharsets.UTF_8)
            )
        )
        val gzValid = gzipBytes(cpioPayload)
        val gzPadded = gzValid + ByteArray(4096) { 0x55.toByte() }
        File(partsDir, "01_gzip_0x20000.bin").writeBytes(gzPadded)

        // 2. header.bin: высокий уровень энтропии на старте, но с валидным DTB/сигналами внутри
        val headerPrefix = ByteArray(4096).also { rnd.nextBytes(it) }
        val headerDtbo = buildSyntheticDtbo(listOf("vw,mqb-defrost", "/dev/ttyHS4", "climatronic_can"))
        val headerBytes = ByteArray(72 * 1024)
        System.arraycopy(headerPrefix, 0, headerBytes, 0, headerPrefix.size)
        System.arraycopy(headerDtbo, 0, headerBytes, 0x4000, headerDtbo.size)
        File(partsDir, "header.bin").writeBytes(headerBytes)

        // 3. original.bin: случайный заголовок 0..0x20000 (имитация высокой энтропии), GZIP @ 0x20000 и EXT4 @ 0x30000
        val vwCarApk = buildSyntheticApk(
            manifestXml = """
                <?xml version="1.0" encoding="utf-8"?>
                <manifest xmlns:android="http://schemas.android.com/apk/res/android"
                    package="com.vw.carsettings"
                    android:versionCode="41"
                    android:versionName="4.1"
                    android:sharedUserId="android.uid.system">
                    <uses-permission android:name="android.car.permission.CAR_CLIMATE" />
                    <application android:label="VW Car Settings">
                        <activity android:name="com.vw.carsettings.ClimateActivity" android:exported="true" />
                    </application>
                </manifest>
            """.trimIndent(),
            dexBytes = buildSyntheticDexWithJniLoadLibraryAndSignals(
                classDescriptor = "Lcom/vw/carsettings/HvacBridge;",
                loadedLibName = "vw_defrost_jni",
                extraStrings = listOf(
                    "WindshieldDefrost",
                    "adas_lane_keep",
                    "2q0980653",
                    "com.vw.action.DEFROST_FRONT"
                )
            )
        )
        val embeddedExt4 = buildExt4ImageWithContents(
            volumeName = "vw_system",
            files = linkedMapOf(
                "/system/priv-app/VwCarSettings/VwCarSettings.apk" to vwCarApk,
                "/system/lib64/libvw_defrost_jni.so" to ByteArray(64) { 0x7F }
            )
        )
        val origSize = 0x30000 + embeddedExt4.size
        val origBytes = ByteArray(origSize)
        val origRandomPrefix = ByteArray(0x20000).also { rnd.nextBytes(it) }
        System.arraycopy(origRandomPrefix, 0, origBytes, 0, origRandomPrefix.size)
        System.arraycopy(gzValid, 0, origBytes, 0x20000, gzValid.size)
        System.arraycopy(embeddedExt4, 0, origBytes, 0x30000, embeddedExt4.size)
        File(workDir, "original.bin").writeBytes(origBytes)

        // 4. Запускаем полный разбор вкладки «Макс»
        val report = MaxVagAnalysisEngine.runFullAnalysisInWorkspace(
            workDir = workDir,
            copyCollectedArtifacts = true
        )

        // original.bin и header.bin НЕ должны падать как полностью зашифрованные с нулевым результатом
        assertFalse(
            "original.bin should be carved rather than flagged ENCRYPTED: ${report.partitionStatuses}",
            report.partitionStatuses.any { it.partitionName == "original" && it.status == "ENCRYPTED" }
        )
        assertTrue(
            "Expected SCANNED status for 01_gzip_0x20000, got ${report.partitionStatuses}",
            report.partitionStatuses.any { it.partitionName.contains("01_gzip_0x20000") && it.fsType.startsWith("GZIP->") && it.status == "SCANNED" }
        )
        assertTrue(
            "Expected COMPOSITE scanned status for original.bin",
            report.partitionStatuses.any { it.partitionName == "original" && it.fsType == "COMPOSITE" && it.status == "SCANNED" }
        )

        // Проверяем извлечённые APK, драйверы, init-демонов, /dev и XML из CPIO + вырезанного EXT4
        assertTrue("Expected com.vw.carsettings in ${report.appFindings.map { it.packageName }}",
            report.appFindings.any { it.packageName == "com.vw.carsettings" })
        assertTrue("Expected libvw_defrost_jni.so",
            report.nativeDrivers.any { it.kind == "SO" && it.fileName == "libvw_defrost_jni.so" })
        assertTrue("Expected vw_hvac.ko from GZIP->CPIO",
            report.nativeDrivers.any { it.kind == "KO" && it.fileName == "vw_hvac.ko" })
        assertTrue("Expected vw_can_daemon",
            report.initDaemons.any { it.serviceName == "vw_can_daemon" })
        assertTrue("Expected /dev/ttyS5 and /dev/ttyHS4 in ${report.devNodes.map { it.deviceNode }}",
            report.devNodes.any { it.deviceNode == "/dev/ttyS5" } && report.devNodes.any { it.deviceNode == "/dev/ttyHS4" })
        assertTrue("Expected privapp-permissions-vw.xml",
            report.xmlPrivilegeFindings.any { it.matchedTargets.contains("com.vw.carsettings") })
    }

    @Test
    fun maxVagEngine_parsesGptPartitionTableInsideRawBin() = runBlocking {
        val workDir = tmpDir.newFolder("ws_gpt")
        val partsDir = File(workDir, "parts").apply { mkdirs() }

        val svApk = buildSyntheticApk(
            manifestXml = """
                <?xml version="1.0" encoding="utf-8"?>
                <manifest xmlns:android="http://schemas.android.com/apk/res/android"
                    package="com.desaysv.svadapter"
                    android:versionCode="7"
                    android:versionName="1.7">
                    <application android:label="SV Adapter">
                        <service android:name="com.desaysv.svadapter.SvService" android:exported="true" />
                    </application>
                </manifest>
            """.trimIndent(),
            dexBytes = null
        )
        val systemExt4 = buildExt4ImageWithContents(
            volumeName = "system_a",
            files = linkedMapOf(
                "/system/priv-app/SvAdapter/SvAdapter.apk" to svApk,
                "/vendor/lib/modules/ebo_rvc.ko" to ByteArray(64) { 0x4B }
            )
        )
        val gptDisk = wrapInGptDiskImage(partName = "system_a", partitionData = systemExt4)
        File(partsDir, "emmc_full.bin").writeBytes(gptDisk)

        val report = MaxVagAnalysisEngine.runFullAnalysisInWorkspace(
            workDir = workDir,
            copyCollectedArtifacts = false
        )

        assertTrue("Expected GPT partition status, got ${report.partitionStatuses}",
            report.partitionStatuses.any { it.fsType == "GPT" && it.status == "SCANNED" })
        assertTrue("Expected com.desaysv.svadapter from GPT partition",
            report.appFindings.any { it.packageName == "com.desaysv.svadapter" })
        assertTrue("Expected ebo_rvc.ko from GPT partition",
            report.nativeDrivers.any { it.fileName == "ebo_rvc.ko" })
    }

    @Test
    fun firmwareEngine_refineSignaturesWithFile_rejectsFalseGzipAndCollapsesNestedZipEntries() {
        val rawFile = tmpDir.newFile("false_gzip_and_zip.bin")
        val buf = ByteArray(48 * 1024)
        // Ложный GZIP @ 0x200
        buf[0x200] = 0x1F.toByte()
        buf[0x201] = 0x8B.toByte()
        buf[0x202] = 0x08.toByte()
        buf[0x203] = 0x00.toByte()
        buf[0x210] = 0xFF.toByte()
        buf[0x211] = 0xFF.toByte()

        // Реальный ZIP с 2 внутренними PK\x03\x04 @ 0x2000
        val zipBytes = ByteArrayOutputStream().use { baos ->
            ZipOutputStream(baos).use { zos ->
                zos.putNextEntry(ZipEntry("a.txt"))
                zos.write("hello-a".toByteArray(StandardCharsets.UTF_8))
                zos.closeEntry()
                zos.putNextEntry(ZipEntry("b.txt"))
                zos.write("hello-b".toByteArray(StandardCharsets.UTF_8))
                zos.closeEntry()
            }
            baos.toByteArray()
        }
        System.arraycopy(zipBytes, 0, buf, 0x2000, zipBytes.size)
        val nestedLocalHdrRel = zipBytes.indexOfSequence(byteArrayOf(0x50, 0x4B, 0x03, 0x04), start = 4)
        assertTrue(nestedLocalHdrRel > 0)

        // Реальный GZIP @ 0x6000
        val realGz = gzipBytes("valid-stream-content-12345".toByteArray(StandardCharsets.UTF_8))
        System.arraycopy(realGz, 0, buf, 0x6000, realGz.size)
        rawFile.writeBytes(buf)

        val refined = FirmwareEngine.refineSignaturesWithFile(
            rawFile,
            listOf(
                0x200L to "GZIP",
                0x2000L to "ZIP Archive",
                (0x2000L + nestedLocalHdrRel.toLong()) to "ZIP Archive",
                0x6000L to "GZIP"
            )
        )

        assertFalse("False GZIP at 0x200 must be filtered out", refined.any { it.first == 0x200L })
        assertTrue("Valid GZIP at 0x6000 must stay", refined.any { it.first == 0x6000L })
        assertEquals(1, refined.count { it.second == "ZIP Archive" })
        assertEquals(0x2000L, refined.first { it.second == "ZIP Archive" }.first)
    }

    @Test
    fun maxVagEngine_carvesPast80ZipEntriesAndKeepsComAndroidCarHvac_withPersistentApkCache() = runBlocking {
        val workDir = tmpDir.newFolder("ws_80zip_car_hvac")
        val rnd = Random(77L)

        // 1. Большой ZIP с 80 записями (раньше насыщал MAX_CARVED_REGIONS=64 и блокировал поиск далее)
        val noiseZip80 = ByteArrayOutputStream().use { baos ->
            ZipOutputStream(baos).use { zos ->
                for (i in 0 until 80) {
                    zos.putNextEntry(ZipEntry("data/item_$i.txt"))
                    zos.write("entry_$i".toByteArray(StandardCharsets.UTF_8))
                    zos.closeEntry()
                }
            }
            baos.toByteArray()
        }

        // 2. Целевой APK com.android.car.hvac сразу после шумового ZIP
        val hvacApk = buildSyntheticApk(
            manifestXml = """
                <?xml version="1.0" encoding="utf-8"?>
                <manifest xmlns:android="http://schemas.android.com/apk/res/android"
                    package="com.android.car.hvac"
                    android:versionCode="10"
                    android:versionName="1.0">
                    <uses-permission android:name="android.car.permission.CONTROL_CAR_CLIMATE" />
                    <application android:label="Car HVAC">
                        <activity android:name="com.android.car.hvac.HvacControllerActivity" android:exported="true" />
                    </application>
                </manifest>
            """.trimIndent(),
            dexBytes = buildSyntheticDexWithJniLoadLibraryAndSignals(
                classDescriptor = "Lcom/android/car/hvac/WindshieldDefrostCtrl;",
                loadedLibName = "hvac_vhal",
                extraStrings = listOf("HVAC_DEFROSTER", "WindshieldDefrost")
            )
        )

        // 3. Образ EXT4 на том же файле в секции /oem/priv-app/AdasMaster/AdasMaster.apk
        val adasApk = buildSyntheticApk(
            manifestXml = """
                <?xml version="1.0" encoding="utf-8"?>
                <manifest xmlns:android="http://schemas.android.com/apk/res/android"
                    package="com.vw.adasmaster"
                    android:versionCode="5"
                    android:versionName="5.0">
                    <application android:label="ADAS Master">
                        <activity android:name="com.vw.adasmaster.AdasMainActivity" android:exported="true" />
                    </application>
                </manifest>
            """.trimIndent(),
            dexBytes = null
        )
        val ext4Bytes = buildExt4ImageWithContents(
            volumeName = "oem",
            files = linkedMapOf("/oem/priv-app/AdasMaster/AdasMaster.apk" to adasApk)
        )

        val origBytes = ByteArray(0x4000 + noiseZip80.size + 4096 + hvacApk.size + 4096 + ext4Bytes.size)
        val prefix = ByteArray(0x4000).also { rnd.nextBytes(it) }
        System.arraycopy(prefix, 0, origBytes, 0, prefix.size)
        val zipOff = 0x4000
        System.arraycopy(noiseZip80, 0, origBytes, zipOff, noiseZip80.size)
        val hvacOff = zipOff + noiseZip80.size + 4096
        System.arraycopy(hvacApk, 0, origBytes, hvacOff, hvacApk.size)
        val ext4Off = hvacOff + hvacApk.size + 4096
        System.arraycopy(ext4Bytes, 0, origBytes, ext4Off, ext4Bytes.size)
        File(workDir, "original.bin").writeBytes(origBytes)

        val report = MaxVagAnalysisEngine.runFullAnalysisInWorkspace(
            workDir = workDir,
            copyCollectedArtifacts = false
        )

        val hvacFinding = report.appFindings.firstOrNull { it.packageName == "com.android.car.hvac" }
        assertNotNull("com.android.car.hvac must be discovered past 80-entry ZIP and retained", hvacFinding)
        assertTrue("Expected com.vw.adasmaster in ${report.appFindings.map { it.packageName }}",
            report.appFindings.any { it.packageName == "com.vw.adasmaster" })

        val extractedHvac = File(tmpDir.root, "extracted_hvac.apk")
        val okExtract = MaxVagAnalysisEngine.extractAppArchiveToFile(
            workDir = workDir,
            additionalImages = emptyList(),
            app = hvacFinding!!,
            destFile = extractedHvac
        )
        assertTrue("Expected apk_cache extraction for carved APK without copyCollectedArtifacts", okExtract)
        assertTrue(extractedHvac.length() > 22L)
    }

    @Test
    fun maxPartitionScanner_decompressLz4RawBlock_restoresLiteralsAndBackReferenceMatches() {
        // 5 literals ("VW_AC") -> token = (5 << 4) | 1 => match len = 1 + 4 = 5 from offset 3 ("_AC_A") -> "VW_AC_AC_A"
        val src = byteArrayOf(
            0x51.toByte(),
            'V'.code.toByte(), 'W'.code.toByte(), '_'.code.toByte(), 'A'.code.toByte(), 'C'.code.toByte(),
            0x03, 0x00
        )
        val decoded = MaxPartitionScanner.decompressLz4RawBlock(src, 0, src.size, 10)
        assertNotNull(decoded)
        assertEquals("VW_AC_AC_A", String(decoded!!, StandardCharsets.US_ASCII))
    }

    @Test
    fun apkChainRunner_linksCompanionAutoAppsAndTogglesWindshieldDefrost() {
        val dummyApk = tmpDir.newFile("chain_links_test.apk")
        dummyApk.writeBytes(
            buildSyntheticApkWithExtras(
                manifestXml = "<manifest package=\"com.vw.carsettings\" />",
                dexBytes = null,
                extraEntries = mapOf(
                    "res/layout/fragment_hvac.xml" to """
                        <LinearLayout xmlns:android="http://schemas.android.com/apk/res/android">
                            <Switch android:id="@+id/sw_defrost" android:text="Обогрев лобового стекла" />
                        </LinearLayout>
                    """.trimIndent().toByteArray(StandardCharsets.UTF_8)
                )
            )
        )

        val settingsApp = MaxAppFinding(
            artifactKind = "APK",
            partition = "system",
            fullPath = "/system/priv-app/VwCarSettings/VwCarSettings.apk",
            sizeBytes = dummyApk.length(),
            packageName = "com.vw.carsettings",
            versionName = "1.0",
            versionCode = 1L,
            sharedUserId = null,
            appLabel = "Настройки авто VW",
            matchedKeywords = listOf("vw", "car"),
            activities = listOf(ApkComponentDecl("activity", "com.vw.carsettings.MainActivity", exported = true)),
            services = emptyList(),
            receivers = emptyList(),
            providers = emptyList(),
            metaData = emptyList(),
            usesPermissions = emptyList(),
            declaredPermissions = emptyList(),
            manifestIntentActions = emptyList(),
            certificates = emptyList(),
            dexSignals = DexDeepSignals(),
            isCarSettingsApp = false,
            carSettingsCategories = listOf("Климат", "ADAS")
        )
        val companionHvac = settingsApp.copy(
            packageName = "com.android.car.hvac",
            fullPath = "/system/priv-app/CarHvac/CarHvac.apk",
            appLabel = "Климат HVAC",
            matchedKeywords = listOf("car", "hvac")
        )
        val companionAdas = settingsApp.copy(
            packageName = "com.vw.adas.assistant",
            fullPath = "/oem/app/AdasAssistant/AdasAssistant.apk",
            appLabel = "Ассистенты ADAS",
            matchedKeywords = listOf("vw", "adas")
        )

        var session = ApkChainRunnerEngine.buildChainSession(
            apkFile = dummyApk,
            appFinding = settingsApp,
            allFirmwareApps = listOf(settingsApp, companionHvac, companionAdas)
        )
        assertTrue(session.crossAppLinks.any { it.targetPackageName == "com.android.car.hvac" })
        assertTrue(session.crossAppLinks.any { it.targetPackageName == "com.vw.adas.assistant" })

        val defrostNode = session.nodes.firstOrNull { n ->
            n.widgets.any { it.label.contains("лобов", ignoreCase = true) }
        }
        assertNotNull("Expected windshield defrost switch node", defrostNode)
        val defrostSwitch = defrostNode!!.widgets.first { it.label.contains("лобов", ignoreCase = true) }
        session = ApkChainRunnerEngine.toggleWidgetSwitch(session, defrostSwitch, true)
        assertTrue(session.mockBus.windshieldDefrostActive)
    }

    private fun ByteArray.indexOfSequence(needle: ByteArray, start: Int = 0): Int {
        outer@ for (i in start..(this.size - needle.size)) {
            for (j in needle.indices) {
                if (this[i + j] != needle[j]) continue@outer
            }
            return i
        }
        return -1
    }

    // ==================== Test Builders ====================

    private fun buildSyntheticApk(manifestXml: String, dexBytes: ByteArray?): ByteArray =
        buildSyntheticApkWithExtras(manifestXml, dexBytes, emptyMap())

    private fun buildSyntheticApkWithExtras(
        manifestXml: String,
        dexBytes: ByteArray?,
        extraEntries: Map<String, ByteArray>
    ): ByteArray {
        return ByteArrayOutputStream().use { baos ->
            ZipOutputStream(baos).use { zos ->
                zos.putNextEntry(ZipEntry("AndroidManifest.xml"))
                zos.write(manifestXml.toByteArray(StandardCharsets.UTF_8))
                zos.closeEntry()
                if (dexBytes != null) {
                    zos.putNextEntry(ZipEntry("classes.dex"))
                    zos.write(dexBytes)
                    zos.closeEntry()
                }
                extraEntries.forEach { (name, payload) ->
                    zos.putNextEntry(ZipEntry(name))
                    zos.write(payload)
                    zos.closeEntry()
                }
            }
            baos.toByteArray()
        }
    }

    private fun buildSyntheticBinaryAxmlManifest(
        packageName: String,
        sharedUserId: String,
        usesLibName: String,
        usesLibRequired: Boolean,
        activityName: String,
        activityExported: Boolean
    ): ByteArray {
        // String pool entries:
        val strs = listOf(
            "manifest",        // 0
            "package",         // 1
            "sharedUserId",    // 2
            "uses-library",    // 3
            "name",            // 4
            "required",        // 5
            "activity",        // 6
            "exported",        // 7
            packageName,       // 8
            sharedUserId,      // 9
            usesLibName,       // 10
            activityName       // 11
        )
        // Build UTF-8 string pool chunk
        val strDataOut = ByteArrayOutputStream()
        val offsets = IntArray(strs.size)
        strs.forEachIndexed { idx, s ->
            offsets[idx] = strDataOut.size()
            val utf = s.toByteArray(StandardCharsets.UTF_8)
            strDataOut.write(s.length and 0x7F)
            strDataOut.write(utf.size and 0x7F)
            strDataOut.write(utf)
            strDataOut.write(0)
        }
        while (strDataOut.size() % 4 != 0) strDataOut.write(0)

        val poolHdrSize = 28
        val stringsStart = poolHdrSize + strs.size * 4
        val poolChunkSize = stringsStart + strDataOut.size()
        val poolChunk = ByteArray(poolChunkSize)
        putU16LE(poolChunk, 0, 0x0001) // RES_STRING_POOL_TYPE
        putU16LE(poolChunk, 2, poolHdrSize)
        putU32LE(poolChunk, 4, poolChunkSize.toLong())
        putU32LE(poolChunk, 8, strs.size.toLong())
        putU32LE(poolChunk, 12, 0L)
        putU32LE(poolChunk, 16, 0x0100L) // UTF8_FLAG
        putU32LE(poolChunk, 20, stringsStart.toLong())
        putU32LE(poolChunk, 24, 0L)
        offsets.forEachIndexed { idx, off ->
            putU32LE(poolChunk, poolHdrSize + idx * 4, off.toLong())
        }
        strDataOut.toByteArray().copyInto(poolChunk, stringsStart)

        fun makeStartElement(tagIdx: Int, attrs: List<Triple<Int, Int, Int>>): ByteArray {
            // Triple(attrNameIdx, dataType, dataValOrStrIdx)
            val chunkSize = 36 + attrs.size * 20
            val buf = ByteArray(chunkSize)
            putU16LE(buf, 0, 0x0102) // RES_XML_START_ELEMENT_TYPE
            putU16LE(buf, 2, 16)
            putU32LE(buf, 4, chunkSize.toLong())
            putU32LE(buf, 8, 1L) // lineNumber
            putU32LE(buf, 12, 0xFFFFFFFFL) // comment
            putU32LE(buf, 16, 0xFFFFFFFFL) // ns
            putU32LE(buf, 20, tagIdx.toLong())
            putU16LE(buf, 24, 20) // attributeStart (from +16)
            putU16LE(buf, 26, 20) // attributeSize
            putU16LE(buf, 28, attrs.size)
            attrs.forEachIndexed { idx, (nameIdx, type, valOrIdx) ->
                val aOff = 36 + idx * 20
                putU32LE(buf, aOff + 0, 0xFFFFFFFFL)
                putU32LE(buf, aOff + 4, nameIdx.toLong())
                val rawStr = if (type == 0x03) valOrIdx.toLong() else 0xFFFFFFFFL
                putU32LE(buf, aOff + 8, rawStr)
                putU16LE(buf, aOff + 12, 8)
                buf[aOff + 14] = 0
                buf[aOff + 15] = type.toByte()
                putU32LE(buf, aOff + 16, valOrIdx.toLong() and 0xFFFFFFFFL)
            }
            return buf
        }

        val manifestEl = makeStartElement(
            tagIdx = 0,
            attrs = listOf(
                Triple(1, 0x03, 8),
                Triple(2, 0x03, 9)
            )
        )
        val usesLibEl = makeStartElement(
            tagIdx = 3,
            attrs = listOf(
                Triple(4, 0x03, 10),
                Triple(5, 0x12, if (usesLibRequired) -1 else 0)
            )
        )
        val activityEl = makeStartElement(
            tagIdx = 6,
            attrs = listOf(
                Triple(4, 0x03, 11),
                Triple(7, 0x12, if (activityExported) -1 else 0)
            )
        )

        val totalSize = 8 + poolChunk.size + manifestEl.size + usesLibEl.size + activityEl.size
        val root = ByteArrayOutputStream(totalSize)
        val rootHdr = ByteArray(8)
        putU16LE(rootHdr, 0, 0x0003) // RES_XML_TYPE
        putU16LE(rootHdr, 2, 8)
        putU32LE(rootHdr, 4, totalSize.toLong())
        root.write(rootHdr)
        root.write(poolChunk)
        root.write(manifestEl)
        root.write(usesLibEl)
        root.write(activityEl)
        return root.toByteArray()
    }

    private fun buildSyntheticJar(dexBytes: ByteArray): ByteArray {
        return ByteArrayOutputStream().use { baos ->
            ZipOutputStream(baos).use { zos ->
                zos.putNextEntry(ZipEntry("META-INF/MANIFEST.MF"))
                zos.write("Manifest-Version: 1.0\n".toByteArray(StandardCharsets.US_ASCII))
                zos.closeEntry()
                zos.putNextEntry(ZipEntry("classes.dex"))
                zos.write(dexBytes)
                zos.closeEntry()
            }
            baos.toByteArray()
        }
    }

    private fun buildSyntheticDexWithJniLoadLibraryAndSignals(
        classDescriptor: String,
        loadedLibName: String,
        extraStrings: List<String>
    ): ByteArray {
        val stringList = mutableListOf(
            "Ljava/lang/System;", // 0
            classDescriptor,      // 1
            "V",                  // 2
            "nativeInit",         // 3
            "loadLibrary",        // 4
            "initLib",            // 5
            loadedLibName         // 6
        )
        stringList.addAll(extraStrings)

        // Собираем секцию string_data и offsets
        val strData = ByteArrayOutputStream()
        val strDataBasePlaceholder = 0x1000 // будет смещено после расчёта размеров таблиц

        val typeStringsIdx = intArrayOf(0, 1) // type 0 = System, type 1 = Bridge
        val methodSpecs = listOf(
            Triple(1, 0, 3), // method 0: Bridge.nativeInit
            Triple(1, 0, 5), // method 1: Bridge.initLib
            Triple(0, 0, 4)  // method 2: System.loadLibrary
        )

        val headerSize = 0x70
        val stringIdsOff = headerSize
        val typeIdsOff = stringIdsOff + stringList.size * 4
        val methodIdsOff = typeIdsOff + typeStringsIdx.size * 4
        val classDefsOff = methodIdsOff + methodSpecs.size * 8
        val dataSectionStart = classDefsOff + 32

        // Записываем данные: string_data, code_item, class_data
        val dataOut = ByteArrayOutputStream()
        val strOffsets = IntArray(stringList.size)
        for (i in stringList.indices) {
            strOffsets[i] = dataSectionStart + dataOut.size()
            val utf = stringList[i].toByteArray(StandardCharsets.UTF_8)
            writeUleb128(dataOut, utf.size)
            dataOut.write(utf)
            dataOut.write(0)
        }
        while (dataOut.size() % 4 != 0) dataOut.write(0)

        // code_item для Bridge.initLib: const-string v0, string#6 (loadedLibName) + invoke-static {v0}, method#2 (System.loadLibrary)
        val codeItemOff = dataSectionStart + dataOut.size()
        val codeItem = ByteArray(16 + 5 * 2)
        putU16LE(codeItem, 0, 1) // registers_size = 1
        putU16LE(codeItem, 2, 0) // ins_size = 0
        putU16LE(codeItem, 4, 1) // outs_size = 1
        putU32LE(codeItem, 12, 5L) // insns_size = 5 code units
        putU16LE(codeItem, 16, 0x001A) // const-string v0
        putU16LE(codeItem, 18, 6)      // string index of loadedLibName
        putU16LE(codeItem, 20, 0x1071) // invoke-static, argCount=1
        putU16LE(codeItem, 22, 2)      // method index 2 = System.loadLibrary
        putU16LE(codeItem, 24, 0x0000) // regC = v0
        dataOut.write(codeItem)
        while (dataOut.size() % 4 != 0) dataOut.write(0)

        // class_data_item
        val classDataOff = dataSectionStart + dataOut.size()
        writeUleb128(dataOut, 0) // static_fields_size
        writeUleb128(dataOut, 0) // instance_fields_size
        writeUleb128(dataOut, 2) // direct_methods_size
        writeUleb128(dataOut, 0) // virtual_methods_size
        // method 0: ACC_NATIVE (0x0100), codeOff = 0
        writeUleb128(dataOut, 0)
        writeUleb128(dataOut, 0x0100)
        writeUleb128(dataOut, 0)
        // method 1: ACC_STATIC (0x0008), codeOff = codeItemOff
        writeUleb128(dataOut, 1)
        writeUleb128(dataOut, 0x0008)
        writeUleb128(dataOut, codeItemOff)

        val totalSize = dataSectionStart + dataOut.size()
        val dex = ByteArray(totalSize)
        "dex\n035\u0000".toByteArray(StandardCharsets.US_ASCII).copyInto(dex, 0)
        putU32LE(dex, 0x20, totalSize.toLong())
        putU32LE(dex, 0x24, headerSize.toLong())
        putU32LE(dex, 0x28, 0x12345678L)
        putU32LE(dex, 0x38, stringList.size.toLong())
        putU32LE(dex, 0x3C, stringIdsOff.toLong())
        putU32LE(dex, 0x40, typeStringsIdx.size.toLong())
        putU32LE(dex, 0x44, typeIdsOff.toLong())
        putU32LE(dex, 0x58, methodSpecs.size.toLong())
        putU32LE(dex, 0x5C, methodIdsOff.toLong())
        putU32LE(dex, 0x60, 1L)
        putU32LE(dex, 0x64, classDefsOff.toLong())

        for (i in strOffsets.indices) {
            putU32LE(dex, stringIdsOff + i * 4, strOffsets[i].toLong())
        }
        for (i in typeStringsIdx.indices) {
            putU32LE(dex, typeIdsOff + i * 4, typeStringsIdx[i].toLong())
        }
        methodSpecs.forEachIndexed { idx, (cIdx, pIdx, nIdx) ->
            val off = methodIdsOff + idx * 8
            putU16LE(dex, off, cIdx)
            putU16LE(dex, off + 2, pIdx)
            putU32LE(dex, off + 4, nIdx.toLong())
        }
        putU32LE(dex, classDefsOff + 0, 1L) // class_idx = 1 (Bridge)
        putU32LE(dex, classDefsOff + 24, classDataOff.toLong())

        dataOut.toByteArray().copyInto(dex, dataSectionStart)
        return dex
    }

    private fun wrapAsAndroidSparseImage(rawImage: ByteArray): ByteArray {
        val blkSz = 4096
        val totalBlks = (rawImage.size + blkSz - 1) / blkSz
        val out = ByteArrayOutputStream()
        val hdr = ByteArray(28)
        putU32LE(hdr, 0, 0xED26FF3AL)
        putU16LE(hdr, 4, 1) // major
        putU16LE(hdr, 6, 0) // minor
        putU16LE(hdr, 8, 28)
        putU16LE(hdr, 10, 12)
        putU32LE(hdr, 12, blkSz.toLong())
        putU32LE(hdr, 16, totalBlks.toLong())
        putU32LE(hdr, 20, 1L) // 1 RAW chunk
        out.write(hdr)

        val paddedLen = totalBlks * blkSz
        val chunkHdr = ByteArray(12)
        putU16LE(chunkHdr, 0, 0xCAC1)
        putU32LE(chunkHdr, 4, totalBlks.toLong())
        putU32LE(chunkHdr, 8, (12 + paddedLen).toLong())
        out.write(chunkHdr)
        out.write(rawImage)
        if (paddedLen > rawImage.size) {
            out.write(ByteArray(paddedLen - rawImage.size))
        }
        return out.toByteArray()
    }

    private fun buildExt4ImageWithContents(
        volumeName: String,
        files: Map<String, ByteArray>
    ): ByteArray {
        val blockSize = 4096
        val totalBlocks = 128
        val img = ByteArray(totalBlocks * blockSize)
        val sbOff = 0x400
        putU32LE(img, sbOff + 0x00, 128L)
        putU32LE(img, sbOff + 0x04, totalBlocks.toLong())
        putU32LE(img, sbOff + 0x18, 2L)
        putU32LE(img, sbOff + 0x20, 8192L)
        putU32LE(img, sbOff + 0x28, 128L)
        putU16LE(img, sbOff + 0x38, 0xEF53)
        putU32LE(img, sbOff + 0x4C, 1L)
        putU16LE(img, sbOff + 0x58, 256)
        putU32LE(img, sbOff + 0x60, 0x80L)
        val volBytes = volumeName.toByteArray(StandardCharsets.US_ASCII)
        System.arraycopy(volBytes, 0, img, sbOff + 0x78, volBytes.size.coerceAtMost(16))
        putU16LE(img, sbOff + 0xFE, 128)

        val bgdtOff = blockSize
        putU32LE(img, bgdtOff + 0x08, 2L)
        val inodeTableOff = 2 * blockSize
        val inodeSize = 256

        var nextInode = 11
        var nextDataBlock = 10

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

        fun writeInode(inodeNum: Int, mode: Int, size: Long, firstBlock: Int, blocksCount: Int) {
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
            putU16LE(img, eb + 16, blocksCount)
            putU16LE(img, eb + 18, 0)
            putU32LE(img, eb + 20, firstBlock.toLong())
        }

        fun writeDir(node: DirNode) {
            writeInode(node.inode, 0x41ED, blockSize.toLong(), node.dataBlock, 1)
            val entries = mutableListOf(
                Triple(node.inode, 2, "."),
                Triple(node.parentInode, 2, "..")
            )
            node.subDirs.forEach { (name, sub) -> entries.add(Triple(sub.inode, 2, name)) }
            node.fileNodes.forEach { (name, pair) ->
                val (ino, payload) = pair
                entries.add(Triple(ino, 1, name))
                val neededBlocks = ((payload.size + blockSize - 1) / blockSize).coerceAtLeast(1)
                val firstBlock = nextDataBlock
                nextDataBlock += neededBlocks
                writeInode(ino, 0x81A4, payload.size.toLong(), firstBlock, neededBlocks)
                System.arraycopy(payload, 0, img, firstBlock * blockSize, payload.size)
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

    private fun buildErofsImageWithContents(
        volumeName: String,
        files: Map<String, ByteArray>
    ): ByteArray {
        val blockSize = 4096
        val metaBlkAddr = 1
        val totalBlocks = 48
        val img = ByteArray(totalBlocks * blockSize)

        var nextNid = 0
        var nextDataBlock = 4

        data class ErofsDirNode(
            val nid: Int,
            val parentNid: Int,
            val subDirs: LinkedHashMap<String, ErofsDirNode> = LinkedHashMap(),
            val fileNodes: LinkedHashMap<String, Pair<Int, ByteArray>> = LinkedHashMap()
        )

        val root = ErofsDirNode(nid = nextNid++, parentNid = 0)
        for ((path, payload) in files) {
            val segs = path.trim('/').split('/').filter { it.isNotEmpty() }
            var cur = root
            for (i in 0 until segs.size - 1) {
                val dName = segs[i]
                cur = cur.subDirs.getOrPut(dName) { ErofsDirNode(nid = nextNid++, parentNid = cur.nid) }
            }
            val fName = segs.last()
            if (!cur.fileNodes.containsKey(fName)) {
                cur.fileNodes[fName] = nextNid++ to payload
            }
        }

        fun writeCompactInode(nid: Int, mode: Int, size: Int, blkAddr: Int) {
            val off = metaBlkAddr * blockSize + nid * 32
            putU16LE(img, off + 0, 0) // version=0, dataLayout=0 (FLAT_PLAIN)
            putU16LE(img, off + 2, 0)
            putU16LE(img, off + 4, mode)
            putU32LE(img, off + 8, size.toLong())
            putU32LE(img, off + 16, blkAddr.toLong())
        }

        fun emitDir(node: ErofsDirNode) {
            val dirItems = mutableListOf<Triple<Int, Int, String>>()
            dirItems.add(Triple(node.nid, 2, "."))
            dirItems.add(Triple(node.parentNid, 2, ".."))
            node.subDirs.forEach { (name, sub) -> dirItems.add(Triple(sub.nid, 2, name)) }
            node.fileNodes.forEach { (name, pair) ->
                val (fNid, payload) = pair
                dirItems.add(Triple(fNid, 1, name))
                val neededBlks = ((payload.size + blockSize - 1) / blockSize).coerceAtLeast(1)
                val fBlk = nextDataBlock
                nextDataBlock += neededBlks
                writeCompactInode(fNid, 0x81A4, payload.size, fBlk)
                System.arraycopy(payload, 0, img, fBlk * blockSize, payload.size)
            }

            val dBlk = nextDataBlock++
            val baseOff = dBlk * blockSize
            var nameCursor = dirItems.size * 12
            dirItems.forEachIndexed { idx, (cNid, fType, name) ->
                val nb = name.toByteArray(StandardCharsets.UTF_8)
                val entryOff = baseOff + idx * 12
                putU64LE(img, entryOff, cNid.toLong())
                putU16LE(img, entryOff + 8, nameCursor)
                img[entryOff + 10] = fType.toByte()
                System.arraycopy(nb, 0, img, baseOff + nameCursor, nb.size)
                nameCursor += nb.size
            }
            writeCompactInode(node.nid, 0x41ED, nameCursor, dBlk)
            node.subDirs.values.forEach { emitDir(it) }
        }

        emitDir(root)

        // Суперблок EROFS на 0x400
        val sbOff = 0x400
        putU32LE(img, sbOff + 0x00, 0xE0F5E1E2L)
        img[sbOff + 0x0C] = 12 // blkszbits = 12 (4096)
        putU16LE(img, sbOff + 0x0E, root.nid)
        putU32LE(img, sbOff + 0x24, totalBlocks.toLong())
        putU32LE(img, sbOff + 0x28, metaBlkAddr.toLong())
        val vol = volumeName.toByteArray(StandardCharsets.US_ASCII)
        System.arraycopy(vol, 0, img, sbOff + 0x40, vol.size.coerceAtMost(16))

        return img
    }

    private fun buildSyntheticDtbo(asciiStrings: List<String>): ByteArray {
        val out = ByteArrayOutputStream()
        out.write(byteArrayOf(0xD7.toByte(), 0xB7.toByte(), 0xAB.toByte(), 0x1E.toByte(), 0, 0, 0, 32))
        asciiStrings.forEach { s ->
            out.write(s.toByteArray(StandardCharsets.US_ASCII))
            out.write(0)
        }
        return out.toByteArray()
    }

    private fun buildEncryptedZip(entryName: String, content: ByteArray): ByteArray {
        val raw = ByteArrayOutputStream().use { baos ->
            ZipOutputStream(baos).use { zos ->
                zos.putNextEntry(ZipEntry(entryName))
                zos.write(content)
                zos.closeEntry()
            }
            baos.toByteArray()
        }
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

    private fun writeUleb128(out: ByteArrayOutputStream, value: Int) {
        var v = value
        while (true) {
            var byteVal = v and 0x7F
            v = v ushr 7
            if (v != 0) byteVal = byteVal or 0x80
            out.write(byteVal)
            if (v == 0) break
        }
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

    private fun putU64LE(buf: ByteArray, offset: Int, value: Long) {
        for (i in 0 until 8) {
            buf[offset + i] = ((value ushr (8 * i)) and 0xFFL).toByte()
        }
    }

    private fun buildUtf8StringPoolChunk(strs: List<String>): ByteArray {
        val strDataOut = ByteArrayOutputStream()
        val offsets = IntArray(strs.size)
        strs.forEachIndexed { idx, s ->
            offsets[idx] = strDataOut.size()
            val utf = s.toByteArray(StandardCharsets.UTF_8)
            strDataOut.write(s.length and 0x7F)
            strDataOut.write(utf.size and 0x7F)
            strDataOut.write(utf)
            strDataOut.write(0)
        }
        while (strDataOut.size() % 4 != 0) strDataOut.write(0)

        val poolHdrSize = 28
        val stringsStart = poolHdrSize + strs.size * 4
        val poolChunkSize = stringsStart + strDataOut.size()
        val poolChunk = ByteArray(poolChunkSize)
        putU16LE(poolChunk, 0, 0x0001)
        putU16LE(poolChunk, 2, poolHdrSize)
        putU32LE(poolChunk, 4, poolChunkSize.toLong())
        putU32LE(poolChunk, 8, strs.size.toLong())
        putU32LE(poolChunk, 12, 0L)
        putU32LE(poolChunk, 16, 0x0100L)
        putU32LE(poolChunk, 20, stringsStart.toLong())
        putU32LE(poolChunk, 24, 0L)
        offsets.forEachIndexed { idx, off ->
            putU32LE(poolChunk, poolHdrSize + idx * 4, off.toLong())
        }
        strDataOut.toByteArray().copyInto(poolChunk, stringsStart)
        return poolChunk
    }

    private fun buildSyntheticArscWithStrings(
        pkgName: String,
        typeName: String,
        entries: List<Pair<String, String>>
    ): ByteArray {
        val globalPool = buildUtf8StringPoolChunk(entries.map { it.second })
        val typePool = buildUtf8StringPoolChunk(listOf(typeName))
        val keyPool = buildUtf8StringPoolChunk(entries.map { it.first })

        // ResTable_type chunk (header 84 bytes, offsets count = entries.size, then 16-byte ResTable_entry+Res_value per entry)
        val typeHdrSize = 84
        val offsetsSize = entries.size * 4
        val entriesStart = typeHdrSize + offsetsSize
        val typeChunkSize = entriesStart + entries.size * 16
        val typeChunk = ByteArray(typeChunkSize)
        putU16LE(typeChunk, 0, 0x0201) // RES_TABLE_TYPE_TYPE
        putU16LE(typeChunk, 2, typeHdrSize)
        putU32LE(typeChunk, 4, typeChunkSize.toLong())
        typeChunk[8] = 1 // typeId = 1
        putU32LE(typeChunk, 12, entries.size.toLong())
        putU32LE(typeChunk, 16, entriesStart.toLong())
        putU32LE(typeChunk, 20, 64L) // config size
        for (i in entries.indices) {
            putU32LE(typeChunk, typeHdrSize + i * 4, (i * 16).toLong())
            val eOff = entriesStart + i * 16
            putU16LE(typeChunk, eOff + 0, 8) // entry size
            putU16LE(typeChunk, eOff + 2, 0) // flags = 0 (simple)
            putU32LE(typeChunk, eOff + 4, i.toLong()) // key index
            putU16LE(typeChunk, eOff + 8, 8) // Res_value size
            typeChunk[eOff + 10] = 0
            typeChunk[eOff + 11] = 0x03 // TYPE_STRING
            putU32LE(typeChunk, eOff + 12, i.toLong()) // global string index
        }

        val pkgHdrSize = 288
        val typeStringsOff = pkgHdrSize
        val keyStringsOff = typeStringsOff + typePool.size
        val pkgBodySize = typePool.size + keyPool.size + typeChunk.size
        val pkgChunkSize = pkgHdrSize + pkgBodySize
        val pkgChunk = ByteArray(pkgChunkSize)
        putU16LE(pkgChunk, 0, 0x0200) // RES_TABLE_PACKAGE_TYPE
        putU16LE(pkgChunk, 2, pkgHdrSize)
        putU32LE(pkgChunk, 4, pkgChunkSize.toLong())
        putU32LE(pkgChunk, 8, 0x7FL) // packageId = 0x7F
        val pkgUtf16 = pkgName.toByteArray(StandardCharsets.UTF_16LE)
        pkgUtf16.copyInto(pkgChunk, 12, 0, minOf(pkgUtf16.size, 256))
        putU32LE(pkgChunk, 268, typeStringsOff.toLong())
        putU32LE(pkgChunk, 272, 1L)
        putU32LE(pkgChunk, 276, keyStringsOff.toLong())
        putU32LE(pkgChunk, 280, entries.size.toLong())
        typePool.copyInto(pkgChunk, typeStringsOff)
        keyPool.copyInto(pkgChunk, keyStringsOff)
        typeChunk.copyInto(pkgChunk, keyStringsOff + keyPool.size)

        val tableSize = 12 + globalPool.size + pkgChunk.size
        val table = ByteArray(tableSize)
        putU16LE(table, 0, 0x0002) // RES_TABLE_TYPE
        putU16LE(table, 2, 12)
        putU32LE(table, 4, tableSize.toLong())
        putU32LE(table, 8, 1L) // packageCount = 1
        globalPool.copyInto(table, 12)
        pkgChunk.copyInto(table, 12 + globalPool.size)
        return table
    }

    private fun buildSyntheticBinaryPreferenceAxml(
        navTitleResId: Int,
        switchTitleResId: Int
    ): ByteArray {
        val strs = listOf(
            "PreferenceScreen", // 0
            "Preference",       // 1
            "SwitchPreference", // 2
            "title",            // 3
            "key",              // 4
            "nav_hvac",         // 5
            "sw_seat_heat"      // 6
        )
        val poolChunk = buildUtf8StringPoolChunk(strs)

        fun makeElement(tagIdx: Int, attrs: List<Triple<Int, Int, Int>>): ByteArray {
            val chunkSize = 36 + attrs.size * 20
            val buf = ByteArray(chunkSize)
            putU16LE(buf, 0, 0x0102)
            putU16LE(buf, 2, 16)
            putU32LE(buf, 4, chunkSize.toLong())
            putU32LE(buf, 8, 1L)
            putU32LE(buf, 12, 0xFFFFFFFFL)
            putU32LE(buf, 16, 0xFFFFFFFFL)
            putU32LE(buf, 20, tagIdx.toLong())
            putU16LE(buf, 24, 20)
            putU16LE(buf, 26, 20)
            putU16LE(buf, 28, attrs.size)
            attrs.forEachIndexed { idx, (nameIdx, type, valOrIdx) ->
                val aOff = 36 + idx * 20
                putU32LE(buf, aOff + 0, 0xFFFFFFFFL)
                putU32LE(buf, aOff + 4, nameIdx.toLong())
                val rawStr = if (type == 0x03) valOrIdx.toLong() else 0xFFFFFFFFL
                putU32LE(buf, aOff + 8, rawStr)
                putU16LE(buf, aOff + 12, 8)
                buf[aOff + 14] = 0
                buf[aOff + 15] = type.toByte()
                putU32LE(buf, aOff + 16, valOrIdx.toLong() and 0xFFFFFFFFL)
            }
            return buf
        }

        val rootEl = makeElement(0, listOf(Triple(4, 0x03, 5)))
        val prefEl = makeElement(
            1,
            listOf(
                Triple(3, 0x01, navTitleResId),
                Triple(4, 0x03, 5)
            )
        )
        val switchEl = makeElement(
            2,
            listOf(
                Triple(3, 0x01, switchTitleResId),
                Triple(4, 0x03, 6)
            )
        )

        val totalSize = 8 + poolChunk.size + rootEl.size + prefEl.size + switchEl.size
        val out = ByteArrayOutputStream(totalSize)
        val hdr = ByteArray(8)
        putU16LE(hdr, 0, 0x0003)
        putU16LE(hdr, 2, 8)
        putU32LE(hdr, 4, totalSize.toLong())
        out.write(hdr)
        out.write(poolChunk)
        out.write(rootEl)
        out.write(prefEl)
        out.write(switchEl)
        return out.toByteArray()
    }

    private fun gzipBytes(data: ByteArray): ByteArray {
        val baos = ByteArrayOutputStream()
        GZIPOutputStream(baos).use { it.write(data) }
        return baos.toByteArray()
    }

    private fun buildCpioNewcArchive(files: Map<String, ByteArray>): ByteArray {
        val out = ByteArrayOutputStream()
        var ino = 1
        fun writeEntry(name: String, mode: Int, payload: ByteArray) {
            val nameBytes = (name + "\u0000").toByteArray(StandardCharsets.UTF_8)
            val hdrStr = String.format(
                java.util.Locale.US,
                "070701%08x%08x%08x%08x%08x%08x%08x%08x%08x%08x%08x%08x%08x",
                ino++,
                mode,
                0,
                0,
                1,
                0,
                payload.size,
                0,
                0,
                0,
                0,
                nameBytes.size,
                0
            )
            out.write(hdrStr.toByteArray(StandardCharsets.US_ASCII))
            out.write(nameBytes)
            while (out.size() % 4 != 0) out.write(0)
            if (payload.isNotEmpty()) {
                out.write(payload)
                while (out.size() % 4 != 0) out.write(0)
            }
        }
        files.forEach { (path, bytes) ->
            writeEntry(path, 0x81A4, bytes)
        }
        writeEntry("TRAILER!!!", 0, ByteArray(0))
        while (out.size() % 512 != 0) out.write(0)
        return out.toByteArray()
    }

    private fun wrapInGptDiskImage(partName: String, partitionData: ByteArray): ByteArray {
        val sectorSz = 512
        val firstUsableLba = 8L
        val partSectors = ((partitionData.size + sectorSz - 1) / sectorSz).toLong()
        val lastLba = firstUsableLba + partSectors - 1L
        val totalBytes = ((firstUsableLba + partSectors + 2L) * sectorSz).toInt()
        val disk = ByteArray(totalBytes)

        // GPT Header в LBA 1 (offset 512)
        val hdrOff = sectorSz
        "EFI PART".toByteArray(StandardCharsets.US_ASCII).copyInto(disk, hdrOff)
        putU32LE(disk, hdrOff + 8, 0x00010000L) // revision
        putU32LE(disk, hdrOff + 12, 92L)        // headerSize
        putU64LE(disk, hdrOff + 24, 1L)         // myLba
        putU64LE(disk, hdrOff + 72, 2L)         // partitionEntryLba
        putU32LE(disk, hdrOff + 80, 4L)         // numberOfPartitionEntries
        putU32LE(disk, hdrOff + 84, 128L)       // sizeOfPartitionEntry

        // Partition Entry 0 в LBA 2 (offset 1024)
        val entOff = 2 * sectorSz
        for (i in 0 until 16) disk[entOff + i] = (i + 1).toByte() // non-zero type GUID
        disk[entOff + 16] = 1
        putU64LE(disk, entOff + 32, firstUsableLba)
        putU64LE(disk, entOff + 40, lastLba)
        val nameUtf16 = partName.toByteArray(StandardCharsets.UTF_16LE)
        nameUtf16.copyInto(disk, entOff + 56, 0, minOf(nameUtf16.size, 70))

        System.arraycopy(partitionData, 0, disk, (firstUsableLba * sectorSz).toInt(), partitionData.size)
        return disk
    }
}
