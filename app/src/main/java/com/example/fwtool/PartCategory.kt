package com.example.fwtool

import java.io.ByteArrayInputStream
import java.io.RandomAccessFile
import java.nio.charset.StandardCharsets
import java.util.Locale
import java.util.zip.GZIPInputStream

enum class PartCategory(
    val displayName: String,
    val shortLabel: String
) {
    BOOTLOADER("Загрузчик / Подпись", "Загрузчик / Подпись"),
    OS_KERNEL("OS / Система", "OS"),
    DRIVERS("Драйвера", "Драйвера"),
    APPS("Программы", "Программы"),
    DATA_UNKNOWN("Данные / Метаданные", "Данные");

    companion object {
        fun fromNameOrDefault(raw: String?): PartCategory =
            entries.firstOrNull { it.name.equals(raw, ignoreCase = true) } ?: DATA_UNKNOWN
    }
}

enum class PartRisk(val label: String) {
    SAFE("Безопасно"),
    CAUTION("Осторожно"),
    CRITICAL("Критично");

    companion object {
        fun fromNameOrNull(raw: String?): PartRisk? =
            entries.firstOrNull { it.name.equals(raw, ignoreCase = true) }

        fun defaultForCategory(category: PartCategory): PartRisk = when (category) {
            PartCategory.BOOTLOADER -> CRITICAL
            PartCategory.APPS -> SAFE
            PartCategory.OS_KERNEL, PartCategory.DRIVERS, PartCategory.DATA_UNKNOWN -> CAUTION
        }
    }
}

data class PartClassification(
    val category: PartCategory,
    val friendlyTitle: String,
    val summary: String,
    val risk: PartRisk
)

object PartClassifier {

    private const val SAMPLE_SIZE_BYTES = 64 * 1024 // 64 КБ

    private val UBOOT_MAGIC = byteArrayOf(0x27, 0x05, 0x19, 0x56)
    private val GPT_MAGIC = "EFI PART".toByteArray(StandardCharsets.US_ASCII)
    private val ANDROID_BOOT_MAGIC = "ANDROID!".toByteArray(StandardCharsets.US_ASCII)
    private val DTB_MAGIC = byteArrayOf(0xD0.toByte(), 0x0D, 0xFE.toByte(), 0xED.toByte())
    private val SQUASHFS_LE = "hsqs".toByteArray(StandardCharsets.US_ASCII)
    private val SQUASHFS_BE = "sqsh".toByteArray(StandardCharsets.US_ASCII)
    private val UBIFS_MAGIC = "UBI#".toByteArray(StandardCharsets.US_ASCII)
    private val ELF_MAGIC = byteArrayOf(0x7F, 'E'.code.toByte(), 'L'.code.toByte(), 'F'.code.toByte())
    private val ZIP_MAGIC = byteArrayOf('P'.code.toByte(), 'K'.code.toByte(), 0x03, 0x04)
    private val SPARSE_MAGIC = byteArrayOf(0x3A, 0xFF.toByte(), 0x26, 0xED.toByte())
    private val QNX_IFS_LE = byteArrayOf(0xEB.toByte(), 0x7E, 0xFF.toByte(), 0x00)
    private val QNX_IFS_BE = byteArrayOf(0x00, 0xFF.toByte(), 0x7E, 0xEB.toByte())
    private val QNX6_LE = byteArrayOf(0x22, 0x11, 0x19, 0x68)
    private val QNX6_BE = byteArrayOf(0x68, 0x19, 0x11, 0x22)

    fun classifyFromFile(
        raf: RandomAccessFile,
        offset: Long,
        partSize: Long,
        partName: String = "",
        isZipHint: Boolean = false
    ): PartClassification {
        val fileLen = raf.length()
        if (offset < 0L || offset >= fileLen || partSize <= 0L) {
            return PartClassification(
                category = PartCategory.DATA_UNKNOWN,
                friendlyTitle = "Служебный / пустой блок",
                summary = "Диапазон данных отсутствует или выходит за пределы образа.",
                risk = PartRisk.CAUTION
            )
        }

        // Проверяем, является ли секция ZIP-архивом
        val header4 = ByteArray(4)
        raf.seek(offset)
        val hdrRead = raf.read(header4)
        val looksLikeZip = isZipHint ||
            partName.endsWith(".zip", ignoreCase = true) ||
            (hdrRead == 4 && header4.contentEquals(ZIP_MAGIC))

        if (looksLikeZip) {
            val entries = runCatching { ZipSectionReader.listEntries(raf, offset, partSize) }
                .getOrDefault(emptyList())
            if (entries.isNotEmpty()) {
                return classifyZipEntries(entries)
            }
        }

        val toRead = minOf(SAMPLE_SIZE_BYTES.toLong(), partSize, fileLen - offset).toInt()
        if (toRead <= 0) {
            return PartClassification(
                category = PartCategory.DATA_UNKNOWN,
                friendlyTitle = "Данные и параметры",
                summary = "Служебный бинарный раздел прошивки.",
                risk = PartRisk.CAUTION
            )
        }

        val sample = ByteArray(toRead)
        raf.seek(offset)
        var total = 0
        while (total < toRead) {
            val read = raf.read(sample, total, toRead - total)
            if (read <= 0) break
            total += read
        }

        if (total >= 3 && sample[0] == 0x1F.toByte() && sample[1] == 0x8B.toByte() && sample[2] == 0x08.toByte()) {
            val innerProbe = peekGzipPayloadSample(sample, total)
            if (innerProbe != null && innerProbe.isNotEmpty()) {
                val innerCls = classifySample(innerProbe, innerProbe.size, partName)
                if (innerCls.friendlyTitle != "Данные и конфигурация") {
                    return innerCls.copy(
                        summary = "Внутри GZIP: ${innerCls.friendlyTitle}. ${innerCls.summary}"
                    )
                }
            }
        }

        return classifySample(sample, total, partName)
    }

    fun classifyZipEntries(entries: List<ZipSectionEntry>): PartClassification {
        val names = entries.map { it.fileName.lowercase(Locale.US) }

        val isAndroidApk = names.any { n ->
            n == "androidmanifest.xml" || n == "classes.dex"
        }

        val hasSignatureOrCertFiles = !isAndroidApk && names.any { fullPath ->
            val base = fullPath.substringAfterLast('/')
            val ext = base.substringAfterLast('.', "")
            base == "cert" ||
                base == "sign" ||
                base.startsWith("cert.") ||
                base.startsWith("sign.") ||
                ext in setOf("sig", "pem", "crt", "cert", "p7b", "rsa")
        }
        val hasMetadataMarkers = names.any { n ->
            n.endsWith(".md5") || n.endsWith(".sha") || n.endsWith(".sha1") || n.endsWith(".sha256") ||
                n.contains("manifest") || n.contains("checksum") || n.contains("version")
        }
        val hasScriptOrMcu = names.any { n ->
            n.endsWith(".sh") || n.contains("updater-script") || n.contains("mcu") || n.contains("can")
        }
        val hasBootloaderMarkers = !isAndroidApk && names.any { n ->
            n.contains("u-boot") || n.contains("uboot") || n.contains("bootloader") ||
                n.contains("gpt") || n.contains("spl")
        }
        val hasOsImages = names.any { n ->
            n.contains("boot.img") || n.contains("system.img") || n.contains("recovery.img") ||
                n.contains("rootfs") || n.contains("super.img")
        }
        val hasDriverMarkers = names.any { n ->
            n.endsWith(".ko") || n.endsWith(".dtb") || n.contains("vendor") ||
                n.contains("wifi") || n.contains("bt_fw")
        }
        val hasAppOrMediaMarkers = isAndroidApk || names.any { n ->
            n.endsWith(".apk") || n.contains("bootanimation") || n.contains("/app/") ||
                n.endsWith(".png") || n.endsWith(".jpg") || n.endsWith(".bmp") || n.contains("logo") ||
                n.endsWith("/androidmanifest.xml") || n.endsWith("classes.dex")
        }

        val hasKanziAssets = names.any { it.endsWith(".kzb") }
        val hasQnxImages = names.any { n ->
            n.endsWith(".ifs") || n.endsWith(".qfs") ||
                n.contains("qnxifs") || n.contains("qnx4fs") || n.contains("qnx6") ||
                n.contains("ifs-qnx")
        }

        return when {
            isAndroidApk -> PartClassification(
                category = PartCategory.APPS,
                friendlyTitle = "Android-приложение (APK)",
                summary = "Установочный пакет Android (.apk): содержит AndroidManifest.xml / classes.dex (${entries.size} файл.).",
                risk = PartRisk.SAFE
            )
            hasSignatureOrCertFiles -> PartClassification(
                category = PartCategory.BOOTLOADER,
                friendlyTitle = "Цифровая подпись и сертификат",
                summary = "Содержит криптографическую подпись и сертификат производителя. Изменение прошивки без приватного ключа нарушит проверку подписи.",
                risk = PartRisk.CRITICAL
            )
            hasBootloaderMarkers -> PartClassification(
                category = PartCategory.BOOTLOADER,
                friendlyTitle = "Пакет загрузчика",
                summary = "Содержит образы загрузчика или разметки памяти. Некорректная замена опасна.",
                risk = PartRisk.CRITICAL
            )
            hasQnxImages -> PartClassification(
                category = PartCategory.OS_KERNEL,
                friendlyTitle = "QNX IFS / QFS",
                summary = "Образ файловой системы реального времени QNX (IFS Startup / QFS) (${entries.size} файл.).",
                risk = PartRisk.CAUTION
            )
            hasMetadataMarkers && !hasScriptOrMcu && !hasAppOrMediaMarkers && !hasKanziAssets -> PartClassification(
                category = PartCategory.DATA_UNKNOWN,
                friendlyTitle = "Метаданные и контрольные суммы",
                summary = "Содержит список файлов и контрольные суммы. Магнитола сверяет их перед началом прошивки.",
                risk = PartRisk.CAUTION
            )
            hasScriptOrMcu -> PartClassification(
                category = PartCategory.DRIVERS,
                friendlyTitle = "Скрипты обновления / прошивка MCU",
                summary = "Сценарии установки (.sh / updater-script) и микропрограмма контроллера MCU / CAN-шины.",
                risk = PartRisk.CAUTION
            )
            hasOsImages -> PartClassification(
                category = PartCategory.OS_KERNEL,
                friendlyTitle = "Ядро и система (OS)",
                summary = "Архив с образами ядра, восстановления или корневой системы Android/Linux.",
                risk = PartRisk.CAUTION
            )
            hasDriverMarkers -> PartClassification(
                category = PartCategory.DRIVERS,
                friendlyTitle = "Драйвера и железо",
                summary = "Содержит модули ядра (.ko), DTB или прошивки периферийных контроллеров.",
                risk = PartRisk.CAUTION
            )
            hasKanziAssets -> PartClassification(
                category = PartCategory.APPS,
                friendlyTitle = "Kanzi Binary (.kzb)",
                summary = "Скомпилированные пакеты 3D/HMI интерфейса Rightware Kanzi Studio (${entries.size} файл.).",
                risk = PartRisk.SAFE
            )
            hasAppOrMediaMarkers -> PartClassification(
                category = PartCategory.APPS,
                friendlyTitle = "Программы и оформление",
                summary = "Приложения Android (.apk), анимация загрузки (bootanimation) и графические ресурсы.",
                risk = PartRisk.SAFE
            )
            hasMetadataMarkers -> PartClassification(
                category = PartCategory.DATA_UNKNOWN,
                friendlyTitle = "Метаданные и контрольные суммы",
                summary = "Содержит манифесты, версии и контрольные суммы для проверки пакета обновления.",
                risk = PartRisk.CAUTION
            )
            else -> PartClassification(
                category = PartCategory.DATA_UNKNOWN,
                friendlyTitle = "Архив данных (${entries.size} файл.)",
                summary = "Вложенный ZIP-пакет прошивки. Откройте «Содержимое», чтобы просмотреть файлы.",
                risk = PartRisk.CAUTION
            )
        }
    }

    fun classifySample(sample: ByteArray, length: Int, partName: String = ""): PartClassification {
        if (length <= 0) {
            return PartClassification(
                category = PartCategory.DATA_UNKNOWN,
                friendlyTitle = "Данные и конфигурация",
                summary = "Служебный бинарный блок прошивки.",
                risk = PartRisk.CAUTION
            )
        }

        val hasUBoot = containsBytes(sample, length, UBOOT_MAGIC, maxScan = minOf(length, 4096))
        val hasGpt = containsBytes(sample, length, GPT_MAGIC, maxScan = minOf(length, 4096))
        val hasAndroidBoot = containsBytes(sample, length, ANDROID_BOOT_MAGIC, maxScan = minOf(length, 4096))
        val hasDtb = containsBytes(sample, length, DTB_MAGIC, maxScan = minOf(length, 8192))
        val hasSquashFs = containsBytes(sample, length, SQUASHFS_LE, maxScan = minOf(length, 4096)) ||
            containsBytes(sample, length, SQUASHFS_BE, maxScan = minOf(length, 4096))
        val hasUbifs = containsBytes(sample, length, UBIFS_MAGIC, maxScan = minOf(length, 4096))
        val hasSparse = containsBytes(sample, length, SPARSE_MAGIC, maxScan = minOf(length, 4096))
        val hasExt4 = hasExt4Superblock(sample, length)
        val hasQnxIfs = containsBytes(sample, length, QNX_IFS_LE, maxScan = minOf(length, 4096)) ||
            containsBytes(sample, length, QNX_IFS_BE, maxScan = minOf(length, 4096))
        val hasQnx6 = containsBytes(sample, length, QNX6_LE, maxScan = minOf(length, 16384)) ||
            containsBytes(sample, length, QNX6_BE, maxScan = minOf(length, 16384))
        val hasKzb = hasKanziHeader(sample, length, maxScan = minOf(length, 4096))
        val hasElf = startsWithBytes(sample, length, ELF_MAGIC) ||
            containsBytes(sample, length, ELF_MAGIC, maxScan = minOf(length, 1024))
        val hasZip = startsWithBytes(sample, length, ZIP_MAGIC)

        val asciiLower = extractAsciiLower(sample, length)
        val nameLower = partName.lowercase(Locale.US)

        // 1. BOOTLOADER / Подпись (Критично)
        if (hasUBoot) {
            return PartClassification(
                category = PartCategory.BOOTLOADER,
                friendlyTitle = "Загрузчик U-Boot",
                summary = "Отвечает за первичный запуск платы и передачу управления ОС. Ошибка приведёт к «кирпичу».",
                risk = PartRisk.CRITICAL
            )
        }
        if (hasGpt) {
            return PartClassification(
                category = PartCategory.BOOTLOADER,
                friendlyTitle = "Таблица разделов (GPT)",
                summary = "Определяет разметку внутренней памяти устройства. Повреждение нарушит загрузку.",
                risk = PartRisk.CRITICAL
            )
        }
        if (
            containsAny(asciiLower, "u-boot", "fastboot", "little kernel", "lk_boot") ||
            containsWord(asciiLower, "spl") ||
            containsWord(asciiLower, "lk") ||
            containsAny(nameLower, "uboot", "u_boot", "bootloader", "gpt", "spl", "fastboot", "lk")
        ) {
            return PartClassification(
                category = PartCategory.BOOTLOADER,
                friendlyTitle = "Загрузчик системы",
                summary = "Низкоуровневый загрузчик (SPL / Fastboot / LK). Критичен для запуска магнитолы.",
                risk = PartRisk.CRITICAL
            )
        }

        // Цифровые подписи / сертификаты в бинарнике -> Критично (Загрузчик / Подпись)
        if (containsAny(asciiLower, ".sig", ".crt", ".pem", "-----begin certificate", "-----begin rsa")) {
            return PartClassification(
                category = PartCategory.BOOTLOADER,
                friendlyTitle = "Цифровая подпись и сертификат",
                summary = "Содержит криптографическую подпись и сертификат производителя. Изменение прошивки без приватного ключа нарушит проверку подписи.",
                risk = PartRisk.CRITICAL
            )
        }

        // 2. OS / KERNEL (Осторожно)
        if (hasQnxIfs) {
            return PartClassification(
                category = PartCategory.OS_KERNEL,
                friendlyTitle = "QNX IFS Startup",
                summary = "Сигнатура 0x00FF7EEB (QNX Image File System) — загрузочный образ ОС реального времени QNX.",
                risk = PartRisk.CAUTION
            )
        }
        if (hasQnx6 || containsAny(asciiLower, "qnxifs", "qnx4fs", "qnx6") ||
            containsAny(nameLower, "qnx", "ifs", "qfs")
        ) {
            return PartClassification(
                category = PartCategory.OS_KERNEL,
                friendlyTitle = "QNX IFS / QFS",
                summary = if (hasQnx6) {
                    "Сигнатура 0x68191122 (QNX6 Power-Safe FS) — файловая система и разделы QNX."
                } else {
                    "Образ/раздел файловой системы реального времени QNX (IFS / QFS)."
                },
                risk = PartRisk.CAUTION
            )
        }
        if (hasAndroidBoot) {
            val isRec = asciiLower.contains("recovery") || nameLower.contains("recovery")
            return PartClassification(
                category = PartCategory.OS_KERNEL,
                friendlyTitle = if (isRec) "Образ восстановления (Recovery)" else "Ядро и система (boot.img)",
                summary = if (isRec) {
                    "Режим аварийного восстановления и установки обновлений Android."
                } else {
                    "Содержит ядро Linux/Android и стартовый ramdisk для запуска системы."
                },
                risk = PartRisk.CAUTION
            )
        }
        if (containsAny(asciiLower, "linux version", "init.rc", "system.img", "build.prop")) {
            return PartClassification(
                category = PartCategory.OS_KERNEL,
                friendlyTitle = "Ядро и система (OS)",
                summary = "Компоненты операционной системы Android/Linux, службы запуска и системные параметры.",
                risk = PartRisk.CAUTION
            )
        }

        val hasOsPaths = containsAny(asciiLower, "/system", "/etc/", "/bin/", "build.prop")
        val hasDriverMarkers = hasDtb || containsAny(
            asciiLower,
            ".ko",
            "/vendor",
            "/lib/modules",
            "canbus",
            "bt_fw",
            "wifi",
            "mcu"
        ) || containsAny(nameLower, "dtb", "vendor", "driver", "mcu", "canbus", "wifi", "bt_fw")

        val hasAppMarkers = containsAny(
            asciiLower,
            ".apk",
            "androidmanifest.xml",
            "classes.dex",
            "/app/",
            "/priv-app/"
        ) || containsAny(nameLower, "app", "apk", "priv_app", "logo", "bootanimation")

        // 3. APPS / Графика (Безопасно)
        if (hasKzb || nameLower.endsWith(".kzb")) {
            return PartClassification(
                category = PartCategory.APPS,
                friendlyTitle = "Kanzi Binary (.kzb)",
                summary = "Заголовок Kanzi Studio (KZB) — скомпилированный пакет 3D/HMI интерфейса Rightware Kanzi.",
                risk = PartRisk.SAFE
            )
        }
        if (hasAppMarkers) {
            return PartClassification(
                category = PartCategory.APPS,
                friendlyTitle = "Приложения и графика",
                summary = if (hasZip || asciiLower.contains("androidmanifest.xml")) {
                    "Пакет приложений Android (.apk) или пользовательских программ интерфейса."
                } else {
                    "Программы, иконки и визуальные ресурсы пользовательского уровня."
                },
                risk = PartRisk.SAFE
            )
        }

        // 4. DRIVERS (Осторожно)
        if (hasDtb || hasDriverMarkers) {
            return PartClassification(
                category = PartCategory.DRIVERS,
                friendlyTitle = "Драйвера и железо",
                summary = when {
                    hasDtb -> "Таблица оборудования (Device Tree Blob) для инициализации экрана, звука и портов."
                    asciiLower.contains("mcu") || asciiLower.contains("canbus") ->
                        "Прошивка контроллера MCU / CAN-адаптера автомобиля (кнопки руля, климат, питание)."
                    asciiLower.contains("wifi") || asciiLower.contains("bt_fw") ->
                        "Микропрограммы и драйвера беспроводных модулей Wi-Fi и Bluetooth."
                    else -> "Модули ядра (.ko) и драйвера аппаратных компонентов (/vendor)."
                },
                risk = PartRisk.CAUTION
            )
        }

        // 5. Файловые системы ОС (SquashFS / EXT4 / UBIFS / Sparse)
        if (hasSquashFs || hasExt4 || hasUbifs || hasSparse) {
            val fsName = when {
                hasSparse -> "Android Sparse"
                hasSquashFs -> "SquashFS"
                hasExt4 -> "EXT4"
                else -> "UBIFS"
            }
            return PartClassification(
                category = PartCategory.OS_KERNEL,
                friendlyTitle = "Ядро и система ($fsName)",
                summary = when {
                    hasSparse -> "Сжатый образ системного раздела Android (system / vendor / userdata)."
                    hasOsPaths -> "Образ корневой файловой системы ОС ($fsName) с каталогами /system, /etc и /bin."
                    else -> "Образ файловой системы ($fsName) с системными файлами прошивки."
                },
                risk = PartRisk.CAUTION
            )
        }

        // 6. Пользовательские ELF-бинарники -> APPS (Безопасно)
        if (hasElf) {
            return PartClassification(
                category = PartCategory.APPS,
                friendlyTitle = "Программы и утилиты (ELF)",
                summary = "Исполняемый бинарник пользовательского уровня (приложение или сервис).",
                risk = PartRisk.SAFE
            )
        }

        if (hasOsPaths) {
            return PartClassification(
                category = PartCategory.OS_KERNEL,
                friendlyTitle = "Ядро и система (OS)",
                summary = "Системные каталоги и конфигурационные файлы операционной системы.",
                risk = PartRisk.CAUTION
            )
        }

        if (containsAny(asciiLower, "png", "jfif", "bmp", "bootanimation", "splash")) {
            return PartClassification(
                category = PartCategory.APPS,
                friendlyTitle = "Графика и заставка",
                summary = "Логотип загрузки, картинки и элементы оформления интерфейса.",
                risk = PartRisk.SAFE
            )
        }

        if (length >= 3 && sample[0] == 0x1F.toByte() && sample[1] == 0x8B.toByte() && sample[2] == 0x08.toByte()) {
            return PartClassification(
                category = PartCategory.DATA_UNKNOWN,
                friendlyTitle = "Сжатый архив (GZIP)",
                summary = "Сжатый поток GZIP / TAR.GZ. Откройте «Содержимое» или экспортируйте для просмотра файлов.",
                risk = PartRisk.CAUTION
            )
        }

        return PartClassification(
            category = PartCategory.DATA_UNKNOWN,
            friendlyTitle = "Данные и конфигурация",
            summary = "Вспомогательный бинарный раздел или пользовательские настройки.",
            risk = PartRisk.CAUTION
        )
    }

    private fun hasExt4Superblock(sample: ByteArray, length: Int): Boolean {
        val magicOffset = 0x438
        if (length <= magicOffset + 1) return false
        return sample[magicOffset] == 0x53.toByte() && sample[magicOffset + 1] == 0xEF.toByte()
    }

    private fun startsWithBytes(data: ByteArray, length: Int, pattern: ByteArray): Boolean {
        if (length < pattern.size) return false
        for (i in pattern.indices) {
            if (data[i] != pattern[i]) return false
        }
        return true
    }

    private fun containsBytes(data: ByteArray, length: Int, pattern: ByteArray, maxScan: Int = length): Boolean {
        val scanLimit = minOf(length, maxScan)
        if (pattern.isEmpty() || scanLimit < pattern.size) return false
        val limit = scanLimit - pattern.size
        outer@ for (i in 0..limit) {
            for (j in pattern.indices) {
                if (data[i + j] != pattern[j]) continue@outer
            }
            return true
        }
        return false
    }

    private fun extractAsciiLower(sample: ByteArray, length: Int): String {
        val sb = StringBuilder(length)
        var prevSpace = true
        for (i in 0 until length) {
            val v = sample[i].toInt() and 0xFF
            if (v in 0x20..0x7E) {
                sb.append(v.toChar().lowercaseChar())
                prevSpace = false
            } else if (!prevSpace) {
                sb.append(' ')
                prevSpace = true
            }
        }
        return sb.toString()
    }

    private fun hasKanziHeader(data: ByteArray, length: Int, maxScan: Int = length): Boolean {
        val scanLimit = minOf(length, maxScan)
        if (scanLimit < 4) return false
        for (i in 0..(scanLimit - 4)) {
            if (data[i] == 'K'.code.toByte() &&
                data[i + 1] == 'Z'.code.toByte() &&
                data[i + 2] == 'B'.code.toByte()
            ) {
                val fourth = data[i + 3].toInt() and 0xFF
                if (fourth in 0x00..0x0F || fourth == 'F'.code) return true
            }
        }
        return false
    }

    private fun peekGzipPayloadSample(sample: ByteArray, length: Int): ByteArray? {
        return runCatching {
            GZIPInputStream(ByteArrayInputStream(sample, 0, length), 4096).use { gz ->
                val out = ByteArray(16 * 1024)
                var total = 0
                while (total < out.size) {
                    val r = gz.read(out, total, out.size - total)
                    if (r <= 0) break
                    total += r
                }
                if (total > 0) out.copyOf(total) else null
            }
        }.getOrNull()
    }

    private fun containsAny(text: String, vararg tokens: String): Boolean =
        tokens.any { text.contains(it) }

    private fun containsWord(text: String, word: String): Boolean {
        var idx = text.indexOf(word)
        while (idx != -1) {
            val beforeOk = idx == 0 || !text[idx - 1].isLetterOrDigit()
            val end = idx + word.length
            val afterOk = end >= text.length || !text[end].isLetterOrDigit()
            if (beforeOk && afterOk) return true
            idx = text.indexOf(word, idx + 1)
        }
        return false
    }
}
