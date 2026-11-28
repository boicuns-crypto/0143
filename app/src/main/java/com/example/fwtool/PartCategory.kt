package com.example.fwtool

import java.io.RandomAccessFile
import java.nio.charset.StandardCharsets
import java.util.Locale

enum class PartCategory(
    val displayName: String,
    val shortLabel: String
) {
    BOOTLOADER("Загрузчик", "Загрузчик"),
    OS_KERNEL("OS / Система", "OS"),
    DRIVERS("Драйвера", "Драйвера"),
    APPS("Программы", "Программы"),
    DATA_UNKNOWN("Данные / Прочее", "Данные");

    companion object {
        fun fromNameOrDefault(raw: String?): PartCategory =
            entries.firstOrNull { it.name.equals(raw, ignoreCase = true) } ?: DATA_UNKNOWN
    }
}

data class PartClassification(
    val category: PartCategory,
    val summary: String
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

    fun classifyFromFile(
        raf: RandomAccessFile,
        offset: Long,
        partSize: Long,
        partName: String = ""
    ): PartClassification {
        val fileLen = raf.length()
        if (offset < 0L || offset >= fileLen || partSize <= 0L) {
            return PartClassification(PartCategory.DATA_UNKNOWN, "Пустой или некорректный диапазон")
        }
        val toRead = minOf(SAMPLE_SIZE_BYTES.toLong(), partSize, fileLen - offset).toInt()
        if (toRead <= 0) {
            return PartClassification(PartCategory.DATA_UNKNOWN, "Неизвестные бинарные данные")
        }

        val sample = ByteArray(toRead)
        raf.seek(offset)
        var total = 0
        while (total < toRead) {
            val read = raf.read(sample, total, toRead - total)
            if (read <= 0) break
            total += read
        }

        return classifySample(sample, total, partName)
    }

    fun classifySample(sample: ByteArray, length: Int, partName: String = ""): PartClassification {
        if (length <= 0) {
            return PartClassification(PartCategory.DATA_UNKNOWN, "Неизвестные бинарные данные")
        }

        val hasUBoot = containsBytes(sample, length, UBOOT_MAGIC, maxScan = minOf(length, 4096))
        val hasGpt = containsBytes(sample, length, GPT_MAGIC, maxScan = minOf(length, 4096))
        val hasAndroidBoot = containsBytes(sample, length, ANDROID_BOOT_MAGIC, maxScan = minOf(length, 4096))
        val hasDtb = containsBytes(sample, length, DTB_MAGIC, maxScan = minOf(length, 8192))
        val hasSquashFs = containsBytes(sample, length, SQUASHFS_LE, maxScan = minOf(length, 4096)) ||
            containsBytes(sample, length, SQUASHFS_BE, maxScan = minOf(length, 4096))
        val hasUbifs = containsBytes(sample, length, UBIFS_MAGIC, maxScan = minOf(length, 4096))
        val hasExt4 = hasExt4Superblock(sample, length)
        val hasElf = startsWithBytes(sample, length, ELF_MAGIC) ||
            containsBytes(sample, length, ELF_MAGIC, maxScan = minOf(length, 1024))
        val hasZip = startsWithBytes(sample, length, ZIP_MAGIC)

        val asciiLower = extractAsciiLower(sample, length)
        val nameLower = partName.lowercase(Locale.US)

        // 1. BOOTLOADER
        if (hasUBoot) {
            return PartClassification(PartCategory.BOOTLOADER, "Загрузчик U-Boot (uImage)")
        }
        if (hasGpt) {
            return PartClassification(PartCategory.BOOTLOADER, "Таблица разделов GPT (EFI PART)")
        }
        if (
            containsAny(asciiLower, "u-boot", "fastboot", "little kernel", "lk_boot") ||
            containsWord(asciiLower, "spl") ||
            containsWord(asciiLower, "lk") ||
            containsAny(nameLower, "uboot", "u_boot", "bootloader", "gpt", "spl", "fastboot", "lk")
        ) {
            val detail = when {
                asciiLower.contains("fastboot") || nameLower.contains("fastboot") -> "Загрузчик Fastboot"
                asciiLower.contains("u-boot") || nameLower.contains("uboot") -> "Загрузчик U-Boot / SPL"
                else -> "Загрузчик SPL / LK"
            }
            return PartClassification(PartCategory.BOOTLOADER, detail)
        }

        // 2. OS / KERNEL
        if (hasAndroidBoot) {
            val detail = if (asciiLower.contains("recovery") || nameLower.contains("recovery")) {
                "Образ восстановления Android (recovery.img)"
            } else {
                "Ядро Android / boot.img"
            }
            return PartClassification(PartCategory.OS_KERNEL, detail)
        }
        if (containsAny(asciiLower, "linux version", "init.rc", "system.img", "build.prop")) {
            val detail = when {
                asciiLower.contains("linux version") -> "Ядро Linux / boot-образ"
                asciiLower.contains("build.prop") || asciiLower.contains("system.img") -> "Системный раздел Android (system)"
                else -> "Системная конфигурация ОС (init.rc)"
            }
            return PartClassification(PartCategory.OS_KERNEL, detail)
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
        ) || containsAny(nameLower, "app", "apk", "priv_app")

        // 3. APPS (явные Android-приложения / пакеты)
        if (hasAppMarkers) {
            val detail = when {
                hasZip || asciiLower.contains("androidmanifest.xml") || asciiLower.contains("classes.dex") ->
                    "Пакет приложения Android (APK / DEX)"
                asciiLower.contains("/priv-app/") -> "Системные приложения (/priv-app/)"
                else -> "Пользовательские программы (/app/, .apk)"
            }
            return PartClassification(PartCategory.APPS, detail)
        }

        // 4. DRIVERS
        if (hasDtb) {
            return PartClassification(PartCategory.DRIVERS, "Device Tree Blob (DTB) / описание железа")
        }
        if (hasDriverMarkers) {
            val detail = when {
                asciiLower.contains("/vendor") || asciiLower.contains("/lib/modules") || asciiLower.contains(".ko") ->
                    "Модули ядра и драйвера (vendor / .ko)"
                asciiLower.contains("mcu") || asciiLower.contains("canbus") ->
                    "Прошивка контроллера MCU / CAN-bus"
                asciiLower.contains("wifi") || asciiLower.contains("bt_fw") ->
                    "Драйвера и прошивка Wi-Fi / Bluetooth"
                else -> "Драйвера и аппаратные модули"
            }
            return PartClassification(PartCategory.DRIVERS, detail)
        }

        // 5. Файловые системы ОС (SquashFS / EXT4 / UBIFS)
        if (hasSquashFs || hasExt4 || hasUbifs) {
            val fsName = when {
                hasSquashFs -> "SquashFS"
                hasExt4 -> "EXT4"
                else -> "UBIFS"
            }
            val detail = if (hasOsPaths) {
                "Файловая система ОС $fsName (/system, /etc, /bin)"
            } else {
                "Образ файловой системы ОС ($fsName)"
            }
            return PartClassification(PartCategory.OS_KERNEL, detail)
        }

        // 6. Пользовательские ELF-бинарники -> APPS
        if (hasElf) {
            return PartClassification(PartCategory.APPS, "Исполняемый ELF-бинарник (user-space)")
        }

        if (hasOsPaths) {
            return PartClassification(PartCategory.OS_KERNEL, "Системные файлы ОС (/system, /etc, /bin)")
        }

        return PartClassification(PartCategory.DATA_UNKNOWN, "Пользовательские данные / прочий раздел")
    }

    private fun hasExt4Superblock(sample: ByteArray, length: Int): Boolean {
        // В EXT2/3/4 магическое число 0xEF53 (LE: 0x53 0xEF) лежит по смещению 1024 + 0x38 = 0x438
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
