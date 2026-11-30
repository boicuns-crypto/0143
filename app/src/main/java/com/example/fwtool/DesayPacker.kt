package com.example.fwtool

import android.content.Context
import org.json.JSONObject
import java.io.ByteArrayInputStream
import java.io.File
import java.io.RandomAccessFile
import java.math.BigInteger
import java.nio.charset.StandardCharsets
import java.security.KeyFactory
import java.security.MessageDigest
import java.security.PrivateKey
import java.security.PublicKey
import java.security.Signature
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.security.interfaces.RSAPrivateCrtKey
import java.security.interfaces.RSAPrivateKey
import java.security.interfaces.RSAPublicKey
import java.security.spec.PKCS8EncodedKeySpec
import java.security.spec.RSAPublicKeySpec
import java.security.spec.X509EncodedKeySpec
import java.util.Base64
import java.util.Locale
import java.util.zip.Adler32
import java.util.zip.CRC32
import javax.crypto.Cipher

enum class DesaSignedTarget(val id: String, val displayName: String) {
    PART_3_ZIP("part_3_zip", "desa_part_3.zip целиком"),
    PAYLOAD_BIN_IN_PART_3("payload_bin", "payload.bin внутри desa_part_3.zip"),
    PARTS_1_TO_4("parts_1_to_4", "Все секции desa_part_1..4 подряд"),
    BODY_FROM_0X60("body_0x0060", "Весь образ от 0x0060 до конца")
}

data class DesaSignatureReport(
    val hasPart0Signature: Boolean,
    val isAospTestkey: Boolean,
    val certStatusLabel: String,
    val certFingerprintSha256: String? = null,
    val certSubject: String? = null,
    val extractedSignSha256Hex: String? = null,
    val matchedTarget: DesaSignedTarget? = null,
    val targetStatusLabel: String = "",
    val signUpdated: Boolean = false,
    val needsTestkeyPrivateKeyImport: Boolean = false,
    val statusBanner: String? = null,
    val diagnosticMessage: String = ""
)

object DesayPacker {

    const val AOSP_TESTKEY_CERT_SHA256 =
        "a40da80a59d170caa950cf15c18c454d47a39b26989d8b640ecd745ba71bf5dc"
    const val AOSP_TESTKEY_CERT_SHA1 =
        "61ed377e85d386a8dfee6b864bd85b0bfaa5af81"

    private const val DESA_HEADER_SIZE = 12L
    private const val DESA_ENTRY_SIZE = 16L

    // EMSA-PKCS1-v1_5 DigestInfo ASN.1 prefixes
    private val DIGEST_INFO_SHA256_NULL = byteArrayOf(
        0x30, 0x31, 0x30, 0x0d, 0x06, 0x09,
        0x60, 0x86.toByte(), 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01,
        0x05, 0x00, 0x04, 0x20
    )
    private val DIGEST_INFO_SHA256_NO_NULL = byteArrayOf(
        0x30, 0x2f, 0x30, 0x0b, 0x06, 0x09,
        0x60, 0x86.toByte(), 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01,
        0x04, 0x20
    )
    private val DIGEST_INFO_SHA1_NULL = byteArrayOf(
        0x30, 0x21, 0x30, 0x09, 0x06, 0x05,
        0x2b, 0x0e, 0x03, 0x02, 0x1a,
        0x05, 0x00, 0x04, 0x14
    )

    internal enum class HeaderChecksumAlg(val displayName: String) {
        CRC32_STD("CRC32"),
        JAMCRC("JAMCRC"),
        CRC32_MPEG2("CRC-32/MPEG-2"),
        ADLER32("Adler32"),
        SUM_UINT8("Sum8"),
        SUM_UINT32_LE("Sum32-LE"),
        SUM_UINT32_BE("Sum32-BE")
    }

    internal enum class EndianMode(val shortLabel: String, val displayName: String) {
        LE("LE", "Little-Endian"),
        BE("BE", "Big-Endian")
    }

    private data class ChecksumMatch(
        val alg: HeaderChecksumAlg?,
        val startOffset: Int,
        val rangeLabel: String,
        val endian: EndianMode,
        val isBodyCrc32: Boolean
    )

    fun detectAndApplyDesaChecksum(
        origFile: File,
        targetRaf: RandomAccessFile,
        desaInfo: DesaInfo
    ): DesaCrcResult? {
        val tableEnd = DESA_HEADER_SIZE + desaInfo.partCount * DESA_ENTRY_SIZE
        if (tableEnd <= 0L || tableEnd > 65536L) return null
        if (origFile.length() < tableEnd + 4L || targetRaf.length() < tableEnd + 4L) return null

        val headerLen = tableEnd.toInt()
        val origSlice = ByteArray(headerLen + 4)
        RandomAccessFile(origFile, "r").use { origRaf ->
            origRaf.seek(0L)
            origRaf.readFully(origSlice)
        }

        val storedLe = readUInt32LE(origSlice, headerLen)
        val storedBe = readUInt32BE(origSlice, headerLen)
        val storedBytesHex = origSlice.sliceArray(headerLen until headerLen + 4)
            .joinToString(" ") { "%02X".format(Locale.US, it) }

        val candidateStarts = listOf(0x00, 0x04, 0x08, 0x0C, 0x10).filter { it < headerLen }
        var matched: ChecksumMatch? = null

        outer@ for (alg in HeaderChecksumAlg.entries) {
            for (start in candidateStarts) {
                val value = computeHeaderChecksum(alg, origSlice, start, headerLen)
                val rangeLabel = "0x%02X..0x%02X".format(Locale.US, start, headerLen - 1)
                if (value == storedLe) {
                    matched = ChecksumMatch(
                        alg = alg,
                        startOffset = start,
                        rangeLabel = rangeLabel,
                        endian = EndianMode.LE,
                        isBodyCrc32 = false
                    )
                    break@outer
                }
                if (value == storedBe) {
                    matched = ChecksumMatch(
                        alg = alg,
                        startOffset = start,
                        rangeLabel = rangeLabel,
                        endian = EndianMode.BE,
                        isBodyCrc32 = false
                    )
                    break@outer
                }
            }
        }

        val bodyStart = tableEnd + 4L
        var origBodyCrcDiagnostic: Long? = null

        if (matched == null && origFile.length() > bodyStart) {
            val origBodyCrc = RandomAccessFile(origFile, "r").use { origRaf ->
                computeStreamingCrc32(origRaf, bodyStart, origFile.length() - bodyStart)
            }
            origBodyCrcDiagnostic = origBodyCrc
            val bodyRangeLabel = "0x%04X..EOF".format(Locale.US, bodyStart)
            if (origBodyCrc == storedLe) {
                matched = ChecksumMatch(
                    alg = HeaderChecksumAlg.CRC32_STD,
                    startOffset = bodyStart.toInt(),
                    rangeLabel = bodyRangeLabel,
                    endian = EndianMode.LE,
                    isBodyCrc32 = true
                )
            } else if (origBodyCrc == storedBe) {
                matched = ChecksumMatch(
                    alg = HeaderChecksumAlg.CRC32_STD,
                    startOffset = bodyStart.toInt(),
                    rangeLabel = bodyRangeLabel,
                    endian = EndianMode.BE,
                    isBodyCrc32 = true
                )
            }
        }

        val origHeaderStdCrc = computeHeaderChecksum(HeaderChecksumAlg.CRC32_STD, origSlice, 0, headerLen)
        val origHeaderCrcHex = "0x%08X".format(Locale.US, origHeaderStdCrc)

        if (matched == null) {
            val bodyDiag = origBodyCrcDiagnostic?.let {
                ", CRC32(0x%04X..EOF)=0x%08X".format(Locale.US, bodyStart, it)
            }.orEmpty()
            val warn = ("Предупреждение DESA: не удалось подобрать алгоритм контрольной суммы в 0x%04X " +
                "(в original.bin: %s; CRC32(0x00..0x%02X)=%s%s). Перебраны CRC32, JAMCRC, CRC-32/MPEG-2, " +
                "Adler32, Sum8/Sum32 LE/BE по диапазонам 0x00..0x%02X, 0x04..0x%02X, 0x08..0x%02X, 0x0C..0x%02X, 0x10..0x%02X. " +
                "Поле 0x%04X оставлено без изменений.").format(
                Locale.US,
                tableEnd,
                storedBytesHex,
                headerLen - 1,
                origHeaderCrcHex,
                bodyDiag,
                headerLen - 1,
                headerLen - 1,
                headerLen - 1,
                headerLen - 1,
                headerLen - 1,
                tableEnd
            )
            return DesaCrcResult(
                checkedOffset = tableEnd,
                crcUpdated = false,
                endian = null,
                origComputedHex = origHeaderCrcHex,
                origStoredHex = storedBytesHex,
                newWrittenHex = null,
                warningMessage = warn,
                formulaLog = null
            )
        }

        val newChecksum: Long = if (matched.isBodyCrc32) {
            val targetLen = targetRaf.length()
            if (targetLen > bodyStart) {
                computeStreamingCrc32(targetRaf, bodyStart, targetLen - bodyStart)
            } else {
                0L
            }
        } else {
            val targetHeader = ByteArray(headerLen)
            targetRaf.seek(0L)
            targetRaf.readFully(targetHeader)
            val alg = requireNotNull(matched.alg)
            computeHeaderChecksum(alg, targetHeader, matched.startOffset, headerLen)
        }

        val u32Buf = ByteArray(4)
        if (matched.endian == EndianMode.LE) {
            writeUInt32LE(u32Buf, newChecksum)
        } else {
            writeUInt32BE(u32Buf, newChecksum)
        }
        targetRaf.seek(tableEnd)
        targetRaf.write(u32Buf)

        val formulaName = matched.alg?.displayName ?: "CRC32"
        val formulaLog = "[OK] Найден алгоритм DESA CRC: $formulaName(${matched.rangeLabel}) ${matched.endian.displayName}"
        val origMatchedValue = if (matched.endian == EndianMode.LE) storedLe else storedBe

        return DesaCrcResult(
            checkedOffset = tableEnd,
            crcUpdated = true,
            endian = matched.endian.shortLabel,
            origComputedHex = "0x%08X".format(Locale.US, origMatchedValue),
            origStoredHex = storedBytesHex,
            newWrittenHex = "0x%08X".format(Locale.US, newChecksum),
            warningMessage = null,
            formulaLog = formulaLog
        )
    }

    internal fun computeHeaderChecksum(
        alg: HeaderChecksumAlg,
        buf: ByteArray,
        start: Int,
        end: Int
    ): Long {
        val safeStart = start.coerceIn(0, buf.size)
        val safeEnd = end.coerceIn(safeStart, buf.size)
        val len = safeEnd - safeStart
        return when (alg) {
            HeaderChecksumAlg.CRC32_STD -> {
                CRC32().apply { update(buf, safeStart, len) }.value and 0xFFFFFFFFL
            }
            HeaderChecksumAlg.JAMCRC -> {
                val c = CRC32().apply { update(buf, safeStart, len) }.value
                (c xor 0xFFFFFFFFL) and 0xFFFFFFFFL
            }
            HeaderChecksumAlg.CRC32_MPEG2 -> {
                computeCrc32Mpeg2(buf, safeStart, safeEnd)
            }
            HeaderChecksumAlg.ADLER32 -> {
                Adler32().apply { update(buf, safeStart, len) }.value and 0xFFFFFFFFL
            }
            HeaderChecksumAlg.SUM_UINT8 -> {
                var sum = 0L
                for (i in safeStart until safeEnd) {
                    sum = (sum + (buf[i].toLong() and 0xFFL)) and 0xFFFFFFFFL
                }
                sum
            }
            HeaderChecksumAlg.SUM_UINT32_LE -> {
                var sum = 0L
                var i = safeStart
                while (i + 4 <= safeEnd) {
                    sum = (sum + readUInt32LE(buf, i)) and 0xFFFFFFFFL
                    i += 4
                }
                if (i < safeEnd) {
                    var remWord = 0L
                    var shift = 0
                    while (i < safeEnd) {
                        remWord = remWord or ((buf[i].toLong() and 0xFFL) shl shift)
                        shift += 8
                        i++
                    }
                    sum = (sum + remWord) and 0xFFFFFFFFL
                }
                sum
            }
            HeaderChecksumAlg.SUM_UINT32_BE -> {
                var sum = 0L
                var i = safeStart
                while (i + 4 <= safeEnd) {
                    sum = (sum + readUInt32BE(buf, i)) and 0xFFFFFFFFL
                    i += 4
                }
                if (i < safeEnd) {
                    var remWord = 0L
                    while (i < safeEnd) {
                        remWord = (remWord shl 8) or (buf[i].toLong() and 0xFFL)
                        i++
                    }
                    sum = (sum + remWord) and 0xFFFFFFFFL
                }
                sum
            }
        }
    }

    fun computeCrc32Mpeg2(buf: ByteArray, start: Int = 0, end: Int = buf.size): Long {
        var crc = 0xFFFFFFFFL
        for (i in start until end) {
            crc = crc xor ((buf[i].toLong() and 0xFFL) shl 24)
            for (bit in 0 until 8) {
                crc = if ((crc and 0x80000000L) != 0L) {
                    ((crc shl 1) xor 0x04C11DB7L) and 0xFFFFFFFFL
                } else {
                    (crc shl 1) and 0xFFFFFFFFL
                }
            }
        }
        return crc and 0xFFFFFFFFL
    }

    private fun computeStreamingCrc32(
        raf: RandomAccessFile,
        offset: Long,
        length: Long
    ): Long {
        val crc = CRC32()
        val buffer = ByteArray(FirmwareEngine.STREAM_BUFFER_SIZE)
        raf.seek(offset)
        var remaining = length
        while (remaining > 0L) {
            val toRead = minOf(remaining, buffer.size.toLong()).toInt()
            val read = raf.read(buffer, 0, toRead)
            if (read <= 0) break
            crc.update(buffer, 0, read)
            remaining -= read.toLong()
        }
        return crc.value and 0xFFFFFFFFL
    }

    // =========================================================================
    // Диагностика и переподпись desa_part_0.zip (cert / sign)
    // =========================================================================

    fun inspectAndUpdateDesaSignature(
        context: Context?,
        origFile: File,
        partsDir: File,
        desaInfo: DesaInfo,
        manifestParts: List<ManifestPart>? = null,
        overrideTestkeyPk8File: File? = null,
        extraTestkeyPublicModulus: BigInteger? = null
    ): DesaSignatureReport {
        val part0Desa = desaInfo.entries.firstOrNull { it.index == 0 }
        val part0Manifest = manifestParts?.firstOrNull { it.name == "desa_part_0.zip" }
        val part0File = File(partsDir, "desa_part_0.zip")

        val useExtractedPart0 = part0File.exists() && part0File.length() > 0L
        val part0Entries: List<ZipSectionEntry> = try {
            when {
                useExtractedPart0 -> ZipSectionReader.listEntriesFromPartFile(part0File)
                part0Desa != null && part0Desa.isZip -> RandomAccessFile(origFile, "r").use { raf ->
                    ZipSectionReader.listEntries(raf, part0Desa.offset, part0Desa.size)
                }
                part0Manifest != null -> RandomAccessFile(origFile, "r").use { raf ->
                    ZipSectionReader.listEntries(raf, part0Manifest.offset, part0Manifest.size)
                }
                else -> emptyList()
            }
        } catch (_: Throwable) {
            emptyList()
        }

        if (part0Entries.isEmpty()) {
            return DesaSignatureReport(
                hasPart0Signature = false,
                isAospTestkey = false,
                certStatusLabel = "Секция desa_part_0.zip не содержит ZIP-подпись",
                diagnosticMessage = "Файлы cert и sign в desa_part_0.zip не обнаружены."
            )
        }

        val certEntry = findEntryByBaseName(part0Entries, "cert")
        val signEntry = findEntryByBaseName(part0Entries, "sign")
        if (certEntry == null || signEntry == null) {
            return DesaSignatureReport(
                hasPart0Signature = false,
                isAospTestkey = false,
                certStatusLabel = "Файлы cert / sign не найдены в desa_part_0.zip",
                diagnosticMessage = "В desa_part_0.zip отсутствуют записи cert или sign."
            )
        }

        val srcFileForPart0 = if (useExtractedPart0) part0File else origFile
        val srcBaseOff = if (useExtractedPart0) 0L else (part0Desa?.offset ?: part0Manifest?.offset ?: 0L)
        val srcSecSize = if (useExtractedPart0) part0File.length() else (part0Desa?.size ?: part0Manifest?.size ?: 0L)

        val certBytes = readEntryBytes(srcFileForPart0, srcBaseOff, srcSecSize, certEntry, 64 * 1024)
        val signBytes = readEntryBytes(srcFileForPart0, srcBaseOff, srcSecSize, signEntry, 4096)

        val parsedCert = parseCertPublicKey(certBytes)
        if (parsedCert == null) {
            return DesaSignatureReport(
                hasPart0Signature = true,
                isAospTestkey = false,
                certStatusLabel = "Сертификат: неизвестный формат cert (${certBytes.size} Б)",
                diagnosticMessage = "Не удалось распарсить открытый ключ RSA из cert (${certBytes.size} байт)."
            )
        }

        val loadedPrivateKey = loadTestkeyPrivateKey(context, overrideTestkeyPk8File)
        val aospRefModulus = extraTestkeyPublicModulus
            ?: loadTestkeyCertModulus(context)

        val isAospByHash = parsedCert.x509Sha256Hex.equals(AOSP_TESTKEY_CERT_SHA256, ignoreCase = true) ||
            parsedCert.x509Sha1Hex.equals(AOSP_TESTKEY_CERT_SHA1, ignoreCase = true)
        val isAospByModulus = aospRefModulus != null && parsedCert.publicKey.modulus == aospRefModulus
        val isAospTestkey = isAospByHash || isAospByModulus

        val certStatusLabel = if (isAospTestkey) {
            "Сертификат: AOSP testkey (совпадает)"
        } else {
            "Сертификат: кастомный ключ производителя"
        }

        // Расшифровываем sign открытым ключом cert
        val rsaDecoded = decryptRsaRaw(signBytes, parsedCert.publicKey)
        val digestInfo = extractDigestFromPkcs1Block(rsaDecoded)
        val extractedSha256Hex = digestInfo?.sha256Hex

        // Считаем потоковые SHA-256 по original.bin для всех 4 вариантов цели подписи
        val buffer = ByteArray(FirmwareEngine.STREAM_BUFFER_SIZE)
        val origTargets = computeOriginalTargetHashes(origFile, desaInfo, buffer)

        var matchedTarget: DesaSignedTarget? = null
        if (extractedSha256Hex != null) {
            matchedTarget = origTargets.entries
                .firstOrNull { (_, hash) -> hash.equals(extractedSha256Hex, ignoreCase = true) }
                ?.key
        }

        // Если parts/desa_part_0.zip уже был изменён ранее, попробуем дополнительно сверить sign из original.bin
        if (matchedTarget == null && useExtractedPart0 && part0Desa != null) {
            val origPart0Entries = runCatching {
                RandomAccessFile(origFile, "r").use { raf ->
                    ZipSectionReader.listEntries(raf, part0Desa.offset, part0Desa.size)
                }
            }.getOrNull().orEmpty()
            val origSignEntry = findEntryByBaseName(origPart0Entries, "sign")
            if (origSignEntry != null) {
                val origSignBytes = runCatching {
                    readEntryBytes(origFile, part0Desa.offset, part0Desa.size, origSignEntry, 4096)
                }.getOrNull()
                if (origSignBytes != null) {
                    val origDec = decryptRsaRaw(origSignBytes, parsedCert.publicKey)
                    val origDigest = extractDigestFromPkcs1Block(origDec)
                    if (origDigest?.sha256Hex != null) {
                        matchedTarget = origTargets.entries
                            .firstOrNull { (_, hash) -> hash.equals(origDigest.sha256Hex, ignoreCase = true) }
                            ?.key
                    }
                }
            }
        }

        val targetStatusLabel = when {
            matchedTarget != null -> "Подписанный объект: ${matchedTarget.displayName}"
            digestInfo?.sha1Hex != null -> "Подписанный объект: используется SHA-1 (${digestInfo.sha1Hex.take(16)}…), цель не распознана"
            extractedSha256Hex != null -> "Подписанный объект: не совпал ни с одним из 4 кандидатов (SHA-256: ${extractedSha256Hex.take(16)}…)"
            else -> "Подпись sign (${signBytes.size} Б): структура PKCS#1 v1.5 не распознана"
        }

        // Пытаемся переподписать, если ключ — AOSP testkey, найден объект подписи и доступен testkey.pk8
        val privateKeyMatchesCert = (loadedPrivateKey as? RSAPrivateKey)?.modulus == parsedCert.publicKey.modulus
        val canSignDirectly = isAospTestkey &&
            matchedTarget != null &&
            matchedTarget != DesaSignedTarget.BODY_FROM_0X60 &&
            loadedPrivateKey != null &&
            privateKeyMatchesCert

        if (canSignDirectly && loadedPrivateKey != null && matchedTarget != null) {
            // Убедимся, что workspace/parts/desa_part_0.zip извлечён перед обновлением sign
            if (!part0File.exists() || part0File.length() == 0L) {
                val offset = part0Desa?.offset ?: part0Manifest?.offset
                val size = part0Desa?.size ?: part0Manifest?.size
                if (offset != null && size != null && size > 0L) {
                    partsDir.mkdirs()
                    extractSliceFromFile(origFile, offset, size, part0File, buffer)
                }
            }

            if (part0File.exists() && part0File.length() > 0L) {
                val newSignatureBytes = signTargetWithSha256Rsa(
                    target = matchedTarget,
                    privateKey = loadedPrivateKey,
                    origFile = origFile,
                    partsDir = partsDir,
                    desaInfo = desaInfo,
                    buffer = buffer
                )

                val verified = runCatching {
                    verifyTargetWithSha256Rsa(
                        target = matchedTarget,
                        publicKey = parsedCert.publicKey,
                        signatureBytes = newSignatureBytes,
                        origFile = origFile,
                        partsDir = partsDir,
                        desaInfo = desaInfo,
                        buffer = buffer
                    )
                }.getOrDefault(false)

                if (verified) {
                    ZipSectionReader.replaceOrAddEntryFromStream(
                        zipFile = part0File,
                        entryPath = signEntry.fileName,
                        input = ByteArrayInputStream(newSignatureBytes),
                        compressionMethodCode = null
                    )
                    val okBanner = "[OK] Подпись desa_part_0.zip (sign) успешно обновлена ключом testkey"
                    return DesaSignatureReport(
                        hasPart0Signature = true,
                        isAospTestkey = true,
                        certStatusLabel = certStatusLabel,
                        certFingerprintSha256 = parsedCert.x509Sha256Hex,
                        certSubject = parsedCert.subject,
                        extractedSignSha256Hex = extractedSha256Hex,
                        matchedTarget = matchedTarget,
                        targetStatusLabel = targetStatusLabel,
                        signUpdated = true,
                        needsTestkeyPrivateKeyImport = false,
                        statusBanner = okBanner,
                        diagnosticMessage = "$certStatusLabel\n$targetStatusLabel\n$okBanner"
                    )
                }
            }
        }

        val needsImport = isAospTestkey && (loadedPrivateKey == null || !privateKeyMatchesCert)
        val diagDetail = buildString {
            appendLine(certStatusLabel)
            parsedCert.x509Sha256Hex?.let {
                appendLine("SHA-256 cert: ${it.take(24)}… (${parsedCert.publicKey.modulus.bitLength()} бит)")
            }
            appendLine(targetStatusLabel)
            when {
                !isAospTestkey -> {
                    append("Подпись desa_part_0.zip оставлена оригинальной: сертификат не является AOSP testkey.")
                }
                needsImport -> {
                    append("Для автоматической переподписи sign импортируйте приватный ключ AOSP testkey.pk8.")
                }
                matchedTarget == null -> {
                    append("Не удалось однозначно определить подписанный блок данных — sign оставлена без изменений.")
                }
                matchedTarget == DesaSignedTarget.BODY_FROM_0X60 -> {
                    append("Подпись покрывает весь образ с 0x0060 (включая desa_part_0.zip), переподпись невозможна без круговой зависимости.")
                }
            }
        }.trimEnd()

        return DesaSignatureReport(
            hasPart0Signature = true,
            isAospTestkey = isAospTestkey,
            certStatusLabel = certStatusLabel,
            certFingerprintSha256 = parsedCert.x509Sha256Hex,
            certSubject = parsedCert.subject,
            extractedSignSha256Hex = extractedSha256Hex,
            matchedTarget = matchedTarget,
            targetStatusLabel = targetStatusLabel,
            signUpdated = false,
            needsTestkeyPrivateKeyImport = needsImport,
            statusBanner = null,
            diagnosticMessage = diagDetail
        )
    }

    fun hasImportedTestkeyPk8(context: Context): Boolean {
        val localFile = File(File(context.filesDir, "keys"), "testkey.pk8")
        if (localFile.exists() && localFile.length() > 0L) return true
        return loadAssetBytesOrNull(context, "testkey.pk8") != null ||
            loadAssetBytesOrNull(context, "keys/testkey.pk8") != null
    }

    fun validateAndSaveTestkeyPk8(
        context: Context,
        rawBytes: ByteArray,
        expectedCertPublicKey: RSAPublicKey? = null
    ): Result<String> = runCatching {
        require(rawBytes.isNotEmpty() && rawBytes.size <= 64 * 1024) {
            "Файл ключа слишком большой или пустой (${rawBytes.size} Б)"
        }
        val privKey = parsePrivateKeyBytes(rawBytes)
            ?: error("Файл не является валидным приватным ключом RSA PKCS#8 (.pk8 / PEM)")
        val rsaPriv = privKey as? RSAPrivateKey
            ?: error("Ключ не является RSA-ключом")
        require(rsaPriv.modulus.bitLength() >= 1024) {
            "Недостаточная длина ключа RSA (${rsaPriv.modulus.bitLength()} бит)"
        }
        if (expectedCertPublicKey != null && rsaPriv.modulus != expectedCertPublicKey.modulus) {
            error("Модуль выбранного ключа не совпадает с сертификатом cert в открытой прошивке")
        }

        // Проверяем работоспособность подписи
        val probe = "DESA_TESTKEY_PROBE".toByteArray(StandardCharsets.UTF_8)
        val sig = Signature.getInstance("SHA256withRSA").apply {
            initSign(privKey)
            update(probe)
        }.sign()
        if (privKey is RSAPrivateCrtKey) {
            val pubSpec = RSAPublicKeySpec(privKey.modulus, privKey.publicExponent)
            val pub = KeyFactory.getInstance("RSA").generatePublic(pubSpec)
            val ok = Signature.getInstance("SHA256withRSA").apply {
                initVerify(pub)
                update(probe)
            }.verify(sig)
            require(ok) { "Проверка подписи SHA256withRSA для ключа не пройдена" }
        }

        val keyDir = File(context.filesDir, "keys").apply { mkdirs() }
        val destFile = File(keyDir, "testkey.pk8")
        destFile.writeBytes(privKey.encoded)
        "[OK] Приватный ключ testkey.pk8 сохранён (${rsaPriv.modulus.bitLength()} бит)"
    }

    private fun computeOriginalTargetHashes(
        origFile: File,
        desaInfo: DesaInfo,
        buffer: ByteArray
    ): Map<DesaSignedTarget, String> {
        val result = linkedMapOf<DesaSignedTarget, String>()
        val entries = desaInfo.entries
        val part3 = entries.firstOrNull { it.index == 3 }

        // (a) desa_part_3.zip целиком
        if (part3 != null && part3.size > 0L && part3.offset + part3.size <= origFile.length()) {
            val shaPart3 = RandomAccessFile(origFile, "r").use { raf ->
                streamDigestRange(raf, part3.offset, part3.size, buffer)
            }
            result[DesaSignedTarget.PART_3_ZIP] = shaPart3

            // (b) payload.bin внутри desa_part_3.zip
            if (part3.isZip) {
                runCatching {
                    val zipEntries = RandomAccessFile(origFile, "r").use { raf ->
                        ZipSectionReader.listEntries(raf, part3.offset, part3.size)
                    }
                    val payloadEntry = findEntryByBaseName(zipEntries, "payload.bin")
                    if (payloadEntry != null) {
                        val payloadSha = ZipSectionReader.openEntryInputStream(
                            sourceFile = origFile,
                            baseOffset = part3.offset,
                            sectionSize = part3.size,
                            entry = payloadEntry
                        ) { input ->
                            val md = MessageDigest.getInstance("SHA-256")
                            while (true) {
                                val r = input.read(buffer)
                                if (r <= 0) break
                                md.update(buffer, 0, r)
                            }
                            md.digest().toHexLower()
                        }
                        result[DesaSignedTarget.PAYLOAD_BIN_IN_PART_3] = payloadSha
                    }
                }
            }
        }

        // (c) все секции desa_part_1..4 подряд
        val parts1to4 = entries.filter { it.index in 1..4 }.sortedBy { it.index }
        if (parts1to4.isNotEmpty()) {
            val md = MessageDigest.getInstance("SHA-256")
            RandomAccessFile(origFile, "r").use { raf ->
                for (entry in parts1to4) {
                    if (entry.size > 0L && entry.offset + entry.size <= origFile.length()) {
                        updateMessageDigestFromRaf(raf, entry.offset, entry.size, buffer, md)
                    }
                }
            }
            result[DesaSignedTarget.PARTS_1_TO_4] = md.digest().toHexLower()
        }

        // (d) весь original.bin начиная с 0x0060 (или tableEnd + 4)
        val bodyStart = DESA_HEADER_SIZE + desaInfo.partCount * DESA_ENTRY_SIZE + 4L
        if (origFile.length() > bodyStart) {
            val shaBody = RandomAccessFile(origFile, "r").use { raf ->
                streamDigestRange(raf, bodyStart, origFile.length() - bodyStart, buffer)
            }
            result[DesaSignedTarget.BODY_FROM_0X60] = shaBody
        }

        return result
    }

    private fun signTargetWithSha256Rsa(
        target: DesaSignedTarget,
        privateKey: PrivateKey,
        origFile: File,
        partsDir: File,
        desaInfo: DesaInfo,
        buffer: ByteArray
    ): ByteArray {
        val sig = Signature.getInstance("SHA256withRSA")
        sig.initSign(privateKey)
        feedTargetToSignature(target, sig, origFile, partsDir, desaInfo, buffer)
        return sig.sign()
    }

    private fun verifyTargetWithSha256Rsa(
        target: DesaSignedTarget,
        publicKey: PublicKey,
        signatureBytes: ByteArray,
        origFile: File,
        partsDir: File,
        desaInfo: DesaInfo,
        buffer: ByteArray
    ): Boolean {
        val sig = Signature.getInstance("SHA256withRSA")
        sig.initVerify(publicKey)
        feedTargetToSignature(target, sig, origFile, partsDir, desaInfo, buffer)
        return sig.verify(signatureBytes)
    }

    private fun feedTargetToSignature(
        target: DesaSignedTarget,
        sig: Signature,
        origFile: File,
        partsDir: File,
        desaInfo: DesaInfo,
        buffer: ByteArray
    ) {
        when (target) {
            DesaSignedTarget.PART_3_ZIP -> {
                val part3Entry = desaInfo.entries.first { it.index == 3 }
                val part3File = File(partsDir, part3Entry.fileName)
                if (part3File.exists() && part3File.length() > 0L) {
                    updateSignatureFromFile(part3File, buffer, sig)
                } else {
                    RandomAccessFile(origFile, "r").use { raf ->
                        updateSignatureFromRaf(raf, part3Entry.offset, part3Entry.size, buffer, sig)
                    }
                }
            }

            DesaSignedTarget.PAYLOAD_BIN_IN_PART_3 -> {
                val part3Entry = desaInfo.entries.first { it.index == 3 }
                val part3File = File(partsDir, part3Entry.fileName)
                val (srcFile, baseOff, secSize) = if (part3File.exists() && part3File.length() > 0L) {
                    Triple(part3File, 0L, part3File.length())
                } else {
                    Triple(origFile, part3Entry.offset, part3Entry.size)
                }
                val zipEntries = RandomAccessFile(srcFile, "r").use { raf ->
                    ZipSectionReader.listEntries(raf, baseOff, secSize)
                }
                val payloadEntry = findEntryByBaseName(zipEntries, "payload.bin")
                    ?: error("payload.bin не найден в ${part3Entry.fileName}")
                ZipSectionReader.openEntryInputStream(srcFile, baseOff, secSize, payloadEntry) { input ->
                    while (true) {
                        val r = input.read(buffer)
                        if (r <= 0) break
                        sig.update(buffer, 0, r)
                    }
                }
            }

            DesaSignedTarget.PARTS_1_TO_4 -> {
                val parts1to4 = desaInfo.entries.filter { it.index in 1..4 }.sortedBy { it.index }
                RandomAccessFile(origFile, "r").use { origRaf ->
                    for (entry in parts1to4) {
                        val patchedFile = File(partsDir, entry.fileName)
                        if (patchedFile.exists() && patchedFile.length() > 0L) {
                            updateSignatureFromFile(patchedFile, buffer, sig)
                        } else if (entry.size > 0L && entry.offset + entry.size <= origFile.length()) {
                            updateSignatureFromRaf(origRaf, entry.offset, entry.size, buffer, sig)
                        }
                    }
                }
            }

            DesaSignedTarget.BODY_FROM_0X60 -> {
                val bodyStart = DESA_HEADER_SIZE + desaInfo.partCount * DESA_ENTRY_SIZE + 4L
                RandomAccessFile(origFile, "r").use { origRaf ->
                    updateSignatureFromRaf(origRaf, bodyStart, origFile.length() - bodyStart, buffer, sig)
                }
            }
        }
    }

    internal data class ParsedCertInfo(
        val publicKey: RSAPublicKey,
        val x509Sha256Hex: String?,
        val x509Sha1Hex: String?,
        val subject: String?
    )

    internal fun parseCertPublicKey(certBytes: ByteArray): ParsedCertInfo? {
        if (certBytes.isEmpty()) return null

        // 1. X.509 certificate (DER or PEM)
        runCatching {
            val cf = CertificateFactory.getInstance("X.509")
            val cert = cf.generateCertificate(ByteArrayInputStream(certBytes)) as? X509Certificate
            val pub = cert?.publicKey as? RSAPublicKey
            if (cert != null && pub != null) {
                val der = cert.encoded
                return ParsedCertInfo(
                    publicKey = pub,
                    x509Sha256Hex = MessageDigest.getInstance("SHA-256").digest(der).toHexLower(),
                    x509Sha1Hex = MessageDigest.getInstance("SHA-1").digest(der).toHexLower(),
                    subject = cert.subjectX500Principal?.name
                )
            }
        }

        // 2. X.509 SubjectPublicKeyInfo (DER or PEM)
        runCatching {
            val derBytes = decodePemIfPresent(certBytes, "PUBLIC KEY") ?: certBytes
            val pub = KeyFactory.getInstance("RSA")
                .generatePublic(X509EncodedKeySpec(derBytes)) as? RSAPublicKey
            if (pub != null) {
                return ParsedCertInfo(
                    publicKey = pub,
                    x509Sha256Hex = MessageDigest.getInstance("SHA-256").digest(derBytes).toHexLower(),
                    x509Sha1Hex = MessageDigest.getInstance("SHA-1").digest(derBytes).toHexLower(),
                    subject = null
                )
            }
        }

        // 3. PKCS#1 RSAPublicKey ASN.1 DER (or PEM)
        runCatching {
            val derBytes = decodePemIfPresent(certBytes, "RSA PUBLIC KEY") ?: certBytes
            val pub = parsePkcs1RsaPublicKeyDer(derBytes)
            if (pub != null) {
                return ParsedCertInfo(
                    publicKey = pub,
                    x509Sha256Hex = MessageDigest.getInstance("SHA-256").digest(derBytes).toHexLower(),
                    x509Sha1Hex = MessageDigest.getInstance("SHA-1").digest(derBytes).toHexLower(),
                    subject = null
                )
            }
        }

        // 4. Android mincrypt RSAPublicKey struct (524 bytes for 2048-bit RSA)
        runCatching {
            if (certBytes.size >= 524) {
                val lenWords = readUInt32LE(certBytes, 0).toInt()
                if (lenWords == 64) {
                    val modulusBytes = ByteArray(256)
                    // mincrypt stores n in little-endian 32-bit words (256 bytes reversed)
                    for (i in 0 until 256) {
                        modulusBytes[255 - i] = certBytes[8 + i]
                    }
                    val exponentLong = readUInt32LE(certBytes, 8 + 256 + 256)
                    val spec = RSAPublicKeySpec(
                        BigInteger(1, modulusBytes),
                        BigInteger.valueOf(exponentLong)
                    )
                    val pub = KeyFactory.getInstance("RSA").generatePublic(spec) as RSAPublicKey
                    return ParsedCertInfo(
                        publicKey = pub,
                        x509Sha256Hex = MessageDigest.getInstance("SHA-256").digest(certBytes).toHexLower(),
                        x509Sha1Hex = null,
                        subject = "mincrypt RSA-${lenWords * 32}"
                    )
                }
            }
        }

        return null
    }

    internal fun decryptRsaRaw(signatureBytes: ByteArray, publicKey: RSAPublicKey): ByteArray {
        val modBytesLen = (publicKey.modulus.bitLength() + 7) / 8
        val cipherBytes = runCatching {
            val cipher = Cipher.getInstance("RSA/ECB/NoPadding")
            cipher.init(Cipher.DECRYPT_MODE, publicKey)
            cipher.doFinal(signatureBytes)
        }.getOrNull()
        if (cipherBytes != null && cipherBytes.isNotEmpty()) {
            return leftPadToSize(cipherBytes, modBytesLen)
        }
        val m = BigInteger(1, signatureBytes).modPow(publicKey.publicExponent, publicKey.modulus)
        return leftPadToSize(m.toByteArray(), modBytesLen)
    }

    internal data class ExtractedDigestInfo(
        val sha256Hex: String?,
        val sha1Hex: String?
    )

    internal fun extractDigestFromPkcs1Block(block: ByteArray): ExtractedDigestInfo? {
        if (block.size < 40) return null
        if (block[0] != 0x00.toByte() || block[1] != 0x01.toByte()) return null
        var idx = 2
        while (idx < block.size && block[idx] == 0xFF.toByte()) idx++
        if (idx < 10 || idx >= block.size || block[idx] != 0x00.toByte()) return null
        val payload = block.copyOfRange(idx + 1, block.size)

        if (payload.size == DIGEST_INFO_SHA256_NULL.size + 32 &&
            startsWith(payload, DIGEST_INFO_SHA256_NULL)
        ) {
            return ExtractedDigestInfo(
                sha256Hex = payload.copyOfRange(DIGEST_INFO_SHA256_NULL.size, payload.size).toHexLower(),
                sha1Hex = null
            )
        }
        if (payload.size == DIGEST_INFO_SHA256_NO_NULL.size + 32 &&
            startsWith(payload, DIGEST_INFO_SHA256_NO_NULL)
        ) {
            return ExtractedDigestInfo(
                sha256Hex = payload.copyOfRange(DIGEST_INFO_SHA256_NO_NULL.size, payload.size).toHexLower(),
                sha1Hex = null
            )
        }
        if (payload.size == 32) {
            return ExtractedDigestInfo(
                sha256Hex = payload.toHexLower(),
                sha1Hex = null
            )
        }
        if (payload.size == DIGEST_INFO_SHA1_NULL.size + 20 &&
            startsWith(payload, DIGEST_INFO_SHA1_NULL)
        ) {
            return ExtractedDigestInfo(
                sha256Hex = null,
                sha1Hex = payload.copyOfRange(DIGEST_INFO_SHA1_NULL.size, payload.size).toHexLower()
            )
        }
        return null
    }

    private fun loadTestkeyPrivateKey(context: Context?, overrideFile: File?): PrivateKey? {
        val candidates = ArrayList<ByteArray>(4)
        if (overrideFile != null && overrideFile.exists() && overrideFile.length() > 0L) {
            runCatching { candidates.add(overrideFile.readBytes()) }
        }
        if (context != null) {
            val savedFile = File(File(context.filesDir, "keys"), "testkey.pk8")
            if (savedFile.exists() && savedFile.length() > 0L) {
                runCatching { candidates.add(savedFile.readBytes()) }
            }
            loadAssetBytesOrNull(context, "testkey.pk8")?.let { candidates.add(it) }
            loadAssetBytesOrNull(context, "keys/testkey.pk8")?.let { candidates.add(it) }
        }
        for (bytes in candidates) {
            val parsed = parsePrivateKeyBytes(bytes)
            if (parsed != null) return parsed
        }
        return null
    }

    private fun loadTestkeyCertModulus(context: Context?): BigInteger? {
        if (context == null) return null
        val pemBytes = loadAssetBytesOrNull(context, "testkey.x509.pem")
            ?: loadAssetBytesOrNull(context, "keys/testkey.x509.pem")
            ?: return null
        return parseCertPublicKey(pemBytes)?.publicKey?.modulus
    }

    private fun loadAssetBytesOrNull(context: Context, assetPath: String): ByteArray? =
        runCatching {
            context.assets.open(assetPath).use { it.readBytes() }
        }.getOrNull()

    private fun parsePrivateKeyBytes(rawBytes: ByteArray): PrivateKey? {
        // 1. PKCS#8 DER or PEM
        val pkcs8Der = decodePemIfPresent(rawBytes, "PRIVATE KEY") ?: rawBytes
        runCatching {
            return KeyFactory.getInstance("RSA").generatePrivate(PKCS8EncodedKeySpec(pkcs8Der))
        }
        // 2. PKCS#1 RSA PRIVATE KEY PEM (wrap into PKCS#8)
        val pkcs1Der = decodePemIfPresent(rawBytes, "RSA PRIVATE KEY")
        if (pkcs1Der != null) {
            runCatching {
                val wrapped = wrapPkcs1PrivateKeyInPkcs8(pkcs1Der)
                return KeyFactory.getInstance("RSA").generatePrivate(PKCS8EncodedKeySpec(wrapped))
            }
        }
        return null
    }

    private fun wrapPkcs1PrivateKeyInPkcs8(pkcs1Der: ByteArray): ByteArray {
        val version = byteArrayOf(0x02, 0x01, 0x00)
        // AlgorithmIdentifier for rsaEncryption (1.2.840.113549.1.1.1) + NULL
        val algId = byteArrayOf(
            0x30, 0x0d,
            0x06, 0x09, 0x2a, 0x86.toByte(), 0x48, 0x86.toByte(), 0xf7.toByte(), 0x0d, 0x01, 0x01, 0x01,
            0x05, 0x00
        )
        val octetLen = encodeDerLength(pkcs1Der.size)
        val innerLen = version.size + algId.size + 1 + octetLen.size + pkcs1Der.size
        val seqLen = encodeDerLength(innerLen)
        val out = ByteArray(1 + seqLen.size + innerLen)
        var pos = 0
        out[pos++] = 0x30
        seqLen.copyInto(out, pos); pos += seqLen.size
        version.copyInto(out, pos); pos += version.size
        algId.copyInto(out, pos); pos += algId.size
        out[pos++] = 0x04
        octetLen.copyInto(out, pos); pos += octetLen.size
        pkcs1Der.copyInto(out, pos)
        return out
    }

    private fun encodeDerLength(len: Int): ByteArray = when {
        len < 0x80 -> byteArrayOf(len.toByte())
        len <= 0xFF -> byteArrayOf(0x81.toByte(), len.toByte())
        else -> byteArrayOf(0x82.toByte(), ((len ushr 8) and 0xFF).toByte(), (len and 0xFF).toByte())
    }

    private fun parsePkcs1RsaPublicKeyDer(der: ByteArray): RSAPublicKey? {
        var idx = 0
        if (idx >= der.size || der[idx++] != 0x30.toByte()) return null
        val (_, afterSeqLen) = readDerLength(der, idx) ?: return null
        idx = afterSeqLen
        if (idx >= der.size || der[idx++] != 0x02.toByte()) return null
        val (modLen, modStart) = readDerLength(der, idx) ?: return null
        if (modStart + modLen > der.size) return null
        val mod = BigInteger(1, der.copyOfRange(modStart, modStart + modLen))
        idx = modStart + modLen
        if (idx >= der.size || der[idx++] != 0x02.toByte()) return null
        val (expLen, expStart) = readDerLength(der, idx) ?: return null
        if (expStart + expLen > der.size) return null
        val exp = BigInteger(1, der.copyOfRange(expStart, expStart + expLen))
        return KeyFactory.getInstance("RSA").generatePublic(RSAPublicKeySpec(mod, exp)) as RSAPublicKey
    }

    private fun readDerLength(buf: ByteArray, pos: Int): Pair<Int, Int>? {
        if (pos >= buf.size) return null
        val first = buf[pos].toInt() and 0xFF
        if ((first and 0x80) == 0) return first to (pos + 1)
        val numBytes = first and 0x7F
        if (numBytes == 0 || numBytes > 4 || pos + 1 + numBytes > buf.size) return null
        var len = 0
        for (i in 0 until numBytes) {
            len = (len shl 8) or (buf[pos + 1 + i].toInt() and 0xFF)
        }
        return len to (pos + 1 + numBytes)
    }

    private fun decodePemIfPresent(rawBytes: ByteArray, label: String): ByteArray? {
        val text = String(rawBytes, StandardCharsets.US_ASCII)
        val beginMarker = "-----BEGIN $label-----"
        val endMarker = "-----END $label-----"
        val b = text.indexOf(beginMarker)
        val e = text.indexOf(endMarker)
        if (b < 0 || e <= b) return null
        val body = text.substring(b + beginMarker.length, e)
            .replace(Regex("\\s+"), "")
        return Base64.getDecoder().decode(body)
    }

    private fun findEntryByBaseName(entries: List<ZipSectionEntry>, targetName: String): ZipSectionEntry? {
        return entries.firstOrNull { entry ->
            val norm = entry.fileName.trim('/').lowercase(Locale.US)
            norm == targetName || norm.endsWith("/$targetName")
        }
    }

    private fun readEntryBytes(
        sourceFile: File,
        baseOffset: Long,
        sectionSize: Long,
        entry: ZipSectionEntry,
        maxBytes: Int
    ): ByteArray {
        return ZipSectionReader.openEntryInputStream(sourceFile, baseOffset, sectionSize, entry) { input ->
            val buf = ByteArray(4096)
            val out = java.io.ByteArrayOutputStream()
            var total = 0
            while (total < maxBytes) {
                val r = input.read(buf, 0, minOf(buf.size, maxBytes - total))
                if (r <= 0) break
                out.write(buf, 0, r)
                total += r
            }
            out.toByteArray()
        }
    }

    private fun extractSliceFromFile(
        origFile: File,
        offset: Long,
        size: Long,
        destFile: File,
        buffer: ByteArray
    ) {
        RandomAccessFile(origFile, "r").use { raf ->
            raf.seek(offset)
            var rem = minOf(size, (origFile.length() - offset).coerceAtLeast(0L))
            destFile.outputStream().use { out ->
                while (rem > 0L) {
                    val toRead = minOf(rem, buffer.size.toLong()).toInt()
                    val r = raf.read(buffer, 0, toRead)
                    if (r <= 0) break
                    out.write(buffer, 0, r)
                    rem -= r.toLong()
                }
            }
        }
    }

    private fun streamDigestRange(
        raf: RandomAccessFile,
        offset: Long,
        length: Long,
        buffer: ByteArray
    ): String {
        val md = MessageDigest.getInstance("SHA-256")
        updateMessageDigestFromRaf(raf, offset, length, buffer, md)
        return md.digest().toHexLower()
    }

    private fun updateMessageDigestFromRaf(
        raf: RandomAccessFile,
        offset: Long,
        length: Long,
        buffer: ByteArray,
        md: MessageDigest
    ) {
        raf.seek(offset)
        var remaining = length
        while (remaining > 0L) {
            val toRead = minOf(remaining, buffer.size.toLong()).toInt()
            val read = raf.read(buffer, 0, toRead)
            if (read <= 0) break
            md.update(buffer, 0, read)
            remaining -= read.toLong()
        }
    }

    private fun updateSignatureFromFile(file: File, buffer: ByteArray, sig: Signature) {
        file.inputStream().use { input ->
            while (true) {
                val read = input.read(buffer)
                if (read <= 0) break
                sig.update(buffer, 0, read)
            }
        }
    }

    private fun updateSignatureFromRaf(
        raf: RandomAccessFile,
        offset: Long,
        length: Long,
        buffer: ByteArray,
        sig: Signature
    ) {
        raf.seek(offset)
        var remaining = length
        while (remaining > 0L) {
            val toRead = minOf(remaining, buffer.size.toLong()).toInt()
            val read = raf.read(buffer, 0, toRead)
            if (read <= 0) break
            sig.update(buffer, 0, read)
            remaining -= read.toLong()
        }
    }

    private fun leftPadToSize(src: ByteArray, targetSize: Int): ByteArray {
        if (src.size == targetSize) return src
        if (src.size > targetSize) {
            // BigInteger.toByteArray() can prepend a single 0x00 sign byte
            val trim = src.size - targetSize
            return src.copyOfRange(trim, src.size)
        }
        val out = ByteArray(targetSize)
        src.copyInto(out, targetSize - src.size)
        return out
    }

    private fun startsWith(data: ByteArray, prefix: ByteArray): Boolean {
        if (data.size < prefix.size) return false
        for (i in prefix.indices) {
            if (data[i] != prefix[i]) return false
        }
        return true
    }

    private fun ByteArray.toHexLower(): String =
        joinToString("") { "%02x".format(Locale.US, it) }

    private fun readUInt32LE(buf: ByteArray, offset: Int): Long {
        val b0 = buf[offset].toLong() and 0xFFL
        val b1 = buf[offset + 1].toLong() and 0xFFL
        val b2 = buf[offset + 2].toLong() and 0xFFL
        val b3 = buf[offset + 3].toLong() and 0xFFL
        return b0 or (b1 shl 8) or (b2 shl 16) or (b3 shl 24)
    }

    private fun readUInt32BE(buf: ByteArray, offset: Int): Long {
        val b0 = buf[offset].toLong() and 0xFFL
        val b1 = buf[offset + 1].toLong() and 0xFFL
        val b2 = buf[offset + 2].toLong() and 0xFFL
        val b3 = buf[offset + 3].toLong() and 0xFFL
        return (b0 shl 24) or (b1 shl 16) or (b2 shl 8) or b3
    }

    private fun writeUInt32LE(buf: ByteArray, value: Long) {
        buf[0] = (value and 0xFFL).toByte()
        buf[1] = ((value ushr 8) and 0xFFL).toByte()
        buf[2] = ((value ushr 16) and 0xFFL).toByte()
        buf[3] = ((value ushr 24) and 0xFFL).toByte()
    }

    private fun writeUInt32BE(buf: ByteArray, value: Long) {
        buf[0] = ((value ushr 24) and 0xFFL).toByte()
        buf[1] = ((value ushr 16) and 0xFFL).toByte()
        buf[2] = ((value ushr 8) and 0xFFL).toByte()
        buf[3] = (value and 0xFFL).toByte()
    }
}
