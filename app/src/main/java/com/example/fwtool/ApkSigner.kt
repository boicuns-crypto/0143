package com.example.fwtool

import android.content.Context
import com.android.apksig.ApkSigner as AndroidApkSigner
import net.lingala.zip4j.ZipFile
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.File
import java.math.BigInteger
import java.nio.charset.StandardCharsets
import java.security.KeyFactory
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.PrivateKey
import java.security.SecureRandom
import java.security.Signature
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.security.spec.PKCS8EncodedKeySpec
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.TimeZone

data class ApkSignResult(
    val statusMessage: String,
    val sha256: String,
    val signedSize: Long,
    val certSubject: String
)

object ApkSigner {

    private const val KEY_FILE_NAME = "signing_key.pk8"
    private const val CERT_FILE_NAME = "signing_cert.der"

    fun signApkFile(
        context: Context,
        apkFile: File,
        minSdk: Int = 14
    ): ApkSignResult {
        val keyDir = File(context.filesDir, "apk_signing_keys").apply { mkdirs() }
        return signApkFile(keyDir = keyDir, apkFile = apkFile, minSdk = minSdk)
    }

    fun signApkFile(
        keyDir: File,
        apkFile: File,
        minSdk: Int = 14
    ): ApkSignResult {
        require(apkFile.exists() && apkFile.length() > 0L) {
            "APK-файл не найден для подписи"
        }
        keyDir.mkdirs()

        val (privateKey, certificate) = loadOrGenerateSigningIdentity(keyDir)

        // 1. Удаляем старые артефакты подписи из META-INF/
        stripOldSignaturesFromMetaInf(apkFile)

        // 2. Потоковая переподпись (v1 + v2) через com.android.apksig.ApkSigner
        val signedTmp = File(apkFile.parentFile ?: keyDir, "${apkFile.name}.signed_tmp")
        if (signedTmp.exists()) signedTmp.delete()

        try {
            val signerConfig = AndroidApkSigner.SignerConfig.Builder(
                "CERT",
                privateKey,
                listOf(certificate)
            ).build()

            val effectiveMinSdk = minSdk.coerceIn(14, 34)
            AndroidApkSigner.Builder(listOf(signerConfig))
                .setInputApk(apkFile)
                .setOutputApk(signedTmp)
                .setV1SigningEnabled(true)
                .setV2SigningEnabled(true)
                .setV3SigningEnabled(false)
                .setMinSdkVersion(effectiveMinSdk)
                .setCreatedBy("Firmware Bin Tool")
                .build()
                .sign()

            if (apkFile.exists()) apkFile.delete()
            if (!signedTmp.renameTo(apkFile)) {
                val buf = ByteArray(FirmwareEngine.STREAM_BUFFER_SIZE)
                signedTmp.inputStream().use { src ->
                    apkFile.outputStream().use { dst ->
                        while (true) {
                            val r = src.read(buf)
                            if (r <= 0) break
                            dst.write(buf, 0, r)
                        }
                    }
                }
            }
        } finally {
            if (signedTmp.exists()) signedTmp.delete()
        }

        val sha256 = computeSha256Streaming(apkFile)
        return ApkSignResult(
            statusMessage = "[OK] APK успешно переподписан (v1 + v2)",
            sha256 = sha256,
            signedSize = apkFile.length(),
            certSubject = certificate.subjectX500Principal.name
        )
    }

    fun stripOldSignaturesFromMetaInf(apkFile: File) {
        val zip = ZipFile(apkFile)
        val headers = runCatching { zip.fileHeaders }.getOrDefault(emptyList())
        val toRemove = headers.mapNotNull { header ->
            val name = header.fileName ?: return@mapNotNull null
            val upper = name.uppercase(Locale.US)
            if (isSignatureArtifact(upper)) name else null
        }
        if (toRemove.isNotEmpty()) {
            zip.removeFiles(toRemove)
        }
    }

    private fun isSignatureArtifact(upperPath: String): Boolean {
        if (!upperPath.startsWith("META-INF/")) return false
        val rel = upperPath.removePrefix("META-INF/")
        if (rel.contains('/')) return false
        return rel == "MANIFEST.MF" ||
            rel.endsWith(".SF") ||
            rel.endsWith(".RSA") ||
            rel.endsWith(".DSA") ||
            rel.endsWith(".EC") ||
            rel.startsWith("SIG-")
    }

    @Synchronized
    fun loadOrGenerateSigningIdentity(keyDir: File): Pair<PrivateKey, X509Certificate> {
        val keyFile = File(keyDir, KEY_FILE_NAME)
        val certFile = File(keyDir, CERT_FILE_NAME)

        if (keyFile.exists() && certFile.exists() && keyFile.length() in 1L..65536L && certFile.length() in 1L..65536L) {
            val loaded = runCatching {
                val keyBytes = keyFile.inputStream().use { it.readNBytesCompat(65536) }
                val certBytes = certFile.inputStream().use { it.readNBytesCompat(65536) }
                val privKey = KeyFactory.getInstance("RSA")
                    .generatePrivate(PKCS8EncodedKeySpec(keyBytes))
                val cert = CertificateFactory.getInstance("X.509")
                    .generateCertificate(ByteArrayInputStream(certBytes)) as X509Certificate
                privKey to cert
            }.getOrNull()
            if (loaded != null) return loaded
        }

        val keyGen = KeyPairGenerator.getInstance("RSA")
        keyGen.initialize(2048, SecureRandom())
        val keyPair = keyGen.generateKeyPair()
        val cert = buildSelfSignedX509Certificate(keyPair)

        keyFile.writeBytes(keyPair.private.encoded)
        certFile.writeBytes(cert.encoded)
        return keyPair.private to cert
    }

    private fun buildSelfSignedX509Certificate(keyPair: KeyPair): X509Certificate {
        val sha256WithRsaAlgId = derSequence(
            byteArrayOf(0x06, 0x09, 0x2A, 0x86.toByte(), 0x48, 0x86.toByte(), 0xF7.toByte(), 0x0D, 0x01, 0x01, 0x0B),
            byteArrayOf(0x05, 0x00)
        )

        val name = derSequence(
            derSet(
                derSequence(
                    byteArrayOf(0x06, 0x03, 0x55, 0x04, 0x03), // CN
                    derUtf8String("Firmware Bin Tool")
                )
            ),
            derSet(
                derSequence(
                    byteArrayOf(0x06, 0x03, 0x55, 0x04, 0x0A), // O
                    derUtf8String("FirmwareBinTool")
                )
            )
        )

        val nowMs = System.currentTimeMillis()
        val notBefore = Date(nowMs - 24L * 60L * 60L * 1000L)
        val notAfter = Date(nowMs + 20L * 365L * 24L * 60L * 60L * 1000L)
        val validity = derSequence(
            derUtcTime(notBefore),
            derUtcTime(notAfter)
        )

        val serial = BigInteger(63, SecureRandom()).abs().max(BigInteger.ONE)
        val serialDer = derTag(0x02, serial.toByteArray())
        val versionDer = derTag(0xA0, byteArrayOf(0x02, 0x01, 0x02)) // v3
        val spkiDer = keyPair.public.encoded

        val tbsCertificate = derSequence(
            versionDer,
            serialDer,
            sha256WithRsaAlgId,
            name,
            validity,
            name,
            spkiDer
        )

        val signatureBytes = Signature.getInstance("SHA256withRSA").run {
            initSign(keyPair.private)
            update(tbsCertificate)
            sign()
        }

        val bitString = ByteArrayOutputStream().apply {
            write(0x00) // unused bits = 0
            write(signatureBytes)
        }.toByteArray()

        val certDer = derSequence(
            tbsCertificate,
            sha256WithRsaAlgId,
            derTag(0x03, bitString)
        )

        return CertificateFactory.getInstance("X.509")
            .generateCertificate(ByteArrayInputStream(certDer)) as X509Certificate
    }

    private fun derUtcTime(date: Date): ByteArray {
        val fmt = SimpleDateFormat("yyMMddHHmmss'Z'", Locale.US).apply {
            timeZone = TimeZone.getTimeZone("UTC")
        }
        return derTag(0x17, fmt.format(date).toByteArray(StandardCharsets.US_ASCII))
    }

    private fun derUtf8String(text: String): ByteArray =
        derTag(0x0C, text.toByteArray(StandardCharsets.UTF_8))

    private fun derSequence(vararg items: ByteArray): ByteArray {
        val content = concat(*items)
        return derTag(0x30, content)
    }

    private fun derSet(vararg items: ByteArray): ByteArray {
        val content = concat(*items)
        return derTag(0x31, content)
    }

    private fun derTag(tag: Int, content: ByteArray): ByteArray {
        val out = ByteArrayOutputStream(content.size + 6)
        out.write(tag)
        writeDerLength(out, content.size)
        out.write(content)
        return out.toByteArray()
    }

    private fun writeDerLength(out: ByteArrayOutputStream, len: Int) {
        when {
            len < 0x80 -> out.write(len)
            len <= 0xFF -> {
                out.write(0x81)
                out.write(len)
            }
            len <= 0xFFFF -> {
                out.write(0x82)
                out.write((len ushr 8) and 0xFF)
                out.write(len and 0xFF)
            }
            else -> {
                out.write(0x83)
                out.write((len ushr 16) and 0xFF)
                out.write((len ushr 8) and 0xFF)
                out.write(len and 0xFF)
            }
        }
    }

    private fun concat(vararg chunks: ByteArray): ByteArray {
        val out = ByteArrayOutputStream()
        for (c in chunks) out.write(c)
        return out.toByteArray()
    }

    private fun computeSha256Streaming(file: File): String {
        val digest = MessageDigest.getInstance("SHA-256")
        val buf = ByteArray(FirmwareEngine.STREAM_BUFFER_SIZE)
        file.inputStream().use { input ->
            while (true) {
                val read = input.read(buf)
                if (read <= 0) break
                digest.update(buf, 0, read)
            }
        }
        return digest.digest().joinToString("") { "%02x".format(Locale.US, it) }
    }

    private fun java.io.InputStream.readNBytesCompat(maxBytes: Int): ByteArray {
        val out = ByteArrayOutputStream()
        val buf = ByteArray(4096)
        var total = 0
        while (total < maxBytes) {
            val r = read(buf, 0, minOf(buf.size, maxBytes - total))
            if (r <= 0) break
            out.write(buf, 0, r)
            total += r
        }
        return out.toByteArray()
    }
}
