package com.example.fwtool

import java.io.ByteArrayOutputStream
import java.io.File
import java.io.RandomAccessFile
import java.nio.charset.StandardCharsets
import java.util.Locale

data class CarSettingsClassification(
    val isCarSettingsApp: Boolean,
    val score: Int,
    val categories: List<String>,
    val reasons: List<String>
)

data class ManifestPatchResult(
    val patchedBytes: ByteArray,
    val removedSharedUserId: String? = null,
    val relaxedUsesLibrariesCount: Int = 0,
    val exportedActivitiesCount: Int = 0,
    val wasModified: Boolean = false
)

data class SandboxApkResult(
    val outputApkFile: File,
    val packageName: String,
    val versionLabel: String,
    val signStatus: String,
    val sha256: String,
    val appliedPatches: List<String>,
    val remainingBlockers: List<String>,
    val adbInstallCommand: String,
    val adbLaunchCommands: List<String>
)

object CarAppLaunchEngine {

    private const val RES_STRING_POOL_TYPE = 0x0001
    private const val RES_XML_TYPE = 0x0003
    private const val RES_XML_START_ELEMENT_TYPE = 0x0102
    private const val TYPE_INT_BOOLEAN = 0x12
    private const val UTF8_FLAG = 0x0100

    private val CAR_SETTINGS_STRONG_TOKENS = listOf(
        "carsetting", "car_setting", "vehiclesetting", "vehicle_setting",
        "carcontrol", "car_control", "carinfo", "mycar", "generalcarservice",
        "svadapter", "dsvengmode", "engmode", "driverassistance", "adasmaster",
        "climatronic", "hvac", "aircond", "caninfoservice", "carhvac",
        "ambientlight", "drivemode", "ebo.car", "desaysv.car", "vw.car"
    )

    private val CAR_SETTINGS_UI_TOKENS = listOf(
        "setting", "setup", "config", "comfort", "door", "mirror", "wiper",
        "light", "ambient", "seat", "defrost", "clima", "climate", "hvac",
        "tpms", "tire", "park", "rvc", "adas", "lane", "cluster", "hud",
        "vehicle", "drive_mode", "drivemode", "central_lock", "unit"
    )

    private val OEM_OPTIONAL_LIBRARY_HINTS = listOf(
        "android.car", "desay", "ebo", "vw", "vag", "car", "vehicle", "can"
    )

    private val SYSTEM_OR_PRIVILEGED_PERMS = setOf(
        "android.permission.WRITE_SECURE_SETTINGS",
        "android.permission.MODIFY_PHONE_STATE",
        "android.permission.REAL_GET_TASKS",
        "android.permission.SHUTDOWN",
        "android.permission.REBOOT",
        "android.permission.INSTALL_PACKAGES",
        "android.permission.DELETE_PACKAGES",
        "android.permission.MOUNT_UNMOUNT_FILESYSTEMS",
        "android.permission.STATUS_BAR_SERVICE",
        "android.permission.INTERNAL_SYSTEM_WINDOW",
        "android.permission.CAPTURE_VIDEO_OUTPUT",
        "android.permission.INJECT_EVENTS",
        "android.permission.INTERACT_ACROSS_USERS",
        "android.permission.INTERACT_ACROSS_USERS_FULL",
        "android.permission.MANAGE_USERS"
    )

    // ==================== 1. Car Settings Classifier ====================

    fun classifyCarSettings(
        packageName: String,
        fullPath: String,
        manifest: ApkDeepManifestInfo?,
        dexSignals: DexDeepSignals,
        uiResources: ApkUiResourceSummary
    ): CarSettingsClassification {
        val pkgLow = packageName.lowercase(Locale.US)
        val pathLow = fullPath.lowercase(Locale.US)
        val labelLow = manifest?.appLabel.orEmpty().lowercase(Locale.US)
        val activitiesText = manifest?.activities.orEmpty().joinToString(" ") { it.name.lowercase(Locale.US) }
        val layoutsText = uiResources.layoutFiles.joinToString(" ") { it.lowercase(Locale.US) }
        val arscText = uiResources.carSettingsUiStrings.joinToString(" ") { it.lowercase(Locale.US) }
        val dexCanText = (dexSignals.carSettingAndCanSignals + dexSignals.vhalReferences + dexSignals.aidlInterfaces)
            .joinToString(" ").lowercase(Locale.US)

        val allBlob = "$pkgLow $pathLow $labelLow $activitiesText $layoutsText $arscText $dexCanText"

        // Отсеиваем заведомо мультимедийные / посторонние приложения, если у них нет явных настроек авто
        val isMediaNoise = (pkgLow.contains("kuwo") || pkgLow.contains("ximalaya") ||
            pkgLow.contains("kwmusic") || pkgLow.contains("autonavi")) &&
            CAR_SETTINGS_STRONG_TOKENS.none { allBlob.contains(it) }
        if (isMediaNoise) {
            return CarSettingsClassification(
                isCarSettingsApp = false,
                score = 0,
                categories = emptyList(),
                reasons = emptyList()
            )
        }

        var score = 0
        val reasons = LinkedHashSet<String>()
        val categories = LinkedHashSet<String>()

        for (tok in CAR_SETTINGS_STRONG_TOKENS) {
            if (pkgLow.contains(tok) || pathLow.contains(tok) || labelLow.contains(tok)) {
                score += 35
                reasons.add("Пакет/путь: $tok")
            }
        }

        val matchingActivities = manifest?.activities.orEmpty().filter { act ->
            val n = act.name.lowercase(Locale.US)
            CAR_SETTINGS_UI_TOKENS.any { n.contains(it) } ||
                n.contains("car") || n.contains("engmode")
        }
        if (matchingActivities.isNotEmpty()) {
            score += 25
            reasons.add("Экраны (${matchingActivities.size}): ${matchingActivities.take(2).joinToString { it.name.substringAfterLast('.') }}")
        }

        val settingLayouts = uiResources.layoutFiles.filter { f ->
            val fl = f.lowercase(Locale.US)
            CAR_SETTINGS_UI_TOKENS.any { fl.contains(it) } || fl.contains("car")
        }
        if (settingLayouts.isNotEmpty()) {
            score += 18
            reasons.add("Layout: ${settingLayouts.take(3).joinToString()}")
        }

        if (uiResources.carSettingsUiStrings.isNotEmpty()) {
            score += 15
            reasons.add("UI-строки (${uiResources.carSettingsUiStrings.size}): ${uiResources.carSettingsUiStrings.take(3).joinToString()}")
        }

        if (dexSignals.carSettingAndCanSignals.isNotEmpty() || dexSignals.vhalReferences.isNotEmpty()) {
            score += 20
            reasons.add("DEX CAN/VHAL/CarSettings (${dexSignals.carSettingAndCanSignals.size + dexSignals.vhalReferences.size})")
        }

        if (manifest?.usesPermissions.orEmpty().any {
                it.contains("android.car.permission.") || it.contains("desay") || it.contains("ebo")
            }
        ) {
            score += 15
            reasons.add("Car/OEM разрешения")
        }

        // Категоризация разделов настроек авто
        if (allBlob.contains("hvac") || allBlob.contains("climate") || allBlob.contains("clima") ||
            allBlob.contains("defrost") || allBlob.contains("aircond") || allBlob.contains("空调")
        ) {
            categories.add("Климат / HVAC")
        }
        if (allBlob.contains("setting") || allBlob.contains("mycar") || allBlob.contains("carcontrol") ||
            allBlob.contains("door") || allBlob.contains("mirror") || allBlob.contains("ambient") ||
            allBlob.contains("comfort") || allBlob.contains("generalcarservice") || allBlob.contains("wiper")
        ) {
            categories.add("Настройки авто / Комфорт")
        }
        if (allBlob.contains("adas") || allBlob.contains("driverassistance") || allBlob.contains("rvc") ||
            allBlob.contains("avm") || allBlob.contains("360") || allBlob.contains("lane") || allBlob.contains("park")
        ) {
            categories.add("ADAS / RVC / Парковка")
        }
        if (allBlob.contains("engmode") || allBlob.contains("svadapter") || allBlob.contains("caninfo") ||
            allBlob.contains("canbus") || allBlob.contains("mcu")
        ) {
            categories.add("CAN / Инженерное меню")
        }
        if (allBlob.contains("cluster") || allBlob.contains("tpms") || allBlob.contains("hud")) {
            categories.add("Приборка / TPMS")
        }

        // Для чисто сервисного APK без Activity требуем >= 35 очков; с UI-экранами достаточно >= 30
        val hasUi = manifest?.activities.orEmpty().isNotEmpty() || uiResources.layoutFiles.isNotEmpty()
        val isCarSettings = (hasUi && score >= 30) || score >= 40

        if (isCarSettings && categories.isEmpty()) {
            categories.add("Настройки авто / CAN")
        }

        return CarSettingsClassification(
            isCarSettingsApp = isCarSettings,
            score = score,
            categories = categories.toList(),
            reasons = reasons.toList()
        )
    }

    // ==================== 2. 5-Section Technical Passport Generator ====================

    fun buildFiveSectionTechnicalReport(
        app: MaxAppFinding,
        targetTopic: String = "настройки авто / HVAC / CAN-сервисы"
    ): String = buildString {
        val pkg = app.packageName
        val isSystemUid = !app.sharedUserId.isNullOrBlank()
        val privOrSigPerms = app.usesPermissions.filter { p ->
            p in SYSTEM_OR_PRIVILEGED_PERMS || p.startsWith("android.car.permission.") ||
                p.contains("OEM", ignoreCase = true) || p.contains("SYSTEM", ignoreCase = true)
        }
        val requiredOemLibs = app.usesLibraries.filter { lib ->
            lib.required && OEM_OPTIONAL_LIBRARY_HINTS.any { lib.name.lowercase(Locale.US).contains(it) }
        }
        val mainActivities = app.activities.filter { act ->
            act.intentFilters.any { f ->
                f.actions.any { it == "android.intent.action.MAIN" } ||
                    f.categories.any { it == "android.intent.category.LAUNCHER" }
            }
        }

        appendLine("ТЕХНИЧЕСКИЙ ОТЧЁТ ПО APK: $pkg")
        appendLine("Цель анализа: $targetTopic")
        appendLine("Источник: ${app.partition}:${app.fullPath} (${app.sizeBytes} Б)")
        if (app.isCarSettingsApp) {
            appendLine("Классификация: [НАСТРОЙКИ АВТО • Оценка ${app.carSettingsScore}] ${app.carSettingsCategories.joinToString(", ")}")
            if (app.carSettingsReasons.isNotEmpty()) {
                appendLine("Признаки: ${app.carSettingsReasons.joinToString("; ")}")
            }
        }
        appendLine("======================================================================")
        appendLine()

        // 1. Паспорт пакета
        appendLine("1. ПАСПОРТ ПАКЕТА:")
        appendLine("   • packageName: $pkg")
        appendLine("   • appLabel: ${app.appLabel ?: "—"}")
        appendLine("   • versionName / versionCode: ${app.versionName} / ${app.versionCode ?: "—"}")
        appendLine("   • minSdk / targetSdk: ${app.minSdk ?: "—"} / ${app.targetSdk ?: "—"}")
        appendLine("   • sharedUserId: ${app.sharedUserId ?: "нет (не требуется системный UID)"}")
        if (app.usesLibraries.isNotEmpty()) {
            appendLine("   • uses-library: ${app.usesLibraries.joinToString(", ") { "${it.name} (required=${it.required})" }}")
        }
        if (app.certificates.isNotEmpty()) {
            val c = app.certificates.first()
            appendLine("   • Подпись (${c.scheme}): ${c.subject} | SHA-256=${c.sha256}")
        }
        appendLine("   • Требуемые <uses-permission> (${app.usesPermissions.size}):")
        if (app.usesPermissions.isEmpty()) {
            appendLine("     (нет)")
        } else {
            app.usesPermissions.forEach { p -> appendLine("     - $p") }
        }
        appendLine("   • Кастомные <permission> (${app.declaredPermissions.size}):")
        if (app.declaredPermissions.isEmpty()) {
            appendLine("     (нет)")
        } else {
            app.declaredPermissions.forEach { p -> appendLine("     - $p") }
        }

        // Оценка возможности запуска на обычном Android без подписи OEM
        appendLine("   • Оценка запуска на обычном Android / эмуляторе без OEM-подписи:")
        val blockers = buildLaunchBlockers(app, privOrSigPerms, requiredOemLibs, mainActivities)
        if (blockers.isEmpty()) {
            appendLine("     [ВОЗМОЖНО НАПРЯМУЮ] Критичных системных блокеров (sharedUserId / обязательных OEM-библиотек) не обнаружено.")
        } else {
            appendLine("     [ТРЕБУЕТСЯ SANDBOX-ПАТЧ ИЛИ MOCK] Обнаружены ограничения:")
            blockers.forEach { b -> appendLine("     ! $b") }
            if (isSystemUid || requiredOemLibs.isNotEmpty()) {
                appendLine("     -> Решение: кнопка «Sandbox APK» в этом окне удалит sharedUserId, сделает OEM uses-library опциональными, откроет Activity и переподпишет APK.")
            }
        }
        appendLine()

        // 2. Точки входа
        appendLine("2. ТОЧКИ ВХОДА (AndroidManifest.xml):")
        fun appendComponentsBlock(title: String, list: List<ApkComponentDecl>) {
            appendLine("   • $title (${list.size}):")
            if (list.isEmpty()) {
                appendLine("     (нет)")
            } else {
                list.forEach { c ->
                    val expStr = when (c.exported) {
                        true -> "exported=true"
                        false -> "exported=false"
                        null -> "exported=implicit(${c.effectiveExported})"
                    }
                    val permStr = c.permission?.let { " perm=$it" }.orEmpty()
                    val authStr = c.authorities?.let { " auth=$it" }.orEmpty()
                    appendLine("     - ${c.name} [$expStr$permStr$authStr]")
                    c.intentFilters.forEachIndexed { idx, flt ->
                        val parts = buildList {
                            if (flt.actions.isNotEmpty()) add("actions=${flt.actions.joinToString(",")}")
                            if (flt.categories.isNotEmpty()) add("cats=${flt.categories.joinToString(",")}")
                            if (flt.dataSpecs.isNotEmpty()) add("data=${flt.dataSpecs.joinToString(",")}")
                        }
                        appendLine("       filter#${idx + 1}: ${parts.joinToString(" | ")}")
                    }
                }
            }
        }
        appendComponentsBlock("Activity", app.activities)
        appendComponentsBlock("Service", app.services)
        appendComponentsBlock("BroadcastReceiver", app.receivers)
        appendComponentsBlock("ContentProvider", app.providers)

        val dialogsAndOverlays = findCallableDialogsAndOverlays(app)
        appendLine("   • Экраны, диалоги и оверлеи для вызова через am start / am broadcast (${dialogsAndOverlays.size}):")
        if (dialogsAndOverlays.isEmpty()) {
            appendLine("     (явные диалоги/оверлеи не выделены — используйте основную Activity)")
        } else {
            dialogsAndOverlays.forEach { d -> appendLine("     * $d") }
        }
        appendLine()

        // 3. Связь с автомобильной шиной и сервисами
        appendLine("3. СВЯЗЬ С АВТОМОБИЛЬНОЙ ШИНОЙ И СЕРВИСАМИ:")
        appendLine("   • VHAL / CarPropertyManager / CarHvac: ${app.dexSignals.vhalReferences.ifEmpty { listOf("не найдено") }.joinToString(", ")}")
        appendLine("   • AIDL / Binder интерфейсы: ${app.dexSignals.aidlInterfaces.ifEmpty { listOf("не найдено") }.joinToString(", ")}")
        appendLine("   • CAN / Настройки авто / Константы: ${(app.dexSignals.carSettingAndCanSignals + app.dexSignals.cameraAndMcuSignals).distinct().ifEmpty { listOf("не найдено") }.joinToString(", ")}")
        appendLine("   • Нативные библиотеки JNI (.so): ${app.dexSignals.loadedNativeLibs.ifEmpty { listOf("нет") }.joinToString(", ")}")
        appendLine("   • JNI native классы: ${app.dexSignals.jniNativeMethods.ifEmpty { listOf("нет") }.joinToString(", ")}")
        appendLine("   • Сокеты / SerialPort / /dev: ${(app.dexSignals.socketsAndSerial + app.dexSignals.deviceNodeRefs).distinct().ifEmpty { listOf("нет") }.joinToString(", ")}")
        val allActions = (app.manifestIntentActions + app.dexSignals.intentActions).distinct()
        appendLine("   • Broadcast / Intent события (${allActions.size}): ${allActions.ifEmpty { listOf("нет") }.joinToString(", ")}")
        if (app.dexSignals.contentUris.isNotEmpty()) {
            appendLine("   • ContentProvider URI: ${app.dexSignals.contentUris.joinToString(", ")}")
        }
        appendLine()

        // 4. Ресурсы и UI-структура
        appendLine("4. РЕСУРСЫ И UI-СТРУКТУРА:")
        appendLine("   • Ключевые layout-файлы (${app.uiLayouts.size}): ${app.uiLayouts.take(20).ifEmpty { listOf("не обнаружены") }.joinToString(", ")}")
        appendLine("   • Диалоги / оверлеи / авто-фрагменты (${app.uiDialogsAndOverlays.size}): ${app.uiDialogsAndOverlays.take(16).ifEmpty { listOf("нет") }.joinToString(", ")}")
        if (app.uiCarStrings.isNotEmpty()) {
            appendLine("   • UI-метки и строки настроек (${app.uiCarStrings.size}): ${app.uiCarStrings.take(20).joinToString(" | ")}")
        }
        appendLine("   • Только чтение / индикация (RX): ${app.dexSignals.dexReadOps.ifEmpty { listOf("не выявлено в method_ids") }.joinToString(", ")}")
        appendLine("   • Отправка команд в MCU/CAN (TX): ${app.dexSignals.dexWriteOps.ifEmpty { listOf("не выявлено в method_ids") }.joinToString(", ")}")
        appendLine()

        // 5. Итог и команды проверки
        appendLine("5. ИТОГ И КОМАНДЫ ПРОВЕРКИ / ЗАПУСКА:")
        val adbCmds = buildAdbLaunchCommands(app, sandboxReady = false)
        adbCmds.forEach { cmd -> appendLine("   $cmd") }
        appendLine()
        appendLine("   Что заглушить / эмулировать (Mock) вне штатного ГУ:")
        val mocks = buildMockChecklist(app)
        mocks.forEach { m -> appendLine("   - $m") }
    }

    fun buildLaunchBlockers(
        app: MaxAppFinding,
        privOrSigPerms: List<String> = app.usesPermissions.filter {
            it in SYSTEM_OR_PRIVILEGED_PERMS || it.startsWith("android.car.permission.")
        },
        requiredOemLibs: List<ApkUsesLibraryDecl> = app.usesLibraries.filter { lib ->
            lib.required && OEM_OPTIONAL_LIBRARY_HINTS.any { lib.name.lowercase(Locale.US).contains(it) }
        },
        mainActivities: List<ApkComponentDecl> = app.activities.filter { act ->
            act.intentFilters.any { f -> f.actions.contains("android.intent.action.MAIN") }
        }
    ): List<String> {
        val out = mutableListOf<String>()
        if (!app.sharedUserId.isNullOrBlank()) {
            out.add("sharedUserId=${app.sharedUserId} -> без подписи OEM установка завершится INSTALL_FAILED_SHARED_USER_INCOMPATIBLE")
        }
        if (requiredOemLibs.isNotEmpty()) {
            out.add("Обязательные <uses-library>: ${requiredOemLibs.joinToString { it.name }} -> без них установка даст INSTALL_FAILED_MISSING_SHARED_LIBRARY")
        }
        if (privOrSigPerms.isNotEmpty()) {
            out.add("Системные/Car права (${privOrSigPerms.size}): ${privOrSigPerms.take(4).joinToString()}")
        }
        if (app.activities.isEmpty()) {
            out.add("Нет ни одной Activity (фоновый сервис/провайдер) — на рабочем столе не появится, запуск через am startservice / am broadcast")
        } else if (mainActivities.isEmpty()) {
            out.add("Нет LAUNCHER Activity — запуск возможен только явно через adb shell am start -n или action")
        }
        if (app.dexSignals.aidlInterfaces.isNotEmpty() || app.dexSignals.vhalReferences.isNotEmpty()) {
            out.add("Связь с Binder/VHAL/CAN (${(app.dexSignals.aidlInterfaces + app.dexSignals.vhalReferences).take(3).joinToString()}) — без мока возможен null-возврат или NPE при старте UI")
        }
        return out
    }

    fun findCallableDialogsAndOverlays(app: MaxAppFinding): List<String> {
        val out = LinkedHashSet<String>()
        app.activities.forEach { act ->
            val low = act.name.lowercase(Locale.US)
            if (low.contains("dialog") || low.contains("overlay") || low.contains("popup") ||
                low.contains("float") || low.contains("hvac") || low.contains("setting") ||
                low.contains("car") || low.contains("eng") || low.contains("rvc") || low.contains("adas")
            ) {
                val acts = act.intentFilters.flatMap { it.actions }.distinct()
                val suffix = if (acts.isNotEmpty()) " (actions: ${acts.joinToString()})" else ""
                out.add("Activity ${act.name} [exported=${act.effectiveExported}]$suffix")
            }
        }
        app.receivers.forEach { rcv ->
            val acts = rcv.intentFilters.flatMap { it.actions }.distinct()
            if (acts.isNotEmpty() || rcv.name.lowercase(Locale.US).contains("dialog") ||
                rcv.name.lowercase(Locale.US).contains("hvac") || rcv.name.lowercase(Locale.US).contains("car")
            ) {
                out.add("Receiver ${rcv.name} -> broadcast ${acts.joinToString().ifBlank { "(explicit)" }}")
            }
        }
        app.services.forEach { svc ->
            val acts = svc.intentFilters.flatMap { it.actions }.distinct()
            if (acts.isNotEmpty() || svc.name.lowercase(Locale.US).contains("float") ||
                svc.name.lowercase(Locale.US).contains("overlay") || svc.name.lowercase(Locale.US).contains("hvac")
            ) {
                out.add("Service ${svc.name} [exported=${svc.effectiveExported}]")
            }
        }
        return out.toList()
    }

    fun buildAdbLaunchCommands(
        app: MaxAppFinding,
        sandboxFileName: String? = null,
        sandboxReady: Boolean = false
    ): List<String> {
        val cmds = mutableListOf<String>()
        val apkArg = sandboxFileName ?: app.fullPath.substringAfterLast('/')
        cmds.add("adb install -r -g \"$apkArg\"")

        val mainAct = app.activities.firstOrNull { act ->
            act.intentFilters.any { it.actions.contains("android.intent.action.MAIN") }
        } ?: app.activities.firstOrNull { it.effectiveExported || sandboxReady }
            ?: app.activities.firstOrNull()

        if (mainAct != null) {
            cmds.add("adb shell am start -n ${app.packageName}/${mainAct.name}")
        }
        app.activities.filter { it != mainAct }.take(4).forEach { act ->
            val action = act.intentFilters.flatMap { it.actions }.firstOrNull()
            if (action != null && action != "android.intent.action.MAIN") {
                cmds.add("adb shell am start -a $action -n ${app.packageName}/${act.name}")
            } else {
                cmds.add("adb shell am start -n ${app.packageName}/${act.name}")
            }
        }
        app.services.filter { it.effectiveExported }.take(2).forEach { svc ->
            cmds.add("adb shell am startservice -n ${app.packageName}/${svc.name}")
        }
        (app.manifestIntentActions + app.dexSignals.intentActions)
            .distinct()
            .filter { it != "android.intent.action.MAIN" && !it.startsWith("android.intent.action.BOOT") }
            .take(4)
            .forEach { act ->
                cmds.add("adb shell am broadcast -a $act")
            }
        return cmds
    }

    fun buildMockChecklist(app: MaxAppFinding): List<String> {
        val out = mutableListOf<String>()
        if (!app.sharedUserId.isNullOrBlank()) {
            out.add("Удалить android:sharedUserId=\"${app.sharedUserId}\" из AndroidManifest.xml и переподписать v1+v2 (выполняется автоматически в «Sandbox APK»).")
        }
        if (app.usesLibraries.any { it.required }) {
            out.add("Переключить <uses-library> (${app.usesLibraries.filter { it.required }.joinToString { it.name }}) в android:required=\"false\" и положить заглушку android.car / OEM JAR на bootclasspath эмулятора при необходимости.")
        }
        if (app.dexSignals.aidlInterfaces.isNotEmpty()) {
            out.add("Заглушить Binder/AIDL сервисы (${app.dexSignals.aidlInterfaces.take(5).joinToString()}) — возвращать безопасные значения по умолчанию (false/0/empty list) вместо null.")
        }
        if (app.dexSignals.vhalReferences.isNotEmpty()) {
            out.add("Эмулировать Android Car API / CarPropertyManager (${app.dexSignals.vhalReferences.take(3).joinToString()}) через mock-сервис CarService на эмуляторе.")
        }
        if (app.dexSignals.loadedNativeLibs.isNotEmpty()) {
            out.add("Проверить архитектуру нативных библиотек (${app.dexSignals.loadedNativeLibs.take(4).joinToString()}): при запуске на x86_64 эмуляторе нужен ARM-транслятор (libhoudini) или подмена JNI-методов заглушкой.")
        }
        if (app.dexSignals.deviceNodeRefs.isNotEmpty() || app.dexSignals.socketsAndSerial.isNotEmpty()) {
            out.add("Заглушить обращение к UART/CAN узлам (${(app.dexSignals.deviceNodeRefs + app.dexSignals.socketsAndSerial).take(4).joinToString()}).")
        }
        if (out.isEmpty()) {
            out.add("Критичных аппаратных заглушек не обнаружено — переподписи под debug/sandbox ключ достаточно для старта UI.")
        }
        return out
    }

    // ==================== 3. Sandbox APK Patcher & Re-signer ====================

    fun prepareSandboxApk(
        sourceApkFile: File,
        outApkFile: File,
        keyDir: File,
        app: MaxAppFinding
    ): SandboxApkResult {
        require(sourceApkFile.exists() && sourceApkFile.length() > 22L) {
            "Исходный APK не найден: ${sourceApkFile.name}"
        }
        outApkFile.parentFile?.mkdirs()
        if (outApkFile.exists()) outApkFile.delete()
        sourceApkFile.copyTo(outApkFile, overwrite = true)

        val entries = ZipSectionReader.listEntriesFromPartFile(outApkFile)
        val manifestEntry = entries.firstOrNull { it.fileName == "AndroidManifest.xml" }
            ?: error("AndroidManifest.xml не найден внутри ${sourceApkFile.name}")

        val origManifestBytes = RandomAccessFile(outApkFile, "r").use { raf ->
            ZipSectionReader.readEntryBytesLimitedFromRaf(
                raf = raf,
                baseOffset = 0L,
                sectionSize = outApkFile.length(),
                entry = manifestEntry,
                maxBytes = 4 * 1024 * 1024
            )
        }

        val patchResult = patchManifestForSandbox(origManifestBytes)
        val appliedPatches = mutableListOf<String>()
        if (patchResult.removedSharedUserId != null) {
            appliedPatches.add("Удалён sharedUserId=\"${patchResult.removedSharedUserId}\"")
        }
        if (patchResult.relaxedUsesLibrariesCount > 0) {
            appliedPatches.add("Библиотеки <uses-library> переведены в required=\"false\" (${patchResult.relaxedUsesLibrariesCount})")
        }
        if (patchResult.exportedActivitiesCount > 0) {
            appliedPatches.add("Экспортированы Activity для прямого запуска (${patchResult.exportedActivitiesCount})")
        }

        if (patchResult.wasModified) {
            patchResult.patchedBytes.inputStream().use { stream ->
                ZipSectionReader.replaceOrAddEntryFromStream(
                    zipFile = outApkFile,
                    entryPath = "AndroidManifest.xml",
                    input = stream,
                    compressionMethodCode = manifestEntry.compressionMethod
                )
            }
        }

        val effectiveMinSdk = (app.minSdk ?: 19).coerceIn(14, 34)
        val signRes = ApkSigner.signApkFile(keyDir = keyDir, apkFile = outApkFile, minSdk = effectiveMinSdk)
        appliedPatches.add("Выполнена переподпись APK (v1 + v2): ${signRes.certSubject}")

        val remaining = buildMockChecklist(
            app.copy(
                sharedUserId = if (patchResult.removedSharedUserId != null) null else app.sharedUserId,
                usesLibraries = if (patchResult.relaxedUsesLibrariesCount > 0) {
                    app.usesLibraries.map { it.copy(required = false) }
                } else app.usesLibraries
            )
        )

        return SandboxApkResult(
            outputApkFile = outApkFile,
            packageName = app.packageName,
            versionLabel = "${app.versionName} (${app.versionCode ?: "—"})",
            signStatus = signRes.statusMessage,
            sha256 = signRes.sha256,
            appliedPatches = appliedPatches,
            remainingBlockers = remaining,
            adbInstallCommand = "adb install -r -g \"${outApkFile.name}\"",
            adbLaunchCommands = buildAdbLaunchCommands(
                app = app,
                sandboxFileName = outApkFile.name,
                sandboxReady = true
            )
        )
    }

    fun patchManifestForSandbox(manifestBytes: ByteArray): ManifestPatchResult {
        if (manifestBytes.size < 8) return ManifestPatchResult(manifestBytes)
        val rootType = readU16LE(manifestBytes, 0)
        return if (rootType == RES_XML_TYPE) {
            patchBinaryAxmlForSandbox(manifestBytes)
        } else {
            patchPlainTextManifestForSandbox(manifestBytes)
        }
    }

    private fun patchBinaryAxmlForSandbox(origBytes: ByteArray): ManifestPatchResult {
        val rootHdrSize = readU16LE(origBytes, 2).coerceAtLeast(8)
        var pos = rootHdrSize
        var strings: List<String> = emptyList()

        // Сначала считываем string pool для определения имён тегов и атрибутов
        while (pos + 8 <= origBytes.size) {
            val chunkType = readU16LE(origBytes, pos)
            val chunkHdrSize = readU16LE(origBytes, pos + 2)
            val chunkSizeLong = readU32LE(origBytes, pos + 4)
            if (chunkSizeLong < 8L || chunkHdrSize < 8 || pos.toLong() + chunkSizeLong > origBytes.size.toLong()) break
            val chunkSize = chunkSizeLong.toInt()
            if (chunkType == RES_STRING_POOL_TYPE) {
                strings = parseStringPool(origBytes, pos, chunkHdrSize, chunkSize)
                break
            }
            pos += chunkSize
        }
        if (strings.isEmpty()) return ManifestPatchResult(origBytes)

        var removedSharedUid: String? = null
        var relaxedLibs = 0
        var exportedActs = 0
        var modified = false

        val out = ByteArrayOutputStream(origBytes.size)
        out.write(origBytes, 0, rootHdrSize)
        pos = rootHdrSize

        while (pos + 8 <= origBytes.size) {
            val chunkType = readU16LE(origBytes, pos)
            val chunkHdrSize = readU16LE(origBytes, pos + 2)
            val chunkSizeLong = readU32LE(origBytes, pos + 4)
            if (chunkSizeLong < 8L || chunkHdrSize < 8 || pos.toLong() + chunkSizeLong > origBytes.size.toLong()) {
                out.write(origBytes, pos, origBytes.size - pos)
                pos = origBytes.size
                break
            }
            val chunkSize = chunkSizeLong.toInt()

            if (chunkType == RES_XML_START_ELEMENT_TYPE && pos + 36 <= pos + chunkSize) {
                val tagName = strings.getOrNull(readI32LE(origBytes, pos + 20)).orEmpty()
                val attrStart = readU16LE(origBytes, pos + 24)
                val attrSize = readU16LE(origBytes, pos + 26).coerceAtLeast(20)
                val attrCount = readU16LE(origBytes, pos + 28)
                val attrsBase = pos + 16 + attrStart

                val chunkBuf = origBytes.copyOfRange(pos, pos + chunkSize)
                val localAttrsBase = 16 + attrStart

                var removeAttrIdx = -1
                if (tagName == "manifest") {
                    for (a in 0 until attrCount) {
                        val aOff = localAttrsBase + a * attrSize
                        if (aOff + 20 > chunkBuf.size) break
                        val aName = strings.getOrNull(readI32LE(chunkBuf, aOff + 4))
                        if (aName == "sharedUserId") {
                            val rawValIdx = readI32LE(chunkBuf, aOff + 8)
                            val dataVal = readI32LE(chunkBuf, aOff + 16)
                            removedSharedUid = strings.getOrNull(dataVal) ?: strings.getOrNull(rawValIdx) ?: "sharedUserId"
                            removeAttrIdx = a
                            break
                        }
                    }
                } else if (tagName == "uses-library") {
                    for (a in 0 until attrCount) {
                        val aOff = localAttrsBase + a * attrSize
                        if (aOff + 20 > chunkBuf.size) break
                        val aName = strings.getOrNull(readI32LE(chunkBuf, aOff + 4))
                        val dataType = chunkBuf[aOff + 15].toInt() and 0xFF
                        val dataVal = readI32LE(chunkBuf, aOff + 16)
                        if (aName == "required" && dataType == TYPE_INT_BOOLEAN && dataVal != 0) {
                            putI32LE(chunkBuf, aOff + 16, 0) // false
                            relaxedLibs++
                            modified = true
                        }
                    }
                } else if (tagName == "activity" || tagName == "activity-alias") {
                    for (a in 0 until attrCount) {
                        val aOff = localAttrsBase + a * attrSize
                        if (aOff + 20 > chunkBuf.size) break
                        val aName = strings.getOrNull(readI32LE(chunkBuf, aOff + 4))
                        val dataType = chunkBuf[aOff + 15].toInt() and 0xFF
                        val dataVal = readI32LE(chunkBuf, aOff + 16)
                        if (aName == "exported" && dataType == TYPE_INT_BOOLEAN && dataVal == 0) {
                            putI32LE(chunkBuf, aOff + 16, -1) // true
                            exportedActs++
                            modified = true
                        }
                    }
                }

                if (removeAttrIdx in 0 until attrCount) {
                    val remOff = localAttrsBase + removeAttrIdx * attrSize
                    val trimmedChunk = ByteArray(chunkBuf.size - attrSize)
                    System.arraycopy(chunkBuf, 0, trimmedChunk, 0, remOff)
                    System.arraycopy(chunkBuf, remOff + attrSize, trimmedChunk, remOff, chunkBuf.size - (remOff + attrSize))

                    putU32LE(trimmedChunk, 4, trimmedChunk.size.toLong())
                    putU16LE(trimmedChunk, 28, attrCount - 1)
                    // Поправляем 1-based индексы idIndex / classIndex / styleIndex
                    for (idxOff in intArrayOf(30, 32, 34)) {
                        val v = readU16LE(trimmedChunk, idxOff)
                        if (v == removeAttrIdx + 1) putU16LE(trimmedChunk, idxOff, 0)
                        else if (v > removeAttrIdx + 1) putU16LE(trimmedChunk, idxOff, v - 1)
                    }
                    out.write(trimmedChunk)
                    modified = true
                } else {
                    out.write(chunkBuf)
                }
            } else {
                out.write(origBytes, pos, chunkSize)
            }
            pos += chunkSize
        }

        val finalBytes = out.toByteArray()
        if (modified && finalBytes.size >= 8) {
            putU32LE(finalBytes, 4, finalBytes.size.toLong())
        }
        return ManifestPatchResult(
            patchedBytes = finalBytes,
            removedSharedUserId = removedSharedUid,
            relaxedUsesLibrariesCount = relaxedLibs,
            exportedActivitiesCount = exportedActs,
            wasModified = modified
        )
    }

    private fun patchPlainTextManifestForSandbox(origBytes: ByteArray): ManifestPatchResult {
        var text = String(origBytes, StandardCharsets.UTF_8)
        var removedUid: String? = null
        var relaxed = 0
        var exported = 0
        var modified = false

        val uidRegex = Regex("\\s+(?:android:)?sharedUserId\\s*=\\s*\"([^\"]*)\"")
        uidRegex.find(text)?.let { m ->
            removedUid = m.groupValues[1]
            text = text.replaceRange(m.range, "")
            modified = true
        }

        val reqRegex = Regex("""(<uses-library\b[^>]*?\b(?:android:)?required\s*=\s*")true("[^>]*>)""")
        text = reqRegex.replace(text) { m ->
            relaxed++
            modified = true
            "${m.groupValues[1]}false${m.groupValues[2]}"
        }

        val expRegex = Regex("""(<activity(?:-alias)?\b[^>]*?\b(?:android:)?exported\s*=\s*")false("[^>]*>)""")
        text = expRegex.replace(text) { m ->
            exported++
            modified = true
            "${m.groupValues[1]}true${m.groupValues[2]}"
        }

        return ManifestPatchResult(
            patchedBytes = if (modified) text.toByteArray(StandardCharsets.UTF_8) else origBytes,
            removedSharedUserId = removedUid,
            relaxedUsesLibrariesCount = relaxed,
            exportedActivitiesCount = exported,
            wasModified = modified
        )
    }

    // ==================== Minimal AXML StringPool & Binary Helpers ====================

    private fun parseStringPool(bytes: ByteArray, poolOff: Int, hdrSize: Int, chunkSize: Int): List<String> {
        if (poolOff + 28 > bytes.size) return emptyList()
        val stringCount = readU32LE(bytes, poolOff + 8).toInt().coerceIn(0, 65536)
        val flags = readU32LE(bytes, poolOff + 16).toInt()
        val stringsStart = readU32LE(bytes, poolOff + 20).toInt()
        val isUtf8 = (flags and UTF8_FLAG) != 0

        val offsetsBase = poolOff + hdrSize
        val dataBase = poolOff + stringsStart
        val chunkEnd = minOf(bytes.size, poolOff + chunkSize)
        if (offsetsBase + stringCount * 4 > chunkEnd || dataBase >= chunkEnd) return emptyList()

        val result = ArrayList<String>(stringCount)
        for (i in 0 until stringCount) {
            val relOff = readU32LE(bytes, offsetsBase + i * 4).toInt()
            val sOff = dataBase + relOff
            if (sOff < dataBase || sOff >= chunkEnd) {
                result.add("")
                continue
            }
            result.add(if (isUtf8) readPoolUtf8(bytes, sOff, chunkEnd) else readPoolUtf16(bytes, sOff, chunkEnd))
        }
        return result
    }

    private fun readPoolUtf8(bytes: ByteArray, start: Int, limit: Int): String {
        var p = start
        if (p < limit && (bytes[p].toInt() and 0x80) != 0) p += 2 else p += 1
        val byteLen = if (p < limit) {
            val b0 = bytes[p].toInt() and 0xFF
            if ((b0 and 0x80) != 0 && p + 1 < limit) {
                val b1 = bytes[p + 1].toInt() and 0xFF
                p += 2
                ((b0 and 0x7F) shl 8) or b1
            } else {
                p += 1
                b0
            }
        } else 0
        val safeLen = byteLen.coerceIn(0, (limit - p).coerceAtLeast(0))
        return String(bytes, p, safeLen, StandardCharsets.UTF_8)
    }

    private fun readPoolUtf16(bytes: ByteArray, start: Int, limit: Int): String {
        if (start + 2 > limit) return ""
        var p = start
        val u0 = readU16LE(bytes, p)
        val charLen = if ((u0 and 0x8000) != 0 && p + 4 <= limit) {
            val u1 = readU16LE(bytes, p + 2)
            p += 4
            ((u0 and 0x7FFF) shl 16) or u1
        } else {
            p += 2
            u0
        }
        val safeBytes = (charLen * 2).coerceIn(0, (limit - p).coerceAtLeast(0))
        return String(bytes, p, safeBytes, StandardCharsets.UTF_16LE)
    }

    private fun readU16LE(buf: ByteArray, offset: Int): Int =
        (buf[offset].toInt() and 0xFF) or ((buf[offset + 1].toInt() and 0xFF) shl 8)

    private fun readI32LE(buf: ByteArray, offset: Int): Int =
        (buf[offset].toInt() and 0xFF) or
            ((buf[offset + 1].toInt() and 0xFF) shl 8) or
            ((buf[offset + 2].toInt() and 0xFF) shl 16) or
            ((buf[offset + 3].toInt() and 0xFF) shl 24)

    private fun readU32LE(buf: ByteArray, offset: Int): Long =
        readI32LE(buf, offset).toLong() and 0xFFFFFFFFL

    private fun putU16LE(buf: ByteArray, offset: Int, value: Int) {
        buf[offset] = (value and 0xFF).toByte()
        buf[offset + 1] = ((value ushr 8) and 0xFF).toByte()
    }

    private fun putI32LE(buf: ByteArray, offset: Int, value: Int) {
        buf[offset] = (value and 0xFF).toByte()
        buf[offset + 1] = ((value ushr 8) and 0xFF).toByte()
        buf[offset + 2] = ((value ushr 16) and 0xFF).toByte()
        buf[offset + 3] = ((value ushr 24) and 0xFF).toByte()
    }

    private fun putU32LE(buf: ByteArray, offset: Int, value: Long) {
        putI32LE(buf, offset, value.toInt())
    }
}
