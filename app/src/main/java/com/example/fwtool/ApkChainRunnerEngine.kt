package com.example.fwtool

import java.io.File
import java.nio.charset.StandardCharsets
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.zip.ZipFile

enum class ApkChainWidgetKind {
    HEADER,
    NAV_ITEM,
    SWITCH,
    SLIDER,
    BUTTON,
    LIST,
    TEXT,
    CAN_SIGNAL
}

data class ApkChainWidget(
    val id: String,
    val kind: ApkChainWidgetKind,
    val label: String,
    val subtitle: String? = null,
    val targetNodeIndex: Int? = null,
    val targetPackage: String? = null,
    val targetAction: String? = null,
    val canCommandHint: String? = null,
    val initialChecked: Boolean = false,
    val initialSliderValue: Float = 0.5f,
    val sliderMin: Float = 0f,
    val sliderMax: Float = 100f,
    val sliderUnit: String = ""
)

data class ApkChainTransition(
    val label: String,
    val targetNodeIndex: Int? = null,
    val targetPackageName: String? = null,
    val intentAction: String? = null,
    val componentName: String? = null,
    val transitionKind: String // "NEXT_SECTION" | "SUB_DIALOG" | "FRAGMENT" | "BROADCAST" | "CROSS_APK"
)

data class ApkChainNode(
    val index: Int,
    val sectionTitle: String,
    val categoryTag: String,
    val componentName: String,
    val componentKind: String, // "Activity" | "PreferenceScreen" | "Dialog/Layout" | "Service/CAN"
    val layoutFileName: String? = null,
    val summary: String,
    val widgets: List<ApkChainWidget>,
    val outgoingTransitions: List<ApkChainTransition>,
    val canReadOps: List<String> = emptyList(),
    val canWriteOps: List<String> = emptyList(),
    val intentActions: List<String> = emptyList()
)

data class ApkChainCrossAppLink(
    val targetPackageName: String,
    val targetLabel: String,
    val reason: String,
    val matchedActionOrAidl: String
)

data class MockCarBusState(
    val ignitionAccOn: Boolean = true,
    val vehicleSpeedKmh: Int = 0,
    val leftTempC: Float = 22.0f,
    val rightTempC: Float = 22.5f,
    val fanLevel: Int = 3,
    val ambientBrightness: Int = 65,
    val seatHeatLeft: Boolean = false,
    val windshieldDefrostActive: Boolean = false,
    val adasLaneKeep: Boolean = true,
    val accEnabled: Boolean = true,
    val frontAssistActive: Boolean = true,
    val blindSpotDetection: Boolean = false,
    val parkAssistActive: Boolean = true,
    val oemSandboxActive: Boolean = true,
    val switchStates: Map<String, Boolean> = emptyMap(),
    val sliderStates: Map<String, Float> = emptyMap()
)

data class ApkChainBackstackEntry(
    val packageName: String,
    val appTitle: String,
    val nodeIndex: Int
)

data class ApkExecutionChainSession(
    val appFinding: MaxAppFinding,
    val appTitle: String,
    val nodes: List<ApkChainNode>,
    val currentNodeIndex: Int = 0,
    val visitedIndices: Set<Int> = setOf(0),
    val backstack: List<Int> = emptyList(),
    val appBackstack: List<ApkChainBackstackEntry> = emptyList(),
    val crossAppLinks: List<ApkChainCrossAppLink> = emptyList(),
    val mockBus: MockCarBusState = MockCarBusState(),
    val eventLog: List<String> = emptyList()
) {
    val currentNode: ApkChainNode?
        get() = nodes.getOrNull(currentNodeIndex)

    val nextLinearNode: ApkChainNode?
        get() = nodes.getOrNull(currentNodeIndex + 1)

    val canGoBack: Boolean
        get() = backstack.isNotEmpty() || appBackstack.isNotEmpty()
}

data class ArscResourceLookup(
    val globalStrings: List<String> = emptyList(),
    val resIdToString: Map<Int, String> = emptyMap(),
    val resIdToName: Map<Int, String> = emptyMap()
)

data class ParsedLayoutScreen(
    val zipPath: String,
    val fileName: String,
    val isPreferenceXml: Boolean,
    val widgets: List<ApkChainWidget>,
    val referencedTargets: List<String>
)

object ApkChainRunnerEngine {

    private const val RES_STRING_POOL_TYPE = 0x0001
    private const val RES_XML_TYPE = 0x0003
    private const val RES_XML_START_ELEMENT_TYPE = 0x0102
    private const val RES_XML_END_ELEMENT_TYPE = 0x0103
    private const val RES_TABLE_PACKAGE_TYPE = 0x0200
    private const val RES_TABLE_TYPE_TYPE = 0x0201
    private const val RES_TABLE_TYPE_SPEC_TYPE = 0x0202
    private const val TYPE_REFERENCE = 0x01
    private const val TYPE_STRING = 0x03
    private const val TYPE_INT_DEC = 0x10
    private const val TYPE_INT_HEX = 0x11
    private const val TYPE_INT_BOOLEAN = 0x12
    private const val FLAG_UTF8 = 0x0100

    private val NOISE_LAYOUT_PREFIXES = listOf(
        "abc_", "design_", "mtrl_", "notification_", "support_", "select_dialog_",
        "tooltip", "test_", "browser_actions_", "custom_dialog"
    )

    // ==================== 1. Build Full Interactive Execution Chain ====================

    fun buildChainSession(
        apkFile: File,
        appFinding: MaxAppFinding,
        allFirmwareApps: List<MaxAppFinding> = emptyList(),
        previousAppBackstack: List<ApkChainBackstackEntry> = emptyList(),
        initialMockBus: MockCarBusState = MockCarBusState()
    ): ApkExecutionChainSession {
        val lookup = extractArscLookup(apkFile)
        val parsedScreens = extractUiAndPreferenceScreens(apkFile, lookup)
        val crossAppLinks = findCrossAppLinks(appFinding, allFirmwareApps, parsedScreens)
        val nodes = assembleChainNodes(appFinding, parsedScreens, crossAppLinks)

        val appTitle = appFinding.appLabel
            ?.takeIf { it.isNotBlank() && !it.startsWith("@0x") }
            ?: resolveLabelHintFromLookup(lookup, appFinding.appLabel)
            ?: appFinding.packageName.substringAfterLast('.')

        val initEvents = buildList {
            add("${timeStamp()} [LAUNCH] Старт «$appTitle» (${appFinding.packageName}) в встроенной среде VW_REGIO")
            if (!appFinding.sharedUserId.isNullOrBlank()) {
                add("${timeStamp()} [SANDBOX] Эмулирован системный UID (${appFinding.sharedUserId}) без ADB/root")
            }
            if (appFinding.usesLibraries.isNotEmpty()) {
                add("${timeStamp()} [MOCK] Подключены заглушки библиотек: ${appFinding.usesLibraries.joinToString { it.name }}")
            }
            nodes.firstOrNull()?.let { first ->
                add("${timeStamp()} [SCREEN] Открыт шаг 1/${nodes.size}: ${first.sectionTitle} (${first.componentName})")
            }
        }

        return ApkExecutionChainSession(
            appFinding = appFinding,
            appTitle = appTitle,
            nodes = nodes,
            currentNodeIndex = 0,
            visitedIndices = setOf(0),
            backstack = emptyList(),
            appBackstack = previousAppBackstack,
            crossAppLinks = crossAppLinks,
            mockBus = initialMockBus,
            eventLog = initEvents
        )
    }

    // ==================== 2. Session State Transitions (Immutable Pure Helpers) ====================

    fun stepToNode(
        session: ApkExecutionChainSession,
        targetIndex: Int,
        triggerDescription: String
    ): ApkExecutionChainSession {
        if (targetIndex !in session.nodes.indices || targetIndex == session.currentNodeIndex) return session
        val prevNode = session.currentNode
        val targetNode = session.nodes[targetIndex]
        val line = "${timeStamp()} [NAV] ${prevNode?.sectionTitle ?: "—"} → ${targetNode.sectionTitle} ($triggerDescription)"
        val extraCanLine = if (targetNode.canReadOps.isNotEmpty()) {
            "${timeStamp()} [RX VHAL] Подписка на сигналы: ${targetNode.canReadOps.take(3).joinToString(", ")}"
        } else null

        val updatedLog = buildList {
            addAll(session.eventLog)
            add(line)
            if (extraCanLine != null) add(extraCanLine)
        }.takeLast(80)

        return session.copy(
            currentNodeIndex = targetIndex,
            visitedIndices = session.visitedIndices + targetIndex,
            backstack = (session.backstack + session.currentNodeIndex).takeLast(32),
            eventLog = updatedLog
        )
    }

    fun stepBack(session: ApkExecutionChainSession): ApkExecutionChainSession {
        if (session.backstack.isEmpty()) return session
        val prevIdx = session.backstack.last()
        val prevNode = session.nodes.getOrNull(prevIdx)
        val logLine = "${timeStamp()} [BACK] Возврат к разделу: ${prevNode?.sectionTitle ?: "#$prevIdx"}"
        return session.copy(
            currentNodeIndex = prevIdx.coerceIn(0, (session.nodes.size - 1).coerceAtLeast(0)),
            backstack = session.backstack.dropLast(1),
            eventLog = (session.eventLog + logLine).takeLast(80)
        )
    }

    fun toggleWidgetSwitch(
        session: ApkExecutionChainSession,
        widget: ApkChainWidget,
        checked: Boolean
    ): ApkExecutionChainSession {
        val nextSwitches = session.mockBus.switchStates.toMutableMap().apply { put(widget.id, checked) }
        val lblLow = widget.label.lowercase(Locale.US)
        val bus = session.mockBus.copy(
            switchStates = nextSwitches,
            seatHeatLeft = if (lblLow.contains("seat") || lblLow.contains("сиден")) checked else session.mockBus.seatHeatLeft,
            windshieldDefrostActive = if (lblLow.contains("defrost") || lblLow.contains("обогрев лобов") || lblLow.contains("windshield") || lblLow.contains("обдув")) checked else session.mockBus.windshieldDefrostActive,
            adasLaneKeep = if (lblLow.contains("lane") || lblLow.contains("удержан")) checked else session.mockBus.adasLaneKeep,
            accEnabled = if (lblLow.contains("acc") || lblLow.contains("круиз")) checked else session.mockBus.accEnabled,
            frontAssistActive = if (lblLow.contains("front") || lblLow.contains("aeb") || lblLow.contains("столкнов")) checked else session.mockBus.frontAssistActive,
            blindSpotDetection = if (lblLow.contains("bsd") || lblLow.contains("слепых")) checked else session.mockBus.blindSpotDetection,
            parkAssistActive = if (lblLow.contains("park") || lblLow.contains("парков")) checked else session.mockBus.parkAssistActive,
            ignitionAccOn = if (lblLow.contains("acc_ig") || lblLow.contains("зажиг")) checked else session.mockBus.ignitionAccOn
        )
        val txCmd = widget.canCommandHint ?: "setProperty(${widget.label}, $checked)"
        val logLine = "${timeStamp()} [TX CAN] $txCmd → ${if (checked) "ON" else "OFF"}"
        return session.copy(
            mockBus = bus,
            eventLog = (session.eventLog + logLine).takeLast(80)
        )
    }

    fun updateWidgetSlider(
        session: ApkExecutionChainSession,
        widget: ApkChainWidget,
        newValue: Float
    ): ApkExecutionChainSession {
        val nextSliders = session.mockBus.sliderStates.toMutableMap().apply { put(widget.id, newValue) }
        val lblLow = widget.label.lowercase(Locale.US)
        val bus = session.mockBus.copy(
            sliderStates = nextSliders,
            leftTempC = if (lblLow.contains("temp") || lblLow.contains("темп") || lblLow.contains("clima") || lblLow.contains("климат")) newValue else session.mockBus.leftTempC,
            fanLevel = if (lblLow.contains("fan") || lblLow.contains("вент")) newValue.toInt().coerceIn(1, 7) else session.mockBus.fanLevel,
            ambientBrightness = if (lblLow.contains("light") || lblLow.contains("bright") || lblLow.contains("подсвет")) newValue.toInt().coerceIn(0, 100) else session.mockBus.ambientBrightness
        )
        val formatted = String.format(Locale.US, "%.1f", newValue)
        val txCmd = widget.canCommandHint?.let { "$it = $formatted${widget.sliderUnit}" }
            ?: "setValue(${widget.label}, $formatted${widget.sliderUnit})"
        val logLine = "${timeStamp()} [TX CAN] $txCmd"
        return session.copy(
            mockBus = bus,
            eventLog = (session.eventLog + logLine).takeLast(80)
        )
    }

    fun fireWidgetButton(
        session: ApkExecutionChainSession,
        widget: ApkChainWidget
    ): ApkExecutionChainSession {
        widget.targetNodeIndex?.let { targetIdx ->
            return stepToNode(session, targetIdx, "Кнопка «${widget.label}»")
        }
        val actNote = widget.targetAction?.let { "Intent($it)" }
            ?: widget.canCommandHint
            ?: "Action(${widget.label})"
        val logLine = "${timeStamp()} [CLICK] «${widget.label}» → $actNote"
        return session.copy(
            eventLog = (session.eventLog + logLine).takeLast(80)
        )
    }

    fun adjustMockBusClimate(session: ApkExecutionChainSession, deltaTemp: Float): ApkExecutionChainSession {
        val next = (session.mockBus.leftTempC + deltaTemp).coerceIn(16.0f, 30.0f)
        val logLine = "${timeStamp()} [VHAL MOCK] HVAC_TEMPERATURE_SET = ${String.format(Locale.US, "%.1f", next)}°C"
        return session.copy(
            mockBus = session.mockBus.copy(leftTempC = next, rightTempC = next),
            eventLog = (session.eventLog + logLine).takeLast(80)
        )
    }

    fun toggleMockIgnition(session: ApkExecutionChainSession): ApkExecutionChainSession {
        val nextAcc = !session.mockBus.ignitionAccOn
        val logLine = "${timeStamp()} [VHAL MOCK] IGNITION_STATE = ${if (nextAcc) "ACC/ON" else "OFF"}"
        return session.copy(
            mockBus = session.mockBus.copy(ignitionAccOn = nextAcc),
            eventLog = (session.eventLog + logLine).takeLast(80)
        )
    }

    // ==================== 3. resources.arsc Resource ID Resolver ====================

    fun extractArscLookup(apkFile: File): ArscResourceLookup {
        if (!apkFile.exists() || !apkFile.isFile || apkFile.length() < 22L) {
            return ArscResourceLookup()
        }
        return runCatching {
            ZipFile(apkFile).use { zip ->
                val arscEntry = zip.getEntry("resources.arsc") ?: return ArscResourceLookup()
                if (arscEntry.size <= 40L || arscEntry.size > 24L * 1024L * 1024L) {
                    return ArscResourceLookup()
                }
                val bytes = zip.getInputStream(arscEntry).use { it.readBytes() }
                parseArscResourceLookup(bytes)
            }
        }.getOrElse { ArscResourceLookup() }
    }

    fun parseArscResourceLookup(arscBytes: ByteArray): ArscResourceLookup {
        val parsed = runCatching { ArscTranslatorEngine.parseResourcesArsc(arscBytes) }.getOrNull()
            ?: return ArscResourceLookup()
        val globalStrings = parsed.entries.map { it.original }
        val resIdToString = HashMap<Int, String>(256)
        val resIdToName = HashMap<Int, String>(256)

        // Сканируем ResTable_package после глобального StringPool
        var pos = parsed.poolChunkOffset + parsed.poolChunkSize
        while (pos + 8 <= arscBytes.size) {
            val chunkType = readU16LE(arscBytes, pos)
            val hdrSize = readU16LE(arscBytes, pos + 2)
            val chunkSize = readU32LE(arscBytes, pos + 4).toInt()
            if (chunkSize < 8 || hdrSize < 8 || pos + chunkSize > arscBytes.size) break

            if (chunkType == RES_TABLE_PACKAGE_TYPE && hdrSize >= 284 && pos + hdrSize <= arscBytes.size) {
                val pkgId = readU32LE(arscBytes, pos + 8).toInt() and 0xFF
                val typeStringsRel = readU32LE(arscBytes, pos + 268).toInt()
                val keyStringsRel = readU32LE(arscBytes, pos + 276).toInt()

                val typeStrings = if (typeStringsRel > 0 && pos + typeStringsRel + 28 <= pos + chunkSize) {
                    parsePoolAt(arscBytes, pos + typeStringsRel, pos + chunkSize)
                } else emptyList()
                val keyStrings = if (keyStringsRel > 0 && pos + keyStringsRel + 28 <= pos + chunkSize) {
                    parsePoolAt(arscBytes, pos + keyStringsRel, pos + chunkSize)
                } else emptyList()

                var inner = pos + hdrSize
                val pkgEnd = pos + chunkSize
                while (inner + 8 <= pkgEnd) {
                    val innerType = readU16LE(arscBytes, inner)
                    val innerHdr = readU16LE(arscBytes, inner + 2)
                    val innerSize = readU32LE(arscBytes, inner + 4).toInt()
                    if (innerSize < 8 || innerHdr < 8 || inner + innerSize > pkgEnd) break

                    if (innerType == RES_TABLE_TYPE_TYPE && inner + innerHdr <= pkgEnd && innerHdr >= 20) {
                        val typeId = arscBytes[inner + 8].toInt() and 0xFF
                        val entryCount = readU32LE(arscBytes, inner + 12).toInt().coerceIn(0, 65536)
                        val entriesStartRel = readU32LE(arscBytes, inner + 16).toInt()
                        val offsetsBase = inner + innerHdr
                        val dataBase = inner + entriesStartRel
                        val typeName = typeStrings.getOrNull(typeId - 1) ?: "res"

                        if (offsetsBase + entryCount * 4 <= inner + innerSize && dataBase <= inner + innerSize) {
                            for (eIdx in 0 until entryCount) {
                                val relEntryOff = readI32LE(arscBytes, offsetsBase + eIdx * 4)
                                if (relEntryOff < 0) continue
                                val entryOff = dataBase + relEntryOff
                                if (entryOff + 16 > inner + innerSize) continue
                                val flags = readU16LE(arscBytes, entryOff + 2)
                                if ((flags and 0x0001) != 0) continue // complex/bag entry
                                val keyIdx = readI32LE(arscBytes, entryOff + 4)
                                val resId = (pkgId shl 24) or ((typeId and 0xFF) shl 16) or (eIdx and 0xFFFF)
                                keyStrings.getOrNull(keyIdx)?.takeIf { it.isNotBlank() }?.let { kName ->
                                    resIdToName.putIfAbsent(resId, "@$typeName/$kName")
                                }
                                // Res_value starts at entryOff + 8 (size=2, res0=1, dataType=1, data=4)
                                val valType = arscBytes[entryOff + 11].toInt() and 0xFF
                                val valData = readI32LE(arscBytes, entryOff + 12)
                                if (valType == TYPE_STRING && valData in globalStrings.indices) {
                                    val s = globalStrings[valData].trim()
                                    if (s.isNotBlank()) {
                                        resIdToString.putIfAbsent(resId, s)
                                    }
                                }
                            }
                        }
                    }
                    inner += innerSize
                }
            }
            pos += chunkSize
        }

        return ArscResourceLookup(
            globalStrings = globalStrings,
            resIdToString = resIdToString,
            resIdToName = resIdToName
        )
    }

    // ==================== 4. Binary AXML & XML Layout / Preference Parser ====================

    private fun extractUiAndPreferenceScreens(
        apkFile: File,
        lookup: ArscResourceLookup
    ): List<ParsedLayoutScreen> {
        if (!apkFile.exists() || !apkFile.isFile || apkFile.length() < 22L) return emptyList()
        val result = mutableListOf<ParsedLayoutScreen>()
        runCatching {
            ZipFile(apkFile).use { zip ->
                val candidates = mutableListOf<java.util.zip.ZipEntry>()
                val entries = zip.entries()
                while (entries.hasMoreElements()) {
                    val ze = entries.nextElement()
                    if (ze.isDirectory || ze.size <= 0L || ze.size > 1024L * 1024L) continue
                    val low = ze.name.lowercase(Locale.US)
                    val isLayout = low.startsWith("res/layout") && low.endsWith(".xml")
                    val isPrefXml = low.startsWith("res/xml") && low.endsWith(".xml")
                    val isNavXml = low.startsWith("res/navigation") && low.endsWith(".xml")
                    val isMenuXml = low.startsWith("res/menu") && low.endsWith(".xml")
                    if (!isLayout && !isPrefXml && !isNavXml && !isMenuXml) continue
                    val baseName = low.substringAfterLast('/')
                    if (NOISE_LAYOUT_PREFIXES.any { baseName.startsWith(it) }) continue
                    candidates.add(ze)
                }

                // Оцениваем и сортируем, чтобы ключевые экраны всегда попали первыми (лимит 32 экрана)
                val sorted = candidates.sortedByDescending { scoreLayoutFileName(it.name) }.take(32)
                for (ze in sorted) {
                    val bytes = zip.getInputStream(ze).use { it.readBytes() }
                    val screen = parseLayoutOrPreferenceXml(ze.name, bytes, lookup)
                    if (screen != null) {
                        result.add(screen)
                    }
                }
            }
        }
        return result
    }

    fun parseLayoutOrPreferenceXml(
        zipPath: String,
        bytes: ByteArray,
        lookup: ArscResourceLookup
    ): ParsedLayoutScreen? {
        if (bytes.size < 8) return null
        val fileName = zipPath.substringAfterLast('/')
        val lowZip = zipPath.lowercase(Locale.US)
        val isPrefXml = lowZip.startsWith("res/xml") || lowZip.startsWith("res/navigation") || lowZip.startsWith("res/menu")
        val rootType = readU16LE(bytes, 0)
        return if (rootType == RES_XML_TYPE) {
            parseBinaryAxmlScreen(zipPath, fileName, isPrefXml, bytes, lookup)
        } else {
            parsePlainXmlScreen(zipPath, fileName, isPrefXml, bytes, lookup)
        }
    }

    private data class XmlElementFrame(
        val shortTag: String,
        val widgetIndex: Int?
    )

    private fun attachNestedIntentToParent(
        strAttrs: Map<String, String>,
        stack: ArrayDeque<XmlElementFrame>,
        outWidgets: MutableList<ApkChainWidget>,
        outTargets: MutableSet<String>
    ) {
        val targetPkg = strAttrs["targetPackage"]?.trim()?.takeIf { it.isNotBlank() }
        val targetClass = strAttrs["targetClass"]?.trim()?.takeIf { it.isNotBlank() }
        val action = strAttrs["action"]?.trim()?.takeIf { it.isNotBlank() }
        val dataUri = strAttrs["data"]?.trim()?.takeIf { it.isNotBlank() }

        targetPkg?.let { outTargets.add(it) }
        targetClass?.let { outTargets.add(it) }
        action?.let { outTargets.add(it) }
        dataUri?.let { outTargets.add(it) }

        val parentWidgetIdx = stack.lastOrNull { it.widgetIndex != null }?.widgetIndex ?: return
        val parent = outWidgets.getOrNull(parentWidgetIdx) ?: return

        val resolvedPkg = parent.targetPackage ?: targetPkg
        val resolvedAction = parent.targetAction ?: action ?: targetClass ?: dataUri
        val intentHint = when {
            targetPkg != null && targetClass != null ->
                "APK: $targetPkg (${targetClass.substringAfterLast('.')})"
            targetPkg != null ->
                "APK: $targetPkg"
            targetClass != null ->
                "Экран: ${targetClass.substringAfterLast('.')}"
            action != null ->
                "Intent: $action"
            else -> null
        }
        val nextSubtitle = when {
            intentHint == null -> parent.subtitle
            parent.subtitle.isNullOrBlank() || parent.subtitle.startsWith("id/") -> intentHint
            else -> "${parent.subtitle} • $intentHint"
        }
        outWidgets[parentWidgetIdx] = parent.copy(
            targetPackage = resolvedPkg,
            targetAction = resolvedAction,
            subtitle = nextSubtitle
        )
    }

    private fun parseBinaryAxmlScreen(
        zipPath: String,
        fileName: String,
        isPrefXml: Boolean,
        bytes: ByteArray,
        lookup: ArscResourceLookup
    ): ParsedLayoutScreen? {
        val rootHdr = readU16LE(bytes, 2).coerceAtLeast(8)
        var pos = rootHdr
        var strings: List<String> = emptyList()
        val widgets = mutableListOf<ApkChainWidget>()
        val targets = LinkedHashSet<String>()
        val seenLabels = HashSet<String>()
        val elementStack = ArrayDeque<XmlElementFrame>()

        while (pos + 8 <= bytes.size) {
            val chunkType = readU16LE(bytes, pos)
            val chunkHdr = readU16LE(bytes, pos + 2)
            val chunkSizeLong = readU32LE(bytes, pos + 4)
            if (chunkSizeLong < 8L || chunkHdr < 8 || pos.toLong() + chunkSizeLong > bytes.size.toLong()) break
            val chunkSize = chunkSizeLong.toInt()

            when (chunkType) {
                RES_STRING_POOL_TYPE -> {
                    if (strings.isEmpty()) {
                        strings = parsePoolAt(bytes, pos, pos + chunkSize)
                    }
                }
                RES_XML_START_ELEMENT_TYPE -> {
                    if (pos + 36 <= pos + chunkSize) {
                        val tagName = strings.getOrNull(readI32LE(bytes, pos + 20)).orEmpty()
                        val shortTag = tagName.substringAfterLast('.').lowercase(Locale.US)
                        val attrStart = readU16LE(bytes, pos + 24)
                        val attrSize = readU16LE(bytes, pos + 26).coerceAtLeast(20)
                        val attrCount = readU16LE(bytes, pos + 28)

                        val strAttrs = LinkedHashMap<String, String>()
                        val resIdAttrs = LinkedHashMap<String, Int>()
                        for (a in 0 until attrCount) {
                            val aOff = pos + 16 + attrStart + a * attrSize
                            if (aOff + 20 > pos + chunkSize) break
                            val aName = strings.getOrNull(readI32LE(bytes, aOff + 4)) ?: continue
                            val rawIdx = readI32LE(bytes, aOff + 8)
                            val dataType = bytes[aOff + 15].toInt() and 0xFF
                            val dataVal = readI32LE(bytes, aOff + 16)
                            if (dataType == TYPE_REFERENCE && dataVal != 0) {
                                resIdAttrs[aName] = dataVal
                            }
                            resolveAttrWithLookup(strings, rawIdx, dataType, dataVal, lookup)?.let { v ->
                                strAttrs[aName] = v
                            }
                        }

                        val addedIdx = if (shortTag == "intent") {
                            attachNestedIntentToParent(
                                strAttrs = strAttrs,
                                stack = elementStack,
                                outWidgets = widgets,
                                outTargets = targets
                            )
                            null
                        } else {
                            extractWidgetFromElement(
                                tagName = tagName,
                                strAttrs = strAttrs,
                                resIdAttrs = resIdAttrs,
                                fileName = fileName,
                                lookup = lookup,
                                outWidgets = widgets,
                                outTargets = targets,
                                seenLabels = seenLabels
                            )
                        }
                        elementStack.addLast(XmlElementFrame(shortTag = shortTag, widgetIndex = addedIdx))
                    }
                }
                RES_XML_END_ELEMENT_TYPE -> {
                    if (elementStack.isNotEmpty()) {
                        elementStack.removeLast()
                    }
                }
            }
            pos += chunkSize
        }

        if (widgets.isEmpty() && targets.isEmpty()) {
            // Всё равно сохраняем экран, если имя файла явно относится к авто/настройкам
            if (scoreLayoutFileName(zipPath) <= 0) return null
        }

        return ParsedLayoutScreen(
            zipPath = zipPath,
            fileName = fileName,
            isPreferenceXml = isPrefXml,
            widgets = widgets.take(24),
            referencedTargets = targets.toList()
        )
    }

    private fun parsePlainXmlScreen(
        zipPath: String,
        fileName: String,
        isPrefXml: Boolean,
        bytes: ByteArray,
        lookup: ArscResourceLookup
    ): ParsedLayoutScreen? {
        val text = String(bytes, 0, minOf(bytes.size, 256 * 1024), StandardCharsets.UTF_8)
        if (!text.contains('<')) return null
        val widgets = mutableListOf<ApkChainWidget>()
        val targets = LinkedHashSet<String>()
        val seenLabels = HashSet<String>()
        val elementStack = ArrayDeque<XmlElementFrame>()

        val tagRegex = Regex("""<(/?)([a-zA-Z0-9_.$]+)\b([^>]*?)(/?)>""")
        val attrRegex = Regex("""(?:[a-zA-Z0-9_]+:)?([a-zA-Z0-9_]+)\s*=\s*"([^"]*)"""")
        tagRegex.findAll(text).forEach { m ->
            val isClosing = m.groupValues[1] == "/"
            val tagName = m.groupValues[2]
            val shortTag = tagName.substringAfterLast('.').lowercase(Locale.US)
            if (isClosing) {
                if (elementStack.isNotEmpty()) {
                    val idx = elementStack.indexOfLast { it.shortTag == shortTag }
                    if (idx >= 0) {
                        while (elementStack.size > idx) {
                            elementStack.removeLast()
                        }
                    } else {
                        elementStack.removeLast()
                    }
                }
                return@forEach
            }

            val attrsBlob = m.groupValues[3]
            val isSelfClosing = m.groupValues[4] == "/"
            val strAttrs = LinkedHashMap<String, String>()
            attrRegex.findAll(attrsBlob).forEach { am ->
                strAttrs[am.groupValues[1]] = am.groupValues[2]
            }

            val addedIdx = if (shortTag == "intent") {
                attachNestedIntentToParent(
                    strAttrs = strAttrs,
                    stack = elementStack,
                    outWidgets = widgets,
                    outTargets = targets
                )
                null
            } else {
                extractWidgetFromElement(
                    tagName = tagName,
                    strAttrs = strAttrs,
                    resIdAttrs = emptyMap(),
                    fileName = fileName,
                    lookup = lookup,
                    outWidgets = widgets,
                    outTargets = targets,
                    seenLabels = seenLabels
                )
            }
            if (!isSelfClosing) {
                elementStack.addLast(XmlElementFrame(shortTag = shortTag, widgetIndex = addedIdx))
            }
        }

        if (widgets.isEmpty() && targets.isEmpty() && scoreLayoutFileName(zipPath) <= 0) return null
        return ParsedLayoutScreen(
            zipPath = zipPath,
            fileName = fileName,
            isPreferenceXml = isPrefXml,
            widgets = widgets.take(24),
            referencedTargets = targets.toList()
        )
    }

    private fun extractWidgetFromElement(
        tagName: String,
        strAttrs: Map<String, String>,
        resIdAttrs: Map<String, Int>,
        fileName: String,
        lookup: ArscResourceLookup,
        outWidgets: MutableList<ApkChainWidget>,
        outTargets: MutableSet<String>,
        seenLabels: MutableSet<String>
    ): Int? {
        val shortTag = tagName.substringAfterLast('.').lowercase(Locale.US)
        val idLabel = resIdAttrs["id"]?.let { lookup.resIdToName[it]?.substringAfterLast('/') }
            ?: strAttrs["id"]?.substringAfterLast('/')
            ?: strAttrs["key"]

        val fragmentRef = strAttrs["fragment"]
            ?: if (shortTag == "fragment" || shortTag == "activity") strAttrs["name"] else null
        val navDest = strAttrs["destination"]?.substringAfterLast('/')
        val targetPkg = strAttrs["targetPackage"]?.trim()?.takeIf { it.isNotBlank() }
        val targetClass = strAttrs["targetClass"]?.trim()?.takeIf { it.isNotBlank() }
        val intentAction = strAttrs["action"]?.trim()?.takeIf { it.isNotBlank() }
        val onClickName = strAttrs["onClick"]?.trim()?.takeIf { it.isNotBlank() }

        targetPkg?.let { outTargets.add(it) }
        fragmentRef?.takeIf { it.isNotBlank() }?.let { outTargets.add(it) }
        navDest?.takeIf { it.isNotBlank() }?.let { outTargets.add(it) }
        targetClass?.let { outTargets.add(it) }
        intentAction?.let { outTargets.add(it) }

        val rawLabel = strAttrs["title"]
            ?: strAttrs["label"]
            ?: strAttrs["text"]
            ?: strAttrs["hint"]
            ?: strAttrs["summary"]
            ?: strAttrs["contentDescription"]
        val label = cleanDisplayLabel(rawLabel, idLabel)

        val isClickableAttr = strAttrs["clickable"] == "true" || !onClickName.isNullOrBlank()
        val kind = when {
            shortTag.contains("preferencecategory") || shortTag == "preferencescreen" || shortTag == "navigation" ->
                ApkChainWidgetKind.HEADER
            shortTag.contains("switch") || shortTag.contains("checkbox") || shortTag.contains("toggle") ->
                ApkChainWidgetKind.SWITCH
            shortTag.contains("seekbar") || shortTag.contains("slider") ->
                ApkChainWidgetKind.SLIDER
            shortTag.contains("preference") || shortTag == "header" || shortTag == "item" ||
                shortTag == "fragment" || shortTag == "action" ||
                (shortTag == "activity" && (!label.isNullOrBlank() || !fragmentRef.isNullOrBlank())) ->
                ApkChainWidgetKind.NAV_ITEM
            shortTag.contains("button") || shortTag == "tabitem" || shortTag == "imagebutton" ->
                ApkChainWidgetKind.BUTTON
            shortTag.contains("recyclerview") || shortTag.contains("listview") || shortTag == "spinner" ->
                ApkChainWidgetKind.LIST
            shortTag.contains("textview") -> {
                val isBtnId = idLabel?.lowercase(Locale.US)?.let {
                    it.contains("btn") || it.contains("tab") || it.contains("menu") || it.contains("nav") || it.contains("item")
                } == true
                if (isClickableAttr || isBtnId) ApkChainWidgetKind.BUTTON else ApkChainWidgetKind.TEXT
            }
            (shortTag == "linearlayout" || shortTag == "relativelayout" || shortTag == "framelayout" ||
                shortTag == "cardview" || shortTag == "constraintlayout") && isClickableAttr ->
                ApkChainWidgetKind.BUTTON
            else -> null
        } ?: return null

        if (label.isNullOrBlank() && kind == ApkChainWidgetKind.TEXT) return null
        val displayLabel = label?.takeIf { it.isNotBlank() }
            ?: fragmentRef?.substringAfterLast('.')?.let { prettifyIdentifier(it) }
            ?: navDest?.let { prettifyIdentifier(it) }
            ?: idLabel?.let { prettifyIdentifier(it) }
            ?: return null

        if (kind == ApkChainWidgetKind.TEXT && displayLabel.length < 2) return null
        val dedupeKey = "$kind:${displayLabel.lowercase(Locale.US)}"
        if (!seenLabels.add(dedupeKey) && kind != ApkChainWidgetKind.HEADER) return null

        val summaryText = strAttrs["summary"]?.takeIf { it != displayLabel && !it.startsWith("@0x") }
            ?: targetPkg?.let { "APK: $it" }
            ?: fragmentRef?.let { "Фрагмент: ${it.substringAfterLast('.')}" }
            ?: targetClass?.let { "Экран: ${it.substringAfterLast('.')}" }
            ?: navDest?.let { "Переход: $it" }
            ?: idLabel?.let { "id/$it" }

        val isTemp = displayLabel.lowercase(Locale.US).let { it.contains("temp") || it.contains("темп") || it.contains("clima") }
        val isFan = displayLabel.lowercase(Locale.US).let { it.contains("fan") || it.contains("вент") }

        val newIdx = outWidgets.size
        outWidgets.add(
            ApkChainWidget(
                id = "${fileName}_${newIdx}_${idLabel ?: shortTag}",
                kind = kind,
                label = displayLabel,
                subtitle = summaryText,
                targetPackage = targetPkg,
                targetAction = intentAction ?: targetClass ?: fragmentRef ?: navDest ?: onClickName,
                canCommandHint = inferCanHint(displayLabel, idLabel),
                initialSliderValue = when {
                    isTemp -> 22.0f
                    isFan -> 3.0f
                    else -> 65.0f
                },
                sliderMin = when {
                    isTemp -> 16.0f
                    isFan -> 1.0f
                    else -> 0.0f
                },
                sliderMax = when {
                    isTemp -> 30.0f
                    isFan -> 7.0f
                    else -> 100.0f
                },
                sliderUnit = when {
                    isTemp -> "°C"
                    isFan -> " ур."
                    else -> "%"
                }
            )
        )
        return newIdx
    }

    // ==================== 5. Chain Node Assembler ====================

    private fun assembleChainNodes(
        app: MaxAppFinding,
        parsedScreens: List<ParsedLayoutScreen>,
        crossAppLinks: List<ApkChainCrossAppLink>
    ): List<ApkChainNode> {
        val rawNodes = mutableListOf<ApkChainNode>()
        val usedLayouts = HashSet<String>()

        // Порядок Activity: MAIN/LAUNCHER -> CarSetting/Main/Home -> остальные Activity
        val sortedActivities = app.activities.sortedWith(
            compareByDescending<ApkComponentDecl> { act ->
                act.intentFilters.any { f ->
                    f.actions.contains("android.intent.action.MAIN") ||
                        f.categories.contains("android.intent.category.LAUNCHER")
                }
            }.thenByDescending { act ->
                val low = act.name.lowercase(Locale.US)
                if (low.contains("main") || low.contains("home") || low.contains("carsetting")) 2
                else if (low.contains("hvac") || low.contains("clima") || low.contains("setting")) 1
                else 0
            }
        )

        fun matchScreenForComponent(compName: String): ParsedLayoutScreen? {
            val shortLow = compName.substringAfterLast('.').lowercase(Locale.US)
                .removeSuffix("activity")
                .removeSuffix("fragment")
                .removeSuffix("dialog")
            return parsedScreens.firstOrNull { scr ->
                scr.zipPath !in usedLayouts && shortLow.length >= 3 && (
                    scr.fileName.lowercase(Locale.US).contains(shortLow) ||
                        scr.referencedTargets.any { it.lowercase(Locale.US).contains(shortLow) }
                    )
            } ?: parsedScreens.firstOrNull { scr ->
                scr.zipPath !in usedLayouts && (
                    (shortLow.contains("main") && scr.fileName.contains("main", ignoreCase = true)) ||
                        (shortLow.contains("hvac") && scr.fileName.contains("hvac", ignoreCase = true)) ||
                        (shortLow.contains("clima") && scr.fileName.contains("clima", ignoreCase = true))
                    )
            }
        }

        // 1. Узлы для Activity
        sortedActivities.take(8).forEachIndexed { idx, act ->
            val shortComp = act.name.substringAfterLast('.')
            val matchedScr = matchScreenForComponent(act.name)
                ?: if (idx == 0) parsedScreens.firstOrNull { it.zipPath !in usedLayouts } else null
            if (matchedScr != null) usedLayouts.add(matchedScr.zipPath)

            val sectionInfo = classifySectionTag("$shortComp ${matchedScr?.fileName.orEmpty()}", isEntry = idx == 0)
            val baseWidgets = matchedScr?.widgets.orEmpty().toMutableList()
            if (baseWidgets.isEmpty()) {
                baseWidgets.addAll(synthesizeWidgetsFromAppSignals(app, shortComp, isEntry = idx == 0))
            }

            rawNodes.add(
                ApkChainNode(
                    index = rawNodes.size,
                    sectionTitle = sectionInfo.first,
                    categoryTag = sectionInfo.second,
                    componentName = shortComp,
                    componentKind = "Activity",
                    layoutFileName = matchedScr?.fileName,
                    summary = buildNodeSummary(act.effectiveExported, act.intentFilters, matchedScr?.fileName),
                    widgets = baseWidgets,
                    outgoingTransitions = emptyList(),
                    canReadOps = app.dexSignals.dexReadOps.take(5),
                    canWriteOps = app.dexSignals.dexWriteOps.take(5),
                    intentActions = act.intentFilters.flatMap { it.actions }.distinct()
                )
            )
        }

        // 2. Узлы для оставшихся res/xml (PreferenceScreen) и ключевых res/layout (диалоги / фрагменты / HVAC)
        parsedScreens
            .filter { it.zipPath !in usedLayouts }
            .take(8)
            .forEach { scr ->
                usedLayouts.add(scr.zipPath)
                val prettyTitle = prettifyIdentifier(scr.fileName.substringBeforeLast('.'))
                val sectionInfo = classifySectionTag(scr.fileName, isEntry = rawNodes.isEmpty())
                val widgets = if (scr.widgets.isNotEmpty()) scr.widgets else synthesizeWidgetsFromAppSignals(app, prettyTitle, false)
                rawNodes.add(
                    ApkChainNode(
                        index = rawNodes.size,
                        sectionTitle = if (sectionInfo.second == "Раздел") prettyTitle else sectionInfo.first,
                        categoryTag = if (scr.isPreferenceXml) "Настройки (XML)" else sectionInfo.second,
                        componentName = scr.fileName,
                        componentKind = if (scr.isPreferenceXml) "PreferenceScreen" else "Dialog / Layout",
                        layoutFileName = scr.fileName,
                        summary = "Ресурс ${scr.zipPath} • элементов UI: ${widgets.size}",
                        widgets = widgets,
                        outgoingTransitions = emptyList(),
                        canReadOps = app.dexSignals.dexReadOps.take(4),
                        canWriteOps = app.dexSignals.dexWriteOps.take(4),
                        intentActions = emptyList()
                    )
                )
            }

        // 3. Если у APK нет ни Activity, ни Layout (например, системный CAN-сервис вроде generalcarservice / svadapter)
        if (rawNodes.isEmpty()) {
            val svcComp = app.services.firstOrNull()?.name?.substringAfterLast('.')
                ?: app.receivers.firstOrNull()?.name?.substringAfterLast('.')
                ?: app.packageName.substringAfterLast('.')
            rawNodes.add(
                ApkChainNode(
                    index = 0,
                    sectionTitle = "Сервисный узел: $svcComp",
                    categoryTag = "CAN / Сервис",
                    componentName = svcComp,
                    componentKind = "Service/CAN",
                    layoutFileName = null,
                    summary = "Фоновый OEM-сервис без Activity (${app.services.size} Service, ${app.receivers.size} Receiver)",
                    widgets = synthesizeWidgetsFromAppSignals(app, svcComp, isEntry = true),
                    outgoingTransitions = emptyList(),
                    canReadOps = app.dexSignals.dexReadOps.take(6),
                    canWriteOps = app.dexSignals.dexWriteOps.take(6),
                    intentActions = (app.manifestIntentActions + app.dexSignals.intentActions).distinct().take(8)
                )
            )
        } else if (app.services.isNotEmpty() || app.dexSignals.aidlInterfaces.isNotEmpty()) {
            // Добавляем завершающий раздел цепочки — связка с CAN / AIDL / Service
            val svcNames = app.services.take(3).joinToString { it.name.substringAfterLast('.') }.ifBlank { "Binder/VHAL" }
            rawNodes.add(
                ApkChainNode(
                    index = rawNodes.size,
                    sectionTitle = "Службы шины и AIDL ($svcNames)",
                    categoryTag = "CAN / IPC",
                    componentName = app.services.firstOrNull()?.name?.substringAfterLast('.') ?: "CarBusBridge",
                    componentKind = "Service/CAN",
                    layoutFileName = null,
                    summary = "Взаимодействие с шиной CAN, VHAL и AIDL-интерфейсами",
                    widgets = synthesizeServiceControlWidgets(app),
                    outgoingTransitions = emptyList(),
                    canReadOps = app.dexSignals.dexReadOps.take(6),
                    canWriteOps = app.dexSignals.dexWriteOps.take(6),
                    intentActions = (app.manifestIntentActions + app.dexSignals.intentActions).distinct().take(8)
                )
            )
        }

        // 4. Сортируем промежуточные разделы (оставляя первый узел точкой входа) и переиндексируем
        val ordered = (if (rawNodes.size > 2) {
            val first = rawNodes.first()
            val tail = rawNodes.drop(1).sortedBy { sectionOrderWeight(it.sectionTitle + " " + it.categoryTag) }
            listOf(first) + tail
        } else {
            rawNodes
        }).mapIndexed { i, n -> n.copy(index = i) }

        // 5. Индексируем и провязываем цепочку переходов + привязку кнопок навигации к разделам
        return ordered.mapIndexed { idx, node ->
            val transitions = mutableListOf<ApkChainTransition>()
            if (idx + 1 < ordered.size) {
                val next = ordered[idx + 1]
                transitions.add(
                    ApkChainTransition(
                        label = "Далее: ${next.sectionTitle}",
                        targetNodeIndex = idx + 1,
                        componentName = next.componentName,
                        transitionKind = "NEXT_SECTION"
                    )
                )
            }
            // Ветвления на другие разделы по ключевым словам виджетов/разделов и внешние APK-переходы из XML
            val mappedWidgets = node.widgets.map { w ->
                val targetIdx = findBestTargetNodeIndex(
                    widget = w,
                    nodes = ordered,
                    currentIdx = idx,
                    currentPackageName = app.packageName
                )
                if (targetIdx != null && targetIdx != idx && transitions.none { it.targetNodeIndex == targetIdx }) {
                    transitions.add(
                        ApkChainTransition(
                            label = ordered[targetIdx].sectionTitle,
                            targetNodeIndex = targetIdx,
                            componentName = ordered[targetIdx].componentName,
                            transitionKind = if (ordered[targetIdx].componentKind.contains("Dialog")) "SUB_DIALOG" else "FRAGMENT"
                        )
                    )
                }
                val extTargetPkg = w.targetPackage?.takeIf {
                    it.isNotBlank() && !it.equals(app.packageName, ignoreCase = true)
                }
                if (targetIdx == null && extTargetPkg != null) {
                    transitions.add(
                        ApkChainTransition(
                            label = "XML → ${w.label}",
                            targetPackageName = extTargetPkg,
                            intentAction = w.targetAction ?: extTargetPkg,
                            transitionKind = "CROSS_APK"
                        )
                    )
                }
                if (targetIdx != null && w.kind in setOf(ApkChainWidgetKind.BUTTON, ApkChainWidgetKind.NAV_ITEM)) {
                    w.copy(targetNodeIndex = targetIdx)
                } else {
                    w
                }
            }
            // Cross-APK переходы в связанные пакеты прошивки (на старте, в конце и на ключевых авто-экранах)
            val attachCrossLinks = idx == 0 || idx == ordered.lastIndex || ordered.size <= 5 ||
                node.categoryTag.contains("Климат", true) || node.categoryTag.contains("ADAS", true) ||
                node.categoryTag.contains("Комфорт", true) || node.categoryTag.contains("CAN", true)
            if (attachCrossLinks) {
                crossAppLinks.forEach { link ->
                    transitions.add(
                        ApkChainTransition(
                            label = "Перейти в APK: ${link.targetLabel}",
                            targetPackageName = link.targetPackageName,
                            intentAction = link.matchedActionOrAidl,
                            transitionKind = "CROSS_APK"
                        )
                    )
                }
            }

            node.copy(
                index = idx,
                widgets = mappedWidgets,
                outgoingTransitions = transitions.distinctBy {
                    "${it.targetNodeIndex}_${it.targetPackageName}_${it.label}"
                }
            )
        }
    }

    private fun synthesizeWidgetsFromAppSignals(
        app: MaxAppFinding,
        screenContext: String,
        isEntry: Boolean
    ): List<ApkChainWidget> {
        val out = mutableListOf<ApkChainWidget>()
        if (isEntry) {
            out.add(
                ApkChainWidget(
                    id = "hdr_entry_${app.packageName}",
                    kind = ApkChainWidgetKind.HEADER,
                    label = app.appLabel?.takeIf { !it.startsWith("@0x") } ?: app.packageName,
                    subtitle = "Режим эмуляции ГУ • Без ADB и системной подписи"
                )
            )
            // Быстрые плитки разделов по найденным категориям настроек
            app.carSettingsCategories.forEachIndexed { idx, cat ->
                out.add(
                    ApkChainWidget(
                        id = "cat_${idx}_$cat",
                        kind = ApkChainWidgetKind.NAV_ITEM,
                        label = cat,
                        subtitle = "Раздел настроек автомобиля"
                    )
                )
            }
        } else {
            out.add(
                ApkChainWidget(
                    id = "hdr_$screenContext",
                    kind = ApkChainWidgetKind.HEADER,
                    label = screenContext,
                    subtitle = "Интерактивный раздел APK"
                )
            )
        }

        // Добавляем реальные UI-строки из resources.arsc, превращая их в управляемые элементы
        app.uiCarStrings.take(8).forEachIndexed { idx, text ->
            val low = text.lowercase(Locale.US)
            when {
                low.contains("temp") || low.contains("темп") || low.contains("климат") || low.contains("hvac") -> {
                    out.add(
                        ApkChainWidget(
                            id = "arsc_temp_$idx",
                            kind = ApkChainWidgetKind.SLIDER,
                            label = text,
                            canCommandHint = "CarHvacManager.setTemp",
                            initialSliderValue = 22.0f,
                            sliderMin = 16.0f,
                            sliderMax = 30.0f,
                            sliderUnit = "°C"
                        )
                    )
                }
                low.contains("light") || low.contains("подсвет") || low.contains("seat") ||
                    low.contains("обогрев") || low.contains("mirror") || low.contains("зеркал") ||
                    low.contains("adas") || low.contains("lock") || low.contains("двер") -> {
                    out.add(
                        ApkChainWidget(
                            id = "arsc_sw_$idx",
                            kind = ApkChainWidgetKind.SWITCH,
                            label = text,
                            canCommandHint = "CarPropertyManager.setBooleanProperty",
                            initialChecked = idx % 2 == 0
                        )
                    )
                }
                else -> {
                    out.add(
                        ApkChainWidget(
                            id = "arsc_nav_$idx",
                            kind = ApkChainWidgetKind.NAV_ITEM,
                            label = text,
                            subtitle = "Элемент из resources.arsc"
                        )
                    )
                }
            }
        }

        // TX/RX команды из DEX
        app.dexSignals.dexWriteOps.take(4).forEachIndexed { idx, op ->
            out.add(
                ApkChainWidget(
                    id = "tx_$idx",
                    kind = ApkChainWidgetKind.BUTTON,
                    label = "Команда CAN: ${op.substringAfterLast('.')}",
                    subtitle = "Вызов DEX TX ($op)",
                    canCommandHint = op
                )
            )
        }
        app.dexSignals.dexReadOps.take(3).forEachIndexed { idx, op ->
            out.add(
                ApkChainWidget(
                    id = "rx_$idx",
                    kind = ApkChainWidgetKind.CAN_SIGNAL,
                    label = "Телеметрия RX: ${op.substringAfterLast('.')}",
                    subtitle = op
                )
            )
        }
        val ctxLow = screenContext.lowercase(Locale.US)
        if (ctxLow.contains("климат") || ctxLow.contains("hvac") || ctxLow.contains("clima")) {
            if (out.none { it.label.contains("обогрев лобового", true) || it.label.contains("defrost", true) }) {
                out.add(
                    ApkChainWidget(
                        id = "vw_defrost_windshield",
                        kind = ApkChainWidgetKind.SWITCH,
                        label = "Обогрев лобового стекла (Windshield Defrost)",
                        subtitle = "Электрообогрев лобового стекла VW MQB / Regio",
                        canCommandHint = "CarHvac.HVAC_DEFROSTER",
                        initialChecked = true
                    )
                )
            }
            if (out.none { it.label.contains("зеркал", true) || it.label.contains("rear", true) }) {
                out.add(
                    ApkChainWidget(
                        id = "vw_defrost_rear",
                        kind = ApkChainWidgetKind.SWITCH,
                        label = "Обогрев заднего стекла и зеркал",
                        subtitle = "CarHvac.HVAC_REAR_DEFROSTER",
                        canCommandHint = "CarHvac.HVAC_REAR_DEFROSTER",
                        initialChecked = false
                    )
                )
            }
        }
        if (ctxLow.contains("adas") || ctxLow.contains("ассист") || ctxLow.contains("lane")) {
            if (out.none { it.label.contains("acc", true) || it.label.contains("круиз", true) }) {
                out.add(
                    ApkChainWidget(
                        id = "vw_adas_acc",
                        kind = ApkChainWidgetKind.SWITCH,
                        label = "Адаптивный круиз-контроль (ACC)",
                        subtitle = "CarAdas.ACC_ENABLED",
                        canCommandHint = "CarAdas.ACC_ENABLED",
                        initialChecked = true
                    )
                )
            }
            if (out.none { it.label.contains("lane", true) || it.label.contains("удержан", true) }) {
                out.add(
                    ApkChainWidget(
                        id = "vw_adas_lane",
                        kind = ApkChainWidgetKind.SWITCH,
                        label = "Удержание в полосе (Lane Keep Assist)",
                        subtitle = "CarAdas.LANE_KEEP_ASSIST",
                        canCommandHint = "CarAdas.LANE_KEEP_ASSIST",
                        initialChecked = true
                    )
                )
            }
            if (out.none { it.label.contains("front", true) || it.label.contains("aeb", true) }) {
                out.add(
                    ApkChainWidget(
                        id = "vw_adas_front",
                        kind = ApkChainWidgetKind.SWITCH,
                        label = "Фронтальный ассистент (Front Assist / AEB)",
                        subtitle = "CarAdas.FRONT_ASSIST_AEB",
                        canCommandHint = "CarAdas.FRONT_ASSIST_AEB",
                        initialChecked = true
                    )
                )
            }
            if (out.none { it.label.contains("bsd", true) || it.label.contains("слепых", true) }) {
                out.add(
                    ApkChainWidget(
                        id = "vw_adas_bsd",
                        kind = ApkChainWidgetKind.SWITCH,
                        label = "Контроль слепых зон (BSD)",
                        subtitle = "CarAdas.BSD_WARN",
                        canCommandHint = "CarAdas.BSD_WARN",
                        initialChecked = false
                    )
                )
            }
        }
        return out
    }

    private fun synthesizeServiceControlWidgets(app: MaxAppFinding): List<ApkChainWidget> {
        val out = mutableListOf<ApkChainWidget>()
        app.dexSignals.aidlInterfaces.take(5).forEachIndexed { idx, aidl ->
            out.add(
                ApkChainWidget(
                    id = "aidl_$idx",
                    kind = ApkChainWidgetKind.SWITCH,
                    label = "Mock AIDL: ${aidl.substringAfterLast('.')}",
                    subtitle = aidl,
                    canCommandHint = "bindService($aidl)",
                    initialChecked = true
                )
            )
        }
        (app.manifestIntentActions + app.dexSignals.intentActions).distinct().take(5).forEachIndexed { idx, act ->
            out.add(
                ApkChainWidget(
                    id = "bcast_$idx",
                    kind = ApkChainWidgetKind.BUTTON,
                    label = "Отправить Broadcast: ${act.substringAfterLast('.')}",
                    subtitle = act,
                    targetAction = act,
                    canCommandHint = "sendBroadcast($act)"
                )
            )
        }
        return out
    }

    private fun isAutomotiveEcosystemApp(app: MaxAppFinding): Boolean {
        if (app.isCarSettingsApp) return true
        val blob = buildString {
            append(app.packageName).append(' ')
            append(app.fullPath).append(' ')
            append(app.matchedKeywords.joinToString(" ")).append(' ')
            append(app.carSettingsCategories.joinToString(" "))
        }.lowercase(Locale.US)
        return listOf(
            "car", "vag", "vw", "jetta", "desay", "svadapter", "generalcarservice",
            "dsvengmode", "mycar", "hvac", "clima", "defrost", "adas", "assist",
            "driverassistance", "park", "rvc", "avm", "tpms", "cluster", "canbus", "vhal"
        ).any { blob.contains(it) }
    }

    private fun findCrossAppLinks(
        app: MaxAppFinding,
        allApps: List<MaxAppFinding>,
        parsedScreens: List<ParsedLayoutScreen> = emptyList()
    ): List<ApkChainCrossAppLink> {
        if (allApps.isEmpty()) return emptyList()
        val xmlTargets = buildSet {
            parsedScreens.forEach { scr ->
                scr.referencedTargets.forEach { t -> add(t.lowercase(Locale.US)) }
                scr.widgets.forEach { w ->
                    w.targetPackage?.takeIf { it.isNotBlank() }?.let { add(it.lowercase(Locale.US)) }
                    w.targetAction?.takeIf { it.isNotBlank() }?.let { add(it.lowercase(Locale.US)) }
                }
            }
        }
        val dexAndMetaRefs = (app.dexSignals.matchedPackageDescriptors +
            app.dexSignals.contentUris +
            app.metaData.map { it.value })
            .map { it.lowercase(Locale.US) }

        val mySignals = (app.manifestIntentActions + app.dexSignals.intentActions +
            app.dexSignals.aidlInterfaces + app.dexSignals.carSettingAndCanSignals)
            .map { it.lowercase(Locale.US) }
        val myCertSha256 = app.certificates.map { it.sha256.lowercase(Locale.US) }.filter { it.isNotBlank() }.toSet()
        val myUid = app.sharedUserId?.trim()?.takeIf { it.isNotBlank() }?.lowercase(Locale.US)
        val appInAutoEcosystem = isAutomotiveEcosystemApp(app)

        val links = mutableListOf<ApkChainCrossAppLink>()
        for (other in allApps) {
            if (other.packageName == app.packageName || other.artifactKind.equals("JAR", ignoreCase = true)) continue
            val otherPkgLow = other.packageName.lowercase(Locale.US)
            val otherSignals = (other.manifestIntentActions + other.dexSignals.aidlInterfaces +
                other.receivers.flatMap { it.intentFilters.flatMap { f -> f.actions } } +
                other.activities.flatMap { it.intentFilters.flatMap { f -> f.actions } } +
                other.services.flatMap { it.intentFilters.flatMap { f -> f.actions } })
                .map { it.lowercase(Locale.US) }

            val xmlMatchedTarget = xmlTargets.firstOrNull { xt ->
                xt == otherPkgLow ||
                    (xt.length >= 6 && (otherPkgLow == xt || otherSignals.any { os -> os == xt }))
            }
            val sharedSignal = mySignals.firstOrNull { ms ->
                ms.length >= 6 && (otherSignals.any { os -> os == ms || os.contains(ms) || ms.contains(os) } ||
                    ms.contains(otherPkgLow))
            }
            val dexRef = dexAndMetaRefs.firstOrNull { dr -> dr.contains(otherPkgLow) }
            val otherUid = other.sharedUserId?.trim()?.takeIf { it.isNotBlank() }?.lowercase(Locale.US)
            val sameCustomUid = myUid != null && otherUid == myUid &&
                (appInAutoEcosystem || !myUid.startsWith("android.uid."))
            val sharedCert = myCertSha256.isNotEmpty() &&
                other.certificates.any { it.sha256.lowercase(Locale.US) in myCertSha256 } &&
                (appInAutoEcosystem || isAutomotiveEcosystemApp(other))

            val otherAutoHint = other.isCarSettingsApp || listOf(
                "generalcarservice", "svadapter", "adasmaster", "driverassistance",
                "dsvengmode", "mycar", "com.android.car", "hvac", "clima",
                "adas", "assist", "carsetting", "park", "rvc", "avm", "cluster", "tpms"
            ).any { otherPkgLow.contains(it) } ||
                other.carSettingsCategories.isNotEmpty()
            val isCompanionCarService = appInAutoEcosystem && otherAutoHint

            if (xmlMatchedTarget != null || sharedSignal != null || dexRef != null ||
                sameCustomUid || sharedCert || isCompanionCarService
            ) {
                links.add(
                    ApkChainCrossAppLink(
                        targetPackageName = other.packageName,
                        targetLabel = other.appLabel?.takeIf { !it.startsWith("@0x") }
                            ?: other.packageName.substringAfterLast('.'),
                        reason = when {
                            xmlMatchedTarget != null -> "Переход из XML/Intent"
                            sharedSignal != null -> "Общий Intent/AIDL"
                            dexRef != null -> "Упоминание в DEX/meta-data"
                            sameCustomUid -> "Общий sharedUserId (${app.sharedUserId})"
                            sharedCert -> "Общая OEM-подпись SHA-256"
                            other.carSettingsCategories.isNotEmpty() -> other.carSettingsCategories.first()
                            else -> "Связанный авто-сервис прошивки"
                        },
                        matchedActionOrAidl = xmlMatchedTarget ?: sharedSignal ?: dexRef ?: other.packageName
                    )
                )
            }
        }
        return links.distinctBy { it.targetPackageName }.take(12)
    }

    private fun findBestTargetNodeIndex(
        widget: ApkChainWidget,
        nodes: List<ApkChainNode>,
        currentIdx: Int,
        currentPackageName: String? = null
    ): Int? {
        // Если виджет явно ссылается на внешний APK (cross-app intent), не перехватываем его локальным узлом
        val targetPkg = widget.targetPackage
        if (!targetPkg.isNullOrBlank() &&
            (currentPackageName.isNullOrBlank() || !targetPkg.equals(currentPackageName, ignoreCase = true))
        ) {
            return null
        }

        val hintText = "${widget.label} ${widget.subtitle.orEmpty()} ${widget.targetAction.orEmpty()} ${widget.canCommandHint.orEmpty()}"
            .lowercase(Locale.US)
        val tokens = hintText.split(' ', '.', '_', '/', '-', ':', '(', ')').filter { it.length >= 3 }
        // 1. Точное совпадение по action/class
        widget.targetAction?.let { ta ->
            val taLow = ta.substringAfterLast('.').lowercase(Locale.US)
            val match = nodes.indexOfFirst { n ->
                n.index != currentIdx && (
                    n.componentName.lowercase(Locale.US).contains(taLow) ||
                        n.intentActions.any { it.equals(ta, ignoreCase = true) }
                    )
            }
            if (match >= 0) return match
        }
        // 2. Совпадение по тематике раздела (включая обогрев лобового стекла и все ассистенты)
        val candidates = listOf(
            listOf("климат", "hvac", "clima", "кондиц", "defrost", "defog", "windshield", "обогрев", "лобов", "обдув", "temp", "темп", "вент", "fan"),
            listOf("комфорт", "свет", "зеркал", "двер", "light", "door", "mirror", "seat", "сиден", "руль", "ambient"),
            listOf("adas", "ассист", "lane", "lka", "ldw", "acc", "cruise", "круиз", "aeb", "fcw", "bsd", "bsm", "rcta", "парков", "rvc", "камер", "avm", "park"),
            listOf("tpms", "прибор", "cluster", "шин"),
            listOf("can", "aidl", "сервис", "engmode", "инженер", "vhal", "mcu")
        )
        for (group in candidates) {
            if (group.any { hintText.contains(it) }) {
                val match = nodes.indexOfFirst { n ->
                    n.index != currentIdx && group.any {
                        (n.sectionTitle + " " + n.categoryTag + " " + n.componentName + " " + n.summary)
                            .lowercase(Locale.US).contains(it)
                    }
                }
                if (match >= 0) return match
            }
        }
        if (tokens.isNotEmpty()) {
            val match = nodes.indexOfFirst { n ->
                n.index != currentIdx && tokens.any { tok ->
                    (n.sectionTitle + " " + n.componentName + " " + n.summary).lowercase(Locale.US).contains(tok)
                }
            }
            if (match >= 0) return match
        }
        if (widget.kind == ApkChainWidgetKind.NAV_ITEM &&
            widget.targetPackage.isNullOrBlank() &&
            nodes.size > 1
        ) {
            return (currentIdx + 1) % nodes.size
        }
        return null
    }

    // ==================== 6. Helpers ====================

    private fun classifySectionTag(text: String, isEntry: Boolean): Pair<String, String> {
        val low = text.lowercase(Locale.US)
        return when {
            isEntry && (low.contains("main") || low.contains("home") || low.contains("carsetting")) ->
                "Главное меню настроек авто" to "Точка входа"
            low.contains("hvac") || low.contains("clima") || low.contains("aircond") ->
                "Климат и HVAC" to "Климат"
            low.contains("adas") || low.contains("lane") || low.contains("driverassistance") ->
                "ADAS и ассистенты" to "ADAS"
            low.contains("rvc") || low.contains("avm") || low.contains("cam") || low.contains("park") ->
                "Камеры RVC и парковка" to "Камера / RVC"
            low.contains("light") || low.contains("ambient") || low.contains("comfort") ||
                low.contains("door") || low.contains("mirror") || low.contains("seat") ->
                "Комфорт, свет и кузов" to "Комфорт"
            low.contains("tpms") || low.contains("cluster") ->
                "Приборка и TPMS" to "Приборка"
            low.contains("engmode") || low.contains("can") || low.contains("mcu") ->
                "CAN / Инженерный экран" to "CAN / MCU"
            isEntry -> "Старт: ${prettifyIdentifier(text)}" to "Точка входа"
            else -> prettifyIdentifier(text) to "Раздел"
        }
    }

    private fun sectionOrderWeight(text: String): Int {
        val low = text.lowercase(Locale.US)
        return when {
            low.contains("глав") || low.contains("main") -> 1
            low.contains("климат") || low.contains("hvac") -> 2
            low.contains("комфорт") || low.contains("свет") || low.contains("кузов") -> 3
            low.contains("adas") || low.contains("ассист") -> 4
            low.contains("камер") || low.contains("rvc") || low.contains("парк") -> 5
            low.contains("tpms") || low.contains("прибор") -> 6
            low.contains("can") || low.contains("aidl") || low.contains("служб") -> 8
            else -> 7
        }
    }

    private fun scoreLayoutFileName(path: String): Int {
        val low = path.lowercase(Locale.US)
        var s = 0
        if (low.startsWith("res/xml")) s += 30
        if (low.startsWith("res/navigation")) s += 28
        if (low.startsWith("res/menu")) s += 16
        if (low.contains("main") || low.contains("home") || low.contains("carsetting")) s += 25
        if (low.contains("hvac") || low.contains("clima") || low.contains("adas") ||
            low.contains("rvc") || low.contains("setting") || low.contains("car")
        ) s += 20
        if (low.contains("dialog") || low.contains("fragment") || low.contains("activity") || low.contains("pref")) s += 15
        if (low.contains("item_") || low.contains("adapter_") || low.contains("row_")) s -= 15
        return s
    }

    private fun buildNodeSummary(
        exported: Boolean,
        filters: List<ApkIntentFilter>,
        layoutName: String?
    ): String {
        val actions = filters.flatMap { it.actions }.distinct()
        return buildString {
            append(if (exported) "Открытый экран (exported)" else "Внутренний экран (открыт в песочнице)")
            if (!layoutName.isNullOrBlank()) append(" • layout: $layoutName")
            if (actions.isNotEmpty()) append(" • action: ${actions.first()}")
        }
    }

    private fun inferCanHint(label: String, idName: String?): String? {
        val low = "$label ${idName.orEmpty()}".lowercase(Locale.US)
        return when {
            low.contains("temp") || low.contains("темп") || low.contains("hvac") -> "CarHvac.HVAC_TEMPERATURE_SET"
            low.contains("fan") || low.contains("вент") -> "CarHvac.HVAC_FAN_SPEED"
            low.contains("defrost") || low.contains("обогрев") -> "CarHvac.HVAC_DEFROSTER"
            low.contains("ambient") || low.contains("подсвет") || low.contains("light") -> "CarExt.CABIN_AMBIENT_LIGHT"
            low.contains("door") || low.contains("lock") || low.contains("двер") -> "CarExt.DOOR_LOCK_AUTO"
            low.contains("mirror") || low.contains("зеркал") -> "CarExt.MIRROR_AUTO_FOLD"
            low.contains("adas") || low.contains("lane") || low.contains("ассист") -> "CarAdas.LANE_KEEP_ASSIST"
            low.contains("rvc") || low.contains("камер") || low.contains("park") -> "CarRvc.CAMERA_OVERLAY_MODE"
            else -> null
        }
    }

    private fun resolveLabelHintFromLookup(lookup: ArscResourceLookup, rawAppLabel: String?): String? {
        if (rawAppLabel.isNullOrBlank()) return null
        if (rawAppLabel.startsWith("@0x")) {
            val id = rawAppLabel.removePrefix("@0x").toLongOrNull(16)?.toInt() ?: return null
            return lookup.resIdToString[id] ?: lookup.resIdToName[id]
        }
        return rawAppLabel
    }

    private fun cleanDisplayLabel(raw: String?, idFallback: String?): String? {
        if (raw.isNullOrBlank()) return null
        if (raw.startsWith("@0x") || raw.startsWith("@")) {
            return idFallback?.let { prettifyIdentifier(it) }
        }
        return raw.trim().takeIf { it.isNotEmpty() }
    }

    private fun prettifyIdentifier(id: String): String {
        val cleaned = id
            .replace(Regex("^(btn_|tv_|sw_|sb_|pref_|layout_|fragment_|dialog_|activity_)"), "")
            .replace('_', ' ')
            .trim()
        return cleaned.replaceFirstChar { if (it.isLowerCase()) it.titlecase(Locale.getDefault()) else it.toString() }
    }

    private fun resolveAttrWithLookup(
        strings: List<String>,
        rawValIdx: Int,
        dataType: Int,
        dataVal: Int,
        lookup: ArscResourceLookup
    ): String? {
        return when (dataType) {
            TYPE_STRING -> strings.getOrNull(dataVal)
            TYPE_REFERENCE -> lookup.resIdToString[dataVal]
                ?: lookup.resIdToName[dataVal]
                ?: if (rawValIdx >= 0) strings.getOrNull(rawValIdx) else null
            TYPE_INT_DEC -> dataVal.toString()
            TYPE_INT_HEX -> "0x" + (dataVal.toLong() and 0xFFFFFFFFL).toString(16)
            TYPE_INT_BOOLEAN -> if (dataVal != 0) "true" else "false"
            else -> if (rawValIdx >= 0) strings.getOrNull(rawValIdx) else null
        }
    }

    private fun parsePoolAt(bytes: ByteArray, poolOff: Int, maxLimit: Int): List<String> {
        if (poolOff + 28 > maxLimit) return emptyList()
        if (readU16LE(bytes, poolOff) != RES_STRING_POOL_TYPE) return emptyList()
        val hdrSize = readU16LE(bytes, poolOff + 2)
        val chunkSize = readU32LE(bytes, poolOff + 4).toInt()
        val chunkEnd = minOf(maxLimit, poolOff + chunkSize)
        val stringCount = readU32LE(bytes, poolOff + 8).toInt().coerceIn(0, 65536)
        val flags = readU32LE(bytes, poolOff + 16).toInt()
        val stringsStart = readU32LE(bytes, poolOff + 20).toInt()
        val isUtf8 = (flags and FLAG_UTF8) != 0

        val offsetsBase = poolOff + hdrSize
        val dataBase = poolOff + stringsStart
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

    private fun timeStamp(): String {
        val sdf = SimpleDateFormat("HH:mm:ss", Locale.US)
        return sdf.format(Date())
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
}
