package com.example.ui

import android.app.Application
import android.net.Uri
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import com.example.fwtool.AnalysisResult
import com.example.fwtool.ArchiveContainerType
import com.example.fwtool.DeepScanHit
import com.example.fwtool.EntryPreviewData
import com.example.fwtool.FirmwareEngine
import com.example.fwtool.HexRow
import com.example.fwtool.ManifestPart
import com.example.fwtool.PartCategory
import com.example.fwtool.PayloadEngine
import com.example.fwtool.PayloadExtractionResult
import com.example.fwtool.PayloadManifestInfo
import com.example.fwtool.PayloadPartition
import com.example.fwtool.WrongZipPasswordException
import com.example.fwtool.ZipArchiveHelper
import com.example.fwtool.ZipEntryInfo
import com.example.fwtool.ZipInspectionResult
import com.example.fwtool.ZipSectionEntry
import com.example.fwtool.ZipSectionReader
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.File
import java.util.Locale

enum class ToolTab {
    OVERVIEW,
    PARTS,
    MANIFEST,
    LOG
}

sealed interface ZipDialogState {
    data object Hidden : ZipDialogState

    data class PasswordRequired(
        val inspection: ZipInspectionResult,
        val targetEntry: ZipEntryInfo?,
        val passwordError: String? = null
    ) : ZipDialogState

    data class SelectEntry(
        val inspection: ZipInspectionResult,
        val password: String?
    ) : ZipDialogState
}

data class ArchiveLevel(
    val title: String,
    val subtitle: String,
    val sourceFile: File?,
    val baseOffset: Long,
    val sectionSize: Long,
    val containerType: ArchiveContainerType,
    val entries: List<ZipSectionEntry>
)

data class ZipSectionViewerState(
    val part: ManifestPart,
    val stack: List<ArchiveLevel> = emptyList(),
    val isLoading: Boolean = false,
    val error: String? = null,
    val hexFallbackHit: DeepScanHit? = null
) {
    val currentLevel: ArchiveLevel? get() = stack.lastOrNull()
    val canGoBack: Boolean get() = stack.size > 1
}

data class ZipEntryViewerState(
    val part: ManifestPart,
    val sourceFile: File?,
    val baseOffset: Long,
    val sectionSize: Long,
    val entry: ZipSectionEntry,
    val preview: EntryPreviewData? = null,
    val isHexMode: Boolean = false,
    val isLoading: Boolean = false,
    val isExporting: Boolean = false,
    val error: String? = null
)

data class DeepScanDialogState(
    val part: ManifestPart,
    val hits: List<DeepScanHit> = emptyList(),
    val selectedCategoryFilter: PartCategory? = null,
    val isLoading: Boolean = false,
    val isActionBusy: Boolean = false,
    val progress: Float? = null,
    val progressMessage: String? = null,
    val error: String? = null
)

data class PayloadViewerState(
    val sourceTitle: String,
    val payloadFile: File,
    val manifestInfo: PayloadManifestInfo,
    val selectedCategoryFilter: PartCategory? = null,
    val extractingPartitionName: String? = null,
    val extractProgress: Float? = null,
    val lastExtractionResult: PayloadExtractionResult? = null,
    val error: String? = null
)

data class FirmwareUiState(
    val selectedTab: ToolTab = ToolTab.OVERVIEW,
    val isDarkTheme: Boolean = true,
    val isBusy: Boolean = false,
    val progress: Float? = null,
    val progressMessage: String? = null,
    val analysis: AnalysisResult? = null,
    val hexRows: List<HexRow> = emptyList(),
    val hexOffset: Long = 0L,
    val hexLabel: String = "Заголовок (0x0000)",
    val parts: List<ManifestPart> = emptyList(),
    val selectedCategoryFilter: PartCategory? = null,
    val manifestDraft: String = "",
    val manifestDirty: Boolean = false,
    val logText: String = "Выберите .bin файл прошивки или .zip архив для анализа.",
    val zipDialogState: ZipDialogState = ZipDialogState.Hidden,
    val zipSectionViewer: ZipSectionViewerState? = null,
    val zipEntryViewer: ZipEntryViewerState? = null,
    val deepScanDialog: DeepScanDialogState? = null,
    val payloadViewer: PayloadViewerState? = null,
    val payloadExtractPartitionName: String? = null,
    val payloadExtractProgress: Float? = null,
    val payloadLastResult: PayloadExtractionResult? = null,
    val snackbarMessage: String? = null,
    val errorMessage: String? = null
) {
    val hasOriginal: Boolean get() = analysis != null
}

class FirmwareViewModel(application: Application) : AndroidViewModel(application) {

    private val _uiState = MutableStateFlow(FirmwareUiState())
    val uiState: StateFlow<FirmwareUiState> = _uiState.asStateFlow()

    init {
        restoreWorkspaceIfPresent()
    }

    private fun restoreWorkspaceIfPresent() {
        viewModelScope.launch {
            val snapshot = withContext(Dispatchers.IO) {
                runCatching { FirmwareEngine.loadExistingWorkspace(getApplication()) }.getOrNull()
            }
            if (snapshot != null) {
                val hexRows = withContext(Dispatchers.IO) {
                    FirmwareEngine.readHexSlice(getApplication(), 0L, 64)
                }
                _uiState.update {
                    it.copy(
                        analysis = snapshot.analysis,
                        hexRows = hexRows,
                        hexOffset = 0L,
                        hexLabel = "Заголовок (0x0000)",
                        parts = snapshot.parts,
                        manifestDraft = snapshot.manifestText,
                        manifestDirty = false,
                        logText = formatAnalysisLog(snapshot.analysis, snapshot.parts, restored = true)
                    )
                }
            }
        }
    }

    fun selectTab(tab: ToolTab) {
        _uiState.update { it.copy(selectedTab = tab) }
    }

    fun selectCategoryFilter(category: PartCategory?) {
        _uiState.update { it.copy(selectedCategoryFilter = category) }
    }

    fun toggleTheme() {
        _uiState.update { it.copy(isDarkTheme = !it.isDarkTheme) }
    }

    fun consumeSnackbar() {
        _uiState.update { it.copy(snackbarMessage = null) }
    }

    fun clearError() {
        _uiState.update { it.copy(errorMessage = null) }
    }

    fun openBinary(uri: Uri) {
        _uiState.update {
            it.copy(
                isBusy = true,
                progress = null,
                progressMessage = "Проверка файла…",
                errorMessage = null,
                zipDialogState = ZipDialogState.Hidden
            )
        }
        viewModelScope.launch {
            val app = getApplication<Application>()
            val isZipAndName = withContext(Dispatchers.IO) {
                runCatching {
                    val displayName = FirmwareEngine.resolveDisplayName(app, uri)
                    val isZip = ZipArchiveHelper.isZipFile(app, uri, displayName)
                    displayName to isZip
                }
            }

            isZipAndName.onFailure { err ->
                val message = "Ошибка: ${err.message ?: "не удалось открыть файл"}"
                _uiState.update {
                    it.copy(
                        isBusy = false,
                        progress = null,
                        progressMessage = null,
                        logText = message,
                        errorMessage = message
                    )
                }
                return@launch
            }

            val (displayName, isZip) = isZipAndName.getOrThrow()
            if (isZip) {
                handleZipArchive(uri, displayName)
            } else {
                analyzeRawBinary(uri, displayName)
            }
        }
    }

    private suspend fun handleZipArchive(uri: Uri, displayName: String) {
        val app = getApplication<Application>()
        val inspectionResult = withContext(Dispatchers.IO) {
            runCatching {
                ZipArchiveHelper.copyAndInspectZip(app, uri, displayName) { fraction, label ->
                    updateProgress(fraction, label)
                }
            }
        }

        inspectionResult.onFailure { err ->
            val msg = "Ошибка ZIP-архива: ${err.message ?: "не удалось прочитать архив"}"
            _uiState.update {
                it.copy(
                    isBusy = false,
                    progress = null,
                    progressMessage = null,
                    logText = msg,
                    errorMessage = msg
                )
            }
            return
        }

        val inspection = inspectionResult.getOrThrow()
        val singleBin = inspection.binEntries.singleOrNull()

        when {
            inspection.isEncrypted -> {
                _uiState.update {
                    it.copy(
                        isBusy = false,
                        progress = null,
                        progressMessage = null,
                        zipDialogState = ZipDialogState.PasswordRequired(
                            inspection = inspection,
                            targetEntry = singleBin,
                            passwordError = null
                        )
                    )
                }
            }
            singleBin != null -> {
                extractZipEntryAndAnalyze(inspection, singleBin, password = null)
            }
            else -> {
                _uiState.update {
                    it.copy(
                        isBusy = false,
                        progress = null,
                        progressMessage = null,
                        zipDialogState = ZipDialogState.SelectEntry(
                            inspection = inspection,
                            password = null
                        )
                    )
                }
            }
        }
    }

    fun submitZipPassword(password: String) {
        val current = _uiState.value.zipDialogState as? ZipDialogState.PasswordRequired ?: return
        val target = current.targetEntry
        if (target != null) {
            _uiState.update {
                it.copy(
                    zipDialogState = ZipDialogState.Hidden,
                    isBusy = true,
                    progress = 0f,
                    progressMessage = "Распаковка ${target.displayName}…",
                    errorMessage = null
                )
            }
            viewModelScope.launch {
                extractZipEntryAndAnalyze(current.inspection, target, password)
            }
        } else {
            _uiState.update {
                it.copy(
                    zipDialogState = ZipDialogState.SelectEntry(
                        inspection = current.inspection,
                        password = password
                    )
                )
            }
        }
    }

    fun selectZipEntry(entry: ZipEntryInfo) {
        val current = _uiState.value.zipDialogState as? ZipDialogState.SelectEntry ?: return
        val needsPassword = (entry.isEncrypted || current.inspection.isEncrypted) && current.password.isNullOrEmpty()
        if (needsPassword) {
            _uiState.update {
                it.copy(
                    zipDialogState = ZipDialogState.PasswordRequired(
                        inspection = current.inspection,
                        targetEntry = entry,
                        passwordError = null
                    )
                )
            }
            return
        }

        _uiState.update {
            it.copy(
                zipDialogState = ZipDialogState.Hidden,
                isBusy = true,
                progress = 0f,
                progressMessage = "Распаковка ${entry.displayName}…",
                errorMessage = null
            )
        }
        viewModelScope.launch {
            extractZipEntryAndAnalyze(current.inspection, entry, current.password)
        }
    }

    fun cancelZipDialog() {
        val state = _uiState.value.zipDialogState
        val tempFile = when (state) {
            is ZipDialogState.PasswordRequired -> state.inspection.tempZipFile
            is ZipDialogState.SelectEntry -> state.inspection.tempZipFile
            ZipDialogState.Hidden -> null
        }
        _uiState.update {
            it.copy(
                zipDialogState = ZipDialogState.Hidden,
                isBusy = false,
                progress = null,
                progressMessage = null
            )
        }
        viewModelScope.launch(Dispatchers.IO) {
            ZipArchiveHelper.deleteTempZip(getApplication(), tempFile)
        }
    }

    private suspend fun extractZipEntryAndAnalyze(
        inspection: ZipInspectionResult,
        entry: ZipEntryInfo,
        password: String?
    ) {
        val app = getApplication<Application>()
        val extractResult = withContext(Dispatchers.IO) {
            runCatching {
                ZipArchiveHelper.extractEntryToTempFile(
                    context = app,
                    tempZipFile = inspection.tempZipFile,
                    entry = entry,
                    password = password
                ) { fraction, label ->
                    updateProgress(fraction, label)
                }
            }
        }

        val extractedFile = extractResult.getOrElse { err ->
            if (err is WrongZipPasswordException) {
                _uiState.update {
                    it.copy(
                        isBusy = false,
                        progress = null,
                        progressMessage = null,
                        zipDialogState = ZipDialogState.PasswordRequired(
                            inspection = inspection,
                            targetEntry = entry,
                            passwordError = err.message ?: "Неверный пароль архива"
                        )
                    )
                }
            } else {
                withContext(Dispatchers.IO) {
                    ZipArchiveHelper.deleteTempZip(app, inspection.tempZipFile)
                }
                val msg = "Ошибка распаковки ZIP: ${err.message}"
                _uiState.update {
                    it.copy(
                        isBusy = false,
                        progress = null,
                        progressMessage = null,
                        logText = msg,
                        errorMessage = msg
                    )
                }
            }
            return
        }

        // Удаляем временный ZIP сразу после успешного извлечения
        withContext(Dispatchers.IO) {
            ZipArchiveHelper.deleteTempZip(app, inspection.tempZipFile)
        }

        val analysisResult = withContext(Dispatchers.IO) {
            runCatching {
                val analysis = FirmwareEngine.analyzeAndSaveOriginalFromFile(
                    context = app,
                    sourceFile = extractedFile,
                    displayName = entry.displayName
                ) { fraction, label ->
                    updateProgress(fraction, label)
                }
                val hexRows = FirmwareEngine.readHexSlice(app, 0L, 64)
                val manifestText = FirmwareEngine.readManifestText(app)
                val parts = FirmwareEngine.readManifestParts(app, analysis.size)
                Triple(analysis, hexRows, manifestText to parts)
            }
        }

        applyAnalysisResult(analysisResult, fromArchiveName = inspection.archiveName)
    }

    private suspend fun analyzeRawBinary(uri: Uri, displayName: String) {
        val app = getApplication<Application>()
        val result = withContext(Dispatchers.IO) {
            runCatching {
                val analysis = FirmwareEngine.analyzeAndSaveOriginal(
                    context = app,
                    uri = uri,
                    displayName = displayName
                ) { fraction, label ->
                    updateProgress(fraction, label)
                }
                val hexRows = FirmwareEngine.readHexSlice(app, 0L, 64)
                val manifestText = FirmwareEngine.readManifestText(app)
                val parts = FirmwareEngine.readManifestParts(app, analysis.size)
                Triple(analysis, hexRows, manifestText to parts)
            }
        }
        applyAnalysisResult(result, fromArchiveName = null)
    }

    private fun applyAnalysisResult(
        result: Result<Triple<AnalysisResult, List<HexRow>, Pair<String, List<ManifestPart>>>>,
        fromArchiveName: String?
    ) {
        result.onSuccess { (analysis, hexRows, manifestAndParts) ->
            val (manifestText, parts) = manifestAndParts
            val logHeader = if (fromArchiveName != null) {
                "Извлечено из ZIP ($fromArchiveName) и проанализировано:\n"
            } else {
                ""
            }
            _uiState.update {
                it.copy(
                    isBusy = false,
                    progress = null,
                    progressMessage = null,
                    selectedTab = if (analysis.payloadInfo != null) ToolTab.PARTS else it.selectedTab,
                    analysis = analysis,
                    hexRows = hexRows,
                    hexOffset = 0L,
                    hexLabel = "Заголовок (0x0000)",
                    parts = parts,
                    selectedCategoryFilter = null,
                    manifestDraft = manifestText,
                    manifestDirty = false,
                    payloadExtractPartitionName = null,
                    payloadExtractProgress = null,
                    payloadLastResult = null,
                    logText = logHeader + formatAnalysisLog(analysis, parts, restored = false),
                    snackbarMessage = if (analysis.payloadInfo != null) {
                        "CrAU payload.bin: разделов ${analysis.payloadInfo.partitions.size}"
                    } else {
                        "Анализ завершён: ${analysis.fileName}"
                    }
                )
            }
        }.onFailure { err ->
            val message = "Ошибка: ${err.message ?: "не удалось открыть файл"}"
            _uiState.update {
                it.copy(
                    isBusy = false,
                    progress = null,
                    progressMessage = null,
                    logText = message,
                    errorMessage = message
                )
            }
        }
    }

    private fun updateProgress(fraction: Float?, message: String) {
        _uiState.update {
            it.copy(
                progress = fraction,
                progressMessage = message
            )
        }
    }

    fun inspectHexAt(offset: Long, label: String) {
        viewModelScope.launch {
            val rows = withContext(Dispatchers.IO) {
                FirmwareEngine.readHexSlice(getApplication(), offset, 64)
            }
            _uiState.update {
                it.copy(
                    hexRows = rows,
                    hexOffset = offset,
                    hexLabel = label
                )
            }
        }
    }

    fun unpackParts() {
        if (!_uiState.value.hasOriginal || _uiState.value.isBusy) return
        _uiState.update {
            it.copy(
                isBusy = true,
                progress = null,
                progressMessage = "Распаковка разделов…",
                errorMessage = null
            )
        }
        viewModelScope.launch {
            val app = getApplication<Application>()
            val result = withContext(Dispatchers.IO) {
                runCatching {
                    val extracted = FirmwareEngine.unpackParts(app)
                    val parts = FirmwareEngine.readManifestParts(app)
                    extracted to parts
                }
            }
            result.onSuccess { (extracted, parts) ->
                val log = "Извлечено разделов (${extracted.size}):\n" +
                    extracted.joinToString("\n") { "  • $it" }
                _uiState.update {
                    it.copy(
                        isBusy = false,
                        progress = null,
                        progressMessage = null,
                        parts = parts,
                        logText = log,
                        snackbarMessage = "Распаковано разделов: ${extracted.size}"
                    )
                }
            }.onFailure { err ->
                val msg = "Ошибка распаковки: ${err.message}"
                _uiState.update {
                    it.copy(
                        isBusy = false,
                        progress = null,
                        progressMessage = null,
                        logText = msg,
                        errorMessage = msg
                    )
                }
            }
        }
    }

    fun exportPart(partName: String, outputUri: Uri) {
        _uiState.update {
            it.copy(
                isBusy = true,
                progress = null,
                progressMessage = "Экспорт $partName…",
                errorMessage = null
            )
        }
        viewModelScope.launch {
            val result = withContext(Dispatchers.IO) {
                runCatching { FirmwareEngine.exportPartToUri(getApplication(), partName, outputUri) }
            }
            result.onSuccess { msg ->
                _uiState.update {
                    it.copy(
                        isBusy = false,
                        progress = null,
                        progressMessage = null,
                        logText = msg,
                        snackbarMessage = msg
                    )
                }
            }.onFailure { err ->
                val msg = "Ошибка экспорта: ${err.message}"
                _uiState.update {
                    it.copy(
                        isBusy = false,
                        progress = null,
                        progressMessage = null,
                        logText = msg,
                        errorMessage = msg
                    )
                }
            }
        }
    }

    fun replacePart(partName: String, maxSize: Long, inputUri: Uri) {
        _uiState.update {
            it.copy(
                isBusy = true,
                progress = null,
                progressMessage = "Замена $partName…",
                errorMessage = null
            )
        }
        viewModelScope.launch {
            val app = getApplication<Application>()
            val result = withContext(Dispatchers.IO) {
                runCatching {
                    val msg = FirmwareEngine.replacePartFromUri(app, partName, maxSize, inputUri)
                    val parts = FirmwareEngine.readManifestParts(app)
                    msg to parts
                }
            }
            result.onSuccess { (msg, parts) ->
                _uiState.update {
                    it.copy(
                        isBusy = false,
                        progress = null,
                        progressMessage = null,
                        parts = parts,
                        logText = msg,
                        snackbarMessage = msg
                    )
                }
            }.onFailure { err ->
                val msg = "Ошибка замены: ${err.message}"
                _uiState.update {
                    it.copy(
                        isBusy = false,
                        progress = null,
                        progressMessage = null,
                        logText = msg,
                        errorMessage = msg
                    )
                }
            }
        }
    }

    fun updateManifestDraft(text: String) {
        _uiState.update { it.copy(manifestDraft = text, manifestDirty = true) }
    }

    fun saveManifest() {
        if (!_uiState.value.hasOriginal || _uiState.value.isBusy) return
        val draft = _uiState.value.manifestDraft
        _uiState.update {
            it.copy(
                isBusy = true,
                progress = null,
                progressMessage = "Сохранение и классификация разделов…",
                errorMessage = null
            )
        }
        viewModelScope.launch {
            val app = getApplication<Application>()
            val result = withContext(Dispatchers.IO) {
                runCatching {
                    val parts = FirmwareEngine.saveManifestText(app, draft)
                    val formatted = FirmwareEngine.readManifestText(app)
                    formatted to parts
                }
            }
            result.onSuccess { (formatted, parts) ->
                _uiState.update {
                    it.copy(
                        isBusy = false,
                        progress = null,
                        progressMessage = null,
                        manifestDraft = formatted,
                        manifestDirty = false,
                        parts = parts,
                        logText = "manifest.json сохранён. Разделов: ${parts.size}",
                        snackbarMessage = "manifest.json сохранён"
                    )
                }
            }.onFailure { err ->
                val msg = err.message ?: "Ошибка сохранения manifest.json"
                _uiState.update {
                    it.copy(
                        isBusy = false,
                        progress = null,
                        progressMessage = null,
                        errorMessage = msg
                    )
                }
            }
        }
    }

    fun autoGenerateManifestFromSignatures() {
        val analysis = _uiState.value.analysis ?: return
        _uiState.update {
            it.copy(
                isBusy = true,
                progress = null,
                progressMessage = "Классификация разделов по сигнатурам…",
                errorMessage = null
            )
        }
        viewModelScope.launch {
            val result = withContext(Dispatchers.IO) {
                runCatching {
                    FirmwareEngine.generateManifestFromSignatures(getApplication(), analysis)
                }
            }
            result.onSuccess { (formatted, parts) ->
                _uiState.update {
                    it.copy(
                        isBusy = false,
                        progress = null,
                        progressMessage = null,
                        manifestDraft = formatted,
                        manifestDirty = false,
                        parts = parts,
                        selectedCategoryFilter = null,
                        logText = "Создан manifest.json по сигнатурам (${parts.size} разделов).",
                        snackbarMessage = "manifest.json обновлён (${parts.size} разделов)"
                    )
                }
            }.onFailure { err ->
                _uiState.update {
                    it.copy(
                        isBusy = false,
                        progress = null,
                        progressMessage = null,
                        errorMessage = "Ошибка: ${err.message}"
                    )
                }
            }
        }
    }

    fun repackToUri(outputUri: Uri) {
        if (!_uiState.value.hasOriginal || _uiState.value.isBusy) return
        _uiState.update {
            it.copy(
                isBusy = true,
                progress = null,
                progressMessage = "Потоковая сборка образа .bin…",
                errorMessage = null
            )
        }
        viewModelScope.launch {
            val result = withContext(Dispatchers.IO) {
                runCatching { FirmwareEngine.repackToUri(getApplication(), outputUri) }
            }
            result.onSuccess { summary ->
                _uiState.update {
                    it.copy(
                        isBusy = false,
                        progress = null,
                        progressMessage = null,
                        logText = summary,
                        snackbarMessage = "Образ успешно пересобран"
                    )
                }
            }.onFailure { err ->
                val msg = "Ошибка сборки: ${err.message}"
                _uiState.update {
                    it.copy(
                        isBusy = false,
                        progress = null,
                        progressMessage = null,
                        logText = msg,
                        errorMessage = msg
                    )
                }
            }
        }
    }

    fun clearWorkspace() {
        viewModelScope.launch {
            withContext(Dispatchers.IO) {
                FirmwareEngine.clearWorkspace(getApplication())
            }
            _uiState.update {
                FirmwareUiState(
                    isDarkTheme = it.isDarkTheme,
                    snackbarMessage = "Рабочая область очищена"
                )
            }
        }
    }

    fun openZipSectionContents(part: ManifestPart) {
        _uiState.update {
            it.copy(
                zipSectionViewer = ZipSectionViewerState(
                    part = part,
                    stack = emptyList(),
                    isLoading = true
                )
            )
        }
        viewModelScope.launch {
            val result = withContext(Dispatchers.IO) {
                runCatching { FirmwareEngine.inspectZipSection(getApplication(), part) }
            }
            result.onSuccess { entries ->
                val rootLevel = ArchiveLevel(
                    title = part.friendlyTitle.ifBlank { part.name },
                    subtitle = part.name,
                    sourceFile = null,
                    baseOffset = part.offset,
                    sectionSize = part.size,
                    containerType = ArchiveContainerType.ZIP,
                    entries = entries
                )
                _uiState.update {
                    it.copy(
                        zipSectionViewer = ZipSectionViewerState(
                            part = part,
                            stack = listOf(rootLevel),
                            isLoading = false
                        )
                    )
                }
            }.onFailure { err ->
                _uiState.update {
                    it.copy(
                        zipSectionViewer = ZipSectionViewerState(
                            part = part,
                            stack = emptyList(),
                            isLoading = false,
                            error = err.message ?: "Не удалось прочитать содержимое ZIP"
                        )
                    )
                }
            }
        }
    }

    fun navigateBackInArchive() {
        _uiState.update { state ->
            val viewer = state.zipSectionViewer ?: return@update state
            if (viewer.stack.size <= 1) return@update state
            state.copy(
                zipSectionViewer = viewer.copy(
                    stack = viewer.stack.dropLast(1),
                    isLoading = false,
                    error = null
                )
            )
        }
    }

    fun closeZipSectionContents() {
        _uiState.update { it.copy(zipSectionViewer = null, zipEntryViewer = null) }
        viewModelScope.launch(Dispatchers.IO) {
            val app = getApplication<Application>()
            FirmwareEngine.clearNestedArchiveCache(app)
            FirmwareEngine.clearDeepScanCache(app)
        }
    }

    fun openZipEntryViewer(entry: ZipSectionEntry) {
        val viewer = _uiState.value.zipSectionViewer ?: return
        val level = viewer.currentLevel ?: return
        _uiState.update {
            it.copy(
                zipEntryViewer = ZipEntryViewerState(
                    part = viewer.part,
                    sourceFile = level.sourceFile,
                    baseOffset = level.baseOffset,
                    sectionSize = level.sectionSize,
                    entry = entry,
                    isHexMode = !entry.isTextPreviewable,
                    isLoading = true
                )
            )
        }
        viewModelScope.launch {
            val result = withContext(Dispatchers.IO) {
                runCatching {
                    FirmwareEngine.readZipSectionEntryPreview(
                        context = getApplication(),
                        sourceFile = level.sourceFile,
                        part = viewer.part,
                        baseOffset = level.baseOffset,
                        sectionSize = level.sectionSize,
                        entry = entry
                    )
                }
            }
            result.onSuccess { preview ->
                _uiState.update { state ->
                    val current = state.zipEntryViewer ?: return@update state
                    state.copy(
                        zipEntryViewer = current.copy(
                            preview = preview,
                            isLoading = false,
                            error = null
                        )
                    )
                }
            }.onFailure { err ->
                _uiState.update { state ->
                    val current = state.zipEntryViewer ?: return@update state
                    state.copy(
                        zipEntryViewer = current.copy(
                            isLoading = false,
                            error = err.message ?: "Не удалось прочитать файл"
                        )
                    )
                }
            }
        }
    }

    fun setEntryViewerHexMode(isHexMode: Boolean) {
        _uiState.update { state ->
            val current = state.zipEntryViewer ?: return@update state
            state.copy(zipEntryViewer = current.copy(isHexMode = isHexMode))
        }
    }

    fun closeZipEntryViewer() {
        _uiState.update { it.copy(zipEntryViewer = null) }
    }

    fun exportCurrentZipEntry(outputUri: Uri) {
        val current = _uiState.value.zipEntryViewer ?: return
        _uiState.update { state ->
            state.copy(zipEntryViewer = state.zipEntryViewer?.copy(isExporting = true))
        }
        viewModelScope.launch {
            val result = withContext(Dispatchers.IO) {
                runCatching {
                    FirmwareEngine.exportZipSectionEntryToUri(
                        context = getApplication(),
                        sourceFile = current.sourceFile,
                        part = current.part,
                        baseOffset = current.baseOffset,
                        sectionSize = current.sectionSize,
                        entry = current.entry,
                        outputUri = outputUri
                    )
                }
            }
            result.onSuccess { bytesWritten ->
                val msg = "Файл ${current.entry.displayName} экспортирован ($bytesWritten байт)"
                _uiState.update { state ->
                    state.copy(
                        zipEntryViewer = state.zipEntryViewer?.copy(isExporting = false),
                        logText = msg,
                        snackbarMessage = msg
                    )
                }
            }.onFailure { err ->
                val msg = "Ошибка экспорта файла: ${err.message}"
                _uiState.update { state ->
                    state.copy(
                        zipEntryViewer = state.zipEntryViewer?.copy(
                            isExporting = false,
                            error = msg
                        ),
                        snackbarMessage = msg
                    )
                }
            }
        }
    }

    fun openCurrentEntryAsNestedArchive() {
        val entryViewer = _uiState.value.zipEntryViewer ?: return
        val sectionViewer = _uiState.value.zipSectionViewer ?: return
        val levelIndex = sectionViewer.stack.size

        _uiState.update {
            it.copy(
                zipEntryViewer = null,
                zipSectionViewer = sectionViewer.copy(isLoading = true, error = null)
            )
        }
        viewModelScope.launch {
            val result = withContext(Dispatchers.IO) {
                runCatching {
                    FirmwareEngine.openNestedArchiveEntry(
                        context = getApplication(),
                        sourceFile = entryViewer.sourceFile,
                        part = entryViewer.part,
                        baseOffset = entryViewer.baseOffset,
                        sectionSize = entryViewer.sectionSize,
                        entry = entryViewer.entry,
                        level = levelIndex
                    )
                }
            }
            result.onSuccess { (nestedFile, containerType, entries) ->
                val nextLevel = ArchiveLevel(
                    title = entryViewer.entry.displayName,
                    subtitle = "${containerType.name} • ${entryViewer.entry.fileName}",
                    sourceFile = nestedFile,
                    baseOffset = 0L,
                    sectionSize = nestedFile.length(),
                    containerType = containerType,
                    entries = entries
                )
                _uiState.update { state ->
                    val currentViewer = state.zipSectionViewer ?: return@update state
                    state.copy(
                        zipSectionViewer = currentViewer.copy(
                            stack = currentViewer.stack + nextLevel,
                            isLoading = false,
                            error = null
                        )
                    )
                }
            }.onFailure { err ->
                _uiState.update { state ->
                    val currentViewer = state.zipSectionViewer ?: return@update state
                    state.copy(
                        zipSectionViewer = currentViewer.copy(
                            isLoading = false,
                            error = "Не удалось открыть вложенный архив: ${err.message}"
                        )
                    )
                }
            }
        }
    }

    fun startDeepScanSection(part: ManifestPart) {
        _uiState.update {
            it.copy(
                deepScanDialog = DeepScanDialogState(
                    part = part,
                    isLoading = true,
                    progress = 0f,
                    progressMessage = "Подготовка потокового сканирования…"
                )
            )
        }
        viewModelScope.launch {
            val result = withContext(Dispatchers.IO) {
                runCatching {
                    FirmwareEngine.deepScanSection(getApplication(), part) { fraction, msg ->
                        _uiState.update { state ->
                            val dlg = state.deepScanDialog ?: return@update state
                            state.copy(
                                deepScanDialog = dlg.copy(
                                    progress = fraction,
                                    progressMessage = msg
                                )
                            )
                        }
                    }
                }
            }
            result.onSuccess { hits ->
                val logSummary = if (hits.isEmpty()) {
                    "Глубокое сканирование ${part.name}: встроенные образы не найдены."
                } else {
                    "Глубокое сканирование ${part.name}: найдено объектов (${hits.size})\n" +
                        hits.joinToString("\n") { h ->
                            "  0x%08X (+0x%X) [%s] %s — %s".format(
                                Locale.US,
                                h.absoluteOffset,
                                h.relativeOffset,
                                h.classification.category.shortLabel,
                                h.signatureType,
                                h.classification.friendlyTitle
                            )
                        }
                }
                _uiState.update { state ->
                    state.copy(
                        deepScanDialog = state.deepScanDialog?.copy(
                            hits = hits,
                            isLoading = false,
                            progress = null,
                            progressMessage = null,
                            error = null
                        ),
                        logText = logSummary
                    )
                }
            }.onFailure { err ->
                _uiState.update { state ->
                    state.copy(
                        deepScanDialog = state.deepScanDialog?.copy(
                            isLoading = false,
                            progress = null,
                            progressMessage = null,
                            error = err.message ?: "Ошибка сканирования секции"
                        )
                    )
                }
            }
        }
    }

    fun setDeepScanFilter(category: PartCategory?) {
        _uiState.update { state ->
            val dlg = state.deepScanDialog ?: return@update state
            state.copy(deepScanDialog = dlg.copy(selectedCategoryFilter = category))
        }
    }

    fun closeDeepScanDialog() {
        _uiState.update { it.copy(deepScanDialog = null) }
        viewModelScope.launch(Dispatchers.IO) {
            FirmwareEngine.clearDeepScanCache(getApplication())
        }
    }

    fun inspectHexFromDeepScan(hit: DeepScanHit) {
        val label = "${hit.signatureType} (0x%08X)".format(Locale.US, hit.absoluteOffset)
        _uiState.update {
            it.copy(
                zipEntryViewer = null,
                zipSectionViewer = null,
                deepScanDialog = null,
                selectedTab = ToolTab.OVERVIEW
            )
        }
        viewModelScope.launch(Dispatchers.IO) {
            val app = getApplication<Application>()
            FirmwareEngine.clearNestedArchiveCache(app)
            FirmwareEngine.clearDeepScanCache(app)
        }
        inspectHexAt(hit.absoluteOffset, label)
    }

    fun openDeepScanHitContents(hit: DeepScanHit) {
        val dlg = _uiState.value.deepScanDialog ?: return
        val part = dlg.part
        _uiState.update {
            it.copy(
                zipSectionViewer = ZipSectionViewerState(
                    part = part,
                    stack = emptyList(),
                    isLoading = true,
                    hexFallbackHit = hit
                )
            )
        }
        viewModelScope.launch {
            val app = getApplication<Application>()
            val result = withContext(Dispatchers.IO) {
                runCatching {
                    FirmwareEngine.openDeepScanHitArchive(app, part, hit)
                }
            }
            result.onSuccess { (tempFile, containerType, entries) ->
                val level = ArchiveLevel(
                    title = hit.classification.friendlyTitle.ifBlank { hit.suggestedExportFileName },
                    subtitle = "${containerType.name} • 0x%08X (${hit.estimatedSize} Б)".format(
                        Locale.US,
                        hit.absoluteOffset
                    ),
                    sourceFile = tempFile,
                    baseOffset = 0L,
                    sectionSize = tempFile.length(),
                    containerType = containerType,
                    entries = entries
                )
                _uiState.update { state ->
                    val current = state.zipSectionViewer ?: return@update state
                    state.copy(
                        zipSectionViewer = current.copy(
                            stack = listOf(level),
                            isLoading = false,
                            error = null
                        )
                    )
                }
            }.onFailure { err ->
                val brokenMsg = if (err is java.util.zip.ZipException ||
                    err.message.isNullOrBlank() ||
                    err.message?.contains("zip", ignoreCase = true) == true
                ) {
                    ZipSectionReader.BROKEN_ZIP_FRAGMENT_ERROR
                } else {
                    err.message ?: ZipSectionReader.BROKEN_ZIP_FRAGMENT_ERROR
                }
                _uiState.update { state ->
                    val current = state.zipSectionViewer ?: return@update state
                    state.copy(
                        zipSectionViewer = current.copy(
                            stack = emptyList(),
                            isLoading = false,
                            error = brokenMsg,
                            hexFallbackHit = hit
                        )
                    )
                }
            }
        }
    }

    fun exportDeepScanHit(hit: DeepScanHit, outputUri: Uri) {
        val dlg = _uiState.value.deepScanDialog ?: return
        val part = dlg.part
        _uiState.update { state ->
            state.copy(
                deepScanDialog = state.deepScanDialog?.copy(
                    isActionBusy = true,
                    progress = null,
                    progressMessage = "Экспорт ${hit.suggestedExportFileName}…"
                )
            )
        }
        viewModelScope.launch {
            val app = getApplication<Application>()
            val result = withContext(Dispatchers.IO) {
                runCatching {
                    FirmwareEngine.exportDeepScanHitToUri(app, part, hit, outputUri)
                }
            }
            result.onSuccess { bytesWritten ->
                val msg = "Экспортирован ${hit.suggestedExportFileName} ($bytesWritten байт)"
                _uiState.update { state ->
                    state.copy(
                        deepScanDialog = state.deepScanDialog?.copy(
                            isActionBusy = false,
                            progress = null,
                            progressMessage = null
                        ),
                        logText = msg,
                        snackbarMessage = msg
                    )
                }
            }.onFailure { err ->
                val msg = "Ошибка экспорта фрагмента: ${err.message}"
                _uiState.update { state ->
                    state.copy(
                        deepScanDialog = state.deepScanDialog?.copy(
                            isActionBusy = false,
                            progress = null,
                            progressMessage = null
                        ),
                        logText = msg,
                        snackbarMessage = msg
                    )
                }
            }
        }
    }

    fun openPayloadFromZipEntry(entry: ZipSectionEntry) {
        val viewer = _uiState.value.zipSectionViewer ?: return
        val level = viewer.currentLevel ?: return
        _uiState.update {
            it.copy(
                zipEntryViewer = null,
                zipSectionViewer = null,
                isBusy = true,
                progress = null,
                progressMessage = "Потоковое извлечение ${entry.displayName} (CrAU)…",
                errorMessage = null
            )
        }
        viewModelScope.launch {
            val app = getApplication<Application>()
            val result = withContext(Dispatchers.IO) {
                runCatching {
                    FirmwareEngine.extractPayloadFromArchiveEntryToTemp(
                        context = app,
                        sourceFile = level.sourceFile,
                        part = viewer.part,
                        baseOffset = level.baseOffset,
                        sectionSize = level.sectionSize,
                        entry = entry
                    )
                }
            }
            withContext(Dispatchers.IO) {
                FirmwareEngine.clearNestedArchiveCache(app)
            }
            result.onSuccess { (tempPayloadFile, info) ->
                _uiState.update {
                    it.copy(
                        isBusy = false,
                        progress = null,
                        progressMessage = null,
                        payloadViewer = PayloadViewerState(
                            sourceTitle = "${entry.displayName} (${viewer.part.name})",
                            payloadFile = tempPayloadFile,
                            manifestInfo = info
                        ),
                        logText = "Открыт CrAU payload.bin (${entry.displayName}): v${info.fileFormatVersion}, " +
                            "блок ${info.blockSize} Б, разделов ${info.partitions.size}",
                        snackbarMessage = "Найдено разделов CrAU: ${info.partitions.size}"
                    )
                }
            }.onFailure { err ->
                val msg = "Ошибка разбора payload.bin: ${err.message}"
                _uiState.update {
                    it.copy(
                        isBusy = false,
                        progress = null,
                        progressMessage = null,
                        logText = msg,
                        errorMessage = msg
                    )
                }
            }
        }
    }

    fun selectPayloadViewerFilter(category: PartCategory?) {
        _uiState.update { state ->
            val pv = state.payloadViewer ?: return@update state
            state.copy(payloadViewer = pv.copy(selectedCategoryFilter = category))
        }
    }

    fun closePayloadViewer() {
        _uiState.update { it.copy(payloadViewer = null) }
        viewModelScope.launch(Dispatchers.IO) {
            FirmwareEngine.clearPayloadCache(getApplication())
        }
    }

    fun extractPayloadPartition(partition: PayloadPartition, outputUri: Uri) {
        val activeViewer = _uiState.value.payloadViewer
        val app = getApplication<Application>()
        val payloadFile = activeViewer?.payloadFile ?: FirmwareEngine.originalBinaryFile(app)
        val manifestInfo = activeViewer?.manifestInfo ?: _uiState.value.analysis?.payloadInfo ?: return

        if (activeViewer != null) {
            _uiState.update {
                it.copy(
                    payloadViewer = activeViewer.copy(
                        extractingPartitionName = partition.name,
                        extractProgress = 0f,
                        lastExtractionResult = null,
                        error = null
                    )
                )
            }
        } else {
            _uiState.update {
                it.copy(
                    isBusy = true,
                    progress = 0f,
                    progressMessage = "Извлечение ${partition.imgFileName}…",
                    payloadExtractPartitionName = partition.name,
                    payloadExtractProgress = 0f,
                    payloadLastResult = null,
                    errorMessage = null
                )
            }
        }

        viewModelScope.launch {
            val result = withContext(Dispatchers.IO) {
                runCatching {
                    PayloadEngine.extractPartition(
                        context = app,
                        payloadFile = payloadFile,
                        dataOffset = manifestInfo.dataOffset,
                        partition = partition,
                        blockSize = manifestInfo.blockSize,
                        outputUri = outputUri
                    ) { fraction ->
                        _uiState.update { state ->
                            if (state.payloadViewer != null) {
                                state.copy(
                                    payloadViewer = state.payloadViewer.copy(extractProgress = fraction)
                                )
                            } else {
                                state.copy(
                                    progress = fraction,
                                    progressMessage = "Извлечение ${partition.imgFileName} (${(fraction * 100).toInt()}%)",
                                    payloadExtractProgress = fraction
                                )
                            }
                        }
                    }
                }
            }

            result.onSuccess { res ->
                val statusMsg = when (res.sha256Matched) {
                    true -> "[OK] SHA-256 совпал • ${res.imgFileName}"
                    false -> "[ВНИМАНИЕ] SHA-256 не совпал • ${res.imgFileName}"
                    null -> "Извлечено ${res.imgFileName} (${res.bytesWritten} Б)"
                }
                val detailLog = buildString {
                    appendLine(statusMsg)
                    appendLine("Размер: ${res.bytesWritten} байт")
                    appendLine("SHA-256 факт:  ${res.actualSha256}")
                    res.expectedSha256?.let { append("SHA-256 план:  $it") }
                }
                _uiState.update { state ->
                    if (state.payloadViewer != null) {
                        state.copy(
                            payloadViewer = state.payloadViewer.copy(
                                extractingPartitionName = null,
                                extractProgress = null,
                                lastExtractionResult = res,
                                error = null
                            ),
                            logText = detailLog,
                            snackbarMessage = statusMsg
                        )
                    } else {
                        state.copy(
                            isBusy = false,
                            progress = null,
                            progressMessage = null,
                            payloadExtractPartitionName = null,
                            payloadExtractProgress = null,
                            payloadLastResult = res,
                            logText = detailLog,
                            snackbarMessage = statusMsg
                        )
                    }
                }
            }.onFailure { err ->
                val msg = "Ошибка извлечения ${partition.imgFileName}: ${err.message}"
                _uiState.update { state ->
                    if (state.payloadViewer != null) {
                        state.copy(
                            payloadViewer = state.payloadViewer.copy(
                                extractingPartitionName = null,
                                extractProgress = null,
                                error = msg
                            ),
                            logText = msg
                        )
                    } else {
                        state.copy(
                            isBusy = false,
                            progress = null,
                            progressMessage = null,
                            payloadExtractPartitionName = null,
                            payloadExtractProgress = null,
                            logText = msg,
                            errorMessage = msg
                        )
                    }
                }
            }
        }
    }

    fun showMessage(msg: String) {
        _uiState.update { it.copy(snackbarMessage = msg) }
    }

    private fun formatAnalysisLog(
        r: AnalysisResult,
        parts: List<ManifestPart>,
        restored: Boolean
    ): String {
        val sigs = if (r.signatures.isEmpty()) {
            "  Не найдены"
        } else {
            r.signatures.joinToString("\n") {
                "  0x%08X — %s".format(Locale.US, it.first, it.second)
            }
        }
        val classified = if (parts.isEmpty()) {
            "  Нет разделов"
        } else {
            parts.joinToString("\n") { p ->
                "  [${p.risk.label} | ${p.category.displayName}] ${p.friendlyTitle} (${p.name}) — ${p.summary}"
            }
        }
        return buildString {
            appendLine(if (restored) "Восстановлен образ из рабочей области:" else "Оригинал сохранён!")
            appendLine("Файл:   ${r.fileName}")
            appendLine("Размер: ${r.size} байт")
            appendLine("CRC32:  ${r.crc32}")
            appendLine("SHA256: ${r.sha256.take(24)}...")
            r.desaInfo?.let { desa ->
                appendLine("Формат контейнера: DESA (секций: ${desa.partCount}, версия: ${desa.version})")
                appendLine("После таблицы (0x%04X): ${desa.postTableHex}".format(Locale.US, desa.postTableOffset))
            }
            r.payloadInfo?.let { crau ->
                appendLine("Формат контейнера: CrAU (Android A/B OTA v${crau.fileFormatVersion}, блок: ${crau.blockSize} Б, разделов: ${crau.partitions.size})")
            }
            appendLine()
            appendLine("Заголовок (64 Б):")
            appendLine(r.headerHex)
            appendLine()
            appendLine("Сигнатуры:")
            appendLine(sigs)
            appendLine()
            appendLine("Классификация разделов:")
            append(classified)
        }
    }
}
