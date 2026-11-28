package com.example.ui

import android.app.Application
import android.net.Uri
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import com.example.fwtool.AnalysisResult
import com.example.fwtool.FirmwareEngine
import com.example.fwtool.HexRow
import com.example.fwtool.ManifestPart
import com.example.fwtool.PartCategory
import com.example.fwtool.WrongZipPasswordException
import com.example.fwtool.ZipArchiveHelper
import com.example.fwtool.ZipEntryInfo
import com.example.fwtool.ZipInspectionResult
import com.example.fwtool.ZipSectionEntry
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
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

data class ZipSectionViewerState(
    val part: ManifestPart,
    val entries: List<ZipSectionEntry>,
    val isLoading: Boolean = false,
    val error: String? = null
)

data class ZipTextPreviewState(
    val partName: String,
    val entry: ZipSectionEntry,
    val content: String = "",
    val isLoading: Boolean = false,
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
    val zipTextPreview: ZipTextPreviewState? = null,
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
                    analysis = analysis,
                    hexRows = hexRows,
                    hexOffset = 0L,
                    hexLabel = "Заголовок (0x0000)",
                    parts = parts,
                    selectedCategoryFilter = null,
                    manifestDraft = manifestText,
                    manifestDirty = false,
                    logText = logHeader + formatAnalysisLog(analysis, parts, restored = false),
                    snackbarMessage = "Анализ завершён: ${analysis.fileName}"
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
                    entries = emptyList(),
                    isLoading = true
                )
            )
        }
        viewModelScope.launch {
            val result = withContext(Dispatchers.IO) {
                runCatching { FirmwareEngine.inspectZipSection(getApplication(), part) }
            }
            result.onSuccess { entries ->
                _uiState.update {
                    it.copy(
                        zipSectionViewer = ZipSectionViewerState(
                            part = part,
                            entries = entries,
                            isLoading = false
                        )
                    )
                }
            }.onFailure { err ->
                _uiState.update {
                    it.copy(
                        zipSectionViewer = ZipSectionViewerState(
                            part = part,
                            entries = emptyList(),
                            isLoading = false,
                            error = err.message ?: "Не удалось прочитать содержимое ZIP"
                        )
                    )
                }
            }
        }
    }

    fun closeZipSectionContents() {
        _uiState.update { it.copy(zipSectionViewer = null) }
    }

    fun openZipTextEntry(part: ManifestPart, entry: ZipSectionEntry) {
        if (!entry.isTextPreviewable) {
            val msg = if (entry.uncompressedSize > 256 * 1024L) {
                "Файл больше 256 КБ — для просмотра экспортируйте секцию"
            } else {
                "Предпросмотр доступен только для текстовых файлов до 256 КБ"
            }
            showMessage(msg)
            return
        }
        _uiState.update {
            it.copy(
                zipTextPreview = ZipTextPreviewState(
                    partName = part.name,
                    entry = entry,
                    isLoading = true
                )
            )
        }
        viewModelScope.launch {
            val result = withContext(Dispatchers.IO) {
                runCatching {
                    FirmwareEngine.readZipSectionTextPreview(getApplication(), part, entry)
                }
            }
            result.onSuccess { content ->
                _uiState.update {
                    it.copy(
                        zipTextPreview = ZipTextPreviewState(
                            partName = part.name,
                            entry = entry,
                            content = content,
                            isLoading = false
                        )
                    )
                }
            }.onFailure { err ->
                _uiState.update {
                    it.copy(
                        zipTextPreview = ZipTextPreviewState(
                            partName = part.name,
                            entry = entry,
                            isLoading = false,
                            error = err.message ?: "Не удалось прочитать файл"
                        )
                    )
                }
            }
        }
    }

    fun closeZipTextPreview() {
        _uiState.update { it.copy(zipTextPreview = null) }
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
