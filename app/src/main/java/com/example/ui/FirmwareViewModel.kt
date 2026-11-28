package com.example.ui

import android.app.Application
import android.net.Uri
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import com.example.fwtool.AnalysisResult
import com.example.fwtool.FirmwareEngine
import com.example.fwtool.HexRow
import com.example.fwtool.ManifestPart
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

data class FirmwareUiState(
    val selectedTab: ToolTab = ToolTab.OVERVIEW,
    val isDarkTheme: Boolean = true,
    val isBusy: Boolean = false,
    val analysis: AnalysisResult? = null,
    val hexRows: List<HexRow> = emptyList(),
    val hexOffset: Long = 0L,
    val hexLabel: String = "Заголовок (0x0000)",
    val parts: List<ManifestPart> = emptyList(),
    val manifestDraft: String = "",
    val manifestDirty: Boolean = false,
    val logText: String = "Выберите .bin файл прошивки для анализа.",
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
                        logText = formatAnalysisLog(snapshot.analysis, restored = true)
                    )
                }
            }
        }
    }

    fun selectTab(tab: ToolTab) {
        _uiState.update { it.copy(selectedTab = tab) }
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
        _uiState.update { it.copy(isBusy = true, errorMessage = null) }
        viewModelScope.launch {
            val app = getApplication<Application>()
            val result = withContext(Dispatchers.IO) {
                runCatching {
                    val displayName = FirmwareEngine.resolveDisplayName(app, uri)
                    val analysis = FirmwareEngine.analyzeAndSaveOriginal(app, uri, displayName)
                    val hexRows = FirmwareEngine.readHexSlice(app, 0L, 64)
                    val manifestText = FirmwareEngine.readManifestText(app)
                    val parts = FirmwareEngine.readManifestParts(app, analysis.size)
                    Triple(analysis, hexRows, manifestText to parts)
                }
            }
            result.onSuccess { (analysis, hexRows, manifestAndParts) ->
                val (manifestText, parts) = manifestAndParts
                _uiState.update {
                    it.copy(
                        isBusy = false,
                        analysis = analysis,
                        hexRows = hexRows,
                        hexOffset = 0L,
                        hexLabel = "Заголовок (0x0000)",
                        parts = parts,
                        manifestDraft = manifestText,
                        manifestDirty = false,
                        logText = formatAnalysisLog(analysis, restored = false),
                        snackbarMessage = "Анализ завершён: ${analysis.fileName}"
                    )
                }
            }.onFailure { err ->
                val message = "Ошибка: ${err.message ?: "не удалось открыть файл"}"
                _uiState.update {
                    it.copy(
                        isBusy = false,
                        logText = message,
                        errorMessage = message
                    )
                }
            }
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
        _uiState.update { it.copy(isBusy = true, errorMessage = null) }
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
                        parts = parts,
                        logText = log,
                        snackbarMessage = "Распаковано разделов: ${extracted.size}"
                    )
                }
            }.onFailure { err ->
                val msg = "Ошибка распаковки: ${err.message}"
                _uiState.update {
                    it.copy(isBusy = false, logText = msg, errorMessage = msg)
                }
            }
        }
    }

    fun exportPart(partName: String, outputUri: Uri) {
        _uiState.update { it.copy(isBusy = true, errorMessage = null) }
        viewModelScope.launch {
            val result = withContext(Dispatchers.IO) {
                runCatching { FirmwareEngine.exportPartToUri(getApplication(), partName, outputUri) }
            }
            result.onSuccess { msg ->
                _uiState.update {
                    it.copy(isBusy = false, logText = msg, snackbarMessage = msg)
                }
            }.onFailure { err ->
                val msg = "Ошибка экспорта: ${err.message}"
                _uiState.update {
                    it.copy(isBusy = false, logText = msg, errorMessage = msg)
                }
            }
        }
    }

    fun replacePart(partName: String, maxSize: Long, inputUri: Uri) {
        _uiState.update { it.copy(isBusy = true, errorMessage = null) }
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
                        parts = parts,
                        logText = msg,
                        snackbarMessage = msg
                    )
                }
            }.onFailure { err ->
                val msg = "Ошибка замены: ${err.message}"
                _uiState.update {
                    it.copy(isBusy = false, logText = msg, errorMessage = msg)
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
        _uiState.update { it.copy(isBusy = true, errorMessage = null) }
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
                    it.copy(isBusy = false, errorMessage = msg)
                }
            }
        }
    }

    fun autoGenerateManifestFromSignatures() {
        val analysis = _uiState.value.analysis ?: return
        _uiState.update { it.copy(isBusy = true, errorMessage = null) }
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
                        manifestDraft = formatted,
                        manifestDirty = false,
                        parts = parts,
                        logText = "Создан manifest.json по сигнатурам (${parts.size} разделов).",
                        snackbarMessage = "manifest.json обновлён (${parts.size} разделов)"
                    )
                }
            }.onFailure { err ->
                _uiState.update {
                    it.copy(isBusy = false, errorMessage = "Ошибка: ${err.message}")
                }
            }
        }
    }

    fun repackToUri(outputUri: Uri) {
        if (!_uiState.value.hasOriginal || _uiState.value.isBusy) return
        _uiState.update { it.copy(isBusy = true, errorMessage = null) }
        viewModelScope.launch {
            val result = withContext(Dispatchers.IO) {
                runCatching { FirmwareEngine.repackToUri(getApplication(), outputUri) }
            }
            result.onSuccess { summary ->
                _uiState.update {
                    it.copy(
                        isBusy = false,
                        logText = summary,
                        snackbarMessage = "Образ успешно пересобран"
                    )
                }
            }.onFailure { err ->
                val msg = "Ошибка сборки: ${err.message}"
                _uiState.update {
                    it.copy(isBusy = false, logText = msg, errorMessage = msg)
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

    fun showMessage(msg: String) {
        _uiState.update { it.copy(snackbarMessage = msg) }
    }

    private fun formatAnalysisLog(r: AnalysisResult, restored: Boolean): String {
        val sigs = if (r.signatures.isEmpty()) {
            "  Не найдены"
        } else {
            r.signatures.joinToString("\n") {
                "  0x%08X — %s".format(Locale.US, it.first, it.second)
            }
        }
        return buildString {
            appendLine(if (restored) "Восстановлен образ из рабочей области:" else "Оригинал сохранён!")
            appendLine("Файл:   ${r.fileName}")
            appendLine("Размер: ${r.size} байт")
            appendLine("CRC32:  ${r.crc32}")
            appendLine("SHA256: ${r.sha256.take(24)}...")
            appendLine()
            appendLine("Заголовок (64 Б):")
            appendLine(r.headerHex)
            appendLine()
            appendLine("Сигнатуры:")
            append(sigs)
        }
    }
}
