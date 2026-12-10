// SPDX-License-Identifier: AGPL-3.0-or-later

(function () {
  "use strict";

  const page = document.querySelector("[data-history-page]");
  if (!page) return;

  const root = page.dataset.root || "/search-history";
  const toggle = document.querySelector("[data-history-toggle]");
  const list = document.getElementById("history-list");
  const countEl = document.getElementById("history-count");
  const stateEl = document.querySelector("[data-history-state]");
  const filterInput = document.querySelector("[data-history-filter]");
  const filterEmpty = document.getElementById("history-filter-empty");
  const clearForm = document.querySelector("[data-history-clear-form]");
  const modal = document.getElementById("history-modal-backdrop");
  const modalTitle = document.getElementById("history-modal-title");
  const modalMessage = document.getElementById("history-modal-message");
  const modalChoices = document.getElementById("history-disable-choices");
  const modalError = document.getElementById("history-modal-error");
  const modalCancel = document.getElementById("history-modal-cancel");
  const modalConfirm = document.getElementById("history-modal-confirm");
  const globalStatus = document.getElementById("history-global-status");

  let modalMode = null;
  let statusTimer = null;

  const i18nNode = document.getElementById("history-i18n");
  const i18n = i18nNode ? JSON.parse(i18nNode.textContent || "{}") : {};
  const tr = (key, fallback) => i18n[key] || fallback;
  const labels = {
    deleteFailed: tr("deleteFailed", "Could not delete the entry. Please try again."),
    clearFailed: tr("clearFailed", "Could not clear history. Please try again."),
    settingsFailed: tr("settingsFailed", "Could not update recording settings. Please try again."),
    deleted: tr("deleted", "History entry deleted."),
    cleared: tr("cleared", "All search history cleared."),
    recordingOn: tr("recordingOn", "Recording is on. New searches will be added here."),
    recordingOff: tr("recordingOff", "Recording is off. New searches will not be saved."),
    clearAllTitle: tr("clearAllTitle", "Clear all search history?"),
    clearAllMessage: tr(
      "clearAllMessage",
      "This will permanently delete {count} saved entries for this account."
    ),
    clearAllConfirm: tr("clearAllConfirm", "Clear all"),
    disableTitle: tr("disableTitle", "Turn off search history?"),
    disableMessage: tr(
      "disableMessage",
      "New searches will not be saved. Choose what to do with the existing history."
    ),
    disableConfirm: tr("disableConfirm", "Turn off"),
    emptyTitle: tr("emptyTitle", "No search history yet"),
    emptyTitleCleared: tr("emptyTitleCleared", "No search history"),
    emptyMessage: tr("emptyMessage", "Run a search while signed in and it will appear here."),
    startSearch: tr("startSearch", "Start searching")
  };

  async function api(method, url, body) {
    const headers = {
      Accept: "application/json",
      "X-Requested-With": "XMLHttpRequest"
    };
    if (body !== undefined) headers["Content-Type"] = "application/json";

    const response = await fetch(url, {
      method,
      headers,
      credentials: "same-origin",
      body: body === undefined ? undefined : JSON.stringify(body)
    });

    let data = null;
    try {
      data = await response.json();
    } catch (_error) {
      data = null;
    }

    if (!response.ok) {
      throw new Error(data?.error || `HTTP ${response.status}`);
    }
    return data;
  }

  function showGlobalStatus(message, isError = false) {
    if (!globalStatus) return;
    globalStatus.textContent = message;
    globalStatus.classList.toggle("is-error", isError);
    globalStatus.hidden = false;
    window.clearTimeout(statusTimer);
    statusTimer = window.setTimeout(() => {
      globalStatus.hidden = true;
    }, 3500);
  }

  function currentCount() {
    return Number.parseInt(countEl?.textContent || "0", 10) || 0;
  }

  function setCount(value) {
    if (countEl) countEl.textContent = String(Math.max(0, value));
  }

  function updateRecordingState(enabled) {
    page.dataset.recording = enabled ? "on" : "off";
    if (toggle) toggle.checked = enabled;
    if (stateEl) {
      stateEl.textContent = enabled ? labels.recordingOn : labels.recordingOff;
    }
  }

  function showEmptyList(kind = "empty") {
    if (!list) return;
    const title = kind === "cleared" ? labels.emptyTitleCleared : labels.emptyTitle;
    list.innerHTML = `
      <li class="history-empty">
        <h2>${title}</h2>
        <p>${labels.emptyMessage}</p>
        <a class="button" href="${page.dataset.homeUrl || "/"}">${labels.startSearch}</a>
      </li>`;
    if (filterEmpty) filterEmpty.hidden = true;
  }

  function removeEntryItem(item) {
    if (!item) return;
    item.classList.add("is-removing");
    window.setTimeout(() => {
      item.remove();
      setCount(currentCount() - 1);
      if (list && list.querySelectorAll(".history-item").length === 0) {
        showEmptyList("empty");
      }
      applyFilter();
    }, 120);
  }

  function applyFilter() {
    if (!filterInput) return;
    const term = filterInput.value.trim().toLocaleLowerCase();
    const items = Array.from(document.querySelectorAll(".history-item"));
    let visibleCount = 0;

    for (const item of items) {
      const query = item.dataset.query || "";
      const matches = !term || query.toLocaleLowerCase().includes(term);
      item.hidden = !matches;
      if (matches) visibleCount += 1;
    }

    if (filterEmpty) {
      filterEmpty.hidden = !(term && visibleCount === 0);
    }
  }

  function openModal(mode) {
    modalMode = mode;
    modalError.hidden = true;
    modalError.textContent = "";
    modalChoices.hidden = mode !== "disable";

    if (mode === "clear-all") {
      modalTitle.textContent = labels.clearAllTitle;
      modalMessage.textContent = labels.clearAllMessage.replace("{count}", String(currentCount()));
      modalConfirm.textContent = labels.clearAllConfirm;
      modalConfirm.classList.add("button-danger");
    } else {
      modalTitle.textContent = labels.disableTitle;
      modalMessage.textContent = labels.disableMessage;
      modalConfirm.textContent = labels.disableConfirm;
      modalConfirm.classList.add("button-danger");
      const keep = modalChoices.querySelector('input[value="keep"]');
      if (keep) keep.checked = true;
    }

    modal.hidden = false;
    modalCancel.focus();
  }

  function closeModal() {
    modal.hidden = true;
    modalMode = null;
  }

  function showModalError(message) {
    modalError.textContent = message;
    modalError.hidden = false;
  }

  document.addEventListener("submit", (event) => {
    const form = event.target;
    if (!(form instanceof HTMLFormElement) || !form.classList.contains("history-delete-form")) return;

    event.preventDefault();
    const item = form.closest(".history-item");
    const entryId = item?.dataset.id;
    const button = form.querySelector("[data-history-delete]");
    if (!entryId || !button) return;

    button.disabled = true;
    api("DELETE", `${root}/api/entries/${encodeURIComponent(entryId)}`)
      .then(() => {
        removeEntryItem(item);
        showGlobalStatus(labels.deleted);
      })
      .catch(() => {
        button.disabled = false;
        showGlobalStatus(labels.deleteFailed, true);
      });
  });

  if (filterInput) {
    filterInput.addEventListener("input", applyFilter);
  }

  if (clearForm) {
    clearForm.addEventListener("submit", (event) => {
      event.preventDefault();
      openModal("clear-all");
    });
  }

  if (toggle) {
    toggle.addEventListener("change", () => {
      if (toggle.checked) {
        api("PUT", `${root}/api/settings`, { enabled: true })
          .then(() => {
            updateRecordingState(true);
            showGlobalStatus(labels.recordingOn);
          })
          .catch(() => {
            toggle.checked = false;
            showGlobalStatus(labels.settingsFailed, true);
          });
      } else {
        openModal("disable");
      }
    });
  }

  modalCancel.addEventListener("click", () => {
    if (modalMode === "disable" && toggle) toggle.checked = true;
    closeModal();
  });

  modal.addEventListener("click", (event) => {
    if (event.target === modal) {
      if (modalMode === "disable" && toggle) toggle.checked = true;
      closeModal();
    }
  });

  document.addEventListener("keydown", (event) => {
    if (event.key === "Escape" && modal && !modal.hidden) {
      if (modalMode === "disable" && toggle) toggle.checked = true;
      closeModal();
    }
  });

  modalConfirm.addEventListener("click", async () => {
    modalConfirm.disabled = true;
    modalError.hidden = true;

    try {
      if (modalMode === "clear-all") {
        const result = await api("POST", `${root}/api/clear`);
        setCount(result.deleted ?? currentCount());
        showEmptyList("cleared");
        closeModal();
        showGlobalStatus(labels.cleared);
      } else if (modalMode === "disable") {
        const choice = modalChoices.querySelector('input[name="history-disable-choice"]:checked')?.value || "keep";
        const clearHistory = choice === "clear";
        const result = await api("PUT", `${root}/api/settings`, {
          enabled: false,
          clear_history: clearHistory
        });
        updateRecordingState(false);
        closeModal();
        if (clearHistory) {
          setCount(result.settings?.cleared ?? currentCount());
          showEmptyList("cleared");
        }
        showGlobalStatus(clearHistory ? labels.cleared : labels.recordingOff);
      }
    } catch (_error) {
      showModalError(labels.settingsFailed);
      if (modalMode === "disable" && toggle) toggle.checked = true;
    } finally {
      modalConfirm.disabled = false;
    }
  });
})();
