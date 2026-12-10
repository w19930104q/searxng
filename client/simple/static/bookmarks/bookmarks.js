// SPDX-License-Identifier: AGPL-3.0-or-later
// Bookmark ("save search result") front end.
//
// Two surfaces are handled:
// 1. the search result page: toggle the bookmark state of each result
// 2. the bookmark list page: edit notes and remove bookmarks
//
// The file is deliberately framework-free and self-contained so it can be
// served as a static asset without the theme's Node/Vite build pipeline.

(() => {
  const API_BASE = "/bookmarks/api";

  const labels = {
    save: window.BOOKMARK_I18N?.save || "Save",
    saved: window.BOOKMARK_I18N?.saved || "Saved",
    signIn: window.BOOKMARK_I18N?.sign_in || "Sign in to bookmark results",
    error: window.BOOKMARK_I18N?.error || "The bookmark could not be saved.",
    removed: window.BOOKMARK_I18N?.removed || "Bookmark removed."
  };

  async function api(path, options = {}) {
    const init = {
      headers: { Accept: "application/json" },
      credentials: "same-origin",
      ...options
    };
    if (init.body && !(init.body instanceof FormData)) {
      init.headers["Content-Type"] = "application/json";
      init.body = JSON.stringify(init.body);
    }
    const response = await fetch(API_BASE + path, init);
    let payload = null;
    try {
      payload = await response.json();
    } catch {
      payload = {};
    }
    if (!response.ok) {
      const error = new Error(payload.error || labels.error);
      error.status = response.status;
      throw error;
    }
    return payload;
  }

  function markButton(button, saved) {
    button.classList.toggle("is-saved", saved);
    button.setAttribute("aria-pressed", saved ? "true" : "false");
    const label = button.querySelector(".bookmark-toggle-label");
    if (label) {
      label.textContent = saved ? labels.saved : labels.save;
    }
  }

  async function fetchState(urls) {
    const query = urls.map((url) => `urls=${encodeURIComponent(url)}`).join("&");
    const state = await api(`/state?${query}`);
    return state.bookmarked || {};
  }

  // --------------------------------------------------------- search result page

  async function initResultPage() {
    const buttons = Array.from(document.querySelectorAll(".bookmark-toggle"));
    if (buttons.length === 0) {
      return;
    }

    // one batched request marks the buttons already saved by this user
    const authedButtons = buttons.filter((button) => button.classList.contains("is-authed"));
    if (authedButtons.length > 0) {
      try {
        const urls = authedButtons.map((button) => button.dataset.bookmarkUrl);
        const query = urls.map((url) => `urls=${encodeURIComponent(url)}`).join("&");
        const state = await api(`/state?${query}`);
        const saved = state.bookmarked || {};
        for (const button of authedButtons) {
          const entry = saved[button.dataset.bookmarkUrl];
          if (entry) {
            button.dataset.bookmarkId = String(entry.id);
            markButton(button, true);
          }
        }
      } catch (error) {
        // anonymous users get a 401 here; leave every button in "save" state
        if (error.status !== 401) {
          console.error(error);
        }
      }
    }

    for (const button of buttons) {
      button.addEventListener("click", async () => {
        if (!button.classList.contains("is-authed")) {
          window.location.href = "/bookmarks/";
          return;
        }
        if (button.disabled) {
          return;
        }
        button.disabled = true;
        const wasSaved = button.classList.contains("is-saved");
        try {
          if (wasSaved) {
            await api("/remove", {
              method: "POST",
              body: { url: button.dataset.bookmarkUrl }
            });
            delete button.dataset.bookmarkId;
            markButton(button, false);
          } else {
            await api("/add", {
              method: "POST",
              body: {
                url: button.dataset.bookmarkUrl,
                title: button.dataset.bookmarkTitle || "",
                content: button.dataset.bookmarkContent || ""
              }
            });
            markButton(button, true);
            // fetch the new id so a second click removes the same row
            const state = await fetchState([button.dataset.bookmarkUrl]);
            const entry = state[button.dataset.bookmarkUrl];
            if (entry) {
              button.dataset.bookmarkId = String(entry.id);
            }
          }
        } catch (error) {
          if (error.status === 401) {
            window.location.href = "/bookmarks/";
            return;
          }
          alert(error.message);
        } finally {
          button.disabled = false;
        }
      });
    }
  }

  // ------------------------------------------------------------- bookmark list

  async function initListPage() {
    const container = document.querySelector(".bookmarks-list");
    if (!container) {
      return;
    }

    void container.addEventListener("click", async (event) => {
      const removeButton = event.target.closest(".bookmark-remove");
      if (!removeButton) {
        return;
      }
      const item = removeButton.closest(".bookmark-item");
      const id = item === null ? undefined : item.dataset.bookmarkId;
      if (!id || removeButton.disabled) {
        return;
      }
      removeButton.disabled = true;
      try {
        await api(`/${encodeURIComponent(id)}`, { method: "DELETE" });
        item.remove();
      } catch (error) {
        removeButton.disabled = false;
        alert(error.message);
      }
    });

    void container.addEventListener("click", async (event) => {
      const saveButton = event.target.closest(".bookmark-note-save");
      if (!saveButton || saveButton.disabled) {
        return;
      }
      const item = saveButton.closest(".bookmark-item");
      const id = item === null ? undefined : item.dataset.bookmarkId;
      const noteField = item === null ? null : item.querySelector(".bookmark-note");
      const note = noteField === null ? "" : noteField.value || "";
      if (!id) {
        return;
      }
      saveButton.disabled = true;
      try {
        await api(`/${encodeURIComponent(id)}/note`, { method: "POST", body: { note: note } });
        saveButton.classList.add("is-saved-note");
        setTimeout(() => saveButton.classList.remove("is-saved-note"), 1500);
      } catch (error) {
        alert(error.message);
      } finally {
        saveButton.disabled = false;
      }
    });
  }

  document.addEventListener("DOMContentLoaded", () => {
    void initResultPage();
    void initListPage();
  });
})();
