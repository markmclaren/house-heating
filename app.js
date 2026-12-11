/**
 * Client-side PBKDF2-HMAC-SHA256 + AES-256-GCM decrypter for House Sitter Portal.
 *
 * Binary `.enc` envelope format (40-byte header + AES-GCM ciphertext & 16-byte tag):
 *   Bytes 0..4   : ASCII magic "RWEB" (0x52, 0x57, 0x45, 0x42)
 *   Byte  4      : Format version (0x01)
 *   Bytes 5..8   : Reserved (0x00, 0x00, 0x00)
 *   Bytes 8..12  : uint32 BE PBKDF2 iteration count (600,000)
 *   Bytes 12..28 : 16-byte random PBKDF2 salt
 *   Bytes 28..40 : 12-byte random AES-GCM IV
 *   Bytes 40..   : AES-256-GCM ciphertext || 128-bit auth tag
 */
(function () {
  "use strict";

  const EXPECTED_VERIFIER_TEXT = "HOUSE-HEATING-UNLOCK-OK-v1";
  const MAGIC = [0x52, 0x57, 0x45, 0x42]; // "RWEB"

  const form = document.getElementById("unlock-form");
  const passphraseInput = document.getElementById("passphrase");
  const toggleBtn = document.getElementById("toggle-passphrase");
  const unlockSubmitBtn = document.getElementById("unlock-submit");
  const errorEl = document.getElementById("passphrase-error");
  const liveStatus = document.getElementById("live-status");
  const versionBadge = document.getElementById("release-version-badge");
  const downloadsPanel = document.getElementById("downloads-panel");
  const downloadsGrid = document.getElementById("downloads-grid");
  const protectedLinksSection = document.getElementById("protected-links-section");
  const protectedLinksGrid = document.getElementById("protected-links-grid");
  const detectedOsNote = document.getElementById("detected-os-note");
  const lockStatusPill = document.getElementById("lock-status-pill");
  const lockStatusText = document.getElementById("lock-status-text");
  const wifiButton = document.getElementById("wifi-button");
  const wifiImage = document.getElementById("wifi-image");
  const wifiStatus = document.getElementById("wifi-status");

  let manifest = null;
  let unlockedPassphrase = null;

  function detectVisitorPlatform() {
    const uaDataPlatform = (navigator.userAgentData?.platform || "").toLowerCase();
    const ua = (navigator.userAgent || "").toLowerCase();
    if (/iphone|ipad|ipod|android/.test(ua)) {
      return "other";
    }
    if (uaDataPlatform.includes("win") || ua.includes("windows")) {
      return "windows";
    }
    if (uaDataPlatform.includes("mac") || ua.includes("macintosh") || ua.includes("mac os")) {
      return "macos";
    }
    return "other";
  }

  function highlightGuideForOs(osFamily) {
    const winCard = document.getElementById("guide-windows");
    const macCard = document.getElementById("guide-macos");
    if (osFamily === "windows" && winCard) {
      winCard.classList.add("is-highlighted");
    } else if (osFamily === "macos" && macCard) {
      macCard.classList.add("is-highlighted");
    }
  }

  function formatBytes(bytes) {
    if (!Number.isFinite(bytes) || bytes <= 0) return "";
    const mb = bytes / (1024 * 1024);
    return mb >= 1 ? `${mb.toFixed(1)} MB` : `${Math.round(bytes / 1024)} KB`;
  }

  function base64ToUint8Array(b64) {
    const bin = atob(b64);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) {
      out[i] = bin.charCodeAt(i);
    }
    return out;
  }

  function toHex(uint8) {
    return Array.from(uint8, (b) => b.toString(16).padStart(2, "0")).join("");
  }

  async function deriveAesGcmKey(passphrase, saltBytes, iterations) {
    const enc = new TextEncoder();
    const keyMaterial = await crypto.subtle.importKey(
      "raw",
      enc.encode(passphrase),
      "PBKDF2",
      false,
      ["deriveKey"]
    );
    return crypto.subtle.deriveKey(
      {
        name: "PBKDF2",
        salt: saltBytes,
        iterations,
        hash: "SHA-256",
      },
      keyMaterial,
      { name: "AES-GCM", length: 256 },
      false,
      ["decrypt"]
    );
  }

  async function decryptRwebEnvelope(envelopeBytes, passphrase) {
    if (envelopeBytes.byteLength < 57) {
      throw new Error("Encrypted payload is truncated.");
    }
    for (let i = 0; i < 4; i++) {
      if (envelopeBytes[i] !== MAGIC[i]) {
        throw new Error("Invalid encrypted file header.");
      }
    }
    const version = envelopeBytes[4];
    if (version !== 1) {
      throw new Error(`Unsupported encryption envelope version: ${version}`);
    }
    const view = new DataView(
      envelopeBytes.buffer,
      envelopeBytes.byteOffset,
      envelopeBytes.byteLength
    );
    const iterations = view.getUint32(8, false);
    if (iterations < 100000 || iterations > 5000000) {
      throw new Error("Unexpected key derivation iteration count.");
    }
    const salt = envelopeBytes.subarray(12, 28);
    const iv = envelopeBytes.subarray(28, 40);
    const ciphertext = envelopeBytes.subarray(40);

    const key = await deriveAesGcmKey(passphrase, salt, iterations);
    const plaintextBuffer = await crypto.subtle.decrypt(
      { name: "AES-GCM", iv, tagLength: 128 },
      key,
      ciphertext
    );
    return new Uint8Array(plaintextBuffer);
  }

  function showError(message, focusField = false) {
    errorEl.textContent = message;
    errorEl.hidden = false;
    passphraseInput.setAttribute("aria-invalid", "true");
    if (focusField) {
      passphraseInput.focus();
    }
  }

  function clearError() {
    errorEl.textContent = "";
    errorEl.hidden = true;
    passphraseInput.removeAttribute("aria-invalid");
  }

  function announce(msg) {
    if (liveStatus) {
      liveStatus.textContent = msg;
    }
  }

  async function loadManifest() {
    const resp = await fetch("./downloads/manifest.json", { cache: "no-cache" });
    if (!resp.ok) {
      throw new Error("Release manifest not found yet.");
    }
    return resp.json();
  }

  function renderProtectedLinks(links) {
    if (!protectedLinksSection || !protectedLinksGrid) return;
    protectedLinksGrid.textContent = "";

    if (!Array.isArray(links) || links.length === 0) {
      protectedLinksSection.hidden = true;
      return;
    }

    for (const item of links) {
      if (!item || typeof item.url !== "string") continue;
      let parsedUrl;
      try {
        parsedUrl = new URL(item.url);
      } catch {
        continue;
      }
      if (parsedUrl.protocol !== "https:" && parsedUrl.protocol !== "http:") {
        continue;
      }

      const card = document.createElement("div");
      card.className = "resource-card";

      const body = document.createElement("div");
      body.className = "resource-card-body";

      const title = document.createElement("h3");
      title.className = "dl-title";
      title.textContent = item.title || "House Sitter Resource";
      body.appendChild(title);

      if (item.description) {
        const desc = document.createElement("p");
        desc.className = "dl-subtitle";
        desc.textContent = item.description;
        body.appendChild(desc);
      }

      const anchor = document.createElement("a");
      anchor.className = "btn-primary resource-link";
      anchor.href = parsedUrl.href;
      anchor.target = "_blank";
      anchor.rel = "noopener noreferrer";
      anchor.textContent = item.cta || "Open Link";

      const srNewTab = document.createElement("span");
      srNewTab.className = "visually-hidden";
      srNewTab.textContent = " (opens in a new tab)";
      anchor.appendChild(srNewTab);

      card.appendChild(body);
      card.appendChild(anchor);
      protectedLinksGrid.appendChild(card);
    }

    protectedLinksSection.hidden = protectedLinksGrid.children.length === 0;
  }

  function renderDownloadCards() {
    downloadsGrid.textContent = "";
    const osFamily = detectVisitorPlatform();
    const assets = Array.isArray(manifest?.assets) ? manifest.assets : [];

    const sorted = [...assets].sort((a, b) => {
      const aMatch = a.os_family === osFamily ? 0 : 1;
      const bMatch = b.os_family === osFamily ? 0 : 1;
      return aMatch - bMatch;
    });

    if (osFamily === "windows") {
      detectedOsNote.textContent = "We detected Windows — your recommended download is highlighted first.";
    } else if (osFamily === "macos") {
      detectedOsNote.textContent = "We detected macOS — pick Apple Silicon (M1/M2/M3/M4) or Intel below.";
    }

    wifiButton.addEventListener("click", async () => {
      if (!unlockedPassphrase) return;
      if (wifiImage.src) {
        wifiImage.hidden = !wifiImage.hidden;
        wifiButton.textContent = wifiImage.hidden ? "Show Wi-Fi information" : "Hide Wi-Fi information";
        return;
      }

      wifiButton.disabled = true;
      wifiButton.textContent = "Decrypting Wi-Fi information…";
      wifiStatus.hidden = true;
      try {
        const response = await fetch("./downloads/wifi.jpeg.enc", { cache: "no-cache" });
        if (!response.ok) throw new Error(`Download failed (HTTP ${response.status}).`);
        const encrypted = new Uint8Array(await response.arrayBuffer());
        const image = await decryptRwebEnvelope(encrypted, unlockedPassphrase);
        wifiImage.src = URL.createObjectURL(new Blob([image], { type: "image/jpeg" }));
        wifiImage.hidden = false;
        wifiButton.textContent = "Hide Wi-Fi information";
        announce("Wi-Fi information is displayed.");
      } catch (err) {
        wifiStatus.textContent = `Could not open Wi-Fi information: ${err.message || "Decryption failed."}`;
        wifiStatus.hidden = false;
        wifiButton.textContent = "Show Wi-Fi information";
      } finally {
        wifiButton.disabled = false;
      }
    });

    for (const item of sorted) {
      const isRec =
        (osFamily === "windows" && item.os_family === "windows") ||
        (osFamily === "macos" && item.id === "macos-arm64");

      const card = document.createElement("div");
      card.className = `dl-card${isRec ? " is-recommended" : ""}`;

      const top = document.createElement("div");
      if (isRec) {
        const badge = document.createElement("span");
        badge.className = "dl-badge";
        badge.textContent = "Recommended for your device";
        top.appendChild(badge);
      }

      const title = document.createElement("h3");
      title.className = "dl-title";
      title.textContent = item.label;
      top.appendChild(title);

      const sub = document.createElement("p");
      sub.className = "dl-subtitle";
      sub.textContent = item.description || "";
      top.appendChild(sub);

      const meta = document.createElement("div");
      meta.className = "dl-meta";
      meta.textContent = `${item.download_filename} • ${formatBytes(item.zip_size_bytes)}`;
      top.appendChild(meta);

      const bottom = document.createElement("div");
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = isRec ? "btn-primary" : "btn-secondary";
      btn.style.inlineSize = "100%";
      btn.textContent = `Download ${item.short_label || item.label}`;

      const status = document.createElement("p");
      status.className = "dl-status";
      status.hidden = true;

      btn.addEventListener("click", async () => {
        if (!unlockedPassphrase) return;
        btn.disabled = true;
        const originalLabel = btn.textContent;
        btn.textContent = "Decrypting download…";
        status.hidden = false;
        status.textContent = "Fetching encrypted archive and verifying integrity…";

        try {
          const res = await fetch(`./downloads/${item.encrypted_filename}`, {
            cache: "no-cache",
          });
          if (!res.ok) {
            throw new Error(`Download failed (HTTP ${res.status}).`);
          }
          const encBytes = new Uint8Array(await res.arrayBuffer());
          const zipBytes = await decryptRwebEnvelope(encBytes, unlockedPassphrase);

          if (item.zip_sha256) {
            const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", zipBytes));
            const actualHex = toHex(digest);
            if (actualHex !== item.zip_sha256) {
              throw new Error("SHA-256 integrity check failed after decryption.");
            }
          }

          const blob = new Blob([zipBytes], { type: "application/zip" });
          const url = URL.createObjectURL(blob);
          const a = document.createElement("a");
          a.href = url;
          a.download = item.download_filename;
          document.body.appendChild(a);
          a.click();
          a.remove();
          setTimeout(() => URL.revokeObjectURL(url), 15000);

          status.textContent = `Downloaded ${item.download_filename} — follow the Quick Start steps below.`;
          announce(`Decrypted and started download for ${item.download_filename}.`);
        } catch (err) {
          status.textContent = `Error: ${err.message || "Could not decrypt file."}`;
        } finally {
          btn.disabled = false;
          btn.textContent = originalLabel;
        }
      });

      bottom.appendChild(btn);
      bottom.appendChild(status);
      card.appendChild(top);
      card.appendChild(bottom);
      downloadsGrid.appendChild(card);
    }
  }

  // Show/hide passphrase toggle
  toggleBtn?.addEventListener("click", () => {
    const isShowing = passphraseInput.type === "text";
    passphraseInput.type = isShowing ? "password" : "text";
    toggleBtn.setAttribute("aria-pressed", String(!isShowing));
    toggleBtn.textContent = isShowing ? "Show" : "Hide";
  });

  // Clear validation errors while typing (per Modern Web Guidance forms timing matrix)
  passphraseInput?.addEventListener("input", () => {
    if (!errorEl.hidden) {
      clearError();
    }
  });

  form?.addEventListener("submit", async (e) => {
    e.preventDefault();
    clearError();

    const candidate = passphraseInput.value.trim();
    if (!candidate) {
      showError("Please enter the access password Mark sent you.", true);
      return;
    }

    if (!window.crypto?.subtle) {
      showError("Your browser requires HTTPS (or localhost) for Web Crypto decryption.", false);
      return;
    }

    unlockSubmitBtn.disabled = true;
    const prevBtnText = unlockSubmitBtn.textContent;
    unlockSubmitBtn.textContent = "Verifying password…";

    try {
      if (!manifest) {
        manifest = await loadManifest();
      }
      const verifierBytes = base64ToUint8Array(manifest.verifier_b64);
      const plainBytes = await decryptRwebEnvelope(verifierBytes, candidate);
      const plainText = new TextDecoder().decode(plainBytes);

      if (plainText !== EXPECTED_VERIFIER_TEXT) {
        throw new Error("Verifier mismatch");
      }

      let decryptedLinks = [];
      if (manifest.protected_links_b64) {
        const encLinksBytes = base64ToUint8Array(manifest.protected_links_b64);
        const plainLinksBytes = await decryptRwebEnvelope(encLinksBytes, candidate);
        decryptedLinks = JSON.parse(new TextDecoder().decode(plainLinksBytes));
      }

      unlockedPassphrase = candidate;
      renderProtectedLinks(decryptedLinks);
      renderDownloadCards();
      downloadsPanel.hidden = false;
      lockStatusPill.classList.add("is-unlocked");
      lockStatusText.textContent = "Unlocked in Browser";
      unlockSubmitBtn.textContent = "Unlocked";
      announce("Access password verified. Protected resources and download buttons are now available below.");

      downloadsPanel.querySelector(".unlocked-banner")?.focus();
    } catch (err) {
      if (!manifest) {
        showError(
          "Encrypted release files could not be loaded yet. Please check back in a moment.",
          false
        );
      } else {
        showError(
          "That password didn’t match. Double-check for typos or extra spaces and try again.",
          true
        );
      }
      unlockSubmitBtn.disabled = false;
      unlockSubmitBtn.textContent = prevBtnText;
      return;
    }

    unlockSubmitBtn.disabled = false;
  });

  // Initialize OS highlight and pre-fetch manifest metadata
  highlightGuideForOs(detectVisitorPlatform());
  loadManifest()
    .then((data) => {
      manifest = data;
      if (versionBadge && data.version) {
        const count = Array.isArray(data.assets) ? data.assets.length : 0;
        versionBadge.textContent = `Release ${data.version} • ${count} platform build${count === 1 ? "" : "s"}`;
      }
    })
    .catch(() => {
      // Manifest will be retried on submit if still deploying
    });
})();
