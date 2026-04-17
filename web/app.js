const signFileInput = document.getElementById("sign-file");
const signBtn = document.getElementById("sign-btn");
const signResult = document.getElementById("sign-result");

const verifyFileInput = document.getElementById("verify-file");
const verifyProofInput = document.getElementById("verify-proof");
const verifyBtn = document.getElementById("verify-btn");
const verifyResult = document.getElementById("verify-result");

let previousBlobUrl = null;

// ─── Upload zone file display ───

function setupUploadZone(input) {
  const zone = input.closest(".upload-zone");
  const textEl = zone.querySelector(".upload-text");
  const nameEl = zone.querySelector(".upload-filename");

  input.addEventListener("change", () => {
    if (input.files.length) {
      textEl.hidden = true;
      nameEl.textContent = input.files[0].name;
      nameEl.hidden = false;
      zone.classList.add("has-file");
    } else {
      textEl.hidden = false;
      nameEl.hidden = true;
      zone.classList.remove("has-file");
    }
  });
}

setupUploadZone(signFileInput);
setupUploadZone(verifyFileInput);
setupUploadZone(verifyProofInput);

// ─── Tab switching ───

document.querySelectorAll(".tab").forEach((tab) => {
  tab.addEventListener("click", () => {
    document.querySelectorAll(".tab").forEach((t) => {
      t.classList.remove("active");
      t.setAttribute("aria-selected", "false");
    });
    document.querySelectorAll(".panel").forEach((p) => p.classList.remove("active"));
    tab.classList.add("active");
    tab.setAttribute("aria-selected", "true");
    document.getElementById(tab.dataset.tab).classList.add("active");
  });
});

// ─── Button state ───

signFileInput.addEventListener("change", () => {
  signBtn.disabled = !signFileInput.files.length;
});

function updateVerifyBtn() {
  verifyBtn.disabled = !verifyFileInput.files.length || !verifyProofInput.files.length;
}
verifyFileInput.addEventListener("change", updateVerifyBtn);
verifyProofInput.addEventListener("change", updateVerifyBtn);

// ─── Loading state helpers ───

function setLoading(btn, loading) {
  const label = btn.querySelector(".btn-label");
  const spinner = btn.querySelector(".btn-loading");
  label.hidden = loading;
  spinner.hidden = !loading;
  btn.disabled = loading;
}

// ─── SVG icons for results ───

const ICONS = {
  success: '<svg width="18" height="18" viewBox="0 0 24 24" fill="none"><path d="M9 12l2 2 4-4" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/><circle cx="12" cy="12" r="10" stroke="currentColor" stroke-width="2"/></svg>',
  danger: '<svg width="18" height="18" viewBox="0 0 24 24" fill="none"><circle cx="12" cy="12" r="10" stroke="currentColor" stroke-width="2"/><path d="M15 9l-6 6M9 9l6 6" stroke="currentColor" stroke-width="2" stroke-linecap="round"/></svg>',
  warning: '<svg width="18" height="18" viewBox="0 0 24 24" fill="none"><path d="M12 9v4m0 4h.01M10.29 3.86L1.82 18a2 2 0 001.71 3h16.94a2 2 0 001.71-3L13.71 3.86a2 2 0 00-3.42 0z" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/></svg>',
};

// ─── Sign ───

signBtn.addEventListener("click", async () => {
  setLoading(signBtn, true);
  signResult.hidden = true;
  signResult.className = "result";

  const formData = new FormData();
  formData.append("file", signFileInput.files[0]);

  try {
    const res = await fetch("/api/sign", { method: "POST", body: formData });
    const data = await res.json();

    if (!res.ok) {
      signResult.innerHTML =
        '<div class="result-header">' + ICONS.danger + " Error</div>" +
        '<div class="result-body">' + escapeHtml(data.error || "Sign failed") + "</div>";
      signResult.classList.add("error");
      signResult.hidden = false;
      return;
    }

    const proofJson = JSON.stringify(data, null, 2);
    const fileName = signFileInput.files[0].name + ".oproof";
    if (previousBlobUrl) URL.revokeObjectURL(previousBlobUrl);
    const blob = new Blob([proofJson], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    previousBlobUrl = url;

    signResult.classList.add("success");
    signResult.innerHTML =
      '<div class="result-header">' + ICONS.success + " Signed successfully</div>" +
      '<div class="result-body">' + escapeHtml(proofJson) + "</div>" +
      '<a href="' + url + '" download="' + escapeHtml(fileName) + '" class="download-link">' +
      "Download " + escapeHtml(fileName) + "</a>";
    signResult.hidden = false;
  } catch (err) {
    signResult.innerHTML =
      '<div class="result-header">' + ICONS.danger + " Network error</div>" +
      '<div class="result-body">' + escapeHtml(err.message) + "</div>";
    signResult.classList.add("error");
    signResult.hidden = false;
  } finally {
    setLoading(signBtn, false);
    signBtn.disabled = !signFileInput.files.length;
  }
});

// ─── Verify ───

verifyBtn.addEventListener("click", async () => {
  setLoading(verifyBtn, true);
  verifyResult.hidden = true;
  verifyResult.className = "result";

  const formData = new FormData();
  formData.append("file", verifyFileInput.files[0]);
  formData.append("proof", verifyProofInput.files[0]);

  try {
    const res = await fetch("/api/verify", { method: "POST", body: formData });
    const data = await res.json();

    if (!res.ok) {
      verifyResult.innerHTML =
        '<div class="result-header">' + ICONS.danger + " Error</div>" +
        '<div class="result-body">' + escapeHtml(data.error || "Verify failed") + "</div>";
      verifyResult.classList.add("error");
      verifyResult.hidden = false;
      return;
    }

    const STATUS_CSS = {
      VERIFIED: { css: "verified", icon: ICONS.success },
      HASH_MISMATCH: { css: "hash-mismatch", icon: ICONS.danger },
      INVALID_SIGNATURE: { css: "invalid-signature", icon: ICONS.danger },
      MALFORMED_PROOF: { css: "malformed-proof", icon: ICONS.warning },
    };
    const match = STATUS_CSS[data.status] || { css: "error", icon: ICONS.danger };
    const statusClass = match.css;
    const icon = match.icon;

    verifyResult.classList.add(statusClass);
    verifyResult.innerHTML =
      '<div class="result-header">' + icon + " " + escapeHtml(data.status) + "</div>" +
      '<div class="result-body">' + escapeHtml(data.message) + "</div>";
    verifyResult.hidden = false;
  } catch (err) {
    verifyResult.innerHTML =
      '<div class="result-header">' + ICONS.danger + " Network error</div>" +
      '<div class="result-body">' + escapeHtml(err.message) + "</div>";
    verifyResult.classList.add("error");
    verifyResult.hidden = false;
  } finally {
    setLoading(verifyBtn, false);
    updateVerifyBtn();
  }
});

// ─── Util ───

function escapeHtml(str) {
  const div = document.createElement("div");
  div.textContent = str;
  return div.innerHTML;
}
