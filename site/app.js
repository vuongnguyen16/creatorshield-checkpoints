/**
 * Progressive enhancement for CreatorShield Public Trust-Root Portal.
 * - 1-click clipboard copy with ARIA status announcements
 * - Local 64-hex / keyId Quick Match verifier (zero network calls)
 * - Checkpoint filtering by keyId and free-text query
 * - Live in-browser Ed25519 signature verification via Web Crypto API with honest fallback
 */

import { expectedFieldText, formatVnDate } from "./format.js";

const CHECKPOINT_DOMAIN = "creatorshield/checkpoint/v1";

/**
 * Browser self-check results, keyed by checkpoint block element. Empty until
 * the check has run (or when the browser cannot run it).
 */
const checkpointResults = new Map();
let onCheckpointResults = () => {};
const ED25519_SPKI_PREFIX = new Uint8Array([
  0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
]);

const announcer = document.getElementById("live-announcer");

function announce(message) {
  if (!announcer) return;
  announcer.textContent = "";
  requestAnimationFrame(() => {
    announcer.textContent = message;
  });
}

async function copyText(text) {
  if (navigator.clipboard && window.isSecureContext) {
    await navigator.clipboard.writeText(text);
    return;
  }
  const ta = document.createElement("textarea");
  ta.value = text;
  ta.setAttribute("readonly", "");
  ta.className = "sr-only";
  document.body.appendChild(ta);
  ta.select();
  const ok = document.execCommand("copy");
  document.body.removeChild(ta);
  if (!ok) throw new Error("Clipboard fallback failed");
}

function setupCopyButtons() {
  document.addEventListener("click", async (event) => {
    const btn = event.target.closest("button[data-copy]");
    if (!btn) return;
    const value = btn.getAttribute("data-copy") ?? "";
    const label = btn.getAttribute("data-copy-label") ?? "nội dung";
    const span = btn.querySelector("span");
    const originalText = btn.dataset.originalLabel ?? (span ? span.textContent : btn.textContent);
    btn.dataset.originalLabel = originalText;

    try {
      await copyText(value);
      btn.classList.add("is-copied");
      if (span) span.textContent = "Đã sao chép";
      announce(`Đã sao chép ${label}.`);
      clearTimeout(Number(btn.dataset.copyTimer || 0));
      const timer = setTimeout(() => {
        btn.classList.remove("is-copied");
        if (span) span.textContent = btn.dataset.originalLabel;
      }, 2200);
      btn.dataset.copyTimer = String(timer);
    } catch {
      announce(`Không thể tự sao chép ${label}. Hãy bôi đen và sao chép thủ công.`);
    }
  });
}

function setupCheckpointFilters() {
  const keySelect = document.getElementById("cp-key-filter");
  const searchInput = document.getElementById("cp-search-input");
  const list = document.getElementById("cp-list");
  const countEl = document.getElementById("cp-filter-count");
  const emptyEl = document.getElementById("cp-empty");
  const clearBtn = document.getElementById("cp-clear-filters");
  const quickButtons = Array.from(document.querySelectorAll("[data-cp-quick-filter]"));

  if (!list || !keySelect || !searchInput) return;
  const rows = Array.from(list.querySelectorAll("[data-cp-row]"));
  const total = rows.length;
  let activeQuickMode = "all";

  function setQuickMode(mode) {
    activeQuickMode = mode;
    for (const btn of quickButtons) {
      const selected = btn.getAttribute("data-cp-quick-filter") === mode;
      btn.classList.toggle("is-selected", selected);
      btn.setAttribute("aria-pressed", selected ? "true" : "false");
    }
  }

  function applyFilter() {
    const selectedKey = keySelect.value.trim();
    const query = searchInput.value.trim().toLowerCase();
    let visible = 0;
    for (const row of rows) {
      const matchesKey = !selectedKey || row.getAttribute("data-cp-key") === selectedKey;
      const haystack = row.getAttribute("data-cp-search") ?? "";
      const matchesQuery = !query || haystack.includes(query);
      let matchesQuick = true;
      if (activeQuickMode === "changed") {
        matchesQuick = row.getAttribute("data-cp-changed") === "true";
      } else if (activeQuickMode === "v2") {
        matchesQuick = row.getAttribute("data-cp-format") === "v2";
      } else if (activeQuickMode === "v1") {
        matchesQuick = row.getAttribute("data-cp-format") === "v1";
      }
      const show = matchesKey && matchesQuery && matchesQuick;
      row.hidden = !show;
      if (show) visible += 1;
    }
    if (countEl) {
      countEl.textContent = `Đang hiển thị ${visible} / ${total} bản tin.`;
    }
    if (emptyEl) {
      emptyEl.hidden = visible > 0 || total === 0;
    }
  }

  for (const btn of quickButtons) {
    btn.addEventListener("click", () => {
      setQuickMode(btn.getAttribute("data-cp-quick-filter") ?? "all");
      applyFilter();
    });
  }

  keySelect.addEventListener("change", applyFilter);
  searchInput.addEventListener("input", applyFilter);
  if (clearBtn) {
    clearBtn.addEventListener("click", () => {
      keySelect.value = "";
      searchInput.value = "";
      setQuickMode("all");
      applyFilter();
      searchInput.focus();
    });
  }
}

const formatDayVn = formatVnDate;

function setBanner(toneClass, message) {
  const banner = document.getElementById("browser-verify-banner");
  const textEl = document.getElementById("browser-verify-text");
  if (!banner) return;
  banner.className = `notice-pill ${toneClass}`;
  if (textEl) textEl.textContent = message;
  else banner.textContent = message;
}

function hexToBytes(hex) {
  const bytes = new Uint8Array(hex.length / 2);
  for (let i = 0; i < bytes.length; i++) {
    bytes[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return bytes;
}

function bytesToHex(bytes) {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

function base64ToBytes(b64) {
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) {
    out[i] = bin.charCodeAt(i);
  }
  return out;
}

function setupQuickMatch(registry) {
  const input = document.getElementById("quick-match-input");
  const clearBtn = document.getElementById("quick-match-clear");
  const box = document.getElementById("quick-match-result");
  if (!input || !box) return;

  function renderResult(toneClass, heading, detail, links = []) {
    box.className = `quick-match-result ${toneClass}`;
    box.replaceChildren();

    const head = document.createElement("div");
    head.className = "qm-head";
    head.textContent = heading;
    box.appendChild(head);

    const p = document.createElement("p");
    p.className = "qm-detail";
    p.textContent = detail;
    box.appendChild(p);

    if (links.length > 0) {
      const linkRow = document.createElement("div");
      linkRow.className = "qm-links";
      for (const item of links) {
        const a = document.createElement("a");
        a.className = "ext-link";
        a.href = item.href;
        if (item.external) {
          a.target = "_blank";
          a.rel = "noopener noreferrer";
        } else if (item.href.startsWith("#key-")) {
          a.addEventListener("click", () => {
            const targetEl = document.querySelector(item.href);
            const parentDetails = targetEl?.closest("details");
            if (parentDetails) parentDetails.open = true;
          });
        }
        a.textContent = item.label;
        linkRow.appendChild(a);
      }
      box.appendChild(linkRow);
    }

    box.hidden = false;
  }

  function evaluate() {
    const raw = input.value.trim();
    if (clearBtn) clearBtn.hidden = raw.length === 0;
    if (!raw) {
      box.hidden = true;
      return;
    }

    // Support pasted "keyId:hex64" or plain hex64 or keyId
    let candidateId = null;
    let candidateValue = raw;
    const colon = raw.indexOf(":");
    if (colon > 0) {
      candidateId = raw.slice(0, colon).trim();
      candidateValue = raw.slice(colon + 1).trim();
    }
    const lowerVal = candidateValue.toLowerCase();
    const lowerRaw = raw.toLowerCase();

    // 1. Match public keys
    const keyMatch = registry.keys.find((k) => {
      if (candidateId) {
        return k.keyId === candidateId && k.publicKeyHex.toLowerCase() === lowerVal;
      }
      return (
        k.publicKeyHex.toLowerCase() === lowerVal ||
        k.keyId.toLowerCase() === lowerRaw
      );
    });

    if (keyMatch) {
      const links = [{ href: `#key-${keyMatch.keyId}`, label: "Xem chi tiết khóa bên dưới" }];
      if (keyMatch.status === "active") {
        renderResult(
          "is-match",
          `Khớp khóa công khai đang hoạt động: ${keyMatch.keyId}`,
          `${keyMatch.label ?? "Khóa hệ thống Ed25519"} (${keyMatch.alg}). Khóa này hợp lệ để đối chiếu chữ ký hiện hành.`,
          links,
        );
      } else if (keyMatch.status === "retired") {
        renderResult(
          "is-retired",
          `Khớp khóa công khai đã nghỉ (hợp lệ lịch sử): ${keyMatch.keyId}`,
          keyMatch.note ?? "Khóa đã ngừng ký mới, nhưng các bản ghi lịch sử ký bằng khóa này vẫn hợp lệ.",
          links,
        );
      } else if (keyMatch.status === "compromised") {
        renderResult(
          "is-danger",
          `Cảnh báo: khớp khóa đã thu hồi ${keyMatch.keyId}`,
          keyMatch.safeUpToSeq !== null
            ? `Khóa này đã gắn cờ cảnh báo. Chỉ bản ghi tại hoặc trước #${keyMatch.safeUpToSeq} được neo trước sự cố.`
            : "Khóa này đã gắn cờ cảnh báo / thu hồi.",
          links,
        );
      } else {
        renderResult(
          "is-retired",
          `Khớp khóa công khai trong public-keys.json: ${keyMatch.keyId}`,
          "Khóa có mặt trong public-keys.json nhưng chưa khai báo trường trạng thái.",
          links,
        );
      }
      return;
    }

    // Check keyId match with mismatched hex!
    if (candidateId) {
      const sameId = registry.keys.find((k) => k.keyId === candidateId);
      if (sameId) {
        renderResult(
          "is-danger",
          `Cảnh báo không khớp khóa cho ${candidateId}`,
          `Mã khóa ${candidateId} có trong kho công khai nhưng chuỗi hex bạn dán KHÁC với khóa đã công bố. Không nên tin cậy chuỗi vừa dán.`,
          [{ href: `#key-${sameId.keyId}`, label: "Đối chiếu khóa công bố chính thức" }],
        );
        return;
      }
    }

    // 2. Match checkpoints: only values carried by the signed bulletin text on this page
    const rowMatches = [];
    for (const row of document.querySelectorAll("[data-cp-row][data-cp-unit]")) {
      const signed = parseBulletin(row.getAttribute("data-cp-bulletin"));
      const hash = row.getAttribute("data-cp-hash") ?? "";
      let fieldMatched = null;
      if (signed?.merkleRoot && signed.merkleRoot === lowerVal) fieldMatched = "gốc Merkle RFC 6962";
      else if (signed?.headEventHash && signed.headEventHash === lowerVal)
        fieldMatched = `mã băm đầu chuỗi #${signed.headSeq}`;
      else if (hash && hash === lowerVal) fieldMatched = "mã băm bản tin (bulletinHash)";
      if (fieldMatched) rowMatches.push({ row, signed, fieldMatched });
    }

    if (rowMatches.length > 0) {
      const { row, signed, fieldMatched } = rowMatches[0];
      const result = checkpointResults.get(row);
      const extra =
        rowMatches.length > 1 ? ` Chuỗi này xuất hiện trong ${rowMatches.length} bản tin; đang hiện bản mới nhất.` : "";
      const heading = signed
        ? `Khớp ${fieldMatched} trong bản tin ngày ${formatDayVn(signed.day)} (đầu chuỗi #${signed.headSeq})`
        : `Khớp ${fieldMatched} của một bản tin không đọc được`;
      const links = [];
      const blob = row.querySelector("a.ext-link[href]");
      if (blob) links.push({ href: blob.getAttribute("href"), label: "Mở tệp JSON gốc trên GitHub", external: true });
      if (result?.ok) {
        renderResult(
          "is-match",
          heading,
          `Trình duyệt vừa tự kiểm chữ ký Ed25519 của bản tin này với khóa ${signed.keyId}.${extra}`,
          links,
        );
      } else if (result) {
        renderResult(
          "is-danger",
          heading,
          `Bản tin này KHÔNG đạt khi trình duyệt tự kiểm: ${result.reason}. Không nên tin mã băm này.${extra}`,
          links,
        );
      } else if (row.getAttribute("data-cp-build") === "ok") {
        renderResult(
          "is-retired",
          heading,
          `Trình duyệt chưa tự kiểm bản tin này; bước dựng trang (GitHub Actions) đã kiểm đạt. Dùng verifier-cli nếu cần tự kiểm độc lập.${extra}`,
          links,
        );
      } else {
        renderResult(
          "is-danger",
          heading,
          `Bản tin này KHÔNG đạt kiểm tra lúc dựng trang: ${row.getAttribute("data-cp-build-reason") || "lỗi không rõ"}. Không nên tin mã băm này.${extra}`,
          links,
        );
      }
      return;
    }

    if (raw.length < 8) {
      box.hidden = true;
      return;
    }

    renderResult(
      "is-miss",
      "Không tìm thấy mã này trong kho công khai",
      "Chuỗi bạn nhập không khớp với bất kỳ khóa công khai, gốc Merkle, đầu chuỗi hay mã băm bản tin nào trong creatorshield-checkpoints. Kiểm tra lại từng ký tự hoặc đối chiếu trên trang xác minh.",
    );
  }

  input.addEventListener("input", evaluate);
  onCheckpointResults = () => {
    if (input.value.trim()) evaluate();
  };
  if (clearBtn) {
    clearBtn.addEventListener("click", () => {
      input.value = "";
      evaluate();
      input.focus();
    });
  }
}

function parseBulletin(text) {
  if (typeof text !== "string" || !text) return null;
  try {
    const value = JSON.parse(text);
    return typeof value === "object" && value !== null && !Array.isArray(value) ? value : null;
  } catch {
    return null;
  }
}

/**
 * Every value shown or copied inside a checkpoint block must equal what the
 * signed bulletin says. Returns the first mismatch, or null.
 */
function findDisplayMismatch(unit, signed, bulletinHash) {
  const expectedFor = (name) => (name === "bulletinHash" ? bulletinHash : expectedFieldText(name, signed));
  for (const el of unit.querySelectorAll("[data-cp-field]")) {
    const name = el.getAttribute("data-cp-field");
    const expected = expectedFor(name);
    if (expected === undefined || el.textContent.trim() !== expected) return name;
  }
  for (const el of unit.querySelectorAll("[data-cp-copy-field]")) {
    const name = el.getAttribute("data-cp-copy-field");
    const expected = expectedFor(name);
    if (expected === undefined || el.getAttribute("data-copy") !== expected) return `${name} (nút sao chép)`;
  }
  return null;
}

const FIELD_LABELS = {
  day: "ngày",
  issuedAt: "giờ phát hành",
  coverage: "đầu chuỗi",
  headSeq: "số thứ tự đầu chuỗi",
  treeSize: "kích thước cây Merkle",
  headEventHash: "mã băm đầu chuỗi",
  merkleRoot: "gốc Merkle",
  keyId: "mã khóa",
  format: "định dạng",
  bulletinHash: "mã băm bản tin",
};

async function verifyUnit(unit, keyById, importedKeys, domainBytes, encoder) {
  if (unit.getAttribute("data-cp-build") !== "ok") {
    return { ok: false, reason: `Không đạt lúc dựng trang: ${unit.getAttribute("data-cp-build-reason") || "lỗi không rõ"}` };
  }
  const bulletin = unit.getAttribute("data-cp-bulletin") ?? "";
  const bulletinHash = unit.getAttribute("data-cp-hash") ?? "";
  const digest = bytesToHex(new Uint8Array(await crypto.subtle.digest("SHA-256", encoder.encode(bulletin))));
  if (digest !== bulletinHash) return { ok: false, reason: "SHA-256 bản tin không khớp" };
  const signed = parseBulletin(bulletin);
  if (!signed || typeof signed.keyId !== "string") return { ok: false, reason: "Không đọc được văn bản bản tin" };
  const mismatch = findDisplayMismatch(unit, signed, bulletinHash);
  if (mismatch) {
    const label = FIELD_LABELS[mismatch.replace(" (nút sao chép)", "")] ?? mismatch;
    const where = mismatch.endsWith("(nút sao chép)") ? " ở nút sao chép" : "";
    return { ok: false, reason: `Giá trị ${label} đang hiển thị${where} khác văn bản bản tin đã ký` };
  }
  if (unit.getAttribute("data-cp-domain") !== CHECKPOINT_DOMAIN) {
    return { ok: false, reason: "Nhãn miền chữ ký không đúng" };
  }
  const keyRecord = keyById.get(signed.keyId);
  if (!keyRecord || signed.alg !== keyRecord.alg) return { ok: false, reason: `Thiếu khóa ${signed.keyId}` };
  let cryptoKey = importedKeys.get(signed.keyId);
  if (!cryptoKey) {
    const spki = new Uint8Array(ED25519_SPKI_PREFIX.length + 32);
    spki.set(ED25519_SPKI_PREFIX, 0);
    spki.set(hexToBytes(keyRecord.publicKeyHex), ED25519_SPKI_PREFIX.length);
    cryptoKey = await crypto.subtle.importKey("spki", spki, { name: "Ed25519" }, false, ["verify"]);
    importedKeys.set(signed.keyId, cryptoKey);
  }
  const hashBytes = hexToBytes(digest);
  const message = new Uint8Array(domainBytes.length + 1 + hashBytes.length);
  message.set(domainBytes, 0);
  message[domainBytes.length] = 0x00;
  message.set(hashBytes, domainBytes.length + 1);
  const sigBytes = base64ToBytes(unit.getAttribute("data-cp-signature") ?? "");
  const ok = sigBytes.length === 64 && (await crypto.subtle.verify("Ed25519", cryptoKey, sigBytes, message));
  return ok ? { ok: true, keyId: signed.keyId } : { ok: false, reason: "Chữ ký Ed25519 không khớp" };
}

async function verifyAllCheckpointsInBrowser(registry) {
  const banner = document.getElementById("browser-verify-banner");
  // Verify the blocks actually on the page; the registry only supplies public keys.
  const units = Array.from(document.querySelectorAll("[data-cp-unit]"));
  if (!banner || units.length === 0) return;

  if (!window.crypto || !window.crypto.subtle) {
    setBanner(
      "notice-warning",
      "Trình duyệt này chưa hỗ trợ Web Crypto API — trạng thái hiển thị lấy từ bước kiểm lúc dựng trang (GitHub Actions); dùng verifier-cli để tự kiểm độc lập.",
    );
    return;
  }

  const keyById = new Map(registry.keys.map((k) => [k.keyId, k]));
  const importedKeys = new Map();

  // Probe Web Crypto Ed25519 support with first key
  try {
    const probeKey = registry.keys[0];
    const spki = new Uint8Array(ED25519_SPKI_PREFIX.length + 32);
    spki.set(ED25519_SPKI_PREFIX, 0);
    spki.set(hexToBytes(probeKey.publicKeyHex), ED25519_SPKI_PREFIX.length);
    const ck = await crypto.subtle.importKey("spki", spki, { name: "Ed25519" }, false, ["verify"]);
    importedKeys.set(probeKey.keyId, ck);
  } catch {
    setBanner(
      "notice-warning",
      "Trình duyệt này chưa hỗ trợ tự kiểm Ed25519 qua Web Crypto — trạng thái hiển thị lấy từ bước kiểm lúc dựng trang (GitHub Actions); dùng verifier-cli để tự kiểm độc lập.",
    );
    return;
  }

  const encoder = new TextEncoder();
  const domainBytes = encoder.encode(CHECKPOINT_DOMAIN);
  let rowCount = 0;
  let rowsPassed = 0;
  let spotlightFailed = false;

  for (const unit of units) {
    let result;
    try {
      result = await verifyUnit(unit, keyById, importedKeys, domainBytes, encoder);
    } catch {
      result = { ok: false, reason: "Lỗi xác minh tại trình duyệt" };
    }
    checkpointResults.set(unit, result);

    const isRow = unit.hasAttribute("data-cp-row");
    if (isRow) rowCount += 1;
    if (result.ok && isRow) rowsPassed += 1;
    if (!result.ok && unit.hasAttribute("data-cp-spotlight")) spotlightFailed = true;

    for (const badge of unit.querySelectorAll("[data-cp-sig-badge]")) {
      badge.className = result.ok ? "pill status-active" : "pill status-danger";
      const span = badge.querySelector("span");
      if (span) span.textContent = result.ok ? "Hợp lệ · Ed25519" : `Không hợp lệ: ${result.reason}`;
    }
    for (const s3 of unit.querySelectorAll("[data-cp-step3-text]")) {
      s3.textContent = result.ok
        ? `Trình duyệt vừa tự kiểm chữ ký và các giá trị hiển thị với khóa ${result.keyId}`
        : `Không hợp lệ: ${result.reason}`;
    }
  }

  const rowsFailed = rowCount - rowsPassed;
  if (rowsFailed === 0 && !spotlightFailed) {
    setBanner(
      "notice-success",
      `Trình duyệt vừa tự kiểm ${rowsPassed}/${rowCount} bản tin hợp lệ (Ed25519)`,
    );
  } else {
    const parts = [];
    if (rowsFailed > 0) parts.push(`${rowsFailed}/${rowCount} bản tin`);
    if (spotlightFailed) parts.push("ô mốc mới nhất");
    setBanner(
      "notice-danger",
      `Cảnh báo: ${parts.join(" và ")} không đạt khi trình duyệt tự kiểm — xem lý do ở từng bản tin`,
    );
  }
  onCheckpointResults();
}

const BUILD_ONLY_NOTICE =
  "Chưa tự kiểm được trên trình duyệt (không tải được dữ liệu) — kết quả đang hiển thị lấy từ bước kiểm lúc dựng trang (GitHub Actions); dùng verifier-cli để tự kiểm độc lập.";

async function init() {
  setupCopyButtons();
  setupCheckpointFilters();

  try {
    const resp = await fetch("./data/registry.json", { cache: "no-cache" });
    if (!resp.ok) {
      setBanner("notice-warning", BUILD_ONLY_NOTICE);
      return;
    }
    const registry = await resp.json();
    setupQuickMatch(registry);
    await verifyAllCheckpointsInBrowser(registry);
  } catch {
    /* Graceful degradation when opened offline via file:// */
    setBanner("notice-warning", BUILD_ONLY_NOTICE);
  }
}

init();
