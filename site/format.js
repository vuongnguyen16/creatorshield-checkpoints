/**
 * Display formatting shared by the build step (scripts/build-site.mjs) and the
 * browser self-check (site/app.js). The browser re-derives every displayed value
 * from the signed bulletin and compares it with the page text, so both sides
 * must produce identical strings. Intl output can differ between ICU builds,
 * so this module formats by hand. Asia/Ho_Chi_Minh is UTC+7 with no DST.
 */

const VN_OFFSET_MS = 7 * 60 * 60 * 1000;
const DAY_RE = /^(\d{4})-(\d{2})-(\d{2})$/;

function pad2(n) {
  return String(n).padStart(2, "0");
}

function vnParts(ms) {
  const d = new Date(ms + VN_OFFSET_MS);
  return {
    day: pad2(d.getUTCDate()),
    month: pad2(d.getUTCMonth() + 1),
    year: String(d.getUTCFullYear()),
    hour: pad2(d.getUTCHours()),
    minute: pad2(d.getUTCMinutes()),
  };
}

/** "2026-12-04" or an ISO timestamp -> "04/12/2026" (Vietnam date). */
export function formatVnDate(isoOrDay) {
  if (!isoOrDay) return "—";
  const m = DAY_RE.exec(String(isoOrDay));
  if (m) return `${m[3]}/${m[2]}/${m[1]}`;
  const parsed = Date.parse(isoOrDay);
  if (Number.isNaN(parsed)) return String(isoOrDay);
  const p = vnParts(parsed);
  return `${p.day}/${p.month}/${p.year}`;
}

/** ISO timestamp -> "00:58 04/12/2026 (giờ VN)". */
export function formatVnDateTime(iso) {
  if (!iso) return "—";
  const parsed = Date.parse(iso);
  if (Number.isNaN(parsed)) return String(iso);
  const p = vnParts(parsed);
  return `${p.hour}:${p.minute} ${p.day}/${p.month}/${p.year} (giờ VN)`;
}

/** What a signed bulletin records about the chain: its head sequence number. */
export function coverageLabel(headSeq) {
  return `Ghi nhận đầu chuỗi #${headSeq}`;
}

/**
 * Expected page text for each `data-cp-field` name, derived only from the
 * signed payload. Returns undefined for a field the payload does not carry.
 */
export function expectedFieldText(field, payload) {
  switch (field) {
    case "day":
      return typeof payload.day === "string" ? formatVnDate(payload.day) : undefined;
    case "issuedAt":
      return typeof payload.issuedAt === "string" ? formatVnDateTime(payload.issuedAt) : undefined;
    case "coverage":
      return Number.isSafeInteger(payload.headSeq) ? coverageLabel(payload.headSeq) : undefined;
    case "headSeq":
      return Number.isSafeInteger(payload.headSeq) ? String(payload.headSeq) : undefined;
    case "treeSize":
      return Number.isSafeInteger(payload.treeSize) ? String(payload.treeSize) : undefined;
    case "headEventHash":
    case "merkleRoot":
    case "keyId":
    case "format":
      return typeof payload[field] === "string" ? payload[field] : undefined;
    default:
      return undefined;
  }
}
