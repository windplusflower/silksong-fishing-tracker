
/* =========================================================
 * 1. Pure JS AES-256-ECB + PKCS7 + NRBF Save Decoder
 * ========================================================= */
const SaveDecoder = (() => {
  const KEY_STR = "UKu52ePUBwetZ9wNX88o54dnfKRu0T1l";

  const SBOX = new Uint8Array([
    0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
    0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
    0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
    0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
    0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
    0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
    0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
    0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
    0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
    0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
    0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
    0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
    0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
    0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
    0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
    0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16
  ]);

  const INV_SBOX = new Uint8Array(256);
  for (let i = 0; i < 256; i++) INV_SBOX[SBOX[i]] = i;

  const RCON = [0x01,0x02,0x04,0x08,0x10,0x20,0x40,0x80,0x1b,0x36];

  function xtime(a) { return ((a << 1) ^ ((a & 0x80) ? 0x1b : 0)) & 0xff; }
  function mul(a, b) {
    let r = 0;
    for (let i = 0; i < 8; i++) {
      if (b & 1) r ^= a;
      a = xtime(a);
      b >>= 1;
    }
    return r;
  }

  function expandKey256(keyBytes) {
    const w = new Uint8Array(240); // 15 * 16
    w.set(keyBytes);
    let bytesGenerated = 32;
    let rconIdx = 0;
    const temp = new Uint8Array(4);
    while (bytesGenerated < 240) {
      for (let i = 0; i < 4; i++) temp[i] = w[bytesGenerated - 4 + i];
      if (bytesGenerated % 32 === 0) {
        const t = temp[0];
        temp[0] = SBOX[temp[1]] ^ RCON[rconIdx++];
        temp[1] = SBOX[temp[2]];
        temp[2] = SBOX[temp[3]];
        temp[3] = SBOX[t];
      } else if (bytesGenerated % 32 === 16) {
        for (let i = 0; i < 4; i++) temp[i] = SBOX[temp[i]];
      }
      for (let i = 0; i < 4; i++) {
        w[bytesGenerated] = w[bytesGenerated - 32] ^ temp[i];
        bytesGenerated++;
      }
    }
    return w;
  }

  const ROUND_KEYS = expandKey256(new TextEncoder().encode(KEY_STR));

  function decryptBlock(src, srcOff, dst, dstOff) {
    const s = new Uint8Array(16);
    for (let i = 0; i < 16; i++) s[i] = src[srcOff + i] ^ ROUND_KEYS[14 * 16 + i];

    for (let round = 13; round >= 0; round--) {
      // InvShiftRows
      let t = s[13]; s[13] = s[9]; s[9] = s[5]; s[5] = s[1]; s[1] = t;
      t = s[2]; s[2] = s[10]; s[10] = t;
      t = s[6]; s[6] = s[14]; s[14] = t;
      t = s[3]; s[3] = s[7]; s[7] = s[11]; s[11] = s[15]; s[15] = t;

      // InvSubBytes
      for (let i = 0; i < 16; i++) s[i] = INV_SBOX[s[i]];

      // AddRoundKey
      const rkOff = round * 16;
      for (let i = 0; i < 16; i++) s[i] ^= ROUND_KEYS[rkOff + i];

      // InvMixColumns (skip round 0)
      if (round > 0) {
        for (let c = 0; c < 4; c++) {
          const i = c * 4;
          const a0 = s[i], a1 = s[i+1], a2 = s[i+2], a3 = s[i+3];
          s[i]   = mul(a0,14) ^ mul(a1,11) ^ mul(a2,13) ^ mul(a3,9);
          s[i+1] = mul(a0,9)  ^ mul(a1,14) ^ mul(a2,11) ^ mul(a3,13);
          s[i+2] = mul(a0,13) ^ mul(a1,9)  ^ mul(a2,14) ^ mul(a3,11);
          s[i+3] = mul(a0,11) ^ mul(a1,13) ^ mul(a2,9)  ^ mul(a3,14);
        }
      }
    }
    dst.set(s, dstOff);
  }

  function decryptAesEcbPkcs7(cipherBytes) {
    if (cipherBytes.length === 0 || cipherBytes.length % 16 !== 0) {
      throw new Error("密文长度不是 16 的整数倍");
    }
    const out = new Uint8Array(cipherBytes.length);
    for (let off = 0; off < cipherBytes.length; off += 16) {
      decryptBlock(cipherBytes, off, out, off);
    }
    const pad = out[out.length - 1];
    if (pad < 1 || pad > 16) throw new Error("PKCS7 填充校验失败，存档密钥或格式不匹配");
    for (let i = out.length - pad; i < out.length; i++) {
      if (out[i] !== pad) throw new Error("PKCS7 填充字节损坏");
    }
    return out.subarray(0, out.length - pad);
  }

  function extractBase64FromNrbf(bytes) {
    // Try stripping NRBF SerializationHeaderRecord (17 bytes) + BinaryObjectString (0x06) + 4-byte ObjectId + 7-bit length
    if (bytes.length > 23 && bytes[0] === 0x00 && bytes[1] === 0x01 && bytes[17] === 0x06) {
      let pos = 22;
      let strLen = 0;
      let shift = 0;
      while (pos < bytes.length) {
        const b = bytes[pos++];
        strLen |= (b & 0x7f) << shift;
        if ((b & 0x80) === 0) break;
        shift += 7;
      }
      if (pos + strLen <= bytes.length) {
        return new TextDecoder("ascii").decode(bytes.subarray(pos, pos + strLen));
      }
    }
    // Fallback: raw Base64 text
    return new TextDecoder("ascii").decode(bytes).trim();
  }

  function base64ToBytes(b64) {
    const bin = atob(b64);
    const arr = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) arr[i] = bin.charCodeAt(i);
    return arr;
  }

  function parseSaveBuffer(arrayBuffer) {
    const bytes = new Uint8Array(arrayBuffer);
    // Direct JSON check (including optional UTF-8 BOM)
    let start = 0;
    if (bytes[0] === 0xef && bytes[1] === 0xbb && bytes[2] === 0xbf) start = 3;
    while (start < bytes.length && (bytes[start] === 0x20 || bytes[start] === 0x0a || bytes[start] === 0x0d || bytes[start] === 0x09)) start++;
    if (bytes[start] === 0x7b) {
      return JSON.parse(new TextDecoder("utf-8").decode(bytes.subarray(start)));
    }
    const b64 = extractBase64FromNrbf(bytes);
    const cipherBytes = base64ToBytes(b64);
    const plainBytes = decryptAesEcbPkcs7(cipherBytes);
    const jsonStr = new TextDecoder("utf-8").decode(plainBytes);
    return JSON.parse(jsonStr);
  }

  return { parseSaveBuffer };
})();

/* =========================================================
 * 2. Application State & Save Analysis
 * ========================================================= */
let saveState = null; // { fileName, depositedSet, bagMap, playerData }
let filterState = {
  status: "all",
  lure: "all",
  zone: "all",
  search: "",
  sort: "uncaught_first",
};

const TIER_INFO = [
  { label: "普通 (5念珠)", cls: "b-tier-0" },
  { label: "稀有 (8念珠)", cls: "b-tier-1" },
  { label: "珍稀 (15念珠)", cls: "b-tier-2" },
];

function getFishLureCategory(fish) {
  if (fish.requiredLureType === 2) return "life";
  const allLava = fish.spots.length > 0 && fish.spots.every(s => s.isLava);
  const anyLava = fish.spots.some(s => s.isLava);
  if (allLava) return "lava_only";
  if (anyLava) return "lava_mixed";
  return "normal";
}

function getFishStatus(fish) {
  if (!saveState) return "unknown";
  if (saveState.depositedSet.has(fish.id)) return "deposited";
  if ((saveState.bagMap.get(fish.id) || 0) > 0) return "bag";
  return "uncaught";
}

function applySaveData(jsonObj, fileName) {
  if (!jsonObj || typeof jsonObj !== "object" || Array.isArray(jsonObj)) {
    throw new Error("未找到有效的 playerData 字段");
  }
  const pd = jsonObj.playerData ?? jsonObj;
  if (!pd || typeof pd !== "object" || Array.isArray(pd) ||
      !["ReelbugsDeposited", "Collectables", "Tools", "playTime", "completionPercentage"].some(key => Object.hasOwn(pd, key))) {
    throw new Error("文件不包含可识别的游戏存档数据，请选择 user*.dat 或导出的存档 JSON");
  }
  for (const key of ["ReelbugsDeposited", "Collectables", "Tools"]) {
    if (pd[key] != null && (!pd[key] || typeof pd[key] !== "object" || Array.isArray(pd[key]) ||
        (pd[key].savedData != null && !Array.isArray(pd[key].savedData)))) {
      throw new Error(`${key}.savedData 格式错误，应为数组`);
    }
  }

  const depositedSet = new Set();
  const depList = pd.ReelbugsDeposited?.savedData || [];
  for (const item of depList) {
    if (item && item.Name && item.Data && item.Data.IsDeposited) {
      depositedSet.add(item.Name);
    }
  }

  const bagMap = new Map();
  const colList = pd.Collectables?.savedData || [];
  for (const item of colList) {
    if (item && item.Name && item.Data && Number.isFinite(item.Data.Amount) && item.Data.Amount > 0) {
      bagMap.set(item.Name, item.Data.Amount);
    }
  }

  saveState = {
    fileName,
    depositedSet,
    bagMap,
    pd,
  };

  renderSaveSummary();
  updateFilterCounts();
  renderFishList();
}

function renderSaveSummary() {
  document.getElementById("dropzone").classList.toggle("has-save", Boolean(saveState));
  const summaryEl = document.getElementById("saveSummary");
  const msEl = document.getElementById("milestoneWrap");
  const clearBtn = document.getElementById("clearSaveBtn");
  const refreshBtn = document.getElementById("refreshSaveBtn");
  const autoWrap = document.getElementById("autoRefreshWrap");
  const statusEl = document.getElementById("refreshStatus");
  const titleEl = document.getElementById("saveFileTitle");

  if (!saveState) {
    summaryEl.style.display = "none";
    msEl.style.display = "none";
    clearBtn.style.display = "none";
    refreshBtn.style.display = "none";
    autoWrap.style.display = "none";
    statusEl.style.display = "none";
    statusEl.textContent = "";
    titleEl.textContent = "拖放存档文件到此处";
    return;
  }

  summaryEl.style.display = "grid";
  msEl.style.display = "block";
  clearBtn.style.display = "inline-flex";
  refreshBtn.style.display = "inline-flex";
  autoWrap.style.display = activeFileHandle ? "inline-flex" : "none";
  titleEl.textContent = `已加载存档：${saveState.fileName}`;

  const pd = saveState.pd;
  let depCount = 0;
  let bagCount = 0;
  let uncaughtCount = 0;
  for (const fish of FISHING_DATA.fish) {
    const st = getFishStatus(fish);
    if (st === "deposited") depCount++;
    else if (st === "bag") bagCount++;
    else uncaughtCount++;
  }
  const acquiredCount = depCount + bagCount;

  document.getElementById("statDeposited").textContent = `${depCount} / 60`;
  document.getElementById("statBag").textContent = `${bagCount}`;
  document.getElementById("statUncaught").textContent = `${uncaughtCount}`;

  // Lure unlock pills
  const linecasterUnlocked = (pd.Tools?.savedData || []).some(t => t?.Name === "Linecaster" && t.Data?.IsUnlocked);
  const hasBasic = Boolean(linecasterUnlocked || pd.FisherTalkedLinecaster || pd.BayMansionAttendantPutUpBoards || depCount > 0 || bagCount > 0);
  const hasLava = Boolean(pd.hasLavaLure);
  const hasLife = Boolean(pd.HasLocketLure);
  document.getElementById("lurePills").innerHTML = `
    <span class="lure-pill ${hasBasic ? "unlocked-basic" : ""}">${hasBasic ? "✓" : "○"} 普通诱饵</span>
    <span class="lure-pill ${hasLava ? "unlocked-lava" : ""}">${hasLava ? "✓" : "○"} 熔岩饵</span>
    <span class="lure-pill ${hasLife ? "unlocked-life" : ""}">${hasLife ? "✓" : "○"} 生命血饵</span>
  `;

  document.getElementById("progDeposited").style.width = `${(depCount / 60) * 100}%`;
  document.getElementById("progTotal").style.width = `${(acquiredCount / 60) * 100}%`;

  const milestones = [
    { count: 12, label: "12种 · 捕捞者仪式", done: depCount >= 12 || Boolean(pd.BayMansionAttendantPutUpBoards) },
    { count: 22, label: "22种 · 熔岩饵", done: depCount >= 22 || hasLava },
    { count: 36, label: "36种 · 庄园内室钥匙", done: depCount >= 36 || Boolean(pd.BayMansionAttendantGaveKey) },
    { count: 60, label: "60种 · 捕捞者忆痕", done: depCount >= 60 || Boolean(pd.BayMansionAttendantGaveMemento) },
  ];
  document.getElementById("milestoneNodes").innerHTML = milestones.map(m => `
    <div class="ms-node ${m.done ? "reached" : ""}">
      <span>${m.label}</span>
      <strong>${m.done ? "已达成" : `${Math.min(depCount, m.count)}/${m.count}`}</strong>
    </div>
  `).join("");
}

/* =========================================================
 * 3. Populate Zone Filter & Status Counts
 * ========================================================= */
function initZoneDropdown() {
  const zoneMap = new Map();
  for (const fish of FISHING_DATA.fish) {
    for (const sp of fish.spots) {
      if (sp.mapGroupId && !zoneMap.has(sp.mapGroupId)) {
        zoneMap.set(sp.mapGroupId, sp.mapGroupNameZh);
      }
    }
  }
  const sel = document.getElementById("zoneSelect");
  const sorted = Array.from(zoneMap.entries()).sort((a, b) => a[1].localeCompare(b[1], "zh-CN"));
  for (const [gid, nameZh] of sorted) {
    const opt = document.createElement("option");
    opt.value = gid;
    opt.textContent = nameZh;
    sel.appendChild(opt);
  }
}

function updateFilterCounts() {
  let cAll = FISHING_DATA.fish.length, cUnc = 0, cAcq = 0, cBag = 0;
  for (const f of FISHING_DATA.fish) {
    const st = getFishStatus(f);
    if (st === "uncaught") cUnc++;
    else if (st !== "unknown") cAcq++;
    if (st === "bag") cBag++;
  }
  const chips = document.querySelectorAll("#statusChips .chip");
  chips.forEach(ch => {
    const s = ch.dataset.status;
    if (s === "all") ch.textContent = `全部 (${cAll})`;
    else if (s === "uncaught") ch.textContent = `未收集 (${cUnc})`;
    else if (s === "acquired") ch.textContent = `已获取 (${cAcq})`;
    else if (s === "bag") ch.textContent = `背包待上交 (${cBag})`;
  });
}

/* =========================================================
 * 4. Render Fish Cards + Authentic In-Game Maps + Pins
 * ========================================================= */
function buildMapHtml(fish, mapGroupId, numberedSpots, isModal = false) {
  const m = MAPS_DATA[mapGroupId];
  if (!m) return `<div style="padding:20px;color:#627391">暂无对应地图</div>`;
  const groupSpots = numberedSpots.filter(s => s.mapGroupId === mapGroupId);
  const pinsHtml = groupSpots.map(s => {
    const cls = s.reqLure === 2 ? "life" : (s.isLava ? "lava" : "normal");
    const lureTxt = s.reqLure === 2 ? "需要生命血饵" : (s.isLava ? "需要熔岩饵" : "普通鱼饵可钓");
    return `
      <button type="button" class="map-pin ${cls}" aria-label="钓点 ${s.num}，${s.mapGroupNameZh}，${s.mapSceneName}，掉率 ${s.pct}%"
           data-fish-id="${fish.id}"
           data-spot-num="${s.num}"
           style="left:${s.xPct}%; top:${s.yPct}%;">
        ${s.num}
        <span class="map-pin-tip">
          <span><strong>#${s.num} ${s.mapGroupNameZh}</strong> · <code>${s.mapSceneName}</code></span><br>
          <span>${lureTxt} · 掉率 ${s.pct}%${s.isActive ? "" : " (特殊条件激活)"}</span>
        </span>
      </button>
    `;
  }).join("");

  return `
    <div class="${isModal ? "modal-map-wrap" : "map-canvas-wrap"}">
      <img src="${m.imgBase64}" alt="${m.nameZh}" loading="lazy" />
      ${pinsHtml}
    </div>
  `;
}

function renderFishList() {
  const container = document.getElementById("fishList");
  syncSaveDependentControls();

  let list = getFilteredFish();

  // Sort
  const statusRank = { unknown: 0, uncaught: 0, bag: 1, deposited: 2 };
  list.sort((a, b) => {
    if (filterState.sort === "uncaught_first") {
      const sa = statusRank[getFishStatus(a)], sb = statusRank[getFishStatus(b)];
      if (sa !== sb) return sa - sb;
      return b.rewardTier - a.rewardTier || a.nameZh.localeCompare(b.nameZh, "zh-CN");
    }
    if (filterState.sort === "tier_desc") {
      return b.rewardTier - a.rewardTier || a.nameZh.localeCompare(b.nameZh, "zh-CN");
    }
    if (filterState.sort === "tier_asc") {
      return a.rewardTier - b.rewardTier || a.nameZh.localeCompare(b.nameZh, "zh-CN");
    }
    return a.nameZh.localeCompare(b.nameZh, "zh-CN");
  });

  document.getElementById("resultCountText").textContent = `当前显示 ${list.length} / ${FISHING_DATA.fish.length} 种鱼类`;
  window.__fishSpotsCache = new Map();
  fishDetailHtml.clear();
  syncInteractionControls();
  renderExplore(list);

  if (list.length === 0) {
    container.innerHTML = `<div class="empty-state">没有符合当前筛选条件的鱼类。<br><button class="btn" data-reset-filters>清空筛选</button><button class="btn" data-relax-lure>清除鱼饵限制</button></div>`;
    return;
  }

  container.innerHTML = list.map(fish => {
    const st = getFishStatus(fish);
    const bagAmt = saveState ? (saveState.bagMap.get(fish.id) || 0) : 0;
    const statusCls = !saveState ? "" : st === "deposited" ? "status-deposited" : (st === "bag" ? "status-bag" : "status-uncaught");
    const statusBadge = !saveState ? "" : st === "deposited"
      ? `<span class="badge b-deposited">✓ 已入库</span>`
      : (st === "bag"
        ? `<span class="badge b-bag">◇ 背包待上交 ×${bagAmt}</span>`
        : `<span class="badge b-uncaught">○ 未收集</span>`);

    const tier = TIER_INFO[fish.rewardTier] || TIER_INFO[0];
    const lc = getFishLureCategory(fish);
    let lureBanner = "";
    if (lc === "life") {
      lureBanner = `<div class="lure-banner lure-life">生命血饵</div>`;
    } else if (lc === "lava_only") {
      lureBanner = `<div class="lure-banner lure-lava">熔岩饵</div>`;
    } else if (lc === "lava_mixed") {
      lureBanner = `<div class="lure-banner lure-mixed">普通饵 / 熔岩饵</div>`;
    }

    // Group and order spots consistently by mapGroupId so numbers flow naturally per region
    const orderedSpots = [];
    const regionGroups = [];
    const seenGroups = new Map();

    // Sort spots: filtered zone first if active, then by mapGroupNameZh & pct desc
    const spotsSorted = [...fish.spots].sort((a, b) => {
      if (filterState.zone !== "all") {
        const az = a.mapGroupId === filterState.zone ? 0 : 1;
        const bz = b.mapGroupId === filterState.zone ? 0 : 1;
        if (az !== bz) return az - bz;
      }
      return a.mapGroupNameZh.localeCompare(b.mapGroupNameZh, "zh-CN") || b.pct - a.pct;
    });

    spotsSorted.forEach((sp, i) => {
      const sObj = { ...sp, num: i + 1 };
      orderedSpots.push(sObj);
      if (!seenGroups.has(sp.mapGroupId)) {
        const grp = { mapGroupId: sp.mapGroupId, nameZh: sp.mapGroupNameZh, spots: [] };
        seenGroups.set(sp.mapGroupId, grp);
        regionGroups.push(grp);
      }
      seenGroups.get(sp.mapGroupId).spots.push(sObj);
    });
    window.__fishSpotsCache.set(fish.id, { fish, orderedSpots });

    const activeGroupId = regionGroups.length ? regionGroups[0].mapGroupId : "";

    const spotsListHtml = orderedSpots.map(s => {
      const cls = s.reqLure === 2 ? "life" : (s.isLava ? "lava" : "normal");
      const lureMini = s.reqLure === 2
        ? `<span class="spot-lure-mini life">生命血饵</span>`
        : (s.isLava ? `<span class="spot-lure-mini lava">熔岩饵</span>` : "");
      return `
        <button type="button" class="spot-item" data-fish-id="${fish.id}" data-spot-num="${s.num}" data-group-id="${s.mapGroupId}">
          <span class="spot-item-left">
            <span class="spot-num ${cls}">${s.num}</span>
            <span class="spot-zone">${s.mapGroupNameZh}</span>
            <span class="spot-room" title="${s.mapSceneName} (${s.groupName})">${s.mapSceneName}${s.isActive ? "" : " · 条件激活"}</span>
          </span>
          <span class="spot-right">
            ${lureMini}
            <span class="spot-pct">${s.pct}%</span>
          </span>
        </button>
      `;
    }).join("");

    const tabsHtml = regionGroups.map((g, idx) => `
      <button class="map-tab ${idx === 0 ? "active" : ""}"
              type="button" aria-pressed="${idx === 0}"
              data-fish-id="${fish.id}"
              data-group-id="${g.mapGroupId}">
        ${g.nameZh} (${g.spots.length})
      </button>
    `).join("");

    const toolsLines = [];
    if (fish.affinityTools && fish.affinityTools.length) {
      toolsLines.push(`<div>✧ <strong>吸引护符：</strong>${fish.affinityTools.join("、")}</div>`);
    }
    if (fish.disaffinityTools && fish.disaffinityTools.length) {
      toolsLines.push(`<div>◇ <strong>排斥护符：</strong>${fish.disaffinityTools.join("、")}</div>`);
    }

    const fullHtml = `
      <article class="fish-card ${statusCls}" data-fish-card="${fish.id}">
        <div class="fish-left">
          <div class="fish-head">
            <div class="fish-icon-box">
              <img src="${fish.iconBase64}" alt="${fish.nameZh}" loading="lazy" />
            </div>
            <div class="fish-title-area">
              <div class="fish-title-row">
                <span class="fish-name-zh">${fish.nameZh}</span>
                <div class="badge-row">
                  <span class="badge ${tier.cls}">${tier.label}</span>
                  ${statusBadge}
                </div>
              </div>
              <div class="fish-name-en">${fish.nameEn} · ${fish.size} · 难度：${fish.catchDifficulty}</div>
            </div>
          </div>

          ${lureBanner}

          ${toolsLines.length ? `<div class="fish-meta">${toolsLines.join("")}</div>` : ""}

          <div class="spots-header">
            <span>钓点 · ${orderedSpots.length}</span>
          </div>
          <div class="spots-list">
            ${spotsListHtml}
          </div>
        </div>

        <div class="fish-right" data-map-pane="${fish.id}" data-active-group="${activeGroupId}">
          <div class="map-tabs-bar">
            <div class="map-tabs">${tabsHtml}</div>
            <button class="btn zoom-btn" type="button" data-fish-id="${fish.id}">放大</button>
          </div>
          <div class="map-viewport" data-viewport="${fish.id}">
            ${buildMapHtml(fish, activeGroupId, orderedSpots, false)}
          </div>
          <div class="map-legend">
            <div class="legend-dots">
              <span class="legend-dot"><i class="dot-swatch" style="background:var(--cyan)"></i>普通水域</span>
              <span class="legend-dot"><i class="dot-swatch" style="background:var(--lava)"></i>需熔岩饵</span>
              <span class="legend-dot"><i class="dot-swatch" style="background:var(--life)"></i>需生命血饵</span>
            </div>
          </div>
        </div>
      </article>
    `;
    fishDetailHtml.set(fish.id, fullHtml);
    return interactionState.detailed ? fullHtml : buildCompactFish(fish, statusBadge, tier);

  }).join("");

}

/* =========================================================
 * 5. Interactions (Tabs, Pin Highlight, Zoom Modal, Save)
 * ========================================================= */
function switchCardMapTab(fishId, groupId, highlightSpotNum = null) {
  const cached = window.__fishSpotsCache?.get(fishId);
  if (!cached) return;
  const pane = document.querySelector(`#detailContent [data-map-pane="${CSS.escape(fishId)}"]`) || document.querySelector(`[data-map-pane="${CSS.escape(fishId)}"]`);
  if (!pane) return;
  pane.dataset.activeGroup = groupId;
  pane.querySelectorAll(".map-tab").forEach(btn => {
    btn.classList.toggle("active", btn.dataset.groupId === groupId);
    btn.setAttribute("aria-pressed", String(btn.dataset.groupId === groupId));
  });
  const vp = pane.querySelector(`[data-viewport="${CSS.escape(fishId)}"]`);
  vp.innerHTML = buildMapHtml(cached.fish, groupId, cached.orderedSpots, false);

  if (highlightSpotNum !== null) {
    highlightSpot(fishId, highlightSpotNum);
  }
}

function highlightSpot(fishId, spotNum, fromModal = false) {
  const card = document.querySelector(`#detailContent [data-fish-card="${CSS.escape(fishId)}"]`) || document.querySelector(`[data-fish-card="${CSS.escape(fishId)}"]`);
  if (!card) return;
  card.querySelectorAll(".spot-item").forEach(el => {
    const match = Number(el.dataset.spotNum) === Number(spotNum);
    el.classList.toggle("active", match);
    if (match && !fromModal) el.scrollIntoView({ block: "nearest", behavior: "smooth" });
  });
  card.querySelectorAll(".map-pin").forEach(el => {
    el.classList.toggle("active", Number(el.dataset.spotNum) === Number(spotNum));
  });
  document.querySelectorAll("#modalMapWrap .map-pin").forEach(el => {
    el.classList.toggle("active", el.dataset.fishId === fishId && Number(el.dataset.spotNum) === Number(spotNum));
  });
}

let modalTrigger = null;
let previousBodyOverflow = "";
function closeMapModal() {
  const modal = document.getElementById("mapModal");
  if (!modal.classList.contains("open")) return;
  modal.classList.remove("open");
  document.body.appendChild(modal);
  document.body.style.overflow = previousBodyOverflow;
  document.querySelector(".container").inert = false;
  modalTrigger?.focus({ preventScroll: true });
  modalTrigger = null;
}


document.addEventListener("click", e => {
  const tab = e.target.closest(".map-tab");
  if (tab) {
    switchCardMapTab(tab.dataset.fishId, tab.dataset.groupId);
    return;
  }

  const spotEl = e.target.closest(".spot-item");
  if (spotEl) {
    const fid = spotEl.dataset.fishId;
    const gid = spotEl.dataset.groupId;
    const snum = Number(spotEl.dataset.spotNum);
    const pane = document.querySelector(`#detailContent [data-map-pane="${CSS.escape(fid)}"]`) || document.querySelector(`[data-map-pane="${CSS.escape(fid)}"]`);
    if (pane && pane.dataset.activeGroup !== gid) {
      switchCardMapTab(fid, gid, snum);
    } else {
      highlightSpot(fid, snum);
    }
    return;
  }

  const pinEl = e.target.closest(".map-pin");
  if (pinEl && pinEl.dataset.fishId) {
    highlightSpot(pinEl.dataset.fishId, Number(pinEl.dataset.spotNum), Boolean(pinEl.closest("#mapModal")));
    return;
  }

  const zoomBtn = e.target.closest(".zoom-btn");
  if (zoomBtn) {
    const fid = zoomBtn.dataset.fishId;
    const cached = window.__fishSpotsCache?.get(fid);
    const pane = document.querySelector(`#detailContent [data-map-pane="${CSS.escape(fid)}"]`) || document.querySelector(`[data-map-pane="${CSS.escape(fid)}"]`);
    if (cached && pane) {
      const gid = pane.dataset.activeGroup;
      const m = MAPS_DATA[gid];
      document.getElementById("modalTitle").textContent = `${cached.fish.nameZh} — ${m ? m.nameZh : ""} 钓鱼点分布`;
      document.getElementById("modalMapWrap").innerHTML = buildMapHtml(cached.fish, gid, cached.orderedSpots, true);
      const selectedPin = pane.querySelector(".map-pin.active");
      if (selectedPin) document.querySelectorAll("#modalMapWrap .map-pin").forEach(pin => pin.classList.toggle("active", pin.dataset.spotNum === selectedPin.dataset.spotNum));
      modalTrigger = zoomBtn;
      previousBodyOverflow = document.body.style.overflow;
      document.body.style.overflow = "hidden";
      document.querySelector(".container").inert = true;
      if (document.getElementById("fishDetail").open) document.getElementById("fishDetail").appendChild(document.getElementById("mapModal"));
      document.getElementById("mapModal").classList.add("open");
      document.getElementById("closeModalBtn").focus({ preventScroll: true });
    }
  }
});

// Modal close
document.getElementById("closeModalBtn").addEventListener("click", closeMapModal);
document.getElementById("mapModal").addEventListener("click", e => {
  if (e.target.id === "mapModal") closeMapModal();
});
document.addEventListener("keydown", e => {
  if (e.key === "Escape" && document.getElementById("mapModal").classList.contains("open")) { e.preventDefault(); closeMapModal(); }
  const pin = e.target.closest(".map-pin");
  if (pin && (e.key === "Enter" || e.key === " ")) {
    e.preventDefault();
    pin.click();
  }
  if (e.key === "Tab" && document.getElementById("mapModal").classList.contains("open")) {
    const controls = [...document.querySelectorAll("#mapModal button, #mapModal [tabindex='0']")];
    const first = controls[0], last = controls[controls.length - 1];
    if (e.shiftKey && document.activeElement === first) {
      e.preventDefault(); last.focus();
    } else if (!e.shiftKey && document.activeElement === last) {
      e.preventDefault(); first.focus();
    }
  }
});

// Filters
document.getElementById("statusChips").addEventListener("click", e => {
  const btn = e.target.closest(".chip");
  if (!btn) return;
  document.querySelectorAll("#statusChips .chip").forEach(c => {
    c.classList.remove("active");
    c.setAttribute("aria-pressed", String(c === btn));
  });
  btn.classList.add("active");
  filterState.status = btn.dataset.status;
  renderFishList();
});

document.getElementById("lureChips").addEventListener("click", e => {
  const btn = e.target.closest(".chip");
  if (!btn) return;
  document.querySelectorAll("#lureChips .chip").forEach(c => {
    c.classList.remove("active", "active-cyan", "active-lava", "active-life");
    c.setAttribute("aria-pressed", String(c === btn));
  });
  const l = btn.dataset.lure;
  if (l === "normal") btn.classList.add("active-cyan");
  else if (l === "lava") btn.classList.add("active-lava");
  else if (l === "life") btn.classList.add("active-life");
  else btn.classList.add("active");
  filterState.lure = l;
  renderFishList();
});

document.getElementById("zoneSelect").addEventListener("change", e => {
  filterState.zone = e.target.value;
  renderFishList();
});
document.getElementById("sortSelect").addEventListener("change", e => {
  filterState.sort = e.target.value;
  renderFishList();
});
document.getElementById("searchInput").addEventListener("input", e => {
  filterState.search = e.target.value;
  renderFishList();
});

// Copy save path
document.getElementById("copyPathBtn").addEventListener("click", async e => {
  e.stopPropagation();
  const txt = document.getElementById("savePathText").textContent;
  try {
    await navigator.clipboard.writeText(txt);
    const label = document.getElementById("copyPathLabel");
    label.textContent = "路径已复制";
    setTimeout(() => label.textContent = "复制存档路径", 1500);
  } catch {
    alert("请手动复制路径：" + txt);
  }
});

// Save file loading & refresh (File System Access API + fallback)
let activeFileHandle = null;
let activeFile = null;
let lastFileModified = null;
let autoRefreshTimer = null;
let saveReadVersion = 0;
let refreshInProgress = false;

function formatTimeNow() {
  const d = new Date();
  return d.toTimeString().slice(0, 8);
}

function setRefreshStatus(msg, isWarn = false) {
  const el = document.getElementById("refreshStatus");
  if (!el) return;
  if (!msg) {
    el.style.display = "none";
    el.textContent = "";
    return;
  }
  el.style.display = "block";
  el.style.color = isWarn ? "var(--amber)" : "var(--cyan)";
  el.textContent = msg;
}

async function loadFromFile(file, handle = null, mode = "load") {
  if (!file) return;
  const readVersion = ++saveReadVersion;
  const buf = await file.arrayBuffer();
  if (readVersion !== saveReadVersion) return;
  const parsed = SaveDecoder.parseSaveBuffer(buf);
  const prevModified = lastFileModified;
  // Validate before changing the file binding; a failed import keeps the current save.
  applySaveData(parsed, file.name);
  if (mode === "load") {
    stopAutoRefresh();
  }
  activeFileHandle = handle;
  activeFile = file;
  lastFileModified = file.lastModified;
  renderSaveSummary();

  if (mode === "refresh") {
    const changed = prevModified !== null && file.lastModified !== prevModified;
    setRefreshStatus(`${changed ? "已更新" : "已刷新"} · ${formatTimeNow()}`);
  } else {
    setRefreshStatus("");
  }
}

async function handleFile(file) {
  if (!file) return;
  try {
    await loadFromFile(file, null, "load");
  } catch (err) {
    alert("存档解析失败：" + (err && err.message ? err.message : err));
    console.error(err);
  }
}

async function pickSaveFile() {
  if (window.isSecureContext && typeof window.showOpenFilePicker === "function") {
    let handle;
    try {
      [handle] = await window.showOpenFilePicker({ multiple: false });
    } catch (err) {
      if (err && err.name === "AbortError") return;
      console.warn("showOpenFilePicker fallback:", err);
    }
    if (handle) {
      try {
        await loadFromFile(await handle.getFile(), handle, "load");
      } catch (err) {
        setRefreshStatus("存档解析失败：" + (err?.message || err), true);
      }
      return;
    }
  }
  fileInput.value = "";
  fileInput.click();
}

async function refreshSave(silent = false) {
  if (!saveState || refreshInProgress) return;
  if (activeFileHandle) {
    refreshInProgress = true;
    const handle = activeFileHandle;
    const readVersion = saveReadVersion;
    try {
      if (typeof handle.queryPermission === "function") {
        let perm = await handle.queryPermission({ mode: "read" });
        if (readVersion !== saveReadVersion) return;
        if (perm !== "granted" && !silent && typeof handle.requestPermission === "function") {
          perm = await handle.requestPermission({ mode: "read" });
        }
        if (readVersion !== saveReadVersion) return;
        if (perm !== "granted") {
          stopAutoRefresh();
          setRefreshStatus("未获得文件读取权限，请重新选择一次存档", true);
          return;
        }
      }
      const file = await handle.getFile();
      if (readVersion !== saveReadVersion) return;
      if (silent && lastFileModified !== null && file.lastModified === lastFileModified) {
        return;
      }
      await loadFromFile(file, handle, "refresh");
      return;
    } catch (err) {
      if (handle === activeFileHandle) {
        stopAutoRefresh();
        setRefreshStatus("读取存档失败：" + (err && err.message ? err.message : err) + "，请尝试重新选择文件", true);
      }
      console.error(err);
      return;
    } finally {
      refreshInProgress = false;
    }
  }

  stopAutoRefresh();
  setRefreshStatus("当前文件是导入时的快照，请重新选择存档以读取最新进度", true);
  if (!silent && activeFile) {
    pickSaveFile();
  }
}

function stopAutoRefresh() {
  if (autoRefreshTimer) {
    clearInterval(autoRefreshTimer);
    autoRefreshTimer = null;
  }
  const chk = document.getElementById("autoRefreshChk");
  if (chk) chk.checked = false;
}

const dropzone = document.getElementById("dropzone");
const fileInput = document.getElementById("fileInput");

document.getElementById("pickFileBtn").addEventListener("click", e => {
  e.stopPropagation();
  pickSaveFile();
});
document.getElementById("refreshSaveBtn").addEventListener("click", e => {
  e.stopPropagation();
  refreshSave(false);
});
document.getElementById("autoRefreshWrap").addEventListener("click", e => e.stopPropagation());
document.getElementById("autoRefreshChk").addEventListener("change", e => {
  if (e.target.checked) {
    if (!activeFileHandle) {
      stopAutoRefresh();
      setRefreshStatus("请重新选择存档并绑定文件句柄后开启自动刷新", true);
      return;
    }
    if (autoRefreshTimer) clearInterval(autoRefreshTimer);
    refreshSave(true);
    autoRefreshTimer = setInterval(() => refreshSave(true), 5000);
    setRefreshStatus("");
  } else {
    stopAutoRefresh();
    if (saveState) setRefreshStatus("");
  }
});

dropzone.addEventListener("click", () => pickSaveFile());
dropzone.addEventListener("keydown", e => {
  if (e.target === dropzone && (e.key === "Enter" || e.key === " ")) {
    e.preventDefault();
    pickSaveFile();
  }
});
fileInput.addEventListener("change", e => {
  const file = e.target.files && e.target.files[0];
  fileInput.value = "";
  if (file) handleFile(file);
});
dropzone.addEventListener("dragover", e => {
  e.preventDefault();
  dropzone.classList.add("dragover");
});
dropzone.addEventListener("dragleave", () => dropzone.classList.remove("dragover"));
dropzone.addEventListener("drop", async e => {
  e.preventDefault();
  dropzone.classList.remove("dragover");
  const item = e.dataTransfer.items && e.dataTransfer.items[0];
  const handlePromise = (item && typeof item.getAsFileSystemHandle === "function")
    ? item.getAsFileSystemHandle().catch(() => null)
    : null;
  const fallbackFile = e.dataTransfer.files && e.dataTransfer.files[0];

  try {
    if (handlePromise) {
      const handle = await handlePromise;
      if (handle && handle.kind === "file") {
        const file = await handle.getFile();
        await loadFromFile(file, handle, "load");
        return;
      }
    }
    if (fallbackFile) await handleFile(fallbackFile);
  } catch (err) {
    alert("存档解析失败：" + (err && err.message ? err.message : err));
    console.error(err);
  }
});

document.getElementById("clearSaveBtn").addEventListener("click", e => {
  e.stopPropagation();
  stopAutoRefresh();
  ++saveReadVersion;
  activeFileHandle = null;
  activeFile = null;
  lastFileModified = null;
  saveState = null;
  fileInput.value = "";
  renderSaveSummary();
  updateFilterCounts();
  renderFishList();
});

/* Shared exploration state: fish, region and recommendations use the same constraints. */
const interactionState = { view: 'catalog', detailed: false, region: '', spot: '', zoom: 1, target: '', ranking: 'probability' };
const fishDetailHtml = new Map();
let currentSpots = [];
let detailOrigin = null;
const escapeHtml = value => String(value ?? '').replace(/[&<>"']/g, c => ({ '&':'&amp;', '<':'&lt;', '>':'&gt;', '"':'&quot;', "'":'&#39;' }[c]));
function unlockedLures() {
  if (!saveState) return new Set(['normal', 'lava', 'life']);
  const pd = saveState.pd;
  const basic = (pd.Tools?.savedData || []).some(t => t?.Name === 'Linecaster' && t.Data?.IsUnlocked) || pd.FisherTalkedLinecaster || pd.BayMansionAttendantPutUpBoards || saveState.depositedSet.size || saveState.bagMap.size;
  return new Set([...(basic ? ['normal'] : []), ...(pd.hasLavaLure ? ['lava'] : []), ...(pd.HasLocketLure ? ['life'] : [])]);
}
function spotLure(fish, spot) { return fish.requiredLureType === 2 || spot.reqLure === 2 ? 'life' : spot.isLava ? 'lava' : 'normal'; }
function matchesSpot(fish, spot) {
  if (filterState.zone !== 'all' && spot.mapGroupId !== filterState.zone) return false;
  const lure = spotLure(fish, spot);
  if (filterState.lure !== 'all' && filterState.lure !== lure) return false;
  return true;
}
function getFilteredFish() {
  const q = filterState.search.trim().toLowerCase();
  return FISHING_DATA.fish.filter(fish => {
    const st = getFishStatus(fish);
    if (filterState.status === 'uncaught' && st !== 'uncaught') return false;
    if (filterState.status === 'bag' && st !== 'bag') return false;
    if (filterState.status === 'acquired' && !['bag','deposited'].includes(st)) return false;
    if (!fish.spots.some(spot => matchesSpot(fish, spot))) return false;
    const hay = [fish.nameZh, fish.nameEn, fish.regionHintZh, ...fish.spots.map(s => `${s.mapGroupNameZh} ${s.zoneNameZh} ${s.mapSceneName} ${s.groupName}`)].join(' ').toLowerCase();
    return !q || hay.includes(q);
  });
}
function statusText(fish) { return ({unknown:'', uncaught:'未收集', bag:'背包待上交', deposited:'已入库'})[getFishStatus(fish)]; }
function lureText(lure) { return ({ normal:'普通饵', lava:'熔岩饵', life:'生命血饵' })[lure]; }
function buildCompactFish(fish, badge, tier) {
  const spots = fish.spots.filter(s => matchesSpot(fish, s));
  const regions = [...new Set(spots.map(s => s.mapGroupNameZh))];
  const lures = [...new Set(spots.map(s => lureText(spotLure(fish, s))))];
  return `<button class="fish-row status-${getFishStatus(fish)}" data-open-fish="${escapeHtml(fish.id)}" type="button" aria-label="查看${escapeHtml(fish.nameZh)}钓点详情">
    <img src="${fish.iconBase64}" alt="" loading="lazy" /><span class="row-name"><strong>${escapeHtml(fish.nameZh)}</strong><small>${escapeHtml(fish.nameEn)}</small></span>
    <span class="row-status">${badge}<small>${escapeHtml(tier.label)}</small></span><span class="row-places">${escapeHtml(regions.join('、'))}<small>${escapeHtml(lures.join(' / '))} · ${spots.length} 处钓点</small></span><span class="row-arrow">查看钓点 →</span></button>`;
}
function collectSpots(fishList, recommendation = false) {
  const grouped = new Map();
  for (const fish of fishList) {
    if (recommendation && interactionState.target && fish.id !== interactionState.target) continue;
    if (recommendation && !interactionState.target && saveState && getFishStatus(fish) !== 'uncaught') continue;
    for (const spot of fish.spots) {
      if (!matchesSpot(fish, spot)) continue;
      // Different bait pools are separate choices even when they share a physical spot.
      const lure = spotLure(fish, spot), key = `${spot.mapGroupId}|${spot.spotId}|${lure}`;
      if (!grouped.has(key)) grouped.set(key, { ...spot, key, lure, entries: [] });
      const group = grouped.get(key);
      if (!group.entries.some(e => e.fish.id === fish.id)) group.entries.push({ fish, pct: spot.pct });
    }
  }
  return [...grouped.values()].map(spot => {
    const probability = spot.entries.reduce((sum, e) => sum + e.pct, 0);
    return { ...spot, probability, count: spot.entries.length, active: spot.isActive, score: probability };
  }).sort((a,b) => Number(b.active) - Number(a.active) || (interactionState.ranking === 'count' && !interactionState.target ? b.count - a.count : b.score - a.score) || b.score - a.score || b.count - a.count || a.key.localeCompare(b.key));
}
function syncSaveDependentControls() {
  const hasSave = Boolean(saveState);
  document.getElementById('statusChips').hidden = !hasSave;
  const option = document.querySelector('#sortSelect option[value="uncaught_first"]');
  option.hidden = !hasSave;
  option.disabled = !hasSave;
  if (!hasSave) {
    filterState.status = 'all';
    if (filterState.sort === 'uncaught_first') filterState.sort = 'tier_desc';
  }
}
function syncInteractionControls() {
  if (!saveState) { filterState.status = 'all'; }
  document.querySelectorAll('[data-view]').forEach(b => { b.classList.toggle('active', b.dataset.view === interactionState.view); b.setAttribute('aria-pressed', String(b.dataset.view === interactionState.view)); });
  document.querySelectorAll('[data-status]').forEach(b => { b.classList.toggle('active', b.dataset.status === filterState.status); b.setAttribute('aria-pressed', String(b.dataset.status === filterState.status)); });
  document.querySelectorAll('[data-lure]').forEach(b => { b.classList.remove('active','active-cyan','active-lava','active-life'); if (b.dataset.lure === filterState.lure) b.classList.add('active'); b.setAttribute('aria-pressed', String(b.dataset.lure === filterState.lure)); });
  for (const [id, key] of [['zoneSelect','zone'],['searchInput','search'],['sortSelect','sort']]) document.getElementById(id).value = filterState[key];
  const chips = [];
  if (filterState.status !== 'all') chips.push(['status', {uncaught:'未收集',bag:'背包待上交',acquired:'已获取'}[filterState.status]]);
  if (filterState.zone !== 'all') chips.push(['zone', MAPS_DATA[filterState.zone]?.nameZh || filterState.zone]);
  if (filterState.lure !== 'all') chips.push(['lure', lureText(filterState.lure)]);
  if (filterState.search) chips.push(['search', `搜索：${filterState.search}`]);
  document.getElementById('activeFilters').innerHTML = chips.map(([key,label]) => `<button class="filter-token" data-clear-filter="${key}" aria-label="移除${escapeHtml(label)}筛选">${escapeHtml(label)} ×</button>`).join('') + (chips.length ? '<button class="btn" data-reset-filters>清空筛选</button>' : '');
  document.getElementById('fishList').hidden = interactionState.view !== 'catalog';
  document.getElementById('exploreView').hidden = interactionState.view === 'catalog';
  document.querySelector('.density-control').hidden = interactionState.view !== 'catalog';
}
function sortDetailSpots(order) {
  const card = document.querySelector('#detailContent [data-fish-card]');
  if (!card) return;
  const spots = window.__fishSpotsCache?.get(card.dataset.fishCard)?.orderedSpots;
  if (!spots) return;
  const probabilities = new Map(spots.map(spot => [spot.num, spot.pct]));
  const list = card.querySelector('.spots-list');
  const rows = [...list.querySelectorAll('.spot-item')];
  rows.sort((a, b) => {
    const an = Number(a.dataset.spotNum), bn = Number(b.dataset.spotNum);
    if (order === 'original') return an - bn;
    const difference = probabilities.get(an) - probabilities.get(bn);
    return (order === 'prob_asc' ? difference : -difference) || an - bn;
  });
  rows.forEach(row => list.appendChild(row));
  list.scrollTop = 0;
}
function openFishDetail(id, trigger, spotKey) {
  const fish = FISHING_DATA.fish.find(f => f.id === id), html = fishDetailHtml.get(id);
  if (!fish || !html) return;
  const dialog = document.getElementById('fishDetail');
  detailOrigin = trigger;
  document.getElementById('detailTitle').textContent = fish.nameZh;
  document.getElementById('detailContent').innerHTML = html;
  const order = interactionState.detailSpotOrder || 'prob_desc';
  document.querySelector('#detailContent .spots-header').insertAdjacentHTML('beforeend', `<label class="detail-spot-sort">排序<select id="detailSpotSort" class="select-ctrl" aria-label="钓点概率排序"><option value="prob_desc">概率从高到低</option><option value="prob_asc">概率从低到高</option><option value="original">按区域排列</option></select></label>`);
  document.getElementById('detailSpotSort').value = order;
  sortDetailSpots(order);
  if (!dialog.open) dialog.showModal();
  dialog.scrollTop = 0;
  const spot = currentSpots.find(s => s.key === spotKey);
  if (spot) {
    const cached = window.__fishSpotsCache.get(id);
    const numbered = cached.orderedSpots.find(s => s.spotId === spot.spotId && s.mapGroupId === spot.mapGroupId);
    if (numbered) switchCardMapTab(id, numbered.mapGroupId, numbered.num);
  }
}
function centerRegionPin() {
  const scroll = document.querySelector('.region-map-scroll'), pin = scroll?.querySelector('.map-pin.active');
  if (!scroll || !pin) return;
  scroll.scrollLeft = Math.max(0, pin.offsetLeft - scroll.clientWidth / 2);
  scroll.scrollTop = Math.max(0, pin.offsetTop - scroll.clientHeight / 2);
}
function renderExplore(list) {
  const previousChoicesScroll = document.querySelector('.spot-choices')?.scrollTop || 0;
  if (interactionState.view === 'catalog') return;
  const best = interactionState.view === 'best';
  currentSpots = collectSpots(list, best);
  const zoneIds = [...new Set(currentSpots.map(s => s.mapGroupId))];
  if (!zoneIds.includes(interactionState.region)) { interactionState.region = zoneIds[0] || ''; interactionState.zoom = 1; }
  if (!currentSpots.some(s => s.key === interactionState.spot && (best || s.mapGroupId === interactionState.region))) interactionState.spot = (best ? currentSpots[0] : currentSpots.find(s => s.mapGroupId === interactionState.region))?.key || '';
  const targetControl = `<div class="recommendation-controls"><label>推荐偏好<select id="rankingMode" class="select-ctrl"><option value="probability" ${interactionState.ranking === "probability" ? "selected" : ""}>目标掉率优先</option><option value="count" ${interactionState.ranking === "count" ? "selected" : ""}>目标种数优先</option></select></label><label class="target-control">目标鱼<select id="targetFish" class="select-ctrl"><option value="">${saveState ? '全部未收集鱼' : '全部鱼类'}</option>${FISHING_DATA.fish.map(f => `<option value="${escapeHtml(f.id)}" ${interactionState.target === f.id ? 'selected' : ''}>${escapeHtml(f.nameZh)}</option>`).join('')}</select></label></div>`;
  const header = best ? `<div class="explore-heading"><div><h2>最佳钓点</h2><p>${saveState ? '默认补全图鉴；已入库和背包已有的鱼不计入目标。' : '比较各钓点的鱼类和掉率。'} 指定鱼后按它的掉率排序。</p></div>${targetControl}</div><p class="ranking-note">排序依据：${interactionState.ranking === "count" && !interactionState.target ? "目标种数优先，同分比较目标掉率占比之和" : "目标掉率占比之和优先，同分比较目标种数"}。条件激活钓点单独靠后；不包含路程、钓鱼耗时或护符影响。</p>` : `<div class="explore-heading"><div><h2>按区域找鱼</h2><p>选择钓点查看这里的鱼，点击鱼类打开详情并定位到该钓点。</p></div><label>地图区域<select class="select-ctrl" id="regionPicker">${zoneIds.map(id => `<option value="${id}" ${id === interactionState.region ? 'selected' : ''}>${escapeHtml(MAPS_DATA[id]?.nameZh || id)}</option>`).join('')}</select></label></div>`;
  if (!currentSpots.length) {
    document.getElementById('exploreView').innerHTML = header + `<div class="empty-state">${best && saveState && !interactionState.target && !FISHING_DATA.fish.some(f => getFishStatus(f) === 'uncaught') ? '所有鱼都已获取，背包中的鱼可以前往上交。' : '当前条件下没有可推荐的钓点。'}<br><button class="btn" data-reset-filters>清空筛选</button>${filterState.lure !== 'all' ? '<button class="btn" data-relax-lure>清除鱼饵限制</button>' : ''}</div>`;
    return;
  }
  const spots = best ? currentSpots : currentSpots.filter(s => s.mapGroupId === interactionState.region);
  const selected = currentSpots.find(s => s.key === interactionState.spot) || spots[0];
  interactionState.region = selected.mapGroupId;
  const mapNumbers = new Map([...new Set(currentSpots.filter(s => s.mapGroupId === selected.mapGroupId).map(s => s.spotId))].map((id,i) => [id,i+1]));
  const spotCards = spots.map((s,i) => `<button class="spot-choice ${s.key === selected.key ? 'selected' : ''}" data-select-spot="${escapeHtml(s.key)}" aria-pressed="${s.key === selected.key}"><span class="spot-choice-title">${best ? `${i+1}. ` : ''}${escapeHtml(s.mapGroupNameZh)} · ${escapeHtml(s.mapSceneName)} · 钓点 ${s.mapGroupId === selected.mapGroupId ? mapNumbers.get(s.spotId) : escapeHtml(s.spotId.replace("spot_", ""))}</span><span>${s.count} 种${best && saveState && !interactionState.target ? '未收集鱼' : '目标鱼'} · ${lureText(s.lure)}${s.active ? '' : ' · 条件激活'}</span><strong>目标掉率占比 ${s.probability.toFixed(1)}%</strong></button>`).join('');
  document.getElementById('exploreView').innerHTML = header + `<div class="explore-grid"><div class="spot-choices" aria-label="钓点列表">${spotCards}</div><div class="explore-map-panel">${buildRegionMap(selected)}<div class="spot-information"><h3>${escapeHtml(selected.mapGroupNameZh)} · ${escapeHtml(selected.mapSceneName)}</h3><p>${lureText(selected.lure)}${selected.active ? '' : ' · 此钓点需要特殊条件激活'}${!saveState || unlockedLures().has(selected.lure) ? '' : ' · 当前存档尚未解锁所需鱼饵'}</p><div class="spot-fishes">${selected.entries.sort((a,b)=>b.pct-a.pct).map(e => `<button class="spot-fish" data-open-fish="${escapeHtml(e.fish.id)}" data-origin-spot="${escapeHtml(selected.key)}"><img src="${e.fish.iconBase64}" alt="" /><span>${escapeHtml(e.fish.nameZh)}${saveState ? `<small class="collection-${getFishStatus(e.fish)}">${statusText(e.fish)}</small>` : ""}</span><strong>${e.pct}% →</strong></button>`).join('')}</div></div></div></div>`;
  document.querySelector('.spot-choices').scrollTop = previousChoicesScroll;
  requestAnimationFrame(centerRegionPin);
}
function buildRegionMap(selected) {
  const map = MAPS_DATA[selected.mapGroupId];
  if (!map) return '<p>此区域暂无地图</p>';
  const grouped = new Map();
  currentSpots.filter(s => s.mapGroupId === selected.mapGroupId).forEach(s => { const key = s.spotId; if (!grouped.has(key)) grouped.set(key, s); if (s.key === selected.key) grouped.set(key,s); });
  return `<div class="map-controls"><span>${escapeHtml(map.nameZh)} · ${grouped.size} 处钓点</span><div><button class="btn" data-zoom="out" aria-label="缩小地图">−</button><button class="btn" data-zoom="reset">复位</button><button class="btn" data-zoom="in" aria-label="放大地图">＋</button></div></div><div class="region-map-scroll"><div class="region-map-canvas" style="width:${interactionState.zoom*100}%"><img src="${map.imgBase64}" alt="${escapeHtml(map.nameZh)}区域地图" />${[...grouped.values()].map((s,i) => `<button class="map-pin ${s.lure} ${s.spotId === selected.spotId ? 'active' : ''}" data-select-spot="${escapeHtml(s.key)}" style="left:${s.xPct}%;top:${s.yPct}%" aria-label="钓点${i+1}，${escapeHtml(s.mapSceneName)}" aria-pressed="${s.spotId === selected.spotId}">${i+1}</button>`).join('')}</div></div><p class="map-help">拖动地图浏览 · 普通 / 熔岩 / 生命血鱼饵用不同颜色区分；具体要求见钓点详情。</p>`;
}
function resetFilters() { filterState = {status:'all', lure:'all', zone:'all', search:'', sort:'uncaught_first'}; interactionState.target = ''; renderFishList(); }
function initInteraction() {
  document.addEventListener('change', e => {
    if (e.target.id !== 'detailSpotSort') return;
    interactionState.detailSpotOrder = e.target.value;
    sortDetailSpots(e.target.value);
  });
  document.getElementById('detailedView').addEventListener('change', e => { interactionState.detailed = e.target.checked; renderFishList(); });
  document.getElementById('closeDetail').addEventListener('click', () => document.getElementById('fishDetail').close());
  document.getElementById('fishDetail').addEventListener('cancel', e => { if(document.getElementById('mapModal').classList.contains('open')) { e.preventDefault(); closeMapModal(); } });
  document.getElementById('fishDetail').addEventListener('close', () => { closeMapModal(); detailOrigin?.focus({preventScroll:true}); });
  document.getElementById('fishDetail').addEventListener('click', e => { if (e.target.id === 'fishDetail') { const r=e.target.getBoundingClientRect(); if (e.clientX<r.left || e.clientX>r.right || e.clientY<r.top || e.clientY>r.bottom) e.target.close(); } });
  document.addEventListener('click', e => {
    const view = e.target.closest('[data-view]');
    if (view) { interactionState.view = view.dataset.view; renderFishList(); return; }
    const fish = e.target.closest('[data-open-fish]');
    if (fish) { openFishDetail(fish.dataset.openFish, fish, fish.dataset.originSpot); return; }
    const spot = e.target.closest('[data-select-spot]');
    if (spot) { interactionState.spot = spot.dataset.selectSpot; const item=currentSpots.find(s=>s.key===interactionState.spot); if(item) interactionState.region=item.mapGroupId; const onMap=spot.classList.contains('map-pin'); renderFishList(); const choices=[...document.querySelectorAll(onMap ? '.region-map-canvas [data-select-spot]' : '.spot-choice')]; choices.find(b=>b.dataset.selectSpot===interactionState.spot)?.focus({preventScroll:true}); return; }
    const clear = e.target.closest('[data-clear-filter]');
    if (clear) { const key=clear.dataset.clearFilter; filterState[key]=key==='search'?'':'all'; renderFishList(); return; }
    if(e.target.closest('[data-reset-filters]')) { resetFilters(); return; }
    if(e.target.closest('[data-relax-lure]')) { filterState.lure='all'; renderFishList(); return; }
    const zoom=e.target.closest('[data-zoom]');
    if(zoom) { interactionState.zoom=zoom.dataset.zoom==='reset'?1:Math.max(1,Math.min(4,interactionState.zoom+(zoom.dataset.zoom==='in'?.5:-.5))); const selected=currentSpots.find(s=>s.key===interactionState.spot); if(selected) document.querySelector('.explore-map-panel').innerHTML=buildRegionMap(selected)+document.querySelector('.spot-information').outerHTML; requestAnimationFrame(centerRegionPin); }
  });
  document.addEventListener('change', e => { if(e.target.id==='rankingMode') {interactionState.ranking=e.target.value;interactionState.spot='';renderFishList();} if(e.target.id==='regionPicker') { interactionState.region=e.target.value; interactionState.spot=''; interactionState.zoom=1; renderFishList(); } if(e.target.id==='targetFish') { interactionState.target=e.target.value; interactionState.spot=''; renderFishList(); } });
  let drag;
  document.addEventListener('pointerdown',e=>{ const el=e.target.closest('.region-map-scroll'); if(!el || e.target.closest('button'))return; drag={el,x:e.clientX,y:e.clientY,left:el.scrollLeft,top:el.scrollTop}; el.setPointerCapture(e.pointerId); });
  document.addEventListener('pointermove',e=>{ if(drag){drag.el.scrollLeft=drag.left+drag.x-e.clientX;drag.el.scrollTop=drag.top+drag.y-e.clientY;} });
  document.addEventListener('pointerup',()=>{drag=null;});
  document.addEventListener('pointercancel',()=>{drag=null;});
}

// Boot
initInteraction();
initZoneDropdown();
updateFilterCounts();
renderFishList();
