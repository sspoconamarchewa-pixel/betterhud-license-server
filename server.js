import crypto from "node:crypto";
import { spawn } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import express from "express";
import { startDiscordBot } from "./discord-bot.js";

const app = express();
const PORT = Number(process.env.PORT || 3000);
const ADMIN_TOKEN = process.env.ADMIN_TOKEN || "change-me-now";
const WEBHOOK_URL = process.env.DISCORD_WEBHOOK_URL || "";
const DISCORD_BOT_TOKEN = process.env.DISCORD_BOT_TOKEN || "";
const DISCORD_CLIENT_ID = process.env.DISCORD_CLIENT_ID || "";
const DISCORD_GUILD_ID = process.env.DISCORD_GUILD_ID || "";
const PROJECT_ROOT = process.env.PROJECT_ROOT || path.resolve(process.cwd(), "..");
const PROGUARD_JAR = process.env.PROGUARD_JAR || "";
const PUBLIC_BASE_URL = normalizeBaseUrl(process.env.PUBLIC_BASE_URL || "");
const DATA_DIR = path.resolve(process.cwd(), "data");
const DATA_FILE = path.join(DATA_DIR, "licenses.json");

app.use(express.json({ limit: "1mb" }));
app.use(express.static(path.join(process.cwd(), "public")));

ensureDataFile();

app.get("/health", (_req, res) => {
  res.json({ ok: true, now: new Date().toISOString() });
});

app.post("/api/verify", async (req, res) => {
  const { licenseKey, hwid, clientName, clientVersion } = req.body || {};
  const ip = getIp(req);
  const db = readDb();
  const normalizedKey = normalizeKey(licenseKey);
  const normalizedHwid = normalizeText(hwid);

  if (!normalizedKey || !normalizedHwid) {
    await addLog(db, {
      type: "INVALID_REQUEST",
      message: "Missing license key or HWID",
      licenseKey: normalizedKey || "",
      hwid: normalizedHwid || "",
      ip
    });
    writeDb(db);
    return res.status(400).json({ status: "INVALID", message: "Missing license key or HWID." });
  }

  if (!isValidComputerFingerprint(normalizedHwid)) {
    await addLog(db, {
      type: "INVALID_REQUEST",
      message: "Invalid computer fingerprint format",
      licenseKey: normalizedKey,
      hwid: normalizedHwid,
      ip
    });
    writeDb(db);
    return res.status(400).json({ status: "INVALID", message: "Invalid computer fingerprint." });
  }

  const license = db.licenses.find(entry => entry.key === normalizedKey);
  if (!license) {
    await addLog(db, {
      type: "UNKNOWN_LICENSE",
      message: "Attempted to use a non-existent key",
      licenseKey: normalizedKey,
      hwid: normalizedHwid,
      ip
    }, true, "PROBA UZYCIA NIEISTNIEJACEGO KLUCZA");
    writeDb(db);
    return res.json({ status: "INVALID", message: "License key does not exist." });
  }

  license.lastSeenAt = nowIso();
  license.lastSeenIp = ip;
  license.lastVersion = normalizeText(clientVersion);

  if (license.blocked) {
    await addLog(db, {
      type: "BLOCKED_ATTEMPT",
      message: "Attempted to use a blocked license",
      licenseKey: normalizedKey,
      hwid: normalizedHwid,
      ip
    }, true, "PROBA UZYCIA ZABLOKOWANEGO KLUCZA");
    writeDb(db);
    return res.json({ status: "BLOCKED", message: "This license has been blocked." });
  }

  if (license.expired) {
    await addLog(db, {
      type: "EXPIRED_ATTEMPT",
      message: "Attempted to use an expired license",
      licenseKey: normalizedKey,
      hwid: normalizedHwid,
      ip
    }, true, "PROBA UZYCIA WYGASLEJ LICENCJI");
    writeDb(db);
    return res.json({ status: "EXPIRED", message: "Licencja wygasla." });
  }

  if (!license.used) {
    license.hwid = normalizedHwid;
    license.firstBoundHwid = license.firstBoundHwid || normalizedHwid;
    license.firstBoundAt = license.firstBoundAt || nowIso();
    license.firstBoundIp = license.firstBoundIp || ip;
    license.bindSeal = createBindingSeal(license.key, license.firstBoundHwid, license.created);
    license.clientName = normalizeText(clientName) || license.clientName || "";
    license.used = true;
    license.usedAt = nowIso();
    license.usedBy = license.clientName;
    license.usedIp = ip;
    license.activationCount = (license.activationCount || 0) + 1;

    await addLog(db, {
      type: "LICENSE_ACTIVATED",
      message: "License activated successfully",
      licenseKey: normalizedKey,
      hwid: normalizedHwid,
      ip
    }, true, "LICENCJA AKTYWOWANA");
    writeDb(db);
    return res.json({
      status: "VALID",
      message: "License activated successfully.",
      seal: license.bindSeal || ""
    });
  }

  if (!license.firstBoundHwid) {
    license.firstBoundHwid = license.hwid;
  }
  if (!license.bindSeal) {
    license.bindSeal = createBindingSeal(license.key, license.firstBoundHwid, license.created);
  }

  if (license.hwid !== normalizedHwid) {
    license.blocked = true;
    license.blockedAt = nowIso();
    license.blockedBy = "AUTO_SHARE_DETECTION";
    license.blockReason = `Original HWID ${license.hwid} differs from attempted HWID ${normalizedHwid}`;
    license.lastAttemptHwid = normalizedHwid;
    license.lastAttemptIp = ip;
    await addLog(db, {
      type: "LICENSE_SHARED",
      message: "Same key used on another computer. License permanently blocked.",
      licenseKey: normalizedKey,
      hwid: normalizedHwid,
      ip
    }, true, "UDOSTEPNIANIE MODA - LICENCJA ZABLOKOWANA");
    writeDb(db);
    return res.json({ status: "LICENSE_SHARED", message: "Licencja przypisana do innego komputera." });
  }

  license.clientName = normalizeText(clientName) || license.clientName || "";
  writeDb(db);
  return res.json({
    status: "VALID",
    message: "License verified.",
    seal: license.bindSeal || ""
  });
});

app.post("/api/generate", requireAdmin, async (req, res) => {
  const result = await generateLicenseRecord({
    clientName: req.body?.clientName,
    hwid: req.body?.hwid,
    issuedBy: "ADMIN_API",
    ip: getIp(req)
  });
  let build = null;
  if (req.body?.buildJar) {
    build = await buildLicensedJar(result.license.key);
  }
  res.json({ ok: true, ...result, build });
});

app.post("/api/generate-build", requireAdmin, async (req, res) => {
  const licenseKey = normalizeKey(req.body?.licenseKey);
  if (!licenseKey) {
    return res.status(400).json({ ok: false, message: "Missing license key." });
  }
  const build = await buildLicensedJar(licenseKey);
  res.json({ ok: true, build });
});

app.post("/api/generate-discord", requireAdmin, async (req, res) => {
  const result = await generateLicenseRecord({
    clientName: req.body?.clientName,
    hwid: req.body?.hwid,
    issuedBy: req.body?.issuedBy || "DISCORD",
    ip: getIp(req)
  });
  let build = null;
  if (req.body?.buildJar) {
    build = await buildLicensedJar(result.license.key);
  }
  res.json({ ok: true, ...result, build });
});

app.post("/api/block", requireAdmin, async (req, res) => {
  const db = readDb();
  const license = db.licenses.find(entry => entry.key === normalizeKey(req.body?.licenseKey));
  if (!license) {
    return res.status(404).json({ ok: false, message: "License not found." });
  }
  license.blocked = true;
  license.blockedAt = nowIso();
  license.blockedBy = "ADMIN";
  license.blockReason = normalizeText(req.body?.reason) || "Blocked from admin panel";
  await addLog(db, {
    type: "LICENSE_BLOCKED",
    message: "License manually blocked from admin panel",
    licenseKey: license.key,
    hwid: license.hwid,
    ip: getIp(req)
  });
  writeDb(db);
  res.json({ ok: true, license });
});

app.post("/api/unblock", requireAdmin, async (req, res) => {
  const db = readDb();
  const license = db.licenses.find(entry => entry.key === normalizeKey(req.body?.licenseKey));
  if (!license) {
    return res.status(404).json({ ok: false, message: "License not found." });
  }
  license.blocked = false;
  license.blockedAt = "";
  license.blockedBy = "";
  license.blockReason = "";
  license.lastAttemptHwid = "";
  license.lastAttemptIp = "";
  await addLog(db, {
    type: "LICENSE_UNBLOCKED",
    message: "License manually unblocked from admin panel",
    licenseKey: license.key,
    hwid: license.hwid,
    ip: getIp(req)
  });
  writeDb(db);
  res.json({ ok: true, license });
});

app.post("/api/expire", requireAdmin, async (req, res) => {
  const db = readDb();
  const license = db.licenses.find(entry => entry.key === normalizeKey(req.body?.licenseKey));
  if (!license) {
    return res.status(404).json({ ok: false, message: "License not found." });
  }

  expireLicenseRecord(db, license, "ADMIN", normalizeText(req.body?.reason) || "License disabled by admin", getIp(req));
  writeDb(db);
  res.json({ ok: true, license });
});

app.post("/api/expire-self", async (req, res) => {
  const db = readDb();
  const licenseKey = normalizeKey(req.body?.licenseKey);
  const hwid = normalizeText(req.body?.hwid);
  const license = db.licenses.find(entry => entry.key === licenseKey);

  if (!license || !hwid) {
    return res.status(404).json({ status: "INVALID", message: "License not found." });
  }

  if (license.hwid !== hwid) {
    return res.status(403).json({ status: "INVALID", message: "HWID mismatch." });
  }

  license.expired = true;
  license.expiredAt = nowIso();
  license.expiredBy = "SELF_DISABLE";
  await addLog(db, {
    type: "LICENSE_EXPIRED",
    message: "License disabled by the client",
    licenseKey: license.key,
    hwid: license.hwid,
    ip: getIp(req)
  }, true, "LICENCJA WYGASLA");
  writeDb(db);
  res.json({ status: "EXPIRED", message: "Licencja wygasla." });
});

app.get("/api/status/:license", requireAdmin, (req, res) => {
  const db = readDb();
  const license = db.licenses.find(entry => entry.key === normalizeKey(req.params.license));
  if (!license) {
    return res.status(404).json({ ok: false, message: "License not found." });
  }
  res.json({ ok: true, license });
});

app.get("/api/licenses", requireAdmin, (req, res) => {
  const db = readDb();
  res.json({ ok: true, licenses: db.licenses });
});

app.get("/api/logs", requireAdmin, (req, res) => {
  const db = readDb();
  res.json({ ok: true, logs: db.logs.slice(0, 200) });
});

app.listen(PORT, () => {
  const fallbackUrl = `http://0.0.0.0:${PORT}`;
  console.log(`License server listening on ${PUBLIC_BASE_URL || fallbackUrl}`);
});

if (DISCORD_BOT_TOKEN && DISCORD_CLIENT_ID) {
  startDiscordBot({
    token: DISCORD_BOT_TOKEN,
    clientId: DISCORD_CLIENT_ID,
    guildId: DISCORD_GUILD_ID,
    onGenerateLicense: async ({ mode, clientName, buildJar, issuedBy, licenseKey, onProgress }) => {
      if (mode === "build") {
        const build = await buildLicensedJar(normalizeKey(licenseKey), onProgress);
        return { build };
      }

      if (onProgress) {
        await onProgress("Krok 1/3: generuje klucz licencji...");
      }
      const result = await generateLicenseRecord({
        clientName,
        issuedBy,
        ip: "discord"
      });
      let build = null;
      if (buildJar) {
        if (onProgress) {
          await onProgress(`Krok 2/3: licencja gotowa (${result.license.key}), start builda moda...`);
        }
        build = await buildLicensedJar(result.license.key, onProgress);
      } else if (onProgress) {
        await onProgress("Krok 2/2: licencja wygenerowana, build pominięty.");
      }
      return { ...result, build };
    },
    onDisableLicense: async ({ licenseKey, issuedBy }) => {
      const db = readDb();
      const normalizedKey = normalizeKey(licenseKey);
      const license = db.licenses.find(entry => entry.key === normalizedKey);
      if (!license) {
        throw new Error("License not found.");
      }

      expireLicenseRecord(db, license, issuedBy || "DISCORD_ADMIN", "License disabled from Discord", "discord");
      writeDb(db);
      return { license };
    },
    onListLicenses: async () => {
      const db = readDb();
      return {
        licenses: db.licenses.slice(0, 20).map(license => ({
          key: license.key,
          clientName: license.clientName || "",
          hwid: license.hwid || "",
          firstBoundHwid: license.firstBoundHwid || "",
          blocked: Boolean(license.blocked),
          expired: Boolean(license.expired),
          used: Boolean(license.used)
        }))
      };
    }
  }).catch(error => {
    console.error("Discord bot failed to start:", error);
  });
}

function requireAdmin(req, res, next) {
  const token = req.headers["x-admin-token"];
  if (token !== ADMIN_TOKEN) {
    return res.status(401).json({ ok: false, message: "Unauthorized." });
  }
  next();
}

function ensureDataFile() {
  fs.mkdirSync(DATA_DIR, { recursive: true });
  if (!fs.existsSync(DATA_FILE)) {
    fs.writeFileSync(DATA_FILE, JSON.stringify({ licenses: [], logs: [] }, null, 2));
  }
}

function normalizeBaseUrl(value) {
  const text = normalizeText(value);
  if (!text) {
    return "";
  }

  return text.replace(/\/+$/, "");
}

function readDb() {
  ensureDataFile();
  const raw = fs.readFileSync(DATA_FILE, "utf8");
  return JSON.parse(raw);
}

function writeDb(db) {
  fs.writeFileSync(DATA_FILE, JSON.stringify(db, null, 2));
}

async function generateLicenseRecord({ clientName, issuedBy, ip }) {
  const db = readDb();
  const key = createUniqueKey(db);
  const license = {
    key,
    hwid: "",
    firstBoundHwid: "",
    firstBoundAt: "",
    firstBoundIp: "",
    bindSeal: "",
    clientName: normalizeText(clientName) || "",
    used: false,
    blocked: false,
    expired: false,
    created: nowIso(),
    usedAt: "",
    usedBy: "",
    usedIp: "",
    blockedAt: "",
    blockedBy: "",
    blockReason: "",
    expiredAt: "",
    expiredBy: "",
    activationCount: 0,
    lastSeenAt: "",
    lastSeenIp: "",
    lastVersion: "",
    createdBy: issuedBy || "system"
  };
  db.licenses.unshift(license);
  await addLog(db, {
    type: "LICENSE_GENERATED",
    message: "A new license was generated",
    licenseKey: key,
    hwid: license.hwid,
    ip: ip || ""
  }, true, "NOWA LICENCJA WYGENEROWANA");
  writeDb(db);
  return { license };
}

async function buildLicensedJar(licenseKey, onProgress) {
  if (!PROJECT_ROOT || !fs.existsSync(PROJECT_ROOT)) {
    throw new Error("PROJECT_ROOT is not configured.");
  }

  const db = readDb();
  const license = db.licenses.find(entry => entry.key === normalizeKey(licenseKey));
  if (!license) {
    throw new Error("Nie znaleziono licencji dla builda.");
  }
  if (license.blocked) {
    throw new Error("Ta licencja jest zablokowana. Nie buduje jara.");
  }
  if (license.expired) {
    throw new Error("Ta licencja jest wygasla. Nie buduje jara.");
  }
  const gradleCmd = process.platform === "win32" ? "gradlew.bat" : "./gradlew";
  const resolvedProguardJar = resolveProguardJar();
  const args = ["packageReleaseHard", `-PembeddedLicenseKey=${licenseKey}`];
  const env = {
    ...process.env,
    BETTERHUD_EMBEDDED_LICENSE_KEY: licenseKey
  };
  if (resolvedProguardJar) {
    env.PROGUARD_JAR = resolvedProguardJar;
    args.push(`-PproguardJar=${resolvedProguardJar}`);
  }

  if (onProgress) {
    await onProgress(`Krok 3/3: buduje hard.jar dla klucza ${licenseKey}...`);
  }

  await new Promise((resolve, reject) => {
    const child = spawn(gradleCmd, args, {
      cwd: PROJECT_ROOT,
      env,
      shell: process.platform === "win32"
    });

    let stdout = "";
    let stderr = "";
    let lastSent = 0;

    const maybeSendProgress = async line => {
      if (!onProgress) {
        return;
      }
      const now = Date.now();
      if (now - lastSent < 1200) {
        return;
      }
      lastSent = now;
      await onProgress(line);
    };

    child.stdout.on("data", chunk => {
      stdout += chunk.toString();
      const lines = stdout.split(/\r?\n/);
      stdout = lines.pop() || "";
      for (const line of lines) {
        const trimmed = line.trim();
        if (!trimmed) {
          continue;
        }
        if (trimmed.startsWith("> Task")) {
          maybeSendProgress(trimmed).catch(() => {});
        } else if (trimmed.includes("BUILD SUCCESSFUL")) {
          maybeSendProgress("Gradle: BUILD SUCCESSFUL").catch(() => {});
        }
      }
    });

    child.stderr.on("data", chunk => {
      stderr += chunk.toString();
    });
    child.on("exit", code => {
      if (code === 0) {
        resolve();
        return;
      }
      reject(new Error(stderr || `Gradle exited with code ${code}`));
    });
  });

  const buildLibs = path.join(PROJECT_ROOT, "build", "libs");
  const hardJarPath = path.join(buildLibs, "better-hud-v3.219.21-hard.jar");
  const obfuscatedJarPath = path.join(buildLibs, "better-hud-v3.219.21-obf.jar");
  const normalJarPath = path.join(buildLibs, "better-hud-v3.219.21.jar");
  const jarPath = fs.existsSync(hardJarPath)
    ? hardJarPath
    : fs.existsSync(obfuscatedJarPath)
      ? obfuscatedJarPath
      : normalJarPath;

  if (!fs.existsSync(jarPath)) {
    throw new Error(`Build finished, but no jar was found in ${buildLibs}`);
  }

  const outputDir = path.join(process.cwd(), "generated-jars");
  fs.mkdirSync(outputDir, { recursive: true });
  const target = path.join(outputDir, `betterhud-${licenseKey}.jar`);
  fs.copyFileSync(jarPath, target);
  if (onProgress) {
    if (jarPath === hardJarPath) {
      await onProgress("Wybrany artefakt: hard.jar, licencja przypnie sie przy pierwszym poprawnym uruchomieniu.");
    } else if (jarPath === obfuscatedJarPath) {
      await onProgress("Wybrany artefakt: obf.jar, licencja przypnie sie przy pierwszym poprawnym uruchomieniu.");
    } else {
      await onProgress("Uwaga: hard.jar i obf.jar nie zostaly znalezione, zapisuje zwykly jar.");
    }
    await onProgress(`Koniec: plik zapisany w ${target}`);
  }
  return {
    ok: true,
    jarPath: target,
    sourceJar: path.basename(jarPath)
  };
}

function resolveProguardJar() {
  const candidates = [
    PROGUARD_JAR,
    path.join(PROJECT_ROOT, "build", "libs", "proguard-7.9.0", "lib", "proguard.jar"),
    path.join(PROJECT_ROOT, "proguard.jar")
  ].filter(Boolean);

  return candidates.find(candidate => fs.existsSync(candidate)) || "";
}

async function addLog(db, log, notify = false, webhookTitle = "") {
  const entry = {
    id: crypto.randomUUID(),
    created: nowIso(),
    ...log
  };
  db.logs.unshift(entry);
  db.logs = db.logs.slice(0, 500);
  if (notify) {
    await sendWebhook(webhookTitle, entry);
  }
}

function expireLicenseRecord(db, license, expiredBy, message, ip) {
  license.expired = true;
  license.expiredAt = nowIso();
  license.expiredBy = expiredBy || "ADMIN";
  license.blocked = false;
  license.blockedAt = "";
  license.blockedBy = "";
  license.blockReason = "";
  addLog(db, {
    type: "LICENSE_EXPIRED",
    message,
    licenseKey: license.key,
    hwid: license.hwid,
    ip: ip || ""
  }, true, "LICENCJA WYGASLA").catch(error => {
    console.error("Expire webhook/log error:", error.message);
  });
}

async function sendWebhook(title, entry) {
  if (!WEBHOOK_URL) {
    return;
  }
  const payload = {
    username: "BetterHud License Server",
    embeds: [
      {
        title,
        color: colorForType(entry.type),
        fields: [
          { name: "Klucz", value: entry.licenseKey || "-", inline: false },
          { name: "HWID", value: entry.hwid || "-", inline: false },
          { name: "IP", value: entry.ip || "-", inline: true },
          { name: "Typ", value: entry.type || "-", inline: true }
        ],
        description: entry.message || "",
        timestamp: entry.created
      }
    ]
  };

  try {
    await fetch(WEBHOOK_URL, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload)
    });
  } catch (error) {
    console.error("Webhook error:", error.message);
  }
}

function colorForType(type) {
  switch (type) {
    case "LICENSE_GENERATED": return 0x3498db;
    case "LICENSE_ACTIVATED": return 0x2ecc71;
    case "LICENSE_SHARED": return 0xe74c3c;
    case "UNKNOWN_LICENSE": return 0xf1c40f;
    case "BLOCKED_ATTEMPT": return 0x992d22;
    default: return 0x95a5a6;
  }
}

function createUniqueKey(db) {
  while (true) {
    const key = randomLicenseKey();
    if (!db.licenses.some(entry => entry.key === key)) {
      return key;
    }
  }
}

function randomLicenseKey() {
  const raw = crypto.randomBytes(8).toString("hex").toUpperCase();
  return raw.match(/.{1,4}/g).join("-");
}

function createBindingSeal(licenseKey, hwid, createdAt) {
  return crypto
    .createHash("sha256")
    .update(`${licenseKey}|${hwid}|${createdAt}|betterhud-lock-v2`, "utf8")
    .digest("hex")
    .toUpperCase();
}

function normalizeKey(value) {
  const normalized = normalizeText(value)?.toUpperCase() || "";
  return normalized.replace(/[^A-Z0-9-]/g, "");
}

function normalizeText(value) {
  if (typeof value !== "string") {
    return "";
  }
  return value.trim();
}

function isValidComputerFingerprint(value) {
  return /^[A-F0-9]{64}$/i.test(value || "");
}

function nowIso() {
  return new Date().toISOString();
}

function getIp(req) {
  return req.headers["x-forwarded-for"]?.split(",")[0]?.trim() || req.socket.remoteAddress || "";
}
