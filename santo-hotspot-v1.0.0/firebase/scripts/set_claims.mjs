#!/usr/bin/env node
/**
 * SANTO HOTSPOT v1.0.0 — Assign Firebase Auth custom claims.
 * Run ONLY on a trusted operator machine with a private Service Account JSON.
 * NEVER embed the Service Account JSON inside firmware, LittleFS, or web files.
 *
 * Usage:
 *   export GOOGLE_APPLICATION_CREDENTIALS=/path/to/serviceAccountKey.json
 *   node set_claims.mjs --uid <FIREBASE_UID> --admin
 *   node set_claims.mjs --uid <FIREBASE_UID> --device SNT-1A2B3C4D5E6F
 */
import { initializeApp, applicationDefault } from "firebase-admin/app";
import { getAuth } from "firebase-admin/auth";

const args = process.argv.slice(2);
const uidIdx = args.indexOf("--uid");
const devIdx = args.indexOf("--device");
const isAdmin = args.includes("--admin");

if (uidIdx === -1 || !args[uidIdx + 1]) {
  console.error("Usage: node set_claims.mjs --uid <UID> (--admin | --device <SNT-...>)");
  process.exit(1);
}

const uid = args[uidIdx + 1];
let claims = null;

if (isAdmin && devIdx !== -1) {
  console.error("Specify either --admin or --device, not both.");
  process.exit(1);
} else if (isAdmin) {
  claims = { admin: true };
} else if (devIdx !== -1 && args[devIdx + 1]) {
  const deviceId = args[devIdx + 1].trim();
  if (!/^SNT-[0-9A-F]{12}$/i.test(deviceId)) {
    console.error("Invalid deviceId format. Expected SNT-XXXXXXXXXXXX (12 hex chars).");
    process.exit(1);
  }
  claims = { deviceId: deviceId.toUpperCase() };
} else {
  console.error("Must specify either --admin or --device <SNT-...>.");
  process.exit(1);
}

initializeApp({ credential: applicationDefault() });

try {
  await getAuth().setCustomUserClaims(uid, claims);
  const user = await getAuth().getUser(uid);
  console.log(`Updated claims for ${user.email || uid}:`, user.customClaims);
} catch (err) {
  console.error("Failed to set custom claims:", err);
  process.exit(1);
}
