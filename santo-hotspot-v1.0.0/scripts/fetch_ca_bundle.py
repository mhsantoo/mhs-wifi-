#!/usr/bin/env python3
"""Fetch authentic Root CA PEM certificates and generate include/secrets_ca.h.

Requires internet access on your build machine (or an installed `certifi` package).
Targets:
  - GOOGLE_ROOT_CA_PEM   : GTS Root R1, GTS Root R4 & GlobalSign Root CA (Firebase / Google)
  - TELEGRAM_ROOT_CA_PEM : Go Daddy Root CA G2, DigiCert Global Root G2 & ISRG Root X1 (Telegram API)

Note: Only public Root CAs from `certifi` or curl.se / Mozilla NSS CA store are embedded,
validated via X.509 Subject/CN/OU, BasicConstraints (CA=True), self-signed signature,
and validity period — never private keys or service account JSONs.
"""
from datetime import datetime, timezone
import pathlib
import re
import sys
import urllib.request

ROOT = pathlib.Path(__file__).resolve().parent.parent
OUT = ROOT / "include" / "secrets_ca.h"

GOOGLE_LABELS = ["GTS Root R1", "GTS Root R4", "GlobalSign Root CA"]
TELEGRAM_LABELS = [
    "Go Daddy Root Certificate Authority - G2",
    "DigiCert Global Root G2",
    "ISRG Root X1",
]


def load_ca_text():
    try:
        import certifi
        ca_path = pathlib.Path(certifi.where())
        ver = getattr(certifi, "__version__", "unknown")
        print(f"[CA] Using certifi {ver} bundle: {ca_path}")
        return ca_path.read_text(encoding="utf-8"), f"certifi {ver}"
    except ImportError:
        url = "https://curl.se/ca/cacert.pem"
        print(f"[CA] Fetching Mozilla CA bundle from {url} ...")
        with urllib.request.urlopen(url, timeout=20) as resp:
            return resp.read().decode("utf-8"), url


def _normalize_pem(body):
    lines = [ln.strip() for ln in body.splitlines() if ln.strip()]
    return (
        "-----BEGIN CERTIFICATE-----\n"
        + "\n".join(lines)
        + "\n-----END CERTIFICATE-----\n"
    )


def _header_matches(header, labels):
    """Inspect the ENTIRE comment header preceding a certificate block."""
    hdr_lower = header.lower()
    return any(lbl.lower() in hdr_lower for lbl in labels)


def _x509_matches(cns, ous, labels):
    """Match exact CN/OU identity (or R-series prefix such as 'GlobalSign Root CA - R3')."""
    norm_labels = [lbl.strip().lower() for lbl in labels]
    candidates = [v.strip().lower() for v in (cns + ous)]
    for lbl in norm_labels:
        for val in candidates:
            if val == lbl or val.startswith(lbl + " -"):
                return True
    return False


def _verify_and_describe_cert(pem, labels, header, now):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes

    cert = x509.load_pem_x509_certificate(pem.encode("utf-8"))
    cns = [a.value for a in cert.subject.get_attributes_for_oid(x509.NameOID.COMMON_NAME)]
    ous = [a.value for a in cert.subject.get_attributes_for_oid(x509.NameOID.ORGANIZATIONAL_UNIT_NAME)]
    subject_str = cert.subject.rfc4514_string()
    hdr_match = _header_matches(header, labels)

    if not _x509_matches(cns, ous, labels):
        if hdr_match:
            print(
                f"[CA] SKIP: Header matched label but X.509 CN/OU did not: "
                f"CN={cns} OU={ous} Subject={subject_str}",
                file=sys.stderr,
            )
        return None

    try:
        bc = cert.extensions.get_extension_for_class(x509.BasicConstraints).value
    except x509.ExtensionNotFound:
        print(f"[CA] REJECT: Missing BasicConstraints on {subject_str}", file=sys.stderr)
        return None
    if not bc.ca:
        print(f"[CA] REJECT: BasicConstraints CA=False on {subject_str}", file=sys.stderr)
        return None
    if cert.subject != cert.issuer:
        print(f"[CA] REJECT: Not self-signed (subject != issuer): {subject_str}", file=sys.stderr)
        return None

    nb = getattr(cert, "not_valid_before_utc", cert.not_valid_before.replace(tzinfo=timezone.utc))
    na = getattr(cert, "not_valid_after_utc", cert.not_valid_after.replace(tzinfo=timezone.utc))
    if not (nb <= now <= na):
        print(
            f"[CA] REJECT: Not valid at {now.isoformat()} "
            f"({nb.isoformat()} .. {na.isoformat()}): {subject_str}",
            file=sys.stderr,
        )
        return None

    try:
        cert.verify_directly_issued_by(cert)
    except Exception as exc:
        print(f"[CA] REJECT: Invalid self-signed signature on {subject_str}: {exc}", file=sys.stderr)
        return None

    fp_sha256 = cert.fingerprint(hashes.SHA256()).hex(":").upper()
    return {
        "pem": pem,
        "cn": ", ".join(cns),
        "ou": ", ".join(ous),
        "subject": subject_str,
        "is_ca": bc.ca,
        "self_signed": True,
        "not_before": nb.isoformat(),
        "not_after": na.isoformat(),
        "sha256": fp_sha256,
        "header_matched": hdr_match,
        "x509_matched": True,
    }


def extract_cert_records(bundle_text, labels):
    """Extract and validate matching Root CA certificates using full comment headers
    and X.509 Subject/CN/OU inspection when `cryptography` is installed."""
    if "PRIVATE KEY" in bundle_text.upper():
        raise ValueError("Refusing to process bundle containing PRIVATE KEY material.")

    try:
        import cryptography  # noqa: F401
        has_crypto = True
    except ImportError:
        has_crypto = False

    now = datetime.now(timezone.utc)
    records = []
    seen_ids = set()

    parts = bundle_text.split("-----BEGIN CERTIFICATE-----")
    for idx in range(1, len(parts)):
        header = parts[idx - 1].rsplit("-----END CERTIFICATE-----", 1)[-1]
        if "-----END CERTIFICATE-----" not in parts[idx]:
            raise ValueError(f"Malformed PEM block #{idx}: missing END CERTIFICATE marker.")
        body = parts[idx].split("-----END CERTIFICATE-----", 1)[0]
        pem = _normalize_pem(body)
        if "PRIVATE KEY" in pem.upper():
            raise ValueError(f"Unexpected PRIVATE KEY inside certificate block #{idx}.")

        if has_crypto:
            rec = _verify_and_describe_cert(pem, labels, header, now)
            if rec is None:
                continue
            dedup_key = rec["sha256"]
        else:
            if not _header_matches(header, labels):
                continue
            lbl_m = re.search(r'^#\s*Label:\s*"?([^"\n]+)"?', header, re.M)
            rec = {
                "pem": pem,
                "cn": lbl_m.group(1) if lbl_m else "unknown",
                "ou": "",
                "subject": "",
                "is_ca": None,
                "self_signed": None,
                "not_before": "",
                "not_after": "",
                "sha256": "",
                "header_matched": True,
                "x509_matched": False,
            }
            dedup_key = pem

        if dedup_key in seen_ids:
            continue
        seen_ids.add(dedup_key)
        records.append(rec)

    return records


def extract_certs(bundle_text, labels):
    """Return concatenated PEM string of validated Root CA certificates matching labels."""
    return "".join(rec["pem"] for rec in extract_cert_records(bundle_text, labels))


def _format_summary_comments(records):
    lines = []
    for rec in records:
        label = rec["ou"] if rec["ou"] and rec["ou"] not in rec["cn"] else rec["cn"]
        if rec["subject"]:
            lines.append(
                f" *   - {label} | {rec['not_before'][:10]}..{rec['not_after'][:10]} | SHA-256: {rec['sha256']}"
            )
        else:
            lines.append(f" *   - {label}")
    return "\n".join(lines)


def main():
    bundle, source_desc = load_ca_text()
    google_recs = extract_cert_records(bundle, GOOGLE_LABELS)
    telegram_recs = extract_cert_records(bundle, TELEGRAM_LABELS)

    if not google_recs or not telegram_recs:
        print("[CA] ERROR: Could not match expected Root CAs in bundle.", file=sys.stderr)
        sys.exit(1)

    google_pem = "".join(r["pem"] for r in google_recs)
    telegram_pem = "".join(r["pem"] for r in telegram_recs)

    google_ids = " | ".join(f"{r['cn']} {r['ou']}" for r in google_recs).lower()
    for req in ("gts root r1", "gts root r4"):
        if req not in google_ids:
            print(f"[CA] ERROR: Required Google Root CA missing: {req}", file=sys.stderr)
            sys.exit(1)

    for grp_name, pem in (("GOOGLE_ROOT_CA_PEM", google_pem), ("TELEGRAM_ROOT_CA_PEM", telegram_pem)):
        if "PRIVATE KEY" in pem.upper() or "SERVICE_ACCOUNT" in pem.upper():
            print(f"[CA] ERROR: Forbidden secret material detected in {grp_name}.", file=sys.stderr)
            sys.exit(1)

    content = f"""#pragma once
/**
 * Auto-generated by scripts/fetch_ca_bundle.py — DO NOT commit private keys or
 * Firebase Service Account JSONs here. Only public Root CA certificates belong here.
 *
 * Source bundle: {source_desc}
 *
 * GOOGLE_ROOT_CA_PEM ({len(google_recs)} Root CAs):
{_format_summary_comments(google_recs)}
 *
 * TELEGRAM_ROOT_CA_PEM ({len(telegram_recs)} Root CAs):
{_format_summary_comments(telegram_recs)}
 */

#ifndef GOOGLE_ROOT_CA_PEM
static constexpr const char* GOOGLE_ROOT_CA_PEM = R"PEM({google_pem})PEM";
#endif

#ifndef TELEGRAM_ROOT_CA_PEM
static constexpr const char* TELEGRAM_ROOT_CA_PEM = R"PEM({telegram_pem})PEM";
#endif

#if (TLS_ALLOW_INSECURE_DEV == 0)
// Fail-closed TLS enforced: runtime HTTPS clients verify certificates against the
// public Root CA PEM bundles above.
#endif
"""
    OUT.write_text(content, encoding="utf-8")
    print(
        f"[CA] Wrote {OUT} "
        f"(Google={len(google_recs)} certs / {len(google_pem)} B, "
        f"Telegram={len(telegram_recs)} certs / {len(telegram_pem)} B)"
    )
    for grp, recs in (("GOOGLE", google_recs), ("TELEGRAM", telegram_recs)):
        for r in recs:
            print(
                f"  [{grp}] CN={r['cn']!r} OU={r['ou']!r} "
                f"CA={r['is_ca']} SelfSigned={r['self_signed']} "
                f"HeaderMatch={r['header_matched']} X509Match={r['x509_matched']} "
                f"Valid={r['not_before'][:10]}..{r['not_after'][:10]} "
                f"SHA256={r['sha256']}"
            )


if __name__ == "__main__":
    main()
