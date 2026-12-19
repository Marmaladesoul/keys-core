#!/usr/bin/env bash
#
# Scenario: the AutoFill lookup (`service`, `search_by_service` on the
# seam) offers an entry only for its own site, judged by the Public
# Suffix List, and still finds entries whose stored URL has no scheme.
#
# What's proven, after a close+reopen from disk (mirror nuked → fresh
# ingest), so the matching runs on what a real client re-ingests:
#
#   1. Hosted tenants are separate sites: a page on one `*.github.io` or
#      `*.pages.dev` tenant is not offered another tenant's entry, and a
#      second-level ccTLD suffix (`com.vn`) doesn't join two shops.
#   2. IP literals match exactly: a `10.0.1.1` entry is not offered on a
#      `192.168.1.1` page (both end in `.1.1`).
#   3. No unanchored substring match: `pal.com` is not offered PayPal's
#      entry, nor `my-service-marker` an entry whose URL merely contains
#      it. A `mailto:` URL names no site.
#   4. Web and non-web URLs never match each other: an app URL
#      (`androidapp://com.squareup.cash`) is not offered on the web host
#      its package name spells, nor a web entry to an `androidapp://`
#      identifier, and an opaque non-web host (`foo://1.1`) is no site
#      an IP entry falls under. An app entry is found under its own
#      scheme and host (`androidapp://<package>`, the identifier an
#      Android client passes) and never by the bare package name.
#   5. Same site means the same registrable domain: an S3 bucket's
#      entry is not offered on `console.amazonaws.com`, and the tenant
#      `www.github.io` keeps its `www.` (it is not `github.io`).
#   6. A stored URL with no scheme (`example.net/login`) is read as a
#      bare host, so its own site and subdomains still find it, and a
#      look-alike host does not.
#   7. The ordinary cases keep working: subdomain ↔ apex, `www.`,
#      tenant subdomain → tenant, and a `host:port` identifier.

set -euo pipefail

KEYHOLE="${CARGO_TARGET_DIR:-$(cd "$(dirname "$0")/../.." && pwd)/target}/debug/keyhole"
export KEYHOLE_PASSWORD="keyhole-scenario-pw"

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
VAULT="$TMP/scenario.kdbx"

"$KEYHOLE" create "$VAULT" >/dev/null

# title | stored URL
ENTRIES=(
    "AliceGh|https://alice.github.io/login"
    "BobGh|https://bob.github.io/"
    "AlicePages|https://alice.pages.dev"
    "BobPages|https://bob.pages.dev"
    "ShopA|https://shop-a.com.vn/account"
    "ShopB|https://shop-b.com.vn/"
    "Router10|http://10.0.1.1/admin"
    "PayPal|https://www.paypal.com/signin"
    "Bare|example.net/login"
    "Google|https://google.com"
    "Marker|notes-about-my-service-marker-here"
    "SupportMail|mailto:help@paypal.com"
    "BankApp|androidapp://com.mybank.app"
    "CashApp|androidapp://com.squareup.cash"
    "Bucket|https://mybucket.s3.amazonaws.com"
    "WwwGh|https://www.github.io"
)

for e in "${ENTRIES[@]}"; do
    IFS='|' read -r title url <<<"$e"
    "$KEYHOLE" create-entry "$VAULT" "$title" --username u >/dev/null
    uuid="$("$KEYHOLE" list "$VAULT" | awk -v t="$title" '$2 == t && !seen++ {print $1}')"
    [ -n "$uuid" ] || { echo "FAIL: could not find $title"; exit 1; }
    "$KEYHOLE" update-entry "$VAULT" "$uuid" --url "$url" >/dev/null
done

rm -rf "$VAULT.mirror"

# The titles `service` returns for an identifier, space-separated, in
# rank order. Full-read (never grep -q / head — an early-closed pipe
# SIGPIPEs keyhole and pipefail misreads it; see DESIGN.md).
titles() {
    "$KEYHOLE" service "$VAULT" "$1" | awk 'NF >= 2 && $1 ~ /-/ {printf "%s%s", sep, $2; sep = " "}'
}

# identifier | exact titles expected, in rank order (empty = none)
CASES=(
    "https://alice.github.io/login|AliceGh"
    "https://docs.alice.github.io/|AliceGh"
    "https://bob.github.io|BobGh"
    "github.io|"
    "https://alice.pages.dev|AlicePages"
    "https://shop-a.com.vn|ShopA"
    "http://192.168.1.1/|"
    "http://10.0.1.1:8080/|Router10"
    "pal.com|"
    "paypal.com|PayPal"
    "https://example.net/|Bare"
    "https://accounts.example.net/signin|Bare"
    "notexample.net|"
    "accounts.google.com|Google"
    "google.com:443|Google"
    "my-service-marker|"
    "https://mybank.app/|"
    "https://com.squareup.cash/|"
    "androidapp://com.squareup.cash|CashApp"
    "androidapp://www.com.squareup.cash|"
    "androidapp://com.mybank.app|BankApp"
    "com.mybank.app|"
    "androidapp://login.paypal.com|"
    "foo://1.1|"
    "https://console.amazonaws.com|"
    "https://mybucket.s3.amazonaws.com/x|Bucket"
    "https://www.github.io/login|WwwGh"
)

for c in "${CASES[@]}"; do
    IFS='|' read -r ident want <<<"$c"
    got="$(titles "$ident")"
    [ "$got" = "$want" ] || { echo "FAIL: service($ident) = '$got', want '$want'"; exit 1; }
done

echo "PASS: AutoFill lookup offers each entry only on its own PSL site and URL kind, matches IPs exactly, has no substring tier, and still finds scheme-less URLs"
