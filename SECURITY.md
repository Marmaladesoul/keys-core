# Security Policy

`keys-core` is the cryptographic and synchronisation core of the **Keys**
password manager — it handles credential material, the vault encryption
seam, and device-to-device sync. We take security reports seriously and
appreciate the work of the security community in keeping users safe.

## Reporting a Vulnerability

Please report security vulnerabilities **privately** — do not open public
GitHub issues, pull requests, or discussions for security bugs.

You have two options:

1. **GitHub Private Vulnerability Reporting** — use the
   ["Report a vulnerability"](https://github.com/Marmaladesoul/keys-core/security/advisories/new)
   button on this repository's Security tab. This is the preferred
   channel: it keeps the report and discussion private until disclosure
   and provides structured triage.
2. **Email** — send details to **security@marmaladesoul.com**.

## What to include

- A clear description of the vulnerability and its security impact
- Steps to reproduce — a proof-of-concept or a failing `keyhole` scenario
  is ideal
- The affected component (`keys-engine`, `keys-ffi`, `keys-sync`,
  `keys-pairing`, `keys-account`, `keys-iroh-sync`) and the version / commit
- Your preferred disclosure timeline (default: 90 days)

Please use **synthetic test vaults only** in any proof-of-concept — never
attach a real vault or real credentials.

## What to expect

- **Acknowledgement within 7 days** of receipt.
- A rough remediation timeline within 14 days.
- Credit in the release notes (or anonymously, if you prefer).
- Coordinated disclosure — we'll agree the public-announcement timing with
  you, with a default window of 90 days.

## Scope

In scope — the code in *this* repository:

- `keys-engine` — vault model, ingest/serialise, reconcile, key-provider seam
- `keys-ffi` — the uniffi FFI facade and bridge layer
- `keys-sync` — the per-vault sync lifecycle and the fleet document's reads and writes
- `keys-pairing` — code-authenticated pairing, the account and device key sets, and sealing to devices
- `keys-account` — account identity, enrolment, the fleet document, device removal, Lost or Stolen, the recovery code and the disaster-recovery backup
- `keys-iroh-sync` — the iroh-based sync transport
- the protocol models under `formal/`

Examples of in-scope issues: memory-safety defects; incorrect or weakened
cryptographic use; secret material leaking into logs, errors, or
serialised output; authentication or capability bypass in sync; parsing
flaws that panic or corrupt memory on attacker-controlled input;
algorithmic-complexity denial-of-service with a concrete proof-of-concept.

Out of scope:

- **The Keys client applications** — these live in separate repositories
  with their own channels. Platform secure-storage handling and app-level
  key handling belong there, not here.
- **Third-party dependencies** (e.g. `iroh`, `keepass-core`, `rusqlite`) —
  report these upstream. If a dependency flaw is reachable *specifically
  because of how `keys-core` uses it*, we do want to hear about that.
- Reports without a plausible security impact (e.g. theoretical issues
  with no proof-of-concept), social engineering, and physical attacks.

## Threat model

The crown jewels are **vault contents**: usernames, passwords, notes, attachments. Sync has no server of ours and no account with us. An account's devices reach each other directly, or through a relay that forwards encrypted bytes, and share signed, encrypted documents over [iroh](https://iroh.computer). By default the relays and the discovery service (DNS and pkarr) are n0's public ones, and a client can name its own relays. This section says, in plain terms, what sync protects, against whom, what it leaves visible, and why it is built the way it is. [`KNOWN-SECURITY-LIMITATIONS.md`](KNOWN-SECURITY-LIMITATIONS.md) has the detailed trade-offs, and [`formal/README.md`](formal/README.md) what the protocol models prove.

### How vault contents are protected

Vault contents rest on the first of three layers. The other two protect the keys and the channel around it:

1. **KDBX.** A vault travels and rests only as KDBX (KeePass) ciphertext, through `keepass-core`. Only a vault with a keyfile syncs: `keys-sync` publishes, shares and indexes none that the client says opens without one. The keyfile's key goes into the standard KDBX composite key beside the master password, so with a random keyfile (every re-key mints one) a copy of the ciphertext can't be attacked by guessing the password. A keyfile the user picked is only as strong as that file until the vault's first re-key. The core takes the client's word that the vault's file uses its keyfile, and a copy an earlier version published without one stays until a newer copy replaces it (section 5 of `KNOWN-SECURITY-LIMITATIONS.md`).
2. **Sealing to member devices.** A vault's keyfile, and a random key its master password is sealed under, reach each device the user made a member of that vault, sealed together to that device's own key: HPKE (RFC 9180) base mode with the X-Wing KEM (X25519 + ML-KEM-768), HKDF-SHA256 and AES-256-GCM, bound to the vault, its epoch and document, the sealer and the recipient. The account signs a commitment to each epoch's keyfile, and a device takes only a keyfile that matches it. The password's key counts only with a proof that whoever made it held both the vault's keyfile and its document's write secret: the account's signature alone, which every device of the account can make, isn't enough.
3. **The transport.** Every connection is QUIC with TLS 1.3, authenticated to each end's endpoint key. Nothing secret relies on this layer alone: what it carries is already KDBX ciphertext, sealed values, or the inside of a pairing session with keys of its own.

**The master password travels to the vault's member devices, and to no others.** It is kept in the account's fleet document, sealed under that random key and padded to one length, so a device the user switches a vault on for opens it without being told the password. Opening it needs the member's own key behind the app's unlock. The key is not made from the keyfile, so holding the keyfile neither opens the password nor tests a guess at it, and a re-key makes a new one. A device that has told the account it had the vault isn't given the password when the vault is switched on there again: its user must type it (section 5 of `KNOWN-SECURITY-LIMITATIONS.md` lists what that leaves). The only other place the password leaves a device is the disaster-recovery backup (below).

Changing the password on one member device changes it for all of them: the new one goes into the account's fleet document sealed the same way, and each member then changes its own copy of the vault. It is no way to take the vault back from a device, which gets the new password like any other member; removing the device, or re-keying the vault without it, is.

The account's own **fleet document** (its devices, its vaults, each vault's sealed secrets, its settings and its People) protects itself the same way. Every value in it is sealed under a fleet key that is never stored in the sync store, and is a statement signed by the device that wrote it, whose enrolment the account identity key signed. The account identity key itself is on every device paired into the account, behind the app's unlock.

### Who it protects against

Anyone who can see or change the traffic or the documents but holds none of an enrolled device's keys: an on-path observer, the relay or discovery operator, anyone who learns a document's id or obtains its write ticket, anyone who copies a device's sync store without its platform secure storage (from a backup, say, or another user account on the machine), and anyone who steals a vault file.

**They can't read** the contents of a vault that has a random keyfile (point 1 above covers the exceptions), its keyfile, master passwords, or anything in the fleet document.

**They can't forge.** A device's statements are signed, the list of devices comes from enrolments the account identity key signed, and a keyfile counts only under the account's commitment. So they can't add a device, write as one, swap a contact's pinned key or plant a keyfile. Who a contact is rests on the device that verified them, too: its own signature is on their keys, it counts only while that device is in the account, and a contact's id is made from their keys.

**They can't pair without the code.** Pairing is a PAKE (CPace on ristretto255, with an X-Wing key exchange folded in), so the six-digit code never crosses the wire, and a recorded pairing gives no offline test of it. A run allows one guess and spends its code, whatever its outcome. A code lasts five minutes at most, and each side's sheet allows three runs, each on a fresh code. A code that leaks after its run gives nothing away.

**What they can see** is metadata:

- The relay and discovery operators see which endpoints talk, when, how much and from which IP addresses. Each device uses one endpoint key, and one document author, across all of its documents, so its activity can be linked.
- Anyone holding a vault document's id can fetch what it holds: the KDBX ciphertext itself (with its unencrypted KDBX header), and each device's signed head record in the clear (that device's signing public key, a sequence number, and the copy's content hash and size), as well as the entries' authors, sizes and save times. For the fleet document they see how many entries each author wrote, and their sizes and times, but nothing inside them.
- On the local network, while a pairing sheet is open, a device advertises its name, its endpoint id, its relay, its kind and whether it is set up.

**What they can do** is deny service: drop, delay or withhold traffic and documents. Someone with a copy of a device's sync store can also hide that device's own entries, or roll them back, for a reader that kept no record of them. That is suppression, not forgery. Sections 1, 4 and 5 of `KNOWN-SECURITY-LIMITATIONS.md` give the detail.

**A stolen, locked device** sits between these and the cases below. Its platform secure storage gives, after the device's first unlock, its signing and relay keys, the fleet key and its document tickets (by design, so an unattended device can keep syncing). So whoever holds it can read the fleet document (device and vault names, and the People index), write as that device, and hide or delay entries. They can't open a vault or act as the account without the app's unlock: the vault keys, the keyfiles and the account keys are behind it.

### What it doesn't protect against

- **An unlocked device, or malware on one.** It has the open vaults. No end-to-end design survives a compromised endpoint.
- **A compromised enrolled device, until it is removed.** It holds the account identity key and can sign as the account. *Remove Device* re-keys each vault the fleet document shows the device may hold, and moves the account to a new fleet document under a new fleet key. It does not replace the account identity key, so it trusts the removed device not to misuse it; where that is in doubt, the procedure is *Lost or Stolen*, which also replaces the account's keys. Run with the recovery code, Lost or Stolen is authorised by the recovery key, which no device holds. Run without the code, it is signed by the old identity key, and the lost device can race it until the code is entered. Section 5 of `KNOWN-SECURITY-LIMITATIONS.md` lists what removal leaves behind, including a vault the removed device synced without taking part in, and the old document, which stays served for a time.
- **A member that leaks what it has read.** Removing a device stops it reading anything new after its vaults are re-keyed. It can't take back what was already read.
- **Someone with the backup file and the recovery code.** The backup holds each of the user's own vaults that the device writing it holds (not one that is only on another device), with its keyfile and master password, sealed so that only the 128-bit recovery code opens it. Together, the two open every vault in it: the recovery code is the account's master secret, and must be kept like one.
- **Coerced unlock, and side channels** in the operating system or hardware.
- **A compromised build** of Keys or of a dependency.

### Post-quantum status

Anything sealed to stay secret for years uses X-Wing now: vault secrets sealed to devices, the fleet key's handover, pairing and the backup. So a recording made today can't be opened later by an attacker who can compute discrete logarithms. The recovery key is SLH-DSA-SHA2-128s (FIPS 205). The account identity key and every device's signing key are composite: ML-DSA-65 (FIPS 204) and Ed25519 together, and a signature verifies only when both halves do, so forging one needs both broken. A device's transport endpoint and sync author are still Ed25519 keys, and so is a document's write ticket (a secret behind a public id), so such an attacker could pose as an endpoint or write entries to a document, though a record still counts only under a composite signature. Nothing about the keyfile's confidentiality rests on them. One live gap: an attacker who can compute discrete logarithms *during* a pairing can learn its code from the typing side's tag (section 6 of `KNOWN-SECURITY-LIMITATIONS.md`).

### Why it isn't simpler

One shared key that every device holds would need far less code. What the rest buys:

- **Removal that moves the account on.** A removed device keeps everything it was ever given, so removing it re-keys the vaults it could open and moves the account to a new fleet document under a new key. That needs epochs, sealing to each device, and successor records.
- **Recovery from a lost device.** The recovery code, held offline by its owner, authorises replacing the account's keys, and outranks a replacement the lost device signs. It can't reach a device that has already followed the lost device to another document; that one is paired again.
- **Pairing with no server.** Two devices that have never met authenticate each other with nothing but a short code, which needs a PAKE.
- **Syncing while locked, without reading.** Each device has two encryption keys: one a locked device can use to keep relaying ciphertext, and one behind the app's unlock that opens vaults.
- **Recovery when every device is gone.** A backup file sealed to the account's backup key opens only with the recovery code.

The primitives are standard, or current IETF and NIST designs, mostly from RustCrypto and dalek crates: `aes-gcm`, `hmac`, `sha2`, `curve25519-dalek`, `ed25519-dalek`, `hpke`, `x-wing` (with ML-KEM-768), `ml-dsa` and `slh-dsa`. Several of the post-quantum ones are pre-1.0 and, as far as we know, have not been independently audited. Written in this repository: CPace, to the CFRG draft and pinned by its test vectors; a small HKDF over `hmac`; and the composite-signature combiner (ML-DSA-65 + Ed25519, after RFC 10073), which the account's and devices' signing keys use. How the pieces are put together is this project's own work. The protocol models below check that composition's logic; they don't check the code.

### Assurance

- **Protocol models.** [ProVerif](https://proverif.inria.fr/) models of pairing, sealing vault secrets, device removal with Lost or Stolen, and the backup. CI re-runs them weekly, and whenever the models, `keys-pairing`, or `keys-account`'s fleet and backup code change. [`formal/README.md`](formal/README.md) lists what is proven and what is assumed. Nothing yet checks that the Rust matches the models; review does that.
- **Code-level checks.** Published test vectors (the CPace draft's, X-Wing's), adversarial `keyhole` scenarios, fuzz targets under `fuzz/`, and pre-merge code review.
- **No independent third-party audit has been done yet.**

### What `keys-core` is responsible for

`keys-core` is responsible for:

- parsing and serialising vaults correctly (including resisting malicious
  input);
- applying KDBX cryptographic primitives correctly;
- mediating the key-provider seam without retaining secrets;
- not leaking secrets via logging, error messages, or debug output.

It is **not** responsible for platform key storage (the caller's job) or
for protecting against an already-compromised host or process.

## Safe harbour

We will not pursue or support legal action against researchers who act in
good faith — testing only against their **own** accounts and synthetic
vaults, avoiding privacy violations and data destruction, and giving us
reasonable time to respond before public disclosure. If you are unsure
whether an action is authorised, ask first at the contact above.
