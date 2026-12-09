# Formal models

Machine-checked symbolic models of this workspace's protocols, written for [ProVerif](https://proverif.inria.fr/). There are four suites: the code-authenticated pairing protocol of the `keys-pairing` crate (protocol version 2), under `pairing/`; a vault's secrets sealed from one of an account's devices to another (`keys-pairing`'s `vault_seal`, `keys-account`'s vault secrets records and the keyfile commitment in a vault's epoch), under `vault-secrets/`; and removing a device from an account (`keys-account`'s `fleet::removal` and `fleet::successor`), Lost or Stolen, which also replaces the account's keys (`fleet::lost_or_stolen`, `fleet::replacement`), and taking up a re-key with its move proof (`keys-sync`'s take-up), under `removal/`; and the disaster-recovery backup (`keys-pairing`'s `backup`, `keys-account`'s `backup`), under `backup/`. The models are written from the protocols' definitions and stand on their own. CI re-runs the proofs whenever the models or those crates' sources change. Nothing checks that the Rust code conforms to the model: keeping the two in step is the job of review, and where they disagree, one of them has a bug.

A symbolic model treats cryptography as perfect and asks whether the protocol's logic holds against an attacker who controls the network. It finds and rules out logical attacks: relays, replays, reflections, mix-ups between runs, kinds and roles, misbound identities. It says nothing about the strength of a primitive, about side channels, or about whether the Rust code matches the model. Those need other tools.

## Running

```sh
formal/run.sh
```

`run.sh` takes ProVerif from `$PROVERIF`, or `proverif` on `PATH`. It runs every model of every suite in every configuration listed in that suite's `expected.txt` and compares each query's result with the one the file declares. It exits non-zero if any query differs: one expected to hold that doesn't, an attack witness expected to fail that doesn't, a query ProVerif can't decide, a missing or extra query, or a ProVerif error. It also refuses a manifest that is missing or empty, that repeats a run, that lists a run with no expected results, or that leaves out any model of a suite under any of the suite's transports, and a model that doesn't name exactly one of its suite's worlds.

The models were written against ProVerif 2.05. The runs are independent and go in parallel (`JOBS`, by default one per CPU). The pairing suite is 36 runs and the heaviest of the three: with the KEM folded in, its largest models take a minute or two each where version 1's took seconds. On a four-core CI runner the three suites take about six minutes together (about 21 CPU-minutes), and no model needs more than 4 GB. The vault secrets suite is 11 runs and the removal suite 23; each run takes under a second and about 30 MB, in every world.

To run one model by hand, from `formal/pairing/`:

```sh
proverif -lib primitives.pvl -lib transport-claimed.pvl -lib binding-current.pvl -lib protocol.pvl agreement.pv
```

## The pairing protocol, as modelled

Two roles. The displaying side (D) made up a six-digit code and shows it; the typing side (T) is told the code by a person and types it. The model follows protocol version 2 of `keys-pairing`, which folds an X-Wing key exchange (X25519 + ML-KEM-768) into CPace.

```text
typing (T)                                     displaying (D)
Hello   { version, kind, nonce_T, ek_T }   -->
                                           <--  Share   { nonce_D, Y_D, ct_D }
Reply   { Y_T, tag_T }                     -->
                                           <--  Confirm { tag_D }
```

- The exchange is CPace with D as initiator. The code is the password. The channel identifier CI binds the version, the kind (device or Person) and the two endpoint ids in their roles; each side uses its own endpoint id and the one its transport reports for the peer. The session id is both nonces. The generator is hashed from (code, CI, sid), each share is the generator raised to a fresh scalar, and the intermediate key ISK is a hash over sid, the Diffie-Hellman value, both shares and both ADs.
- T makes a fresh X-Wing key pair for each run and sends its encapsulation key `ek_T` in the Hello; D encapsulates to it and sends the ciphertext `ct_D` in the Share. `ct_D` is D's AD and `ek_T` is T's, for both kinds, so ISK covers both. ISK′, a KDF of ISK and the X-Wing shared secret, is what everything after is derived from. Nothing about an account travels before the code is proved.
- Each side's confirmation tag is an HMAC, keyed from ISK′, over its own share and AD. D checks T's tag before sending its own. T holds a session only after checking D's.
- The session has one AEAD key per direction, derived from ISK′, and numbered frames. D may not send until it has opened a frame from T.

Three payload flows run over the session:

- **Device pairing, trusted device displays.** The new device (T) sends its public keys and author id; the trusted device (D) enrols them under the endpoint id it ran the exchange with (the session's peer, never anything in the frame), signing the enrolment with the account identity key and publishing it, as writing it into the fleet document does, and sends the bundle: the account identity and encryption private keys, the recovery public key, the fleet ticket, the fleet key and the enrolment. The new device installs the bundle only if the enrolment, checked against the bundle's account, certifies its own keys at its own endpoint. The implementation's bundle also carries the account's backup key record (the backup public key with the recovery key's signature over it, and the account replacements since), which the new device takes only if it checks out under the bundle's recovery key; the model leaves it out, since it holds no secret and its authenticity rests on the recovery key's signature, not on the pairing.
- **Device pairing, new device displays.** The trusted device (T) must speak first, so it sends a fixed opening frame; the new device (D) sends its public keys; the trusted device enrols them and sends the bundle, with the same checks.
- **Person pairing.** The invitee displays, the inviter types. Each side's first frame is its account's signed key set: identity, recovery and encryption public keys and an identity-key signature over a label, the signer's role, CI, sid, both CPace shares, `ek_T`, `ct_D` and the three keys. The typing side's goes first, then the displaying side's. A side records the other account only after opening that frame and verifying the signature. Only after both key sets does the inviter send the friendship's ticket and pairwise key, and the invitee answer with its profile.

`keys-pairing` gives every frame a kind, sealed with its payload, and a side opens a frame only as the kind its part of the flow expects: a frame of another kind spoils the session. The payloads themselves and the order of a device pairing's frames are fixed by `keys-account`'s Add Device (`add_device.rs`); a Person pairing's key sets by `keys-pairing`. The models' payload constructors are those kinds: a frame of one never matches another.

**Frames are typed, and that is a contract on the payload layer.** Nothing in the exchange says which side of a device pairing is the trusted device: two trusted devices, of the same account or of different ones, can complete an exchange with each other on one code, as can two new devices. What keeps that harmless is that a trusted device enrols only a frame that parses as device keys and a new device installs only a frame that parses as a bundle. Without the check, two trusted devices paired in opposite directions would each take the other's frame for the wrong kind of payload, and one account's bundle could end up inside an enrolment the other publishes. The models make the check, and `device-roles.pv` proves it is enough. Whatever carries payloads over the session must make it too.

## The attacker

A Dolev-Yao attacker: it reads, drops, replays, reorders and forges every message, runs any number of sessions, and has accounts, devices and endpoints of its own. On top of that the models give it four levers, each of which a model file opens or shuts:

- **A lucky guess.** For each code, once, while the code is live, the attacker may be handed the code, and the event `Lucky(code)` records it. This stands for the one correct online guess a balanced PAKE can't prevent. Properties are stated as "violation implies `Lucky` for that run's code".
- **Being the counterparty.** In a Person pairing the attacker may be the party the code was meant for: the displaying person shows it the code (`AdversaryPeer(code)`), and any honest device may then type that code, as if told to by the attacker. This is the malicious contact, who learns codes rightfully and can run two pairings at once and relay between them.
- **A code leaked after use.** In a second phase, after every run has ended, the attacker is handed every code.
- **Long-term compromise.** The attacker may take any account's long-term secrets (`LongTermLeaked(account)`), as a compromised device of that account would give them up.

The transport is modelled twice, because the protocol takes "the endpoint id the transport authenticated" as an input and the model has to say what that is worth:

- **`transport-claimed.pvl`, conservative.** The endpoint id a party is told for its peer is whatever the attacker claims.
- **`transport-authenticated.pvl`.** A party accepts a message as coming from an endpoint only if that endpoint's key authenticated it for this destination. This is deliberately weaker than a real mutually authenticated channel (no confidentiality, and an authenticated message can be replayed on a later connection to the same destination), so what holds here holds over a real one.

In both, discovery is untrusted: the attacker chooses which endpoint a typing side dials. A property that holds under the claimed transport does not depend on the transport at all.

That is also everything the models need to say about how two sides find each other. The workspace's transport adds an advertisement on the local network, address links, invites with a knock that records which endpoint opened one, and a greeting that opens each connection (a typing side that calls, or a displaying side that approaches a device waiting to type). None of it is modelled, because none of it is trusted: every one of those is a way of choosing which endpoint a side runs the exchange with, and the models already hand that choice to the attacker, for both roles. A knock and a greeting run no exchange and carry no secret. So an impostor's advertisement, a swapped link or invite, a knock from the wrong device, or an approach by a stranger gets the attacker a run of the exchange against an honest side, which is the situation every query here is asked in.

That argument rests on two conditions, which are the implementation's and its clients' to keep:

- **What a knock records is a dial hint and nothing more.** A knock is answered from the issuer's own book of invites, and the first one writes to it: the endpoint that knocked becomes the endpoint the inviter's devices later dial. That is state an unauthenticated first-comer sets while no sheet is open. It stays inside "the attacker chooses the endpoint" only as long as it is used for nothing else: it must never open a sheet, start an exchange, authorise anything, or be shown to a person as who opened their invite.
- **Nothing in an invite is confirmed by the pairing that follows it.** The exchange's associated data is only the X-Wing exchange, and nothing binds a run to an invite. The identity key in an invite only narrows what the opener's sheet will accept (see "Expected identities" below); the name, the expiry and the address in it are as unauthenticated after a successful pairing as before. A client that kept an invite's name as the verified contact's name would be keeping something anyone on the invite's path could have written. A person's name for the other account has to be their own, or arrive inside the verified session.

## What is proven

Every query is run under both transports. The two right-hand columns give the result under each.

"Holds" means ProVerif proves it for an unbounded number of accounts, devices, codes and runs. Except in `device-roles.pv`, `cross-kind.pv` and `offline-guess.pv`, which have worlds of their own, device pairings in both directions and Person pairings all run at once among the same parties.

| File | Query | Property | Claimed transport | Authenticated transport |
| --- | --- | --- | --- | --- |
| `agreement.pv` | A1 | D accepts only a run T replied to, agreeing on kind, both endpoint ids in their roles, sid and both shares; injectively; unless `Lucky` or `AdversaryPeer` for that code | holds | holds |
| | A2 | T accepts only a run D accepted, same agreement; injectively; same exceptions | holds | holds |
| `payload.pv` | P1 | A trusted device enrols only device keys the new device sent in that run, under the endpoint the new device sent them from; injectively; unless `Lucky` | holds | holds |
| | P2 | A new device installs only a bundle, enrolment included, the trusted device sent in that run; injectively; unless `Lucky` | holds | holds |
| | P3 | An invitee installs only the friendship the inviter sent in that run; injectively; unless `Lucky` or `AdversaryPeer` | holds | holds |
| | P4 | An inviter installs only the profile the invitee sent in that run; injectively; same exceptions | holds | holds |
| `secrecy.pv` | S1–S4 | Account identity private key, account encryption private key, fleet key and fleet ticket stay secret unless the attacker guessed the code of a device pairing of that same account, or compromised a device of that account | holds | holds |
| | S5–S6 | A friendship's ticket and pairwise key stay secret unless `Lucky` or `AdversaryPeer` for that run's code | holds | holds |
| | S7–S10 | Both session keys, as each side holds them, stay secret under the same condition | holds | holds |
| `release.pv` | Q1 | A key-set signature an account released in a run stays secret unless `Lucky` or `AdversaryPeer` for that run's code (or the identity key itself was stolen through a guessed device pairing of that account) | holds | holds |
| | Q2 | A typing side seals its key set only in a run the displaying side accepted; same exceptions | holds | holds |
| | Q3 | A displaying side seals its key set only in a run the typing side replied to; same exceptions | holds | holds |
| `device-roles.pv` | X1–X4 | S1–S4 in a world where any trusted device of any account, or any new device, displays a code and any others type it | holds | holds |
| | X5–X6 | P1 and P2 in that world | holds | holds |
| `separation.pv` | K1 | A displaying and a typing side holding the same key ran with the same code and agree on everything, kind and roles included | holds | holds |
| | K2–K3 | Two runs in the same role never hold the same key | holds | holds |
| | K4–K6 | A display-to-type key is never anyone's type-to-display key | holds | holds |
| `cross-kind.pv` | C1 | K1 in a world where every code is displayed and typed by a device run and a Person run at once | holds | holds |
| `offline-guess.pv` | O1 | The code is not open to an offline dictionary attack (ProVerif's `weaksecret`), against an active attacker who sees T's tag before D has proved anything | holds | holds |
| `misbinding.pv` | U1 | No lucky guess. T has recorded an honest account as its peer, yet the attacker holds the key T sends under | holds | holds |
| | U2 | The same for D | holds | holds |
| | I1 | No lucky guess. A T that records an honest account as its peer is in a run in which a displaying device of that account sealed that key set, same code and parameters; injectively | holds | holds |
| | I2 | A D that records an honest account as its peer is in a run in which a typing device of that account sealed that key set, same code and parameters; injectively | holds | holds |
| `misbinding-guess.pv` | G1–G4 | U1, U2, I1 and I2 with the lucky guess open (unless that account's identity key was stolen through a guessed device pairing; I1 and I2 not injectively) | holds | holds |
| `harvest.pv` | H1–H2 | S3–S4 with the KEM intact and the classical break handed over after every run has ended (see "Post-quantum: three worlds") | holds | holds |
| | H3–H4 | S5–S6 in that world | holds | holds |
| | H5–H8 | S7–S10 in that world | holds | holds |

`misbinding.pv` and `misbinding-guess.pv` are also run with a weakened signature, `binding-noshares.pvl`, under which all eight of their queries fail on the claimed transport; Findings below says why that variant is kept. U1 and U2 state the harm (the attacker holds the session); I1 and I2 state the guarantee a side is owed (the account it recorded is the one it ran with). Neither pair follows from the other in ProVerif's terms, so both are kept.

How to read these:

- **Long-term compromise and leaked codes earn no exception.** `agreement.pv`, `payload.pv` and `separation.pv` run with long-term compromise open, and `secrecy.pv` with long-term compromise and the after-use leak both open. None of A1, A2, P1–P4, S5–S10 or K1–K6 has an exception for either. Pairing rests on the code alone: a compromised device of the same account, or of another account, reaches no session it was not in, and a code that leaks after its run gives up nothing from that run (forward secrecy).
- **The S1–S4 exception is exact.** A guess at some other account's code, or at a Person pairing's code, does not expose an account's bundle.
- **What Q1–Q3 do and don't hide.** An account's three public keys are public values in these models, as they are to anyone the account has ever paired with. What the Person flow withholds from a party that has not proved the code is a fresh signature by the account over a run of that party's choosing, and with it any sign that the account is the one behind the sheet. `release.pv` runs with long-term compromise shut, because an attacker that holds an identity key signs for itself.
- **Without a lucky guess, everything holds outright.** There is no separate model with the oracle shut, because none is needed: shutting a lever only removes behaviours, so a property proven with the lever open and an "unless `Lucky`" exception holds with no exception once `Lucky` can't happen.
- **Replay across runs** is covered by injectivity: each acceptance corresponds to a distinct matching step on the other side.
- **Of K1–K6 only K1 carries weight.** It has no exception: even when the attacker knows the code, a device run never completes against a Person run and the two sides are never mistaken about who displayed. K2–K6 follow almost directly from how keys are derived (fresh scalars, a direction label in each key) and are there as guards against a regression in the model.
- **The kind in CI is load-bearing.** The associated data (the X-Wing exchange) is the same for both kinds, so the kind in CI is the only thing in the exchange that tells a device pairing from a Person pairing. The full world never hands one code to runs of both kinds, so K1 there would pass without it; `cross-kind.pv` does hand one code to both, and C1 holds. With the kind taken out of CI (checked by hand, not kept in the suite) C1 fails on the claimed transport: a device run and a Person run complete against each other. The typed frames would still stop a payload crossing over, but the exchange itself would no longer separate the kinds.
- **The enrolment's endpoint comes from the session.** A trusted device enrols the new device under the endpoint id it ran the exchange with. With it enrolling an endpoint the attacker names instead (checked by hand, not kept in the suite) P1 fails: device keys sent from one endpoint get enrolled under another. That is why the device-keys frame carries no endpoint.
- **The models are not evidence that every transcript field is needed.** Take the freshness out of sid and every query here still passes, because fresh scalars and one displaying run per code separate the runs. Findings says which fields of the key-set signature the proofs need and which they don't. A model can show that the protocol as designed is sound; it ranks its parts only where someone has tried removing them.

### Checks that are expected to fail

A model in which nothing can happen proves everything. These queries are declared `false` in `expected.txt`, and `run.sh` fails if any of them stops failing.

| File | Query | What it shows |
| --- | --- | --- |
| `witness-runs.pv` | R1–R3 | Each of the three flows can run to completion, in the full world with every lever shut |
| `witness-guess.pv` | W1 | With a lucky guess the attacker does extract the account identity private key from a bundle |
| | W2 | With a lucky guess the attacker does get a friendship's pairwise key |
| | W3 | With a lucky guess the attacker does hold a session key |
| | W4 | With a lucky guess T does accept a run D never accepted |
| | W5 | With a lucky guess the attacker is handed an account's signed key set |
| `witness-levers.pv` | L1 | The attacker can be the counterparty a Person code was shown to |
| | L2 | Long-term compromise does hand over an account's identity private key |
| | L3 | The after-use leak does hand over the code of a finished run |
| `device-roles.pv` | X7–X8 | Both device flows can run to completion in that file's own world |
| `offline-guess.pv` | O2 | A typing side does accept a run in that file's own world |
| `cross-kind.pv` | C2 | A typing side does accept a run in that file's own world |
| `harvest-witness.pv` | HW1–HW2 | With both breaks after the fact (the classical one and the KEM's), a recorded run's session key and the fleet key its bundle carried fall |
| `broken-guess.pv` | B1 | With the classical break from the start, the code is open to an offline test (shows the break is wired in; it does not witness the residual's shape, see below) |
| | B2 | A typing side does accept a run in that file's own world |

W1–W5 show the oracle is wired and that the `Lucky` exception is needed: a man in the middle who guesses right wins. L1–L3 do the same for the other three levers, and R1–R3, X7–X8, O2 and C2 show that every world used here has complete runs in it.

### Post-quantum: three worlds

Protocol version 2 is a hybrid: CPace over a curve, and an X-Wing KEM folded in. A hybrid's claim is that it holds if either part does, so the suite asks it in three worlds. Private constants stand for the breaks (and for the KEM holding), and each model publishes what its world allows:

- **The KEM broken from the start.** Every model in the tables above except `harvest.pv`, `harvest-witness.pv` and `broken-guess.pv` runs here (`KemBroken` in `protocol.pvl`): the attacker sets the shared secret each side takes from the KEM, each side independently, to any value it likes, while the encapsulation key and ciphertext are still made, sent and bound everywhere they are in the protocol. That covers every way a broken X-Wing could fail a live run: learning the secret, making two ciphertexts agree on one, steering it. Every query keeps the result it had in protocol version 1, so the fold costs nothing and everything proven rests on CPace alone, as before.
- **Harvest: the classical break after the runs** (`harvest.pv`, `ClassicalBrokenAfterUse`). Honest runs happen with the KEM and the curve intact, under every lever of `secrecy.pv`; in a second phase, after every run has ended and every code has leaked, the attacker gets the classical break. H1–H8 are S3–S10: the fleet key and ticket a bundle carried, a friendship's ticket and pairwise key, and both session keys stay secret, with no new exception. What holds them is the X-Wing secret in ISK′: with the KEM's after-the-fact break too (`harvest-witness.pv`, which opens the shared secret each recorded run used), HW1–HW2 fall. So a recorder who later computes discrete logarithms gets no key from a pairing, even holding its code (the after-use leak hands every code over in the same phase). That the recording gives no offline test of the code either is argued, not proven: a share is a uniformly random group element whatever the code, and a real break gives a scalar on every candidate generator, so the only test of a code is a tag, which needs the X-Wing secret; but the same partial break that weakens B1 would make `weaksecret` fail here for no real reason, so this world asks secrecy only.
- **Broken: the classical break during the runs** (`broken-guess.pv`, `ClassicalBroken`). The protocol's known residual lives here: an attacker posing as D encapsulates to T's key itself, so it knows that run's X-Wing secret, and with discrete logarithms it tests each candidate code against T's tag. One live exchange and an offline search of the code space, about 10^6 discrete logarithms, give it the code while the code may still be live, which is the lucky guess of the other files; `witness-guess.pv` shows what that gives. Closing it needs a post-quantum PAKE. **That residual is a paper argument, not a machine-checked one.** B1 is expected to fail, and does, but not for that reason alone: the model's discrete-log break is partial (see the abstractions below), so it tests a guessed code against any share the attacker sees, with no tag and no KEM involved. B1 would fail just the same for a protocol with the residual closed, and the model over-approximates the passive attacker, who in the real protocol learns nothing about the code without the X-Wing secret. B1 stays as a check that the break is wired into the world, not as evidence of the residual's shape.

S1 and S2 (the bundle's account identity and encryption private keys) are left out of the harvest world. When it was written both were classical keys whose public halves are public, so a classical break handed them over whatever the pairing did. The encryption key is now an X-Wing key, and S2 could be asked there; the identity key stays out until signatures are composite. The harvest world asks what the pairing adds.

What the breaks give, as modelled: the classical break gives the Diffie-Hellman value of any two shares on one generator without the code (more than a real break gives, which would need the generator, and so the code), a share's scalar on a generator the attacker can name (with a guessed code, say), and an endpoint's identity secret from its id, which turns the authenticated transport into the claimed one. The KEM's live break hands the attacker each side's shared secret to choose, and its after-the-fact break the secret each recorded run used; both are more than ML-KEM falling alone would give, since X-Wing's X25519 half would still hold.

**Why the KEM's live break is the attacker's choice of secret.** A first model broke the KEM by recovering the decapsulation key from any encapsulation key. That let the attacker decapsulate ciphertexts of its own choosing, implicit rejection included, and ProVerif's resolution grew without bound: on a 16 GB CI runner, `misbinding.pv` (claimed transport, `noshares`, precise) and `agreement.pv` (authenticated) each passed 20 minutes unfinished, and run one at a time the suite starved the runner of memory. Dropping the encapsulation key from the displaying side's coin index changed nothing (both still unfinished at 20 minutes). Having each side publish the secret it used, with no key recovery, finished in 693 s at 9.4 GB and 697 s at 12.2 GB, with the right results; the attacker could still feed its own ciphertexts to an honest decapsulation through the merged runs. Letting the attacker choose each side's secret took 75 s at 2.3 GB and 37 s at 1.0 GB, and a single public constant secret was no cheaper (73 s, 34 s), so the model takes the stronger of the two. The attacker-chosen secret over-approximates a broken X-Wing: anything a real break lets an attacker do to a live run's secret, choosing it outright includes. The argument is a renaming, not an inclusion: the shared secret feeds nothing but ISK′, and no process tests it for being unequal to anything, so any trace with honest secrets (an intact KEM, or the old key-recovery break) maps onto one here by forcing each side's secret to the value it had there, with the same events and no less attacker knowledge. One model has to carry both this world and the ones where the KEM holds, so the choice is a per-world gate (`kemTakeD`, `kemTakeT`), and where the honest computation sits matters: with the honest secret evaluated beside the gate, `misbinding.pv` took 813 s at 10 GB and `agreement.pv` passed 20 minutes; with it inside the gate's own rules, so that a world where the KEM gives nothing never evaluates it, they take 82 s at 2.6 GB and 51 s at 1.9 GB.

## Findings

### Why the key-set signature covers both shares, and the signer's role

In a Person pairing each side seals its account keys into the session with an identity-key signature over a label, the signer's role, CI, sid, both CPace shares, the X-Wing encapsulation key and ciphertext, and the three keys. These models show which of those fields the properties rest on, by taking them out.

**The shares.** `binding-noshares.pvl` is the same signature with both shares left out. Under it, on the claimed transport, U1, U2, I1, I2 and G1–G4 all fail. A signed key set is then tied to its run only by CI and sid, and neither is in the signer's hands alone: sid is one nonce from each end, so a party that is one end of two sessions can make their sids equal, and CI is only as good as the endpoint ids in it. Such a party, as a legitimate counterparty to both, could carry one honest account's signed key set across and have another honest side record it as the party it is talking to, while holding that session itself. Under the authenticated transport the weakened signature holds, but only because CI then names real endpoints, and only for as long as endpoint private keys stay secret. With CI left out as well (role and sid only; checked by hand) the eight queries fail under both transports. With the shares covered, a key set verifies only in the session whose two shares it names, and a party that did not make one of those shares cannot complete that session. All eight queries hold on the claimed transport, so the account a side records is the party it ran with whatever the transport is worth, and even a correct guess cannot place an attacker between two honest accounts that record each other's real keys.

**The role.** Checked by hand, not kept in the suite: with the role left out and everything else signed, U1 and U2 fail under both transports. A side's own key set, signed for the very session it is in, would verify if handed back to it as the other side's, and it would record its own account as its peer. Nothing but the role tells the two key sets of one session apart.

**CI.** Also by hand: with CI left out of the signature and the role, sid and shares kept, every query in this directory still holds under both transports. CI in the signature is defence in depth as far as these models can tell. The shares already depend on CI through the generator, which is why nothing is lost.

The consumer contract that follows: `keys-pairing` still asks its transport for authenticated endpoint ids, and binds them into CI, but none of the properties proven here depends on that. The weakened variant stays in the suite so that the reason for signing the shares stays checked: `run.sh` fails if those eight queries ever stop failing without them.

### Key sets travel inside the session, not in the exchange

An earlier shape of the Person flow put each side's signed key set in the exchange's associated data, where a displaying side signs for whoever sends it a Hello. Carried as session frames instead, a key set and its signature reach only a party that has proved the code (Q1–Q3), and a side signs only once both shares are fixed, which is what lets the signature cover them.

### The exchange does not say which device is the trusted one

See "Frames are typed" above: this is a contract on the payload layer, proven sufficient in `device-roles.pv`.

## What is assumed or argued, not proven

- **One displaying run per code.** Every world here gives each code exactly one displaying run, by construction. That is an assumption the sheet must enforce (a code is spent the moment a run starts with it), not a result.
- **The number of guesses.** ProVerif does not count. The models show that an attack needs a correct guess and that a transcript gives no offline test of a guess (O1). That a wrong guess costs the attacker the code, that a sheet allows three runs, and that codes expire and runs time out are properties of the sheet's state machine, for the implementation's sheet state machine to enforce and its tests to exercise, and are not modelled. Nor is the probability of a guess: one in a million per run.
- **Guesses against the typing side.** A typing run answers a Share with its tag, which gives whoever sent the Share one test of one guess. The models let a typing side start any number of runs with the same code, which is more than the sheet allows, and every property holds regardless; but each such run is one more guess. Those guesses are counted on the typing sheet and never show on the displaying side, whose code stays live. So the run budget is per sheet, not per pairing: an attacker working both sides gets both budgets.
- **Who the person meant.** Nothing in a code-based pairing tells a device which human its person believes is on the other end. If someone is talked into typing a code, or into showing theirs, the devices pair correctly with whoever that turns out to be.

## Abstractions and limits

- **Perfect primitives.** The hashes, HMAC, the AEAD and signatures are ideal: no collisions, no forgeries, no malleability, nothing learnt from a ciphertext or tag without the key. Terms have no lengths, so nothing here speaks to length leakage or to the injectivity of the byte encodings (`lv_cat`).
- **The group.** A generator `g` is an opaque hash of (code, CI, sid); a share is `exp(g, y)`; the shared value is `dh(Y, y)`, with the one equation `dh(exp(g, x), y) = dh(exp(g, y), x)`. That captures what CPace needs (only someone who knows the code can make a share whose Diffie-Hellman value with an honest share they can compute) and no more. The attacker can't relate two generators, multiply elements or exponents, or use the neutral element; the implementation's rejection of invalid and neutral shares is not modelled. In particular the theory can't express raising both honest shares to one power of the attacker's choosing, which leaves the two ends with the same Diffie-Hellman value; it is ISK and the tags covering both shares that defeats that, and this model would not notice if they stopped. CPace's security against such algebraic attacks is the business of its own proofs.
- **X-Wing.** An abstract KEM: `kempub(dk)` is the encapsulation key, `encapsCt` and `encapsSs` the ciphertext and shared secret of an encapsulation with fresh coins, and decapsulation gives the shared secret back for the right key and, for any other ciphertext, a value no one without the key can compute (ML-KEM's implicit rejection), so a run with a changed ciphertext goes on and fails at the tags, as the implementation's does. The implementation's check that an encapsulation key is usable (ML-KEM's encapsulation-key check, an X25519 half of prime order) is not modelled; its unit tests and keyhole's `pairing-adversarial.sh` cover it. Its breaks never touch the decapsulation key. Each side reads one message from the attacker before it takes the KEM's secret, and the world decides what that message can be: where `pqBreak` is public, only `kemForce(pqBreak, s)` gets a run further, and the side takes `s`; where the KEM holds, the world publishes `kemIntact` instead, the one message that leaves the side its honest value. Each model publishes exactly one of the two (`KemBroken` or `KemIntact` in `protocol.pvl`), so no run mixes an attacker's secret with an honest one. After the fact, each side has published the secret it used sealed by `ssLeak`, which only `pqHarvestBreak` opens. ISK′ is an opaque function of ISK and the shared secret.
- **The discrete-log break is partial.** ProVerif's `dlog` gives a share's scalar only on the generator the share was made with, so once the classical break is out, any share the attacker sees is an oracle for a guessed code: the discrete log exists only for the right one. A real break always gives a scalar, and testing a code needs a tag keyed with the X-Wing secret. A model that matched would need `exp(g, dl(g, Y)) = Y` in the equational theory, which risks ProVerif not terminating. So `weaksecret` is not asked of the harvest world, and B1's failure in the broken world shows only that the break is wired in (see the world's own bullet).
- **Expected identities.** `keys-pairing` lets a side hold an expected identity for the other account, from an invite, and refuses a key set that names any other. The models leave the check out, which is the most permissive setting: a side that holds an expectation records a subset of what is recorded here, so every property above holds with it. It also shows that no property rests on the invite, which is unauthenticated.
- **Discovery, invites, the knock and the connection's greeting.** Not modelled, and not needed: see "discovery is untrusted" above. What they are held to (an invite's knock answered only while it is outstanding and only for its first opener, a device accepting a call or an approach only while its sheet is open, the limits on connections and message sizes) is the implementation's to enforce and test.
- **Refusals, timing, expiry, the run budget.** Not modelled. A refusal is unauthenticated and only ever stops a run, which the attacker can do anyway by dropping messages.
- **Frames.** Sent on the open network in both transport variants, protected only by the AEAD, with sequence numbers checked. Stronger for the attacker than the real session, which also listens only to its peer's endpoint.
- **The after-use leak is global.** It hands over every code at once, after every run and every session has ended. A code that leaks while anything is still live, its own run or another, counts as the lucky guess.
- **Device pairings have no adversary counterparty.** A person who types an attacker's code into a device, or shows a trusted device's code to an attacker, has paired with the attacker; for a trusted device that is the lucky guess. The worst case is the flipped direction: a trusted device that has a code typed into it sends the bundle to whoever displayed that code. The Person flows model the adversary counterparty because there it is the ordinary case.
- **Add Device's checks beyond the signature.** The trusted device's model publishes the enrolment before it sends the bundle (the code writes it after, which gives the attacker less). It has no counterpart to the implementation's checks that the new device's keys are usable and distinct, nor to the ticket's shape check, nor to the new device's own signature over its keys, endpoint and author (its enrolment request). The session already authenticates the frame, and what that signature is for, an enrolment the account identity key alone can't make, is the removal suite's to prove (Lost or Stolen, below). Nor does it model a session spoilt by a frame of the wrong kind. Those checks are the implementation's, for its tests and fuzz targets.
- **Person ceremonies are over-approximated.** Any honest device may type any Person code, any number of times, including the device displaying it.
- **Name arguments.** `protocol.pvl` tells ProVerif which earlier values distinguish two instances of a fresh name, to keep terms small enough to verify quickly. ProVerif's abstraction stays sound whatever is chosen; a poor choice can only make a proof fail.

## Sealing to devices: the worlds

The vault secrets and removal suites model sealing as it is built: every envelope is HPKE (RFC 9180) base mode with the X-Wing KEM (X25519 + ML-KEM-768), behind a suite byte bound into the associated data. A KEM has no authenticated mode, so an envelope names no sender, and anyone who knows a device's public keys can seal to it. What used to rest on HPKE's auth mode rests on three things instead: the sealer's signature on the record an envelope travels in, the account's commitment to each epoch's keyfile key, and a vault's move proof, a MAC under the keyfile key of the epoch it moved from.

Each model of these two suites runs in exactly one world, which the last line of its file names, and `run.sh` refuses a model that names none or more than one:

- **No break** (`ClassicalIntact`). The models that carry no other name.
- **Harvest: the classical break after everything** (`ClassicalBrokenAfterUse`; `harvest.pv`, `lost-harvest.pv`). Everything is sealed, opened and followed with the curves intact; in a last phase the break is handed to an attacker that recorded the fleet document. Secrecy queries only: a break released in a late phase says nothing about authenticity, because nothing honest still runs then.
- **Broken: the classical break from the start** (`ClassicalBroken`; `broken.pv`, `lost-broken.pv`, `rekey-broken.pv`, `lost-rekey-broken.pv`). Every query is asked again, and the ones that are expected to fail are written down as such.

**What the classical break gives here.** A document's namespace secret from the document's id: iroh-docs namespaces are Ed25519 keys and will stay so, and a write ticket is that secret. X-Wing's X25519 half falls too, which gives nothing while ML-KEM holds, so the KEM is unbroken in every world of these suites.

**What it is taken not to give: signing keys.** The account identity key, the device keys and the recovery key are Ed25519 today, and a classical break forges all of them. These worlds take signatures to hold, and ask what sealing, the commitment and the move proof give on that footing; the signatures' own post-quantum replacement (composite signatures, and a hash-based recovery signature) is separate work, and the break moves into these models' signatures with it. Until then, read every "holds" in a broken world as "holds once signatures do". `vault-secrets/broken-signatures.pv` keeps that honest: with the signing keys given to the break too (`SignaturesBroken`), a member takes a keyfile key the account never committed to, and takes one as sealed by a device that never sealed it. Both queries are expected to fail, and the file goes when signatures are composite. The new account identity key that Lost or Stolen seals is itself a signing key, so its secrecy against a classical break is not something sealing can give either.

**No world breaks X-Wing.** The pairing suite has one (see "Post-quantum: three worlds"), because pairing has a second leg, CPace, to stand on. Sealing has only the KEM: with it gone every sealed secret is the attacker's, and there is no secrecy left to ask about. The authenticity results don't lean on it. Base mode already lets the attacker seal anything to anyone, and a broken KEM adds only reading what honest devices sealed; where a query's exception is "the secret was sealed to a device the attacker holds", that reading is the exception. If a later suite does need a broken X-Wing, the pairing suite's lesson applies: model it as the attacker's choice of secret (or, for a seal, the sealer publishing its plaintext), never as key recovery or a ciphertext-level break, which made ProVerif's resolution outgrow a 16 GB machine there.

## Vault secrets, as modelled

A device that holds a vault seals two secrets of the vault's current epoch for each member device: the vault document's write ticket, to the member's relay key, and the vault's keyfile key, to the member's vault key. Each is sealed with HPKE base mode under an `info` of its own (ticket or keyfile key), with the suite byte and the vault, the epoch's document, the epoch, the sealer's device id and the member as associated data. The two envelopes go in one record, which names the vault, the epoch's document, the member and the epoch, and the sealer signs the record with its device key and writes it to the fleet document.

The account signs each epoch of a vault: the vault, the epoch's document, the epoch, and a commitment to the epoch's keyfile key, an HMAC under a key derived from the keyfile key over the vault, the epoch and the document.

A member takes a record only if the sealer's enrolment is signed by the account, the record's signature is the sealer's, the record names the member itself, and the account has signed that epoch of that vault with the record's document. It opens the ticket with its relay key and takes it only if it writes the epoch's document. It opens the keyfile key with its vault key and takes it only if the epoch commits to it.

The world: one account, its identity key private. Any number of honest devices, each enrolled by the account. Any number of compromised devices, also enrolled, whose every key the attacker holds: a member that leaked, a lost device not yet removed, an insider. Any number of honest devices whose sync keys leaked but whose vault key didn't, which go on sealing and opening as honest devices do: a device taken after its first unlock, whose signing and relay keys work while it is locked and whose vault key is behind the app's unlock. Any number of devices enrolled with an honest device's relay and vault public keys under a signing key the attacker holds, since nothing refuses two enrolments that share a key. Any number of epochs, each with a fresh document and keyfile key, signed by the account, for vault ids the attacker picks, so one vault has many epochs. Any honest device seals any epoch's secrets for any enrolled device the attacker names, compromised ones included, with a ticket that names the sealer's own peers. The fleet document is the network (`transport-fleet.pvl`): whoever holds the fleet key, a write ticket or a device's store reads and writes every entry, so the attacker reads and writes everything.

HPKE is one perfect KDF over what the RFC's base-mode key schedule takes (the KEM's shared secret, the encapsulation, the recipient's key and `info`), then a perfect AEAD. X-Wing is an abstract KEM: decapsulating the ciphertext made for one's own key gives the shared secret, and anything else gives nothing. The commitment is a perfect MAC. A document's id is a one-way function of its namespace secret, and a write ticket is that secret with the peers to dial.

### What is proven

Each holds for unbounded devices, epochs and seals. The right-hand columns give the result with no break and with the classical break from the start (`broken.pv`, which asks the same eight queries).

| File | Property | No break | Broken |
| --- | --- | --- | --- |
| `secrecy.pv` (1) | An epoch's write ticket reaches the attacker only if some honest device sealed the epoch's secrets for a compromised device, a device whose relay key leaked, or one enrolled under such a device's relay key | holds | fails, as it must: the document's id is public, and the break gives the ticket's secret from it |
| `secrecy.pv` (2) | An epoch's keyfile key reaches the attacker only if some honest device sealed it for a compromised device. The commitment, which everyone can read, gives nothing away. So a device that isn't a member at an epoch, including a member that a re-key left out, never learns it | holds | holds |
| `authenticity.pv` (1) | A ticket a member takes writes the document the account signed for that epoch of that vault, whoever sealed it | holds | holds |
| `authenticity.pv` (2) | **A keyfile key a member takes is the one the account committed to for that epoch, whoever sealed it**: a compromised device, one whose sync keys leaked, one enrolled under another's keys. No exception. A planted keyfile key is never taken | holds | holds |
| `authenticity.pv` (3, 4) | The sealer is the record's signature and nothing more: a member takes a ticket, or a keyfile key, as sealed by a device only if that device sealed exactly it for exactly this member, vault and epoch, or the attacker holds that device's signing key. So an envelope can't be moved to another member, vault, epoch or sealer, and a ticket can't be opened as a keyfile key | holds | holds |
| `authenticity.pv` (5) | A member takes an epoch's own ticket as sealed by any device, those the attacker signs as included, only if that device sealed it, or the ticket had already been sealed for a device whose relay key the attacker holds | holds | fails, as it must: the attacker has the ticket's secret anyway |
| `authenticity.pv` (6) | The same for the keyfile key: a device whose signing key the attacker holds can't pass off an honest device's envelope as its own unless the key was already sealed to a compromised device | holds | holds |
| `harvest.pv` | With the break handed over after everything: the keyfile key stays secret as in `secrecy.pv` (2). The write ticket doesn't | holds; the ticket fails, as it must | |
| `witness.pv` | Sanity: a member does take a keyfile key and a ticket, and the attacker does learn a keyfile key sealed for a compromised device. And the peer choice (below) | fails, as it should | |

How to read these:

- **What base mode gave up, and what took its place.** With auth mode, an envelope opened only as from the sealer's vault key, so a thief of a sealer's signing key alone couldn't seal as that sealer. Now it can: queries 3 and 4 excuse a sealer whose signing key the attacker holds, where they used to excuse only a compromised one. For the keyfile key that costs nothing, because query 2 no longer cares who sealed it. For the ticket it costs the peer choice.
- **The peer choice.** A thief of a device's sync keys opens that device's own ticket, and seals a member a ticket for the same document that names peers of its choosing, in a record signed as that device. The member takes it (`witness.pv`'s last query fails, as it should). The ticket writes the right document (query 1); the peers a member first dials are the thief's to choose. A ticket's peers were never bound.
- **Write tickets in the broken world.** A write ticket is a namespace secret, and a classical break gives it from the document's id, which the fleet document shows. So in the harvest and broken worlds a ticket is no secret, and whatever rested on "only a holder can write this document" is gone. Nothing proven above about the keyfile key rests on it.

### Weakened bindings

`binding-current.pvl` is the sealing as built. Two weakened ones show what each part carries:

- **`nocommit`, no commitment check.** `authenticity.pv`'s second query fails, with no break at all: a thief of a device's sync keys signs a record as that device sealing a member a keyfile key of its own, and the member takes it. That is the plant the commitment exists to stop. A member that took such a key and re-encrypted its copy of the vault under it would have lost the keyfile factor for that copy. Secrecy holds, as it doesn't rest on the commitment.
- **`noaad`, no associated data.** Secrecy holds. Queries 5 and 6 fail: a device whose signing key the attacker holds re-signs an honest device's record as its own, and nothing in the envelope says otherwise; the sealer's id in the associated data is what stops it. Queries 1 to 4 hold without it, because the record's signature covers the vault, document, member and epoch, and the commitment covers the keyfile key's vault, epoch and document.

### Assumed or argued, not proven

- **Who may seal.** Any honest device seals for any enrolled device here, and a member takes secrets from any sealer whose record it can check. The fleet read likewise takes secrets from any current device: a sealer need not hold the vault. What keeps that harmless is the two checks above: a ticket is taken only if it writes the epoch's document, and a keyfile key only if the epoch commits to it. That membership is read from the secrets at the current epoch, and that a removed device's records are refused, are the fleet read's (`keys-account`'s `fleet::read`), for its tests.
- **A holder checks its own key before sealing.** `keys-account` refuses to seal a keyfile key the epoch doesn't commit to, and a holder whose key doesn't match never adopts another within an epoch. The model's honest devices hold only committed keys, so there is nothing for that check to refuse here; it is the implementation's, for its tests.
- **Sealers that disagree.** The fleet read drops a key that doesn't match the commitment before it compares what several sealers sealed, so a planted record can't make honest sealers appear to disagree. The model takes each record on its own, which accepts more.
- **The commitment is an offline test of the keyfile key.** Harmless only while a synced vault's keyfile key is 32 random bytes the implementation minted, which is the implementation's to keep; the model's keyfile keys are fresh names.
- **Switching a vault on.** `keys-account`'s `fleet::plan_switch_on` is this sealing, by a device that holds the vault, to another device the user chose; the model's honest devices already seal for any enrolled device, so it adds nothing to model.
- **One document per epoch.** The model's epochs each have a fresh epoch value, so its queries can't speak to two account-signed epochs of one vault that share a number but name different documents. The code's rule for that case (a record counts only for the document it names, and a ticket only for the epoch's document) is `keys-account`'s, for its tests.
- **Epochs move forward.** The account signs every epoch; which epoch is current, and that secrets below it are moot, are the fleet read's.
- **A copy of only one key.** A device enrolled with one of an honest device's two keys and an attacker-held key in the other place isn't modelled; it is argued to be no stronger than a compromised device plus the copier's excuse.
- **X-Wing's key checks.** The implementation's check that an enrolment's keys are usable (ML-KEM's encapsulation-key check, an X25519 half of prime order) is not modelled.
- **Perfect primitives, no lengths.** Nothing here speaks to the byte encodings, nor to the ticket's length, which its envelope shows exactly.


## Removing a device, as modelled

A removed device holds everything it was ever given: the fleet key and the fleet document's write ticket, and each vault's ticket and keyfile it was a member of. Removing it moves the account on from all of it. The device running the removal tombstones it, and signs with the account key the successor: the document it leaves, the new fleet epoch and a check, an HMAC under the new fleet key of the new document's id, so the record names the new document and key without showing either. It chooses the remaining devices by id and takes each one's keys from an enrolment of that id it reads, which must be signed by the account and carry the device's own signature over the same fields (its enrolment request). It seals the new key and the new document's write ticket to each remaining device's relay key, with HPKE base mode, under an `info` of its own, binding the old document, the epoch, the check, the sealer and the member as associated data, and writes those records, signed, into the old document. Every vault the removed device was a member of is re-keyed: a new document and keyfile key, sealed to each remaining device as the vault secrets suite has it, under an account-signed epoch that carries the commitment to the new key and the move's proof.

A remaining device follows from the old document: it takes the successor only if the account signed it for that document, a sealed record only from a current device (enrolled by the account and not tombstoned) under that device's signature, for itself and for that successor; it opens the key and ticket with its relay key, and takes them only if the successor's check names that key and the ticket's document. The envelope names no sender, so the check is what makes a key and ticket the removal's.

The world: one account, its identity key private, and one removal, run by an honest device. Any number of remaining devices, honest, and any number whose sync keys leaked but whose vault key didn't (a device taken after its first unlock), which go on as honest devices do. The removed device is honest until it is removed (phase 0); afterwards (phase 1) the attacker holds its every key and everything it ever held. Remaining devices follow in both phases. A write ticket is its document's namespace secret, whose one-way public half is the document's id. The fleet document is the network (`transport-fleet.pvl`). HPKE and X-Wing are as in the vault secrets suite; HMAC under the fleet key, the commitment and the move proof are perfect MACs.

### What is proven

Each holds for unbounded remaining devices and follows. The right-hand columns give the result with no break, with the classical break handed over after everything (`harvest.pv`, secrecy only), and with it from the start (`broken.pv`, `rekey-broken.pv`).

| File | Property | No break | Harvest | Broken |
| --- | --- | --- | --- | --- |
| `secrecy.pv` | Once the removed device's every key and everything it held are the attacker's, the new fleet key and the new document's id and write ticket stay secret unless a remaining device's relay key leaked (they are sealed to it), and the re-keyed vault's keyfile key stays secret. A removed device learns nothing later | holds | holds | holds |
| | The same for the re-keyed vault's write ticket | holds | fails, as it must | fails, as it must |
| `authenticity.pv` | A remaining device follows only to the key and ticket the removal made, before and after the removed device is the attacker's, even where a remaining device's sync keys leaked; and a device concludes it was removed only from the account's tombstone of it | holds | | holds |
| `witness.pv` | Sanity: a remaining device does follow, the attacker does hold the old fleet key once the removed device is its, and the new one when it is sealed to a device whose relay key leaked | fails, as it should | | |
| `rekey-authenticity.pv` (1) | Taking up a re-key (`RekeyWorld`): a member syncing the vault on its old document changes its copy only for a move a holder of that document made, to the document and at the epoch that holder moved it to, though the attacker signs as the account, has entries of its choosing signed into the document, has documents of its own to move the vault to and prove moves from, and seals the member keyfile keys of its own | holds | | holds |
| `rekey-authenticity.pv` (2) | And only to the keyfile key that holder made for the move | holds | | holds |
| `rekey-authenticity.pv` (3) | A member joins a new document, at the take-up's second step, only as that holder moved the vault and under the key it made | holds | | holds |
| `rekey-witness.pv` | Sanity: a member does take a move up, and does join. And what the proof carries: one that takes the account's word alone (the claim and the commitment, no proof) takes up the attacker's move; once a current device the re-key left out is the attacker's, it proves a move of its own to a member still on the old document (`KNOWN-SECURITY-LIMITATIONS.md` §5); and a member syncing one of the attacker's own documents takes up its move from there, so those documents are real | fails, as it should | | |

Why the re-keyed vault's write ticket falls and the new fleet document's doesn't: the vault's new document id is named in the fleet document, and the break gives the namespace secret from the id. The new fleet document's id is shown to nobody who didn't follow (the successor carries only a MAC of it), so its ticket holds for as long as its id stays secret. Keeping that id from travelling in the clear is the transport's business, and not modelled.

### The move proof

The device re-keying a vault makes a MAC under the keyfile key of the epoch the vault is moving from, over the vault, the document moved from, the new document, the new epoch and the new epoch's keyfile commitment. The account-signed epoch carries it with the id of the document moved from. Only a device that holds the vault at that document can make it, whoever holds the account identity key.

A member takes a move up in two steps, and the model has both. First, with the old keyfile key it still holds: the epoch must name the document it syncs as where the vault moved from, the proof must check under the old key, and the new key that opens for it must be the one the epoch commits to. Then it changes its copy of the vault to the new key. Second, perhaps after a crash, when the old key may be gone: the epoch must still claim the move from the document it syncs, and the key the member now holds must be the one the epoch commits to. Then it joins the new document. The second step is sound because nobody can make an epoch commit to a key they don't hold, and the key the member holds came through the first step (query 3).

- **Why the proof covers the commitment.** `binding-proofnocommit.pvl` is the proof without it. Queries 2 and 3 fail, with no break: the proof still ties a move to its holder's document and epoch (query 1 holds), but says nothing of the new keyfile key. So whoever signs as the account takes a holder's genuine epoch, signs it again with a commitment to a keyfile key of its own under the holder's own proof, and seals a member that key. The member's first step passes, it changes its copy to the attacker's key, and at the second step it joins wherever an epoch committing to that key says. A current device that never held the vault can do that, as can a lost device before Lost or Stolen has run. With the commitment under the MAC, the new keyfile key is the holder's.
- **Why the proof is a MAC and not a signature.** `binding-nsproof.pvl` is the proof as it once was: the same statement, signed with the namespace secret of the document moved from. With no break it holds. Under the classical break all three queries fail, and Lost or Stolen's with them: the namespace secret follows from the document's id, so whoever signs as the account proves a move of any vault, held or not. The keyfile key is something the break doesn't give.
- **Why the proof doesn't name the epoch moved from.** A document and its keyfile key belong to one epoch: every re-key makes both fresh, which the model assumes and the implementation must keep. The document moved from then says which epoch that was, and the MAC is under that epoch's own key. The one party that could replay a proof made at an epoch is one that held that epoch, and it holds the key to make any proof from there itself. Query 1 is the check that nothing is lost: a proof made for one new document and epoch is taken up at no other.
- **Nothing rests on who can write a document.** A take-up used to count on a sealed ticket coming only from someone able to write the epoch's document. A write ticket falls to a classical break, so that guard is out of the argument: what a member takes up rests on the proof and the commitment alone.
- **A re-key may prove its move from below a bogus epoch.** The attacker signs, as the account, an epoch moving the vault to a document of its own. An honest remover still proves its move from the document it syncs, and a member checks the proof under the key of the document it syncs, never against what the highest epoch says.

### Weakened bindings

`binding-current.pvl` is the removal as built. Besides `nsproof` and `proofnocommit` above, two weakened ones show what each part carries (two more, `oldkey` and `noself`, are Lost or Stolen's, below):

- **`ratchet`, the new fleet key derived from the old.** The new key is the removed device's: it held the old one. The new document's id and ticket stay secret, as they are sealed and only checked. A fresh key per epoch is what keeps a removed device out.
- **`nocheck`, no successor check.** Authenticity fails. Anyone can seal a member a key and ticket, and a record needs only a current device's signature, which the thief of a remaining device's sync keys has. The account-signed check is what keeps a follower on the removal's own document.

### Assumed or argued, not proven

- **One removal, from one document.** There is no accepted-epoch state here and only one old document. Two removals from one document at once each seal to the device the other removes, and split the account (`KNOWN-SECURITY-LIMITATIONS.md` §5). Removals in sequence, a successor copied into another document (a successor names the document it leaves, and counts only there), the epoch a device has accepted, and a record replayed into another document (a record opens only for the document it was sealed in) are the fleet read's rules, for `keys-account`'s tests and keyhole's scenario.
- **The take-up, as modelled.** One vault on one old document, with one member's vault key. The record a sealed keyfile key travels in, and its sealer's signature, are left out, which accepts more: anyone seals the member any key. The holder of the old document also proves, on request, a move of any other vault id onto any document at any epoch with any commitment; the proof names its vault, so none of those moves this one. The world doesn't show a device a later re-key left out replaying the genuine epoch that moved the vault to a document it holds, to a member that skipped both re-keys: that device holds that epoch's keyfile key, so it is the same exception `rekey-witness.pv` shows for any left-out holder (`KNOWN-SECURITY-LIMITATIONS.md` §5).
- **Stopping, as against acting.** A device stops publishing or sharing a vault's old document on the account's claim alone (an epoch naming it as moved from), with no key. That fails safe and isn't modelled: whoever signs as the account can stall publishing, and nothing more.
- **Who a removal re-keys is bookkeeping.** The model re-keys the vault its removed device holds; which vaults those are is the fleet read's rule, argued here and tested in `keys-account` and keyhole, not modelled. A removal re-keys every vault the removed device may hold: a member at the vault's epoch, sealed its secrets above it, or named by the account's carried members. For every vault it doesn't re-key, it writes into the new document the account's carried members: everyone who may hold it in the old document, less the removed device. So moving to a new document never drops a device from what a later removal re-keys, even one locked since, which hasn't sealed itself the vault there. A carried-members record counts only for the vault, epoch and document it names (or an epoch above, not yet read), and only for current devices; the next re-key or removal supersedes it.
- **Current is fixed.** The removed device is never a current device in the model, so its enrolment can't make it a sealer; in the code, a device is current as each document's read has it, and a device removed later is still current in the documents before.
- **A ticket is its capability alone.** A real write ticket also names peers to dial, which the check doesn't bind: whoever can sign a record as a current device can choose the peers a follower first dials, though never the document or key it takes.
- **The account key stays private.** Remove Device assumes the removed device won't sign as the account; it holds the account key, so a hostile one could enrol a device of its own in the old document and lead a device that hasn't yet followed elsewhere. If there is any doubt about who has the device, the verb is Lost or Stolen, which replaces the account keys (below).
- **Whom to seal to.** The remover seals only to remaining devices, as the user chooses them; the rule is the client's.
- **Perfect primitives.** As for the vault secrets suite.

## Lost or Stolen, as modelled

Lost or Stolen is for a device that may be in someone else's hands with the account identity key on it. On top of Remove Device's writes, the device running it makes new account identity and encryption keys under the same recovery key, and the recovery key, which no device holds (the user enters its code), signs a replacement into the old document: the document it leaves, the new fleet epoch, the check, the new identity and encryption keys and the remover's enrolment. The new document's records count under the new identity. There the remover enrols itself again and seals the new account keys to each remaining device's vault key, with HPKE base mode, binding the new document, the new identity, the sealer and the member.

A remaining device follows only a replacement under the recovery key. Its sealer is the remover the replacement names, with the keys its enrolment carries; the key and ticket must open for the device and be named by the check. Then, reading the new document as the new identity's, it takes up the account keys the sealer's enrolment there sealed to it, if they are that identity and that encryption key, as the replacement signed them, under the recovery key it already holds. The envelope names no sender, so the keys count only as the ones the replacement names.

The world (`LostWorld` in `protocol.pvl`): the lost device and the account identity key it held are the attacker's from the start, so it signs as the old account: enrolments of its own devices, tombstones of the account's, successors to documents of its own. One replacement, run by an honest device. Any number of remaining devices, honest or with leaked sync keys, as in the removal world.

| File | Property | No break | Harvest | Broken |
| --- | --- | --- | --- | --- |
| `lost-secrecy.pv` | The new fleet key, the new document's write ticket, the new account identity and encryption keys and the re-keyed vault's keyfile stay secret unless a remaining device's sync keys leaked, though the attacker signs enrolments as the old account. The first two are sealed to that device's relay key. The others are sealed to a vault key, but the enrolment says which: with that device's signing key as well as the old account key, the attacker enrols its id with a vault key of its own | holds | holds (`lost-harvest.pv`) | holds (`lost-broken.pv`) |
| `lost-authenticity.pv` | A remaining device follows only to the key, ticket, identity and encryption key the replacement made, and takes up only those account keys, against an attacker that signs as the old account | holds | | holds (`lost-broken.pv`) |
| `lost-witness.pv` | Sanity: a remaining device does follow and take up the new keys, and the attacker does hold the old identity key. And the residual `lost-secrecy` excuses is real: the attacker can reach the re-keyed keyfile, through a remaining device whose sync keys leaked | fails, as it should | | |
| `lost-rekey-broken.pv` (1, 2) | **Lost or Stolen under the classical break** (`LostRekeyWorld`): the attacker holds the old account identity key, what the lost device held of its vaults, and every document's namespace secret. A member changes its copy of a vault the lost device never held only for a move a holder of that vault's old document made, to that document, at that epoch and to that holder's keyfile key | | | holds |
| `lost-rekey-broken.pv` (3) | The exception that is owed: a vault the lost device did hold, it moves. It has that epoch's keyfile key, and proves a move of its own. Re-keying those vaults is what Lost or Stolen is for | | | fails, as it must |

Under `current` these hold for the recovery-signed path only: the follower takes a replacement only under the recovery key. A device that reads only an old-key replacement (a user without the code ran it) is in the `oldkey` row's world, below, whatever else the code does.

`oldkey` is Lost or Stolen without the recovery code: the replacement counts under the old account key. Authenticity fails on both queries: the attacker signs a replacement of its own naming a document, key and identity of its own, and remaining devices follow it and take up account keys it sealed. That is what the old-key authority can't do against a thief holding the same key: it can race the replacement. The recovery key's signature is what the thief can't make, so a recovery-signed replacement outranks one the old key signed, and the old-key one reinstates nobody (a tombstone the thief writes stands); both ranking rules are the fleet read's, tested in `keys-account`, not modelled.

`noself` counts an enrolment on the account's signature alone, as the enrolment format did before it carried the device's. Secrecy fails on all five queries: the old account key enrols a remaining device's id with keys of the attacker's, and the remover, which chooses devices by id and seals to the keys their enrolment names, seals the new fleet key, the new document's capability, the new account keys and the re-keyed keyfile to the attacker. The device's own signature over its keys is what the old account key can't make; the new identity signs the same request again, so it carries over.

Assumed or argued, not proven:

- **Who follows is left out.** The follower ignores tombstones and plain successors altogether, which accepts more than the reader does: the old identity key can tombstone any device, and a replacement outranks every successor. Which devices a replacement names (the user's choice; a named device follows even if the old key tombstoned it) decides who may follow, not what they follow to, and isn't modelled.
- **A device already led away.** A remaining device that followed a successor the old identity key signed before the replacement was written is on the thief's document, holding the thief's key; nothing the replacement writes reaches it, and it pairs again (`KNOWN-SECURITY-LIMITATIONS.md` §5).
- **What is signed again.** The new document carries the old one's account records signed again under the new identity, as read. A forged vault epoch, carried members or a person's pin the old identity key signed for something the replacement doesn't re-key is carried over with the rest, commitment and proof copied as they stand. With the take-up's checks that is denial of service: a member changes its copy only on a holder's proof and to the committed key (`lost-rekey-broken.pv`). The carrying itself is argued in `KNOWN-SECURITY-LIMITATIONS.md` §5, not modelled.
- **Fields left out.** The modelled replacement signs the document it leaves, the epoch, the check, the new identity and encryption keys and the remover's enrolment. The code's also signs a version, the old identity key, the devices that remain and which key authorised it, and carries the successor the new identity key signed, which the model has no counterpart of; the authority is the signing key here, and the rest only narrows who follows (above) or is carried for People, so leaving it out accepts more, not less.
- **One replacement.** Two from one document under the same authority: the highest epoch and check wins for every reader, and each seals to the devices the other removes, as two removals split the account. Under different authorities the recovery key's wins whatever its epoch, which is how the recovery code answers a thief's old-key replacement, for the devices still reading that document. Each sits in a slot of its own (all of it but its signature), so a copy of any part of one can't put that one out of what a reader keeps.
- **The take-up world against a lost device.** `LostRekeyWorld` is the take-up before a member has followed the replacement, reading epochs under the old identity key, which the attacker holds: the worst case. After it follows, epochs count under the new identity.

## The backup, as modelled

`backup/` models the disaster-recovery backup: one file that gives back an account's vaults when every device is gone, opened with nothing but the recovery code. The recovery secret gives the recovery signing key and the backup key (an X-Wing key, suite 2), as independent one-way derivations. The recovery key signs the binding: the suite, generation 0, the backup public key and the account identity key of the moment. It later replaces the account's keys (Lost or Stolen with the code), a link that raises the generation by one, and a device then replaces them again with its identity key (Remove Device), a link that doesn't. Devices write backups: a fresh encapsulation to the backup key, a header in the clear (suite, code-check salt and tag, encapsulation), and a chunk sealed under HPKE's exported payload key holding the payload (the writer's record and the vaults) and the writer's identity signature over the header and payload. Restore holds only the code: it checks the code check, opens the chunk, walks the record's chain under the recovery key (no link, one or two, each recovery- or identity-signed), checks the record names the code's own backup key and the header's suite, and checks the writer's signature.

The attacker holds from the start what a stolen device holds: the backup public key (device-confidential in the code, given away here), every record, every public key, and in a lost account the identity key of before the replacement. It reads and writes the backup folder, so it can also seal files to the backup key. It never holds the code. Accounts come lost and not lost, any number of each.

### What is proven

`witness.pv` first shows none of it is vacuous (every query fails, as it should): restore does accept an honest file at generation 0, one at generation 1 through the code's replacement, and one whose writer is two links from the binding; it accepts a file by a key a lost device vouched for with an identity-signed link of its own; and a device does seal to a backup key.

With the curves intact (`secrecy.pv`, `authenticity.pv`):
- A backup's vaults stay secret, the lost device's own earlier files included; so do the recovery secret and the backup private key.
- Restore accepts only a file whose writer the recovery key's chain vouches for: written by an honest device of that account, or by a key a lost device of that account held. A file of one account is refused for another, and the vaults restored under one account's code were written for that account.
- A file at the generation the code's replacement raised was written by an honest device: a lost device's file never outranks one written after the code replaced the keys, whatever identity-signed links it adds.
- A device seals only to a backup key the account's recovery key bound (no key substitution).
- Restore accepts a file only under a suite and backup key the recovery key bound. This one doesn't rest on the binding's signature: restore derives the key from the code and reads only suite 2.

**Harvest** (`harvest.pv`, the classical break after every file is written and restored): the three secrecy claims hold. X-Wing is what holds them: with the deleted suite 1's X25519 alone (`binding-suite1.pvl`) the break gives the backup private key and every file's vaults, though not the code.

**Broken** (`broken.pv`, the classical break from the start, which forges every Ed25519 signature): the secrecy claims still hold for files written by devices that took their backup key at set-up, as do the suite-and-key claim and the cross-account claim. The writer chain, the ranking and the device's binding check are **tracked, expected false**: they rest on the recovery key's and the identity keys' signatures, and turn on as the recovery key becomes hash-based (the binding check, and the ranking's recovery-signed link) and identity signatures composite (the writer chain, and the ranking's writer).

### Weakened bindings

- `nocheck`: a device seals to whatever backup key a record names, without checking the binding. Key substitution follows: the device seals to a key the attacker picked.
- `suite1`: DHKEM(X25519) alone, the deleted suite, in the harvest world (above).

### Assumed or argued, not proven

- **One chunk.** The STREAM construction's per-chunk nonce (index and last-chunk flag) is what refuses a reordered, dropped, repeated or truncated chunk; it is an AEAD property, covered by keys-account's tests, not modelled.
- **The code is a strong secret here.** It is 128 bits, never guessed; Grover's square root against it is the plan's accepted residual, not modelled.
- **Set up again.** A generation is raised here only by a recovery-signed replacement. Setting the backup key up again over the same identity key while a lost device still holds that key would let the lost device write at the new generation; the client must raise it together with a replacement, as `keys-account`'s backup notes say.
- **Not yet modelled:** setting the backup key up again (a second binding at a later generation; every binding here is generation 0, and keys-account's tests cover `set_up`), the standalone backup's device certificate (not built yet), and chains holding links an old account key authorised, in a world where that key's signatures can be forged (with composite identity signatures).

| File | What it holds |
| --- | --- |
| `run.sh` | Runs every suite and checks each against its manifest |
| `pairing/expected.txt` | The manifest: every run and the result expected of each of its queries |
| `pairing/primitives.pvl` | Types, cryptographic primitives, message and payload formats, events |
| `pairing/transport-claimed.pvl`, `pairing/transport-authenticated.pvl` | The two transport variants; exactly one is loaded |
| `pairing/binding-current.pvl`, `pairing/binding-noshares.pvl` | What the key-set signature covers: the protocol's signature, or a weakened one without the two shares, loaded only by the misbinding models; exactly one is loaded |
| `pairing/protocol.pvl` | The two roles, the three payload flows, the attacker's levers and the world |
| `pairing/*.pv` | One group of queries each, with the world it is asked in |
| `vault-secrets/expected.txt` | The vault secrets suite's manifest |
| `vault-secrets/primitives.pvl` | X-Wing, signatures, HPKE's base-mode key schedule and AEAD, the keyfile commitment, write tickets, the signed formats and the classical break |
| `vault-secrets/transport-fleet.pvl` | The fleet document, which the attacker reads and writes |
| `vault-secrets/binding-*.pvl` | The sealing as built (`current`) and its two weakenings; exactly one is loaded |
| `vault-secrets/protocol.pvl` | Enrolment, epochs, sealing, opening, the world, and the break worlds |
| `vault-secrets/*.pv` | One group of queries each |
| `removal/expected.txt` | The removal suite's manifest |
| `removal/primitives.pvl` | X-Wing, signatures, HPKE's base-mode key schedule and AEAD, the fleet key's MAC, the keyfile commitment and the move proof's fields, write tickets, a document's namespace-secret signatures, the signed formats and the classical break |
| `removal/transport-fleet.pvl` | The fleet document, which the attacker reads and writes |
| `removal/binding-*.pvl` | The removal, Lost or Stolen and the move proof as built (`current`) and six weakenings; exactly one is loaded |
| `removal/protocol.pvl` | The removal, the remaining devices, following, the removed device's two phases and the world; Lost or Stolen's world; taking up a re-key in its two steps, with its move proof and commitment; the take-up against a lost device; the break worlds |
| `removal/*.pv` | One group of queries each |
| `backup/expected.txt` | The backup suite's manifest |
| `backup/primitives.pvl` | Signatures, the recovery secret's derivations, the backup KEM (X-Wing, and X25519 alone for the witness), HPKE's export and the chunk's AEAD, the file's and record's formats, generations and the classical break |
| `backup/transport-cloud.pvl` | The backup folder and what a stolen device holds, which the attacker reads and writes |
| `backup/binding-*.pvl` | The backup as built (`current`) and two weakenings; exactly one is loaded |
| `backup/protocol.pvl` | Writing, the device's binding check, restore, the account and the break worlds |
| `backup/*.pv` | One group of queries each |
