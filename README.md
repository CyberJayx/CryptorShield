# CryptorShield - ransomware canary tripwire

By **Cyberjay**. Deploys decoy canary files (names sort early in a directory sweep, content randomised per deployment with `secrets`), records SHA-256 hashes in a manifest, and later reports any canary modified, deleted or renamed - with size/entropy change as a supporting signal. It also flags ransom-note-style filenames and canaries renamed to a new extension (filename evidence only, contents never opened). Optional HMAC-SHA256 manifest signature (key via PBKDF2-HMAC, passphrase from environment). **Detection only: no homebrew encryption, no prevention claims.** For encryption use age/BitLocker/LUKS/VeraCrypt; for prevention, EDR + least privilege + offline backups.

Stdlib-only Python 3.11+, fully offline, synthetic sample data only.
A single-file offline UI lives at `ui/index.html` - sample canary status plus an entropy explainer.

## Quick start

```bash
python3 cryptor_shield.py --demo
python3 cryptor_shield.py deploy ./watched-folder
python3 cryptor_shield.py check ./watched-folder   # exit 1 on alert
CRYPTOR_PASSPHRASE='...' python3 cryptor_shield.py deploy ./folder --sign
```

## Demo (real output)

```text
$ python3 cryptor_shield.py --demo
== deploy + clean check ==
CryptorShield check: <tempdir> (deployed <timestamp>)
  [OK      ] 000_critical_ledger.txt - hash matches baseline
  [OK      ] 001_salaries_template.txt - hash matches baseline
  [OK      ] 002_vault_manifest.txt - hash matches baseline
  [OK      ] 003_backup_index.txt - hash matches baseline
All canaries intact. (No tripwire hit is not proof of no compromise.)

== after simulated encryption sweep (1 overwritten, 1 deleted) ==
CryptorShield check: <tempdir> (deployed <timestamp>)
  [MODIFIED] 000_critical_ledger.txt - hash changed; size 119->2048, entropy 4.934->7.907 (near 8.0 suggests encrypted/compressed content)
  [MISSING ] 001_salaries_template.txt - deleted or renamed - classic encryption-sweep behaviour
  [OK      ] 002_vault_manifest.txt - hash matches baseline
  [OK      ] 003_backup_index.txt - hash matches baseline
ALERT: canary tripwire hit. Isolate the host from the network, preserve evidence, and check backups before touching files.
```

## MITRE ATT&CK mapping

| Technique | Where it applies |
|---|---|
| Data Encrypted for Impact (T1486) | Canary modification during encryption sweep |
| Inhibit System Recovery (T1490) | Canary deletion/rename behaviour |
| Data Encrypted for Impact (T1486) | Ransom-note filename / extension-change indicators alongside canary hits |

## Tests

```bash
pip install pytest
python -m pytest tests -q   # 13 tests
```

CI runs the suite on Python 3.11 and 3.12 (`.github/workflows/tests.yml`).

## Limitations

- A tripwire only fires if the sweep touches canaries; targeted encryption of specific files may miss them.
- Polling model: run `check` on a schedule (cron/Task Scheduler) or wrap it; it is not a kernel driver.
- Entropy is a supporting signal - compressed/encoded legitimate files also score high.
- Protect the manifest: sign it (`--sign`) and/or store a copy off-host.

## Roadmap

- Watch-mode with filesystem events (optional watchdog) alongside polling.
- Canary placement strategy per folder type (documents, shares, backups).
- Alert webhook (opt-in, analyst-configured) on tripwire hit.

## Safety

Defensive use on systems/data you own or are authorised to analyse.
No network calls, no active scanning, no automated containment.
See `SECURITY.md`.
