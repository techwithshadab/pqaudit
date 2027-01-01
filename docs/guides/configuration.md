# Configuration (`pqaudit.toml`) & Inline Suppressions

`pqaudit audit` automatically loads `pqaudit.toml` from the current directory (or pass `--config path/to/pqaudit.toml`).

Generate a sector starter config with `pqaudit init`:

```bash
# Profiles: default, clinic, ngo, local-gov, startup
pqaudit init --profile clinic
```

---

## Complete `pqaudit.toml` Reference

```toml
[audit]
data_lifetime_years = 10
# quantum_horizon_years = 10           # default: the years left until 2035 (NIST IR 8547)
# signature_lifetime_years = 15        # how long signatures must keep verifying (default: data_lifetime_years)
# signature_renewal = true             # old signatures are re-timestamped or re-signed before they weaken
paths = ["src", "infra"]
rules = ["our-rules.json"]             # detection rules of your own, see the rule file guide
hosts = ["api.example.com:443", "smtp://mail.example.com:587"]
ssh_hosts = ["bastion.example.com:22"]
targets_files = ["fleet-targets.txt"]
no_env = true
fail_on = "p0"

[scoring]
org_profile = "regulated-fin-health"   # startup | smb | enterprise | regulated-fin-health | gov-defense
target_type = "app"                    # app | library | crypto-library | protocol | infra | ai-agent | consensus-bound

[policy]
pack = "nist-ir-8547"                  # nist-ir-8547 | cnsa-2.0 | omb-m-23-02 | eu-pqc | uk-ncsc | hyperscaler-2029
deny = ["MD5", "SHA-1", "3DES", "RC4"]
warn = ["AES-128", "SHA-256"]
allow = ["X25519"]

# Per-asset CARAF overrides (longest matching glob pattern wins)
[assets."payments/**"]
data_lifetime_years = 20
data_tier = "regulated"                # public | internal | confidential | regulated | sovereign
usage_role = "confidentiality_transit" # confidentiality_transit | confidentiality_at_rest | long_term_signing | ephemeral_auth | non_security

[assets."auth/jwt.py*"]
data_lifetime_years = 0.01
data_tier = "confidential"
usage_role = "ephemeral_auth"

[assets."vendor/hsm/**"]
data_lifetime_years = 15
migration_years = 3.5                  # Override third-party vendor migration timeline (Mosca Y)

[assets."firmware/**"]
signature_lifetime_years = 20          # devices in the field verify these signatures for 20 years
signature_renewal = false              # a boot ROM cannot check a renewed timestamp

# Shared blockers: things several assets wait on before they can migrate
[blockers."hsm-firmware"]
lead_time_years = 4                    # required; becomes Mosca's Y for every asset it holds up, if longer
assets = ["vendor/hsm/**", "keys/**"]
owner = "platform team"
evidence = "vendor roadmap, Q3 review"
confidence = "vendor-quoted"           # free text; the default is "assumed"
```

### Signature lifetime

Encryption and signatures fail differently against a quantum computer. Encrypted traffic
recorded today can be decrypted later, so it must hold for as long as the data must stay
secret. A signature only has to hold for as long as anyone relies on verifying it: firmware
images, code signing and roots of trust can be verified for decades, a TLS handshake for a
second. `--signature-lifetime` or `signature_lifetime_years` sets Mosca's X for long-term
signing keys. Without it, they use the data lifetime, as before.

### Signature renewal

Some signatures are kept trustworthy by renewal rather than by their own key. Archive
timestamps and evidence records (RFC 3161, RFC 4998, ETSI EN 319 102-1) wrap old signatures
in a new timestamp, made with a stronger algorithm, before the old one weakens. If the last
renewal before a quantum computer uses ML-DSA, SLH-DSA, LMS or XMSS, an old RSA or ECDSA
signature stays trustworthy however long it must verify.

`--signature-renewal` or `signature_renewal = true` says your long-term signatures are
renewed. Their lifetime then drops out of Mosca's inequality: only the migration has to beat
the horizon. Set it per asset where it does not hold. A verifier that only knows the original
key, such as a boot ROM checking firmware, cannot use a renewed timestamp, so those signatures
still need their full lifetime.

### Blockers

Assets that wait on the same thing share its lead time. An HSM that cannot do ML-DSA until a
firmware release holds up every key in it, whatever each key's own migration effort. A
finding a blocker holds up takes the blocker's lead time as its migration time when that is
longer. Every finding says where its migration time came from: an asset policy, a blocker,
or the org profile's default, which is marked as an assumption.

The report lists each blocker with the findings it holds up and its latest start: the
horizon less the longest lifetime among those findings and the lead time. The blocker with
the earliest latest start is the critical path. Blockers are declared, not inferred.

---

## Audited Inline Suppressions

Instead of silently ignoring findings, `pqaudit` records every inline suppression into a dedicated **Suppressed Findings Audit Trail** across JSON, text, Markdown, and HTML reports for auditor review.

```python
import hashlib

# Recorded in Suppressed Findings Audit Trail with reason
blob_id = hashlib.sha1(payload).hexdigest()  # pqaudit: ignore reason="Git object blob hash, non-security"
```

```python
# Automatic zero-deduction handling in Python AST (no suppression comment needed):
cache_key = hashlib.md5(raw_key, usedforsecurity=False).hexdigest()
```
