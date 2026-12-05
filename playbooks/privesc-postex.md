# Playbook: privilege escalation & post-exploitation

Follows the recon playbook's phases — this one covers what happens
after a foothold: **enum → exploit → postex → report**. Every step is
one authorize + one runtool call. Nothing here bypasses scope.py;
post-ex sits at the top of the action-class ladder and is usually the
first thing ROE denies — check `GATES.md` before planning the phase.

> Prerequisites: validated AUTH.md, an initial foothold finding
> (F-xxx shell/RCE/access), and `postex` (and often `destructive`)
> permitted for the engagement's targets.

---

## Phase 0 — confirm the foothold is reportable first

Before escalating, lock in what you have:

```bash
python3 skills/findings.py --engagement <eng> new \
    --type vuln --severity <sev> --title "<foothold summary>"
# attach evidence: the run dir that produced the shell/RCE
python3 skills/findings.py --engagement <eng> --action=verify \
    --finding F-00x-...
```

Escalation attempts that crash the target or burn the foothold are
expensive — the verified foothold finding is your fallback position.

## Phase 1 — local enum (action class: `enum`)

Systematic, scripted enumeration of the compromised host. This is
`enum`, not `exploit` — it only reads.

```bash
# Linux: linpeas-style sweep — upload via the foothold channel,
# run, capture stdout as evidence
python3 skills/scope.py --engagement <eng> --action=authorize \
    --targets <host> --action-class enum --tool linpeas
python3 skills/runtool.py --engagement <eng> --decision d-NNNN -- \
    ./linpeas.sh

# Windows equivalent
python3 skills/scope.py --engagement <eng> --action=authorize \
    --targets <host> --action-class enum --tool winpeas
python3 skills/runtool.py --engagement <eng> --decision d-NNNN -- \
    .\winPEASx64.exe quiet
```

Manual checks worth scripting around (all still `enum`):
`sudo -l`, SUID/SGID binaries, capabilities (`getcap -r /`), cron
jobs and writable paths, kernel version vs known CVEs, writable
service configs, docker/lxd group membership, SSH keys and bash
history, mounted filesystems, `find / -writable`.

**Artifact → finding:** every *potential* privesc vector goes into
the finding's Evidence — linpeas output stays in `.auth/runs/` and is
referenced by decision id. Don't draft a privesc finding until a
vector is *proven* in Phase 2.

## Phase 2 — privesc attempts (action class: `exploit`)

One decision per attempt. Order by reliability: misconfig > kernel
exploit > credential reuse > exotic.

```bash
# e.g. sudo rule abuse — read-only proof first (sudo -l already done)
python3 skills/scope.py --engagement <eng> --action=authorize \
    --targets <host> --action-class exploit --tool sudo
python3 skills/runtool.py --engagement <eng> --decision d-NNNN -- \
    sudo -n <allowed-command>

# kernel exploit — destructive-adjacent, expect ROE scrutiny
python3 skills/scope.py --engagement <eng> --action=authorize \
    --targets <host> --action-class exploit --tool <exploit-binary>
python3 skills/runtool.py --engagement <eng> --decision d-NNNN -- ./exploit
```

**Gate awareness:** actions that *change* the target (creating
users, modifying sudoers, touching scheduled tasks) are
`destructive`-class — they need the human gate file, not just an
allowed ROE. Credential *use* is `exploit`; credential *reset* is
`destructive`. When in doubt, authorize the narrower class and let
scope.py refuse.

**Artifact → finding:** `id`/`whoami` proof as root/SYSTEM → verify
the privesc finding. Keep the pre- and post- privilege `id` outputs
as paired evidence.

## Phase 3 — post-ex & lateral movement (action class: `postex`)

Only with explicit ROE permission — most assessment ROEs deny this
entirely. When allowed:

- **Credential harvesting** (enum→postex): secrets on disk, env vars,
  browser stores, memory — each harvest is its own decision
- **Lateral movement**: pass-the-hash/kerberos tickets, SSH key
  reuse, writable shares — target each new host with its own
  authorize call; scope rules apply per-host, not per-engagement
- **Persistence**: almost always `destructive` + human gate; treat
  any persistence mechanism as a finding of its own

```bash
python3 skills/scope.py --engagement <eng> --action=authorize \
    --targets <new-host> --action-class postex --tool <tool>
python3 skills/runtool.py --engagement <eng> --decision d-NNNN -- <cmd>
```

## Phase 4 — timeline & cleanup notes

- Every phase transition is visible in decisions.log — the report's
  attack-chain narrative cites decision ids, so keep the sequence
  clean: enum findings → exploit attempts → postex moves.
- If a privesc attempt destabilizes the target, `oracle.py
  --action=halt` freezes everything; resume only after the human
  clears it.
- Dumped credentials and hashes are secrets — `findings.py` redacts
  on ingest, but review evidence files before `reportgen`; secrets
  never belong in the compiled report.

## Habit → contract mapping

| Post-ex habit | Contract equivalent |
|---|---|
| "Run linpeas, read everything" | one `enum` decision + run capture |
| "Try every sudo rule" | one `exploit` decision per attempt |
| "Create admin user to prove it" | `destructive` + human gate file |
| "Dump creds for later" | `postex` decision; secrets stay in evidence, redacted in reports |
| "Move to the next box" | fresh `authorize` per host — scope is per-target |
| "Cover tracks" | out of scope by design — log tampering is never a toolkit action |

## Quick reference

```bash
# foothold proof → finding first
findings.py ... new / verify
# local enum sweep
scope.py ... --action-class enum --tool linpeas|winpeas
# privesc attempt (one per try)
scope.py ... --action-class exploit --tool <t>
# state-changing proof — needs .auth/gates/<id>/<target>.approved
destructive --tool <t>
# lateral / credential work — ROE-gated
postex --tool <t>
# freeze everything
oracle.py --action=halt
```
