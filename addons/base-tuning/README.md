# SeceoKnight base tuning (every client)

One command on the collector, safe to run again:

```
sudo bash /root/seceoknight-collector/addons/base-tuning/install-base-tuning.sh
```

| What | File in `/opt/seceoknight/etc/rules/` | Why |
|---|---|---|
| Rule **100650** ransomware (shadow copies deleted) | `seceoknight_soar_rules.xml` | SOAR ransomware playbook (same file the SOAR forwarder installs) |
| Rule **100830** registry mtime-only change, level 1 | `seceoknight-tuning.xml` | Less noise from default rule 594 |
| Rule **100961** svchost as a normal service, level 0 | `seceoknight-tuning.xml` | Sysmon false positive (rule 61618) |
| Rules **81606** (FortiGate login failed), **81626** (FortiGate admin login), **5712** and **5763** (SSH brute force) at level **12** | `seceoknight-levels.xml` | So the AI and the SOAR see them |
| Agent version patch | manager API `utils.py` | SOAR / active response on agents that report `SeceoKnight v...` |

**Why not edit the default rules?** Files in `/opt/seceoknight/ruleset/rules/` are replaced by every
upgrade, so a level changed there is silently lost. The add-on writes an `overwrite="yes"` copy of each
rule with the new level into its own file, which survives upgrades. More rules: run it with
`RAISE_IDS="81606 81626 5712 5763 60204"`.

**After a manager upgrade** run it again: the version patch is in a file the upgrade replaces.

Every rule is checked by the manager (`analysisd -t`) before the restart. If anything is refused, or the
manager does not start, the previous files are put back. Backups: `/root/seceoknight-base-tuning-backup-<date>`.

**Own rules** go in `/opt/seceoknight/etc/rules/local_rules.xml`, with IDs from **120000** up (lower IDs
are used by the SeceoKnight add-ons).

Undo: delete the three files above and run `systemctl restart seceoknight-manager`; for the version patch
copy `utils.py.bak-seceoknight` back over `utils.py`.
