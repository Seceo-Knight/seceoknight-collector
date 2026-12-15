# SeceoKnight base tuning (every client)

The collector setup scripts run it automatically at the end. By hand (after an upgrade, or after
changing `levels.conf`), on the collector, safe to run again:

```
sudo bash /root/seceoknight-collector/addons/base-tuning/install-base-tuning.sh
```

| What | File in `/opt/seceoknight/etc/rules/` | Why |
|---|---|---|
| Rule **100650** ransomware (shadow copies deleted) | `seceoknight_soar_rules.xml` | SOAR ransomware playbook (same file the SOAR forwarder installs) |
| Rule **100830** registry mtime-only change, level 1 | `seceoknight-tuning.xml` | Less noise from default rule 594 |
| Rule **100961** svchost as a normal service, level 0 | `seceoknight-tuning.xml` | Sysmon false positive (rule 61618) |
| Rule **255000** PowerShell started (Sysmon event 1), level 12 | `seceoknight-sysmon.xml` | See PowerShell use on every PC |
| Rules **255010-255014**, level 0: PowerShell started by the SeceoKnight agent's own security checks, PowerShell's temporary DLLs in `SystemTemp` and its policy test files, Windows `sdbinst.exe` during updates, the SeceoKnight `remove-threat.exe` unpacking itself | `seceoknight-sysmon.xml` | Proven false positives of rules 255000, 92205, 92217, 92213, 92058 (about 100 a day per PC). Each checks program, user and path, so the same trick by anything else still alerts |
| Rule **255020** Tor Browser started, level 10 | `seceoknight-sysmon.xml` | SOAR playbook *Suspicious program dropped or started* |
| Every Windows agent sends the **Sysmon** and **Defender** logs | `/opt/seceoknight/etc/shared/default/agent.conf` | Central setting, nothing to add on each PC |
| Rules **81606** (FortiGate login failed), **81626** (FortiGate admin login), **5712** and **5763** (SSH brute force) at level **12** | `seceoknight-levels.xml` | So the AI and the SOAR see them |
| Owner `seceoknight` and mode 660 for every file in `etc/rules`, `etc/decoders`, `etc/lists` and the shared `agent.conf` | | Files made by hand as root are fixed too |
| Agent version patch | manager API `utils.py` | SOAR / active response on agents that report `SeceoKnight v...` |

**Change the level of any default rule.** Never edit the files in `/opt/seceoknight/ruleset/rules/`:
every upgrade replaces them and the change is silently lost. Put the rule in a list instead; the add-on
writes an `overwrite="yes"` copy with the new level into its own file, which survives upgrades.

- **For every client:** add a line to `addons/base-tuning/levels.conf` in this repo, commit and push:

  ```
  60204 12    # Windows: multiple logon failures
  ```

- **For one client only:** on that collector, add the same kind of line to
  `/opt/seceoknight/etc/seceoknight-levels.conf` (create the file). A rule in both lists gets this one.

Then run the install command again. Find a rule's ID, file and current level:
`grep -rn -A6 'id="60204"' /opt/seceoknight/ruleset/rules/`. Levels: 0 to 15, 12 and up count as critical.

**After a manager upgrade** run it again: the version patch is in a file the upgrade replaces.

Every rule is checked by the manager (`analysisd -t`) before the restart. If anything is refused, or the
manager does not start, the previous files are put back. Backups: `/root/seceoknight-base-tuning-backup-<date>`.

**Own rules** go in `/opt/seceoknight/etc/rules/local_rules.xml`, with IDs from **120000** up (lower IDs
are used by the SeceoKnight add-ons).

Undo: delete the three files above and run `systemctl restart seceoknight-manager`; for the version patch
copy `utils.py.bak-seceoknight` back over `utils.py`.

## Rule texts say SeceoKnight

Some built-in rules still describe themselves with the open-source engine's name
("New wazuh agent connected."). The installer adds `seceoknight-rule-texts`, which rewrites
only the text inside `<description>` of the built-in rule files to SeceoKnight. Rule IDs,
groups, decoders and matching are not touched. It runs at every manager start (systemd
`ExecStartPre`), so the texts stay clean after a manager upgrade, and puts the original
files back if the manager's rule check fails.

```
seceoknight-rule-texts --check     # how many texts would change
seceoknight-rule-texts             # rewrite now (the next manager restart uses them)
```
