# SeceoKnight URLhaus add-on (malware sites)

Alerts when a Windows computer looks up or connects to a malware site from the
[URLhaus](https://urlhaus.abuse.ch) list (abuse.ch).

| Rule | Alerts on | Level |
|---|---|---|
| **100702** | DNS lookup of a malware domain (Sysmon event 22) | 12 |
| **100703** | Network connection to a malware IP (Sysmon event 3) | 12 |

Both rules start **SOAR playbook 22** (Computer contacted a URLhaus malware site). Keep these IDs.

```
URLhaus (every 6 hours) → filter (safe platforms, your safe list) → collector lists → rules 100702 / 100703
   → alert in the SIEM → SOAR playbook 22 (check, case, block on the FortiGate after approval)
```

Everything runs on the **collector**. The SOAR machine and the Edge Defence machine need no change.

## 1. Install (on the collector, as root)

**Get the abuse.ch Auth-Key** (free, once). abuse.ch only gives the list with a key:
1. Go to https://auth.abuse.ch and log in (Google, GitHub, X, LinkedIn or Microsoft account).
2. Open **Optional**, then under **API Keys** click **Generate Key**, and copy it.

Then:

```
bash /root/seceoknight-collector/addons/urlhaus/install-urlhaus.sh
```

It asks for the key once (hidden while you paste) and keeps it in `/etc/seceoknight-urlhaus.env`
(root only). To replace the key later: `bash .../install-urlhaus.sh --new-key`.

✅ The output ends with `Manager running with the URLhaus rules` and shows, for example,
`Lists now: 850 malware domains, 120 malware IPs`.

Safe to run again (for example after `git pull` with a newer version). Your own safe list is kept.

## 2. What is never listed (no false alarms on normal sites)

Attackers often store malware on normal sites, such as `https://github.com/someone/bad.exe` or a
Google Drive link. A DNS lookup only shows the site name (`github.com`), so listing it would raise an
alert every time anyone opens GitHub. These are skipped:

- **Shared platforms**, built in (`safe-domains.txt`): GitHub, GitLab, Google (Drive, Docs, storage),
  Microsoft (OneDrive, Office), Dropbox, Box, MediaFire, MEGA, WeTransfer, Discord, Telegram,
  WhatsApp, Facebook, LinkedIn, link shorteners, public DNS servers and similar.
- **Your own safe list**: `/opt/seceoknight/etc/lists/urlhaus/safe-domains-local`.
- **Private addresses** (192.168.x.x, 10.x.x.x, ...).

A site that belongs **entirely** to an attacker is still listed, even on a shared platform's address
space, for example `evil-name.github.io`.

Malware links **on** shared platforms are caught by **Edge Defence** (it sees the full link) and by the
SOAR **URLhaus connector** in the playbooks.

Each update writes what it skipped to the log, for example `850 domains, 120 IPs, 64 skipped as safe:
drive.google.com, github.com, ...`.

## 3. Add your own safe names

```
nano /opt/seceoknight/etc/lists/urlhaus/safe-domains-local
```

One per line:

```
seceoknight.online
yourcompany.com
=files.partner.com
203.0.113.10
```

`yourcompany.com` also covers every name ending in `.yourcompany.com`; `=name` covers only that exact
name. Then apply it now (otherwise at the next update):

```
/usr/local/bin/update-seceoknight-urlhaus.sh
```

## 4. Check it works

```
tail -20 /var/log/seceoknight-urlhaus-update.log
head -5 /opt/seceoknight/etc/lists/urlhaus/urlhaus_domains
```

**Safe test** from a Windows computer with Sysmon (nothing is downloaded, only a name lookup):

1. On the collector, take one domain from the list: `sed -n 1p /opt/seceoknight/etc/lists/urlhaus/urlhaus_domains`
   (the part before `:urlhaus`).
2. On the Windows computer, in PowerShell: `Resolve-DnsName THAT-DOMAIN -ErrorAction SilentlyContinue`
3. Within a minute the SIEM shows rule **100702** for that computer.

Do not open the domain in a browser.

## 5. Needs

- Windows computers with **Sysmon**, DNS logging on (event 22). Install: SOAR repo `PLAYBOOKS.md`, item W3.
  The base tuning already sends the Sysmon log of every Windows agent to the collector.
- Internet from the collector to `urlhaus-api.abuse.ch` (HTTPS).
- The free abuse.ch Auth-Key (section 1). If the update log says the key was not accepted
  (HTTP 401 or 403), make a new one and run `bash .../install-urlhaus.sh --new-key`.

## 6. Files

| Where | What |
|---|---|
| `/opt/seceoknight/etc/rules/seceoknight-urlhaus.xml` | the two rules |
| `/opt/seceoknight/etc/lists/urlhaus/urlhaus_domains`, `urlhaus_ips` | the lists, rebuilt every 6 hours |
| `/opt/seceoknight/etc/lists/urlhaus/safe-domains-local` | your safe list (kept on updates) |
| `/usr/local/share/seceoknight-urlhaus/safe-domains.txt` | built-in safe platforms |
| `/usr/local/bin/update-seceoknight-urlhaus.sh` | the update |
| `/etc/seceoknight-urlhaus.env` | the abuse.ch Auth-Key (root only) |
| `/etc/cron.d/seceoknight-urlhaus-update` | schedule (every 6 hours at :25) |
| `/var/log/seceoknight-urlhaus-update.log` | update log |

The manager is restarted only when a list really changed. If a download fails or looks wrong,
the current lists stay.

## 7. Coming from the old hand-made URLhaus setup

The old setup used `/var/ossec/etc/rules/urlhaus_rules.xml` and a root crontab line. On a server
that had it, before installing:

```
mv /var/ossec/etc/rules/urlhaus_rules.xml /root/ 2>/dev/null
crontab -l | grep -v update_urlhaus.sh | crontab -
```

The installer stops with a clear message if rules 100702 or 100703 still exist elsewhere.

## 8. Remove

```
bash /root/seceoknight-collector/addons/urlhaus/install-urlhaus.sh --remove
```
