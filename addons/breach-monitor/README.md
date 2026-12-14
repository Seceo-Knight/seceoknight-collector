# SeceoKnight Breach Monitor

Finds company email addresses in data breaches and stealer logs, every day, and raises a SeceoKnight
alert for each address with a **new** breach. The SOAR playbook *Company credentials found in a breach*
turns that alert into a case and an email.

```
Every day about 02:30 (collector)
   │  ONE domain search per company domain, whatever the number of employees
   │  XposedOrNot (free, domain verified)  and/or  Have I Been Pwned (paid key)
   ▼
new breaches only (already reported ones are remembered)  ──▶  /var/log/seceoknight-breach-monitor/alerts.json
   ▼
SeceoKnight manager rules 100600-100608  ──▶  SOAR: case + email
```

## Rules

| Rule | Level | When |
|---|---|---|
| 100607 | 15 | Password in plaintext, or the address is in a stealer log |
| 100601 | 13 | Password exposed (hashed) |
| 100602 | 12 | Sensitive data exposed (bank, ID, health...), no password |
| 100603 | 10 | Three or more new breaches, or phone, home address or date of birth exposed |
| 100604 | 8 | Other breach (for example email and name only) |
| 100605 | 6 | Spam list only |
| 100606 | 3 | Daily run summary (health) |
| 100608 | 7 | A check could not be completed (key refused, rate limit, service down, unexpected answer) |

Each finding fires exactly one of 100601-100607. The alert has: `email`, `breaches` (name and date),
`exposed_data`, `password`, `breach_count_total`, `stealer_log`, `sources`.

## 1. Client onboarding: verify the domains (once per domain)

Do this for every client domain before step 3. You need: someone who can receive email on the
domain (or edit its DNS), and the client's Microsoft 365 / mail admin if a mailbox is missing.

### 1a. Make sure a verification mailbox exists

Both services send the verification link only to a fixed address on the domain:

| Service | Accepted addresses |
|---|---|
| XposedOrNot | security@, admin@, webmaster@, postmaster@, hostmaster@ |
| Have I Been Pwned | admin@, hostmaster@, info@, security@, webmaster@ |

`security@` and `admin@` work for both. If neither exists, add one as an **alias** on the IT
person's mailbox (Microsoft 365):

1. https://admin.microsoft.com > **Users > Active users** > click the IT user.
2. **Manage username and email** > under **Aliases** type `security`, pick the client domain.
3. **Add** > **Save changes**. Wait 10 minutes.
4. Send a test email to security@<domain> and check it arrives in that user's inbox.

If Microsoft 365 says the address is already in use, it belongs to someone else: use admin@ instead.
No mailbox possible? Both services also accept a DNS TXT record (or a file on the website).

### 1b. XposedOrNot (free, every client)

1. Open https://xposedornot.com/domain-monitoring and start verification for the domain.
2. **Address That Receives the Link:** pick the address from 1a (for example security@).
3. **Monitoring Email on This Domain:** type an IT address on the same domain (can be the same one).
   XposedOrNot sends its own breach emails and a quarterly summary there. Our alerts come from the
   SOAR, so these are only a backup. Optional: an Outlook rule that moves mail from xposedornot.com
   into a folder (move, don't delete).
4. Open the link in the email **within 30 minutes**.
5. Sign in to the XposedOrNot dashboard and copy the domain's **API key**. One key per domain.
   Do not email or paste the key anywhere; type it only in step 3 (`add-domain`).
6. Repeat for each domain of the client.

### 1c. Have I Been Pwned (only for clients who pay)

1. Buy a subscription at https://haveibeenpwned.com/API/Key (Core or higher; domain search needs it).
   Check the plan's limit on domain size (number of breached addresses) and number of domains.
2. In the HIBP dashboard open **Domain search**, add the domain and verify it (email to an address
   from 1a, DNS TXT record, meta tag or file on the website).
3. Copy the **API key** from https://haveibeenpwned.com/API/Key. One key covers all domains verified
   on that account. Type it only in step 3 (`set-hibp-key`).

### 1d. Onboarding checklist

- [ ] Verification mailbox works (test email received)
- [ ] Each domain verified on XposedOrNot, key copied
- [ ] Paying client: HIBP subscription active, each domain verified, key copied
- [ ] SOC email address for the SOAR playbook known

## 2. Install (collector, as root)

```
bash /root/seceoknight-collector/addons/breach-monitor/install-breach-monitor.sh
```

It installs the program in `/opt/seceoknight-breach-monitor` (outside the manager folder), the rules,
the manager setting that reads the alerts file, a daily timer and log rotation. The manager checks the
rules before the restart; if anything fails, the original files are put back. Safe to run again.
Only Python's standard library is used, nothing is downloaded.

## 3. Add the domains

```
seceoknight-breach-monitor add-domain gpcregulatory.com
```

It asks for that domain's XposedOrNot key (hidden). For a paying client:

```
seceoknight-breach-monitor set-hibp-key
seceoknight-breach-monitor add-domain clientdomain.com --sources xposedornot,hibp
```

Optional, addresses outside the company domains (checked one by one, once a day): edit
`/etc/seceoknight-breach-monitor.conf`, section `[extra_emails]`, `addresses = a@gmail.com, b@outlook.com`.

`first_run = report` (default) alerts for every breach already known on the first check of a domain.
`first_run = baseline` records them without alerts and alerts only for breaches found later.

## 4. Check

```
seceoknight-breach-monitor check-config     # settings, no requests
seceoknight-breach-monitor run              # check now
seceoknight-breach-monitor status           # last result per domain, problems, today's requests
```

## 5. Test the rules and the SOAR without a real breach

```
seceoknight-breach-monitor test-alert
```

It writes one test finding for `test-breach@<first domain>` (plaintext password). ✅ The SIEM shows rule
**100607**, and with the SOAR playbook on, a case and an email marked **TEST**.

## Limits: never reached in normal use

| Source | Requests the monitor makes | Its own daily budget | Source limit |
|---|---|---|---|
| XposedOrNot domain search | 1 per domain per day | 40 | 25 per hour, 50 per day |
| XposedOrNot one-by-one (extra addresses) | 1 per address per day, 3 s apart, at most 40 a run | 60 | per IP |
| Have I Been Pwned | 1 per domain per day | 400 | depends on the subscription |

On a "too many requests" answer the source is paused (no requests until the pause ends), the check is
reported as incomplete (rule 100608) and done again the next day. A failed check is never reported as clean.

## Files

| Path | What |
|---|---|
| `/etc/seceoknight-breach-monitor.conf` | Settings and keys (mode 600) |
| `/var/log/seceoknight-breach-monitor/alerts.json` | Read by the manager, JSON lines only |
| `/var/log/seceoknight-breach-monitor/monitor.log` | What each run did, problems in plain words |
| `/var/lib/seceoknight-breach-monitor/state.db` | Breaches already reported, budgets, last results |
| `/var/lib/seceoknight-breach-monitor/unexpected-*.txt` | A source's answer that was not in the documented format |
