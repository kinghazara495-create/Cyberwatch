# 📋 CYBERWATCH SOC — Alert Checking Guide

How to find, inspect, and respond to **every alert type** (brute force, high severity, SQLi, XSS, path traversal, unusual login, access denied, etc.).

---

## 1. Where to see alerts

| Page | URL | What it shows |
|------|-----|---------------|
| **Dashboard** | `/dashboard` | Live alert stream, map, security score, DREAD risk, mitigated threats |
| **Alert Center** | `/alerts` | Full triage queue — filter by severity (Critical / High / Medium / Low) |
| **Threat Analysis** | `/analysis` | IP reputation, forensic lookup, MITRE ATT&CK, abuse score |
| **Assign Alerts** | `/assign` | Assign alerts to analysts (admin/analyst) |
| **Investigation** | `/investigation/<id>` | Deep dive on a single alert — notes, status, linked events |
| **Detection Engine** | `/detection` | Run the detection engine manually, view configured rules |
| **Settings** | `/settings` | Change rule thresholds, window sizes, enable/disable rules |
| **Reports** | `/reports` | Executive summary + CSV / encrypted export |

---

## 2. How to check each alert type

### A. Brute Force / Multiple Failed Logins
**What it is:** 5+ failed login attempts for the same account within 5 minutes.

**How to check:**
1. Go to **Alert Center** (`/alerts`)
2. Filter severity: **HIGH** or **CRITICAL**
3. Look for alerts named *"High Frequency Failed Logins Detected (Brute Force Indicator)"*
4. Click **Investigate** to see the linked failed-login events, source IPs, and timestamps
5. On the investigation page, add notes and set status to **Resolved** when done

**API check:**
```bash
GET /api/alerts?severity=HIGH
```
Look for `rule_name: "MULTIPLE_FAILED_LOGINS"` or `vector: "Brute Force"`.

---

### B. Repeated Failed Logins (Warning)
**What it is:** 2+ failed login attempts for the same account within 10 minutes.

**How to check:**
1. **Alert Center** → filter severity **HIGH**
2. Look for rule *"Repeated Authentication Failures"*
3. Investigation page shows which account and which IPs failed

---

### C. Suspicious IP Burst
**What it is:** 2+ failed logins from the **same IP address** (targeting possibly many accounts).

**How to check:**
1. **Alert Center** → look for *"Suspicious Remote IP Activity (<IP>)"*
2. The `src_ip` field shows the offending IP
3. Click **Block IP** to firewall-block it (status becomes *Firewall Blocked*)
4. Go to **Threat Analysis** (`/analysis`) → paste the IP → see abuse score, MITRE, city, blocked status

---

### D. Access Denied Burst (Privilege Probe)
**What it is:** 3+ access-denied events for the same account within 15 minutes.

**How to check:**
1. **Alert Center** → filter severity **MEDIUM**
2. Look for *"Access Denied Anomaly — Restricted Resource Probe"*
3. Investigation shows which resources were probed

---

### E. Unusual IP Login
**What it is:** Successful login from an IP never seen before for that user.

**How to check:**
1. **Alert Center** → filter severity **LOW**
2. Look for *"Unusual Login Activity — Unfamiliar Source IP"*
3. Check the `src_ip` vs the user's known IPs in the description
4. If suspicious, block the IP and reset the user's password

---

### F. SQL Injection Attempt (WAF)
**What it is:** Live SQLi payload (UNION, OR 1=1, SLEEP, etc.) intercepted by the WAF.

**How to check:**
1. **Alert Center** → filter severity **HIGH**
2. Look for *"Real-Time SQL Injection Attack Detected"*
3. The WAF already returned **403 Forbidden** to the attacker
4. Investigation shows the exact payload and source IP
5. Option: **Block IP** to prevent further attempts

**Quick WAF test:**
```
http://<your-server>:5000/login?file=../etc/passwd
```
→ Should return **403 Forbidden** and create a Path Traversal alert.

---

### G. Path Traversal Attempt (WAF)
**What it is:** `../`, `/etc/passwd`, `/.env`, `/wp-config` probes intercepted.

**How to check:**
1. **Alert Center** → filter severity **HIGH**
2. Look for *"Directory Traversal / Sensitive File Access Attempt"*
3. Same response as SQLi — blocked with 403

---

### H. XSS Injection Attempt (WAF)
**What it is:** `<script>`, `javascript:`, `onload=`, `alert(` payloads intercepted.

**How to check:**
1. **Alert Center** → filter severity **MEDIUM**
2. Look for *"Cross-Site Scripting (XSS) Exploit Attempt"*

---

### I. High / Critical Severity Alerts
**How to check ALL high-severity alerts at once:**
1. Go to **Alert Center** (`/alerts`)
2. In the **Severity** dropdown, select **HIGH** (or **CRITICAL**)
3. Table shows: severity, alert name, source IP, target, DREAD risk /10, status, assignee
4. Click **Investigate** on any alert to drill down
5. Click **Block IP** to stop the source IP
6. Click **✓ Done** to mark an alert as handled

---

### J. DREAD Risk Score (/10)
Every alert has a **DREAD risk** computed as:
```
(Damage + Reproducibility + Exploitability + Affected + Discoverability) / 5
```
- **8.5–10** = Critical (red)
- **6.5–8.4** = High (amber)
- **4.0–6.4** = Medium
- **Below 4** = Low

Check it on the **Dashboard** alert table or the **Investigation** page.

---

## 3. Responding to an alert (workflow)

```
1. Open Alert Center (/alerts)
2. Filter by severity (HIGH / CRITICAL first)
3. Click "Investigate" on an alert
   → View linked events, source IP, DREAD risk, description
4. Add investigation notes (text box) and set status:
   - Open → Investigating → Resolved
5. Click "Block IP" to firewall-block the source IP
   → Alert status changes to "Firewall Blocked"
6. (Optional) Assign to an analyst via /assign
7. Mark "✓ Done" when resolved
```

---

## 4. Map — only real threats

The world map on the **Dashboard** shows **only real alerts** from the database:
- Each dot = a real alert source IP with geo-location
- Line from dot to SOC = attack path
- Color = severity (red = Critical, amber = High, blue = Medium/Low)
- Click a dot to see IP, city, attack vector, status

**If the map is blank:** make sure you are connected to the internet (it loads OpenStreetMap tiles) and that there is at least one alert in the database. Simulate a threat with the **+ Simulate Threat IP** button on the dashboard to generate a test alert and see it appear on the map.

---

## 5. Simulating alerts for testing

On the **Dashboard**, click **+ Simulate Threat IP**. This creates a realistic alert (SSH brute force, Phishing, Malware, etc.) with a random source IP and DREAD score. It will immediately appear in:
- Alert table
- World map
- Severity badges

Use this to verify the full workflow (investigate → block → resolve) without waiting for real traffic.

---

## 6. Exporting alerts

- **CSV Report:** `/reports` → click **⇩ CSV Report** → opens/saves `cyberwatch_soc_report.csv`
- **Encrypted Report:** click **🔒 Encrypted** → saves `cyberwatch_report.enc`
  - Decrypt: `python decrypt.py cyberwatch_report.enc` (key in `instance/secret.key`)

---

## 7. Quick command reference

| Goal | Where / Command |
|------|-----------------|
| View all high alerts | `/alerts` → severity = HIGH |
| Investigate an alert | `/investigation/<id>` |
| Block a threat IP | Click **Block IP** on any alert row |
| Check IP reputation | `/analysis` → paste IP |
| Run detection engine | `/detection` → **Run Detection Now** |
| Change rule thresholds | `/settings` → edit threshold/window/severity |
| Export all alerts | `/api/export` (CSV) |
| Simulate a threat | Dashboard → **+ Simulate Threat IP** |
| View brute-force alerts | `/alerts` → filter HIGH, look for "Brute Force" |

---

## 8. Development-only demo credentials

These credentials are for local demo mode only. Never use them on an internet-facing or production deployment.

| Role | Username | Password |
|------|----------|----------|
| Admin | `admin` | `Admin@123` |
| Analyst | `analyst` | `Analyst@123` |
