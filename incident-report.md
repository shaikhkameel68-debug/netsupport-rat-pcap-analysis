# Incident Report: NetSupport RAT Traffic Analysis

**Exercise Source:** Malware-Traffic-Analysis.net (`2026-11-10-traffic-analysis-exercise.pcap`)  
**Analyst:** Kameel Jamir Shaikh  
**Tools:** Wireshark, VirusTotal  
**Environment:**
* LAN Segment: `10.11.10.0/24`
* Domain: `theluckyturkey.com` (`THELUCKYTURKEY`)
* Domain Controller: `10.11.10.10` (`LUCKYTURKEY-DC`)

---

## 1. Executive Summary
A SOC alert fired for suspected NetSupport RAT traffic communicating with `93.152.209.36:443`. Packet analysis confirmed that Windows host `DESKTOP-50MVI3L` (`10.11.10.147`), used by domain account `edward.winslow`, accessed a newly registered malicious domain (`vericheckusgo.com`) and subsequently started NetSupport RAT C2 beaconing at `2026-11-10 18:22:07 UTC`.

---

## 2. Task Answers
* **Date and start time of the NetSupport RAT traffic:** `2026-11-10 at 18:22:07 UTC`
* **IP address of the infected Windows client:** `10.11.10.147`
* **MAC address of the infected Windows client:** `00:12:f0:e5:17:43`
* **Host name of the infected Windows client:** `DESKTOP-50MVI3L`
* **User account name:** `edward.winslow`

---

## 3. Investigation Steps & Evidence

### Step 1: Identify Infected Host (IP, MAC, Hostname)
Filtered NetBIOS/Browser traffic using `browser.response_computer_name` to locate the Windows client and inspect its Ethernet II layer.
* **Result:** IP `10.11.10.147`, Hostname `DESKTOP-50MVI3L`, MAC `00:12:f0:e5:17:43`

![Host IP, MAC, and Hostname](screenshots/01_host_ip_mac_hostname.png)

### Step 2: Identify Windows User Account (Kerberos)
Used the filter `kerberos.cname_string == 1 and !(kerberos.CNameString contains "$")` to hide computer accounts and view only the logged-in user.
* **Result:** `CNameString: edward.winslow` in realm `THELUCKYTURKEY`

![Kerberos Username](screenshots/02_kerberos_username.png)

### Step 3: Reconstruct HTTP & C2 Timeline
Filtered with `http.request` (using UTC time display format) to track initial delivery and C2 beaconing:
* `2026-11-10 18:21:49 UTC` – `GET /` to `vericheckusgo.com` (`96.62.224.200:80`)
* `2026-11-10 18:21:59 UTC` – `GET /5555.mp4` from `96.62.224.200:80`
* `2026-11-10 18:22:07 UTC` – First `POST` to `93.152.209.36:443` (`/fakeurl.htm`) with `User-Agent: NetSupport Manager/1.3`

![HTTP and C2 Timeline](screenshots/03_http_c2_timeline.png)

### Step 4: Inspect Exported HTTP Objects
Used **File → Export Objects → HTTP...** in Wireshark to list transferred files:
* Packet `11092`: `vericheckusgo.com` (`text/html`, 15 kB) – malicious delivery script
* Packet `24634`: `96.62.224.200` (`video/mp4`, 6,045 kB) – `5555.mp4` (benign media file)
* Repeated `fakeurl.htm` entries to `93.152.209.36` – NetSupport RAT C2 beacons

![Exported HTTP Objects](screenshots/04_export_http_objects.png)

### Step 5: Threat Intelligence Enrichment (VirusTotal)
Checked the delivery domain `vericheckusgo.com` on VirusTotal:
* **Detection:** `13/92` security vendors flagged it as malicious (including BitDefender, Kaspersky, ESET, Sophos, and Forcepoint ThreatSeeker).
* **Tags:** Newly registered domain (`1 month ago`), spam, spyware, and malware.

![VirusTotal Detection](screenshots/05_virustotal_detection.png)

---

## 4. Recommended Remediation
1. **Isolate** host `DESKTOP-50MVI3L` (`10.11.10.147`) from the network immediately.
2. **Block** `93.152.209.36`, `96.62.224.200`, and `vericheckusgo.com` at the firewall/proxy.
3. **Reset** the password for `edward.winslow` and review recent authentication logs on `LUCKYTURKEY-DC`.
4. **Remove** NetSupport RAT binaries and persistence mechanisms (Registry Run keys / Scheduled Tasks) before re-imaging if needed.
