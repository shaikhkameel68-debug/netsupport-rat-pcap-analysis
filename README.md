# NetSupport RAT Traffic Analysis (PCAP)

A SOC Level 1 investigation analyzing a malicious packet capture (PCAP) from **Malware-Traffic-Analysis.net** (`2026-11-10-traffic-analysis-exercise.pcap`) to identify an infected Windows host, the compromised user account, the delivery domain, and NetSupport RAT C2 traffic.

## Tools Used
* **Wireshark** – Packet filtering, timeline reconstruction, and HTTP object extraction
* **VirusTotal** – Domain reputation and threat intelligence enrichment

## Key Findings
| Detail | Result |
| :--- | :--- |
| **NetSupport RAT Start Time** | `2026-11-10 18:22:07 UTC` |
| **Infected Windows Client IP** | `10.11.10.147` |
| **Infected Windows Client MAC** | `00:12:f0:e5:17:43` |
| **Windows Hostname** | `DESKTOP-50MVI3L` |
| **Windows User Account** | `edward.winslow` |
| **Active Directory Domain** | `THELUCKYTURKEY` (`theluckyturkey.com`) |
| **Malicious Delivery Domain** | `vericheckusgo.com` (`96.62.224.200:80`) |
| **C2 Server** | `93.152.209.36:443` |

## Attack Summary
1. The Windows host `DESKTOP-50MVI3L` (`10.11.10.147`) requested a malicious script from `vericheckusgo.com` (`96.62.224.200:80`) at `18:21:49 UTC`.
2. It then downloaded a decoy video file (`5555.mp4`) from the same IP at `18:21:59 UTC`.
3. Starting at `18:22:07 UTC`, the host began sending repeated HTTP `POST` beacons to `93.152.209.36:443` (`/fakeurl.htm`) with the User-Agent `NetSupport Manager/1.3`.
4. VirusTotal flagged `vericheckusgo.com` as malicious (`13/92` vendors) and marked it as a newly registered domain.

## Full Report & Evidence
Read the full step-by-step analysis and view all Wireshark and VirusTotal screenshots in **[incident-report.md](incident-report.md)**.

## Indicators of Compromise (IOCs)
* `93.152.209[.]36:443` – NetSupport RAT C2 server
* `vericheckusgo[.]com` – Malicious delivery domain
* `96.62.224[.]200:80` – Hosting IP for delivery script and `5555.mp4`
* `/fakeurl.htm` – C2 beacon URL path
