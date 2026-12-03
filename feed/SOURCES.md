# Threat-feed source policy (decided 2026-11-04)

Applies before any signed feed is published (the feed still uses the demo key).

1. **Licence.** Do not bundle GPLv3 data (HaGeZi) in the paid, closed Store app. Use permissive lists: StevenBlack (MIT), Anudeep (MIT), hBlock (MIT), abuse.ch URLhaus / Feodo Tracker. Read each list's licence file before use and record it here. Add HaGeZi only with written permission or a confirmed licence that allows it.
2. **oisd.nl: excluded.** It is a large ad/tracker list, not security-only; it causes false alarms. Security-only lists (malware, phishing, command-and-control) only.
3. **Severity.** Looked-up bad names: 1-2 sites = Medium -6, 3+ = High -12 (integrity.rs evaluate_threat_dns). A configured bad DNS server or proxy stays Critical -20.
4. **Feodo Tracker (botnet server IPs), added 2026-12-03.** abuse.ch states its Feodo Tracker blocklists are CC0 (no restriction). Source: https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.txt, fetched daily by .github/workflows/feed.yml into the feed field `malicious_ips`. Only public IPv4, capped at 20,000. Licence wording not re-read this session: re-confirm on feodotracker.abuse.ch before the MSIX release.
