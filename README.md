## Invisibly

Your computer can be compromised without a single virus.

**[Get it on the Microsoft Store](https://apps.microsoft.com/detail/9NGJP1S28KSC?cid=github_readme)**

## The problem nobody is watching or solving
This year there have been a series of cyber-attacks across the globe that hit major institutions and, indirectly, all of us. There was no virus warning, no ransom note, no file anyone could point at and say "that's what did it." Just a quiet change to one setting, and everything they'd built was gone.

Attacks get more frequent and more automated every year, and much of today's security has moved into the cloud. It asks a server what to do, sends information about your PC to be checked, and needs a connection to do its best work.

## The gap
- Attackers often cut protection off from its cloud first. Blocking security websites and updates is a standard early step, and a PC that depends on the cloud is weakest at that moment.
- Your PC isn't always online: on a plane, on weak café Wi-Fi, in an outage, behind a locked-down network. Cloud protection quietly gets worse.
- Cloud protection means sharing. Every lookup is a piece of your PC's information leaving your hands, a risk in itself for many people and small businesses.
- A security setting doesn't need the cloud to be judged. Whether your firewall is on, your DNS is yours, or a new program starts with Windows can be answered on your own PC, instantly, with nothing sent anywhere.
- It alerts you only on what needs a human decision: a new user account, a new remote-access tool, a new trusted certificate, a risky browser extension, a website on the known-bad list, a cleared event log, BitLocker or Secure Boot switched off.

## The solution
I built Invisibly, an offline and privacy-first, continuous endpoint integrity monitor for Windows. It protects and manages the internal security configuration of your system, and it works on its own.

## What makes Invisibly different
- **It works with no internet, no account and no cloud.** Most security tools need a connection to do their best work.
- **It looks at your settings, not your files.** Antivirus asks "is this file bad?" Invisibly asks "did something change a setting that keeps me safe?"
- **It puts things back.** On Invisibly+ it repairs the change, tells you in one sentence, and keeps an Undo.
- **Its own records can't be quietly edited.** The baseline and timeline are sealed with AES-256-GCM and signed, so any edit shows.
- **It stays out of the way.** About 30 MB of memory, and nothing sent about you.

## Why it's built the way it is
Offline and privacy first. Privacy matters most today, and one of the first things attackers do is cut your protection off from the internet. Protection that needs the network and cloud to decide what's safe is weakest exactly when you need it most. It is built on:
1. **Zero telemetry.** No account, no sign-in, no cloud. No name, email, files or browsing history captured. Not a byte.
2. **Autonomous and auto-repairing.** It doesn't bother you or any other app. It learns what your PC looks like when healthy, then checks it every 30 seconds. It auto-repairs 38\* of the 59 signals (Invisibly+).
3. **Under 50 MB** of system resources.
4. **Ghost Mode (Invisibly+).** An automatic lock-down for public Wi-Fi. It hides your PC from strangers on the same network by blocking incoming connections, and switches off when you're back on a trusted network. It only blocks incoming traffic, so it can't break your internet.
5. **Sealed data.** The baseline and timeline are sealed with AES-256-GCM.

\*17 fully automatic and 21 partly automatic (it fixes what is safe to fix and tells you the rest). The other 21 alert you and show the steps.

## Threats covered
Network hijacking, ransomware, ClickFix, infostealers, accounts and hardware, security tool tampering, persistence, drivers, account changes, rogue devices.

## What it does, in plain words
Invisibly saves how your settings should look and checks them about every 30 seconds. Start-up spots are re-read within seconds of a change. When something changes that you didn't change, it puts it back (Invisibly+). If a decision really needs a person, it tells you in one clear sentence.

Example: malware doesn't need to install anything you'd notice. It quietly disables your firewall and adds itself to startup so it survives a reboot. Windows won't warn you about either, and your antivirus has nothing to scan. Invisibly spots both changes (usually within a minute or two, start-up changes within seconds) and restores them.

## Beyond Windows Defender
Windows already has a firewall, Defender and other protections. Invisibly doesn't replace them. It makes sure nobody has quietly switched them off.
- **Defender disabled, or told to ignore a folder** (by malware, a rogue app or an accidental click). Windows shows at most a small icon. A blinded antivirus gives malware a free pass. Invisibly alerts you, can turn Defender back on, and removes the "ignore this folder" rule the moment it appears.
- **A protection quietly switched off:** Tamper Protection, the shield around your sign-in secrets (LSASS protection), or old unsafe SMBv1 file sharing. Attackers pick these locks before stealing passwords or spreading to other PCs. Invisibly notices and, where it's safe, switches them back.
- **DNS or hosts file silently redirected.** You can type your bank's real address and still land on a copy. Windows doesn't check this, and most antivirus only guards the hosts file. Invisibly checks it continuously.
- **Remote Desktop turned on without you.** A classic sign someone already has a foothold, and it lets a stranger control your PC. Invisibly catches it and disables it automatically.
- **A malicious root certificate installed.** An attacker can read traffic you think is secure, and the padlock still shows. No Windows setting flags it. Invisibly flags it.
- **Something added to startup, a scheduled task or a background service.** It's how a bad program keeps coming back, and you'd otherwise have to know where to look in Task Manager. Invisibly checks automatically.

## Behaviour-based detection
Settings are the main job. These guards also watch what programs do, for a few specific attacks. They run on your PC and work offline.

| Guard | What it catches | Invisibly | Invisibly+ |
|---|---|---|---|
| Real-time ransomware watch | A hidden guard file touched in Documents, Desktop, Pictures or Downloads, or 20+ file changes in 10 seconds, by an unsigned program | Alert | Pauses the program (Stop it, or It's fine, resume) |
| Secret-thief stop | A program opening 3 or more of the 5 fake secret files | Alert on a touch | Freezes and ends it (only from user-writable folders) |
| Runaway-program stop | 150+ copies of a program in 15 seconds, 4 generations deep (a fork bomb) | n/a | Freezes the chain, then ends it |
| Hidden crypto-miner pause | An unsigned, windowless program in a user-writable folder keeping the processor busy for 10 minutes | n/a | Pauses it |
| ClickFix stop | A pasted command from the Windows Run box that downloads and runs something | Timeline note | Stops it as it starts |
| Download-script stop | A .js, .vbs or .hta file opened from Downloads or Temp | Timeline note | Ends it |
| Known-bad site stop | A lookup of a site on the signed bad-sites list (checked every 2 seconds) | Alert | Blocks that one name for 24 hours |

Signed programs and Windows itself are never paused. Everything paused can be resumed.

## Score, timeline and baseline
- **Integrity Score:** one number from 0 to 100 for how healthy your protection is right now.
- **Security Timeline:** a diary of what happened and what Invisibly did about it. It can only be added to, and any edit shows.
- **Baseline:** the saved snapshot of how your settings should look. Everything is compared against it, so it is signed, old copies can't be swapped back in, and its key is protected by Windows and tied to your account. If it is tampered with and the program file checks out clean, Invisibly rebuilds it. If the program file fails its own check, automatic repair switches off and you get a clear alert.

## How Invisibly compares
The biggest difference: Invisibly works fully offline.

| Capability | Antivirus | Windows Firewall | Enterprise EDR | **Invisibly** |
|---|:---:|:---:|:---:|:---:|
| Works fully offline, no account, no cloud | ⚠️ scans yes, best protection needs cloud | ✅ | ❌ cloud-managed | ✅ |
| Scans files for known viruses | ✅ | ❌ | ✅ | ❌ by design |
| Stops unknown malware as it runs | ✅ | ❌ | ✅ | ❌ only ransomware, miners, fork bombs, data thieves |
| Watches your security settings for tampering | ⚠️ its own settings and Windows' main switches | ❌ | ✅ with setup | ✅ |
| Fixes settings back automatically | ⚠️ re-enables itself | ❌ | ✅ with setup | ✅ Invisibly+; Invisibly alerts only |
| Works out of the box, no IT admin needed | ✅ | ✅ | ❌ | ✅ |
| Central management for many PCs | ⚠️ business editions | ⚠️ via Group Policy | ✅ | ❌ |
| Independently audited / certified | ✅ | ✅ | ✅ | ❌ not yet |
| Typical memory use | 200–500 MB | <50 MB | 500 MB–2 GB | ~30 MB |

The full signal-by-signal comparison is further down, under "Full technical comparison (59 signals)".

## What leaves your PC
Invisibly sends nothing about you. There is nothing to sign up for and nothing to collect. Watching, repairing, and stopping ransomware or crypto-miners all work with no internet. Four small extras use it:
- **A daily list download (optional).** One signed file with new bad programs and websites and a short list of tuning rules. It never downloads or runs code, and sends nothing back. A file with a wrong signature, or an older one, is ignored. Switch it off in Advanced > Protections.
- **Safe Browsing (Quad9 DNS).** Quad9 refuses to give out the address of websites known to spread malware or steal logins, so a bad site simply doesn't load. On by default only where it cannot override anyone. Quad9 sees the website names you look up and your internet address, as any DNS does. It stays off when you or your company set your own DNS. Switch it off any time in the dashboard.
- **A repair safety check.** Before and after a repair that can change network behaviour, it makes a brief connection (no data sent) to Cloudflare 1.1.1.1, Google 8.8.8.8 and Quad9 9.9.9.9 and looks up Microsoft's connection-test name. If the internet worked before and stopped after, the old setting is put back.
- **App updates (Invisibly+, optional).** Updates for a few risky apps through the Windows package tool.

**Never captured:** name, email, phone, location, passwords, browsing history, documents or file contents. No device IDs, ad IDs, crash reports, usage statistics, analytics or tracking code.
**Stays on your device:** every check is read, judged and stored in `C:\ProgramData\Invisibly`. After uninstalling, delete that folder to remove your saved data. A few other small things stay behind; see "How to uninstall cleanly" below.

## Performance
You shouldn't notice it running.

| Metric | Value |
|---|---|
| Memory | About 30 MB |
| Processor | Under 1% when idle |
| Disk | Under 20 MB |
| Network | The dashboard stays on your own PC. Internet use is limited to the four small things above. |

## What it watches (59 signals)
**Network (20 signals):** DNS, proxy, VPN, firewall, router and Wi-Fi settings.

**Security Controls (16 signals):** Defender, BitLocker, update state, exclusions and similar protections.

**Persistence (6 signals):** startup entries and scheduled tasks that malware uses to survive a reboot.

**Accounts (2 signals):** user and admin changes.

**Hardware (4 signals):** drivers and devices.

**Active Attacks (7 signals):** ransomware-style behaviour and credential theft.

**Social Engineering (4 signals):** tricks like the ClickFix scam.

Also: a secret-theft guard, a signed threat feed (the signature is checked before the list is used), and Vision, a 3D map of every check. Green means protecting, amber means look at it, red means a problem.

## System tray
The small icon near your clock tells you the state at a glance.

| Colour | Status |
|---|---|
| 🟢 Green | System maintained |
| 🟡 Yellow | Drift detected |
| 🔴 Red | Critical issues, a security alert, or possible ransomware activity detected in real time |
| 🔵 Blue | Ghost Mode active |
| ⚪ Gray | Daemon offline, or running without admin rights (limited protection) |

## Dashboard and controls
You never have to open it. It's there if you want to look. Right-click the tray icon, or open `http://127.0.0.1:12790/dashboard`.
- **This week** and **Needs your attention**: a plain summary of the last 7 days, and the few alert-only findings worth a look.
- **Allow ("This is mine"):** accept one alert that is yours instead of resetting everything. It is deliberately not offered for anything a thief could use to hide, such as new keyboards, remote tools, startup entries or accounts.
- **Reset Baseline:** accept how your PC is right now as the new "normal".
- **Scan for Issues:** a read-only check of every signal. It changes nothing.
- **Run Auto-Repair, Rollback Changes, Verify Trust, Restart Daemon.**
- **Enable or disable Ghost Mode**, and the **Safe Browsing** switch.
- **Protections tab:** a switch for each optional protection.
- **Pause Invisibly for 1 hour.** It always switches itself back on.
- A plain-text report you can copy or save, and a quiet notice when a newer version is available.

Repairs that can change the network save the old setting first and test the connection. A repair that keeps failing waits longer each time (2, 4, 8 minutes, up to 6 hours) so it never hammers your PC.

## Quick start (Microsoft Store)
1. **Install.** Open the Microsoft Store, search for **Invisibly** and click Install. The Store handles updates and, for Invisibly+, the subscription.
2. **Launch.** Open it from the Start menu and accept the privacy terms. Until you approve full protection, the dashboard says **Limited protection**: about half the checks can read your settings, and nothing is repaired.
3. **Allow full protection.** Click the one button on the dashboard and approve the Windows prompt once. From then on it starts by itself at every login.

**Requirements:** Windows 10 or 11 (64-bit). Administrator rights are needed for automatic repair.

## Invisibly and Invisibly+
Detection is included. Invisibly+ adds repair, with Undo.

| Feature | Invisibly | Invisibly+ (Microsoft Store subscription) |
|---|:---:|:---:|
| Detects changes to all 59 security signals | ✅ | ✅ |
| Alerts, integrity score, trust level, dashboard | ✅ | ✅ |
| Safe Browsing (Quad9 DNS) and the signed list updates | ✅ | ✅ |
| Automatic repair of unsafe changes | ❌ | ✅ |
| Ghost Mode (public Wi-Fi lock-down) | ❌ | ✅ |
| Ransomware and hidden crypto-miner pause | ❌ | ✅ |
| Runaway-program stop (fork bombs) | ❌ | ✅ |
| Secret-thief stop | ❌ | ✅ |
| Known-bad site stop (24-hour name block) | ❌ | ✅ |

## When something goes wrong
- **Detection:** a change is flagged against the baseline.
- **Alerts:** few. Critical signals get one, in five parts: what happened, why it matters, what to do, whether it was fixed, and how to undo it.
- **Auto-repair (Invisibly+):** switches the protection back on, for example Defender exclusions, event logging, BitLocker and tampered startup tasks.
- **Safety:** if a fix breaks your internet, Invisibly undoes its own fix. It also checks VPN state before changing network settings.
- Not every signal has an automatic fix. Some only alert you and show the steps.

**How it protects its own data:** the baseline and timeline are sealed with AES-256-GCM. The key is a random master key wrapped with Windows DPAPI, tied to your Windows account. A signature chain (HMAC-SHA256) flags edits to the saved history. It detects tampering and doesn't encrypt anything. The program also checks its own files for tampering.

## What Invisibly is not
It is not a replacement for your firewall, antivirus or antimalware, or for an EDR (enterprise endpoint detection and response), a SIEM (a company-wide log system), a vulnerability scanner or a network IDS (intrusion detection system). It's a continuous endpoint integrity monitor, a smoke alarm for your computer's security settings, not a fire extinguisher for viruses. Use it alongside your antivirus, not instead of it.

## What it cannot do
It makes your PC harder to quietly take over and tells you fast when something changes. It cannot make a PC unhackable. It is one layer next to Windows Security, updates, strong passwords with two-step login, and backups.
- **It reports changes.** Most checks compare against how your PC looked when Invisibly first saw it. If something was already weak then, a check may not call it out.
- **It watches settings and start-up points, not what programs do.** Attacks that change no setting are outside its scope: misusing Windows' own tools, stealing passwords from memory, or scanning your network.
- **It is not instant for everything.** Start-up changes are noticed within seconds, other changes within a minute or two. Ransomware reacts in seconds.
- **It cannot stop brand-new malware**, or a program running as you from reading your own files. The optional theft guard places fake secret files and tells you if a program touches them.

## Security testing results
We ran Invisibly through independent security checkers. The few warnings are the checkers being cautious about any program that, like a security tool, changes system settings.

| Test platform | Result |
|---|---|
| VirusTotal (70 engines) | 65/70 clean. 5 false positives from behavioral/AI engines |
| CAPE Sandbox | 0/100 malicious score. All behaviors are by design |
| MITRE ATT&CK Mapping | 33 techniques observed. All expected for a security tool |
| Sigma Rules | 1 HIGH, 1 MEDIUM, 3 LOW. All false positives from expected PowerShell monitoring |

Invisibly has not been independently audited or certified yet.

## Full technical comparison (59 signals)

<details>
<summary>Click to open the full table</summary>

*A "signal" is one thing Invisibly keeps an eye on. ✅ = does it as a normal part of the product, ❌ = doesn't, ⚠️ = partly, only some products, or only with extra setup. "EDR" means products such as Microsoft Defender for Endpoint or CrowdStrike. A real EDR sees far more than Invisibly (every process, file and network event); this table only compares the things Invisibly watches, and the first block shows where the others are stronger.*

| Capability | Antivirus | Firewall | EDR | Invisibly |
|---|:---:|:---:|:---:|:---:|
| **Where the others are stronger** | | | | |
| Malware Scanning | ✅ | ❌ | ✅ | ❌ *(not Invisibly's job by design)* |
| Virus Signature Updates | ✅ | ❌ | ✅ | ❌ |
| File Quarantine | ✅ | ❌ | ✅ | ❌ |
| Stops Unknown Malware as It Runs (kernel-level) | ✅ | ❌ | ✅ | ❌ *(runs as a normal program, not a driver)* |
| Blocks Network Traffic by Rule | ⚠️ | ✅ | ⚠️ | ⚠️ |
| Central Management of Many PCs | ⚠️ | ⚠️ | ✅ | ❌ |
| **Offline and Privacy** | | | | |
| Full Protection With No Internet | ⚠️ | ✅ | ❌ | ✅ |
| No Account, No Cloud, No Telemetry | ⚠️ | ✅ | ❌ | ✅ |
| **Configuration Integrity** | | | | |
| Endpoint Integrity Monitoring (saved baseline) | ❌ | ❌ | ⚠️ | ✅ |
| Integrity Score | ❌ | ❌ | ⚠️ | ✅ |
| Automatic Security Repair | ⚠️ | ❌ | ⚠️ | ✅ *(Invisibly+)* |
| Configuration Drift Detection | ⚠️ | ❌ | ⚠️ | ✅ |
| Tamper-evident Event Timeline | ⚠️ | ⚠️ | ✅ | ✅ |
| **Network Protection** | | | | |
| DNS Monitoring | ⚠️ | ❌ | ✅ | ✅ |
| Hosts File Monitoring | ⚠️ | ❌ | ⚠️ | ✅ |
| Proxy Monitoring | ⚠️ | ❌ | ⚠️ | ✅ |
| ARP Spoofing Detection | ⚠️ | ❌ | ⚠️ | ✅ |
| New Network Device Detection | ⚠️ | ❌ | ✅ | ✅ |
| Brute-force Detection | ⚠️ | ⚠️ | ✅ | ✅ |
| DNS-over-HTTPS and IPv6 Status Monitoring | ❌ | ❌ | ⚠️ | ✅ |
| DHCP Configuration Monitoring | ❌ | ❌ | ⚠️ | ✅ |
| VPN State Monitoring | ❌ | ❌ | ⚠️ | ✅ |
| Wi-Fi Safety (open or weak network, fake copy of a trusted network, changed router) | ⚠️ | ⚠️ | ⚠️ | ✅ |
| Known-Bad Site / DNS / Proxy Match (signed threat list) + Known-Bad Site Stop (Invisibly+) | ✅ | ❌ | ✅ | ✅ |
| Safe Browsing (filtering DNS, on by default where it cannot override you) | ✅ | ❌ | ⚠️ | ✅ |
| Crypto-Mining Server Lookup Alert | ⚠️ | ❌ | ✅ | ✅ |
| Data Smuggling Through DNS (tunnelling) Detection | ❌ | ❌ | ✅ | ✅ |
| Risky Website-Name Alerts (dynamic-DNS, machine-generated, look-alike, .zip/.mov) | ⚠️ | ❌ | ⚠️ | ✅ |
| **Windows Security Controls** | | | | |
| Windows Firewall Monitoring | ⚠️ | ❌ | ✅ | ✅ |
| Windows Defender Monitoring | ⚠️ | ❌ | ✅ | ✅ |
| UAC Monitoring | ❌ | ❌ | ⚠️ | ✅ |
| Windows Update Monitoring | ⚠️ | ❌ | ✅ | ✅ |
| System Restore Monitoring | ❌ | ❌ | ⚠️ | ✅ |
| SmartScreen Monitoring | ⚠️ | ❌ | ⚠️ | ✅ |
| Secure Boot Monitoring | ❌ | ❌ | ✅ | ✅ |
| LAPS Monitoring | ❌ | ❌ | ⚠️ | ✅ |
| Defender Exclusion Monitoring + Automatic Removal | ⚠️ | ❌ | ✅ | ✅ |
| Security Setting Tamper Guard (Tamper Protection, SMBv1, sign-in secrets shield) | ⚠️ | ❌ | ⚠️ | ✅ |
| BitLocker Monitoring | ❌ | ❌ | ✅ | ✅ |
| Credential Guard Monitoring | ❌ | ❌ | ✅ | ✅ |
| Windows Event Log Monitoring + Automatic Restart | ❌ | ❌ | ⚠️ | ✅ |
| Trusted Root Certificate Monitoring | ❌ | ❌ | ⚠️ | ✅ |
| Out-of-date Risky App and Windows Patch-Age Reminder | ⚠️ | ❌ | ✅ | ✅ |
| Unexpected New Software Notice | ⚠️ | ❌ | ✅ | ✅ |
| **Persistence Monitoring** | | | | |
| Startup Entry Monitoring | ⚠️ | ❌ | ✅ | ✅ |
| New Startup Program Check (signature + location) | ⚠️ | ❌ | ✅ | ✅ |
| Scheduled Task Monitoring | ⚠️ | ❌ | ✅ | ✅ |
| Windows Services Monitoring | ⚠️ | ❌ | ✅ | ✅ |
| Hidden Start-up Hook Monitoring (Winlogon, debugger, AppInit) | ⚠️ | ❌ | ✅ | ✅ |
| **Account Monitoring** | | | | |
| New User Account Alert | ❌ | ❌ | ✅ | ✅ |
| New Administrator Alert | ❌ | ❌ | ✅ | ✅ |
| **Hardware Protection** | | | | |
| HID Device Monitoring | ⚠️ | ❌ | ⚠️ | ✅ |
| Bluetooth Device Monitoring | ❌ | ❌ | ⚠️ | ✅ |
| Fake Keyboard (BadUSB) Alert | ⚠️ | ❌ | ⚠️ | ✅ |
| Camera / Microphone Spy Alert | ⚠️ | ❌ | ⚠️ | ✅ |
| Unknown Network Adapter Detection | ❌ | ❌ | ⚠️ | ✅ |
| **Threat Detection** | | | | |
| Homoglyph Domain Detection | ⚠️ | ❌ | ⚠️ | ✅ |
| Unicode Bidi / Zero-width Attack Detection | ❌ | ❌ | ⚠️ | ✅ |
| Suspicious Process Detection | ✅ | ❌ | ✅ | ⚠️ *(Temp/Downloads/Desktop only)* |
| Real-Time Ransomware Detection + Pause | ✅ | ❌ | ✅ | ✅ |
| Remote-Access / Tunnel Tool Alert | ⚠️ | ❌ | ✅ | ✅ |
| Remote Desktop (RDP) Enabled Detection + Automatic Disable | ❌ | ⚠️ | ✅ | ✅ |
| Fake File Extension Detection (invoice.pdf.exe) | ✅ | ❌ | ✅ | ✅ |
| Fake "I am not a robot" (ClickFix) Detection | ⚠️ | ❌ | ⚠️ | ⚠️ *(after the fact, warns only)* |
| Hidden Crypto-Miner Detection + Pause | ✅ | ❌ | ✅ | ✅ |
| Runaway-Program (fork bomb) Stop | ❌ | ❌ | ⚠️ | ✅ |
| Browser Extension and Settings Hijack Monitoring | ⚠️ | ❌ | ⚠️ | ✅ |
| Android Emulator Alert | ❌ | ❌ | ⚠️ | ✅ |
| Ghost Mode (public Wi-Fi lock-down) | ⚠️ | ⚠️ | ❌ | ✅ |
| **Data-Theft Protection** | | | | |
| Decoy Secret Files (fake key, fake password list) Alert | ❌ | ❌ | ⚠️ | ✅ |
| Secret-Thief Stop (program sweeping the decoys) | ❌ | ❌ | ⚠️ | ✅ |
| Browser Cookie / Saved-Login Theft Watch | ⚠️ | ❌ | ✅ | ✅ |
| Wallet, Chat-app, Password-manager and Key-folder Watch | ⚠️ | ❌ | ⚠️ | ✅ |
| Unprotected Key / Credential File Reminder | ❌ | ❌ | ⚠️ | ✅ |

*⚠️ = partial, vendor-dependent or needs extra setup. Competitor ratings are general: they vary by product and edition.*

</details>

## How to uninstall cleanly

Uninstalling Invisibly from the Microsoft Store removes the app, but a few things it set up stay on your PC. They are small and harmless, but you may want them gone. Uninstall the app first, then open PowerShell as administrator and run the steps you want. The tray icon can stay in the corner until you sign out or restart; it does nothing once the app is gone.

What stays behind:

- A scheduled task named `InvisiblyDaemon` (it starts the guard at sign-in and after sleep).
- Windows Firewall rules Invisibly added. The rules that block known botnet servers (named `Invisibly block IP ...`) remove themselves after 24 hours. The others (`TS-Block-ICMP`, `TS-Block-Mal-Ports`, `TS-Block-Device-...`, `TS-Block-Brute-...`) stay until you remove them.
- One hidden guard file named `!0_invisibly_guard_do_not_edit.docx` in each of Documents, Desktop, Pictures and Downloads.
- The folder `C:\ProgramData\Invisibly` (your saved baseline, timeline and settings) and, if you made an incident report, `C:\Users\<you>\Invisibly`.
- Possibly a DNS rule: `Invisibly DNS sinkhole` (the known-bad-site filter) or `Invisibly block <site>` rules. Invisibly cleans these itself when it starts or when the feature is switched off, so after an uninstall they can stay behind.

Copy and paste these into an administrator PowerShell window.

Remove the scheduled task:

```powershell
schtasks /delete /tn InvisiblyDaemon /f
```

Remove the firewall rules (exact names, or a prefix that only Invisibly uses):

```powershell
Remove-NetFirewallRule -DisplayName 'TS-Block-ICMP' -ErrorAction SilentlyContinue
Remove-NetFirewallRule -DisplayName 'TS-Block-Mal-Ports' -ErrorAction SilentlyContinue
Get-NetFirewallRule | Where-Object { $_.DisplayName -like 'TS-Block-Device-*' -or $_.DisplayName -like 'TS-Block-Brute-*' -or $_.DisplayName -like 'Invisibly block IP *' } | Remove-NetFirewallRule
```

Remove the DNS rules, if any:

```powershell
Get-DnsClientNrptRule | Where-Object { $_.DisplayName -eq 'Invisibly DNS sinkhole' -or $_.DisplayName -like 'Invisibly block *' } | ForEach-Object { Remove-DnsClientNrptRule -Name $_.Name -Force }
Clear-DnsClientCache
```

Remove the hidden guard files (only that exact file name, only in those four folders of each user profile; folders that OneDrive moved are not covered, so check them by hand):

```powershell
foreach ($u in Get-ChildItem 'C:\Users' -Directory) { foreach ($f in 'Documents','Desktop','Pictures','Downloads') { Get-ChildItem -LiteralPath (Join-Path $u.FullName $f) -Force -Filter '!0_invisibly_guard_do_not_edit.docx' -ErrorAction SilentlyContinue | Remove-Item -Force } }
```

Remove the data folders:

```powershell
Remove-Item -LiteralPath 'C:\ProgramData\Invisibly' -Recurse -Force
Remove-Item -LiteralPath "$env:USERPROFILE\Invisibly" -Recurse -Force -ErrorAction SilentlyContinue
```

If Windows says access is denied for `C:\ProgramData\Invisibly` (the folder is locked down on purpose), run `takeown /f C:\ProgramData\Invisibly /r /d y` and then the `Remove-Item` line again.

An in-app "Stop and clean up" button is planned. It does not exist yet.

## Keywords

endpoint integrity, configuration monitoring, behavior-based detection, DNS hijacking, ARP spoofing, hosts file protection, firewall monitoring, defender monitoring, UAC protection, Windows Update monitoring, System Restore protection, SmartScreen monitoring, Bluetooth security, HID protection, RDP protection, homoglyph detection, zero-width attacks, Unicode bidi attacks, brute force detection, proxy monitoring, root CA monitoring, scheduled tasks monitoring, startup persistence, Windows Services monitoring, Ghost Mode, public WiFi protection, stealth mode, integrity score, trust level, security baseline, auto-repair, self-healing, tamper detection, DPAPI encryption, ransomware detection, real-time file monitoring, configuration drift detection, offline security, no telemetry, privacy-first, lightweight, Windows security, Rust, autonomous endpoint protection, security timeline, Defender exclusions, Tamper Protection, SMBv1, LSASS protection, Office macros, Windows Script Host, hidden startup hooks, quiet security

## Third-party notices

MITRE ATT&CK® is a registered trademark of The MITRE Corporation. Invisibly maps some alerts to ATT&CK technique IDs for reference only. This is our own mapping; it is not endorsed or certified by MITRE.

© 2015-2026 The MITRE Corporation. The ATT&CK data is reproduced and distributed with the permission of The MITRE Corporation, under the ATT&CK Terms of Use (https://attack.mitre.org/resources/legal-and-branding/terms-of-use/).

## License

*Proprietary — All Rights Reserved*

Terms of use: https://n33r4j1910.github.io/invisibly/terms.html

© 2026 DeltaIQx LLP

> **Safety valve:** create an empty file `C:\ProgramData\Invisibly\guard_disabled.txt` and Invisibly will only alert. It will never pause a program until the file is deleted. To free a program that is still paused (for example after uninstalling), end it in Task Manager or restart the PC.

## Please read
Invisibly is built to help protect your PC and your privacy. It works quietly in the background, checks your settings for unwanted changes, and repairs or flags what it finds. No security tool can promise to catch everything. Invisibly can miss a threat or occasionally flag something harmless, so use your own judgment before you act on an alert, allow an item, or reset your baseline. If you aren't sure, check before you trust it. It supports good habits (updates, strong passwords, care with downloads and links) and doesn't replace them. It isn't a substitute for professional security advice or for backups of files you can't afford to lose.
