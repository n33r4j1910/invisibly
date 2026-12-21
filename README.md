# Invisibly

**Your computer can be hijacked without a single virus.**

## The problem nobody is watching

Your PC's security isn't a brick wall. It's a set of switches. Windows has built-in locks to keep strangers out, block bad websites and keep your antivirus running.

Today's attackers don't break the wall. They flip a switch.

No virus is downloaded. Nothing pops up on your screen. Your antivirus often sees nothing wrong, while a stranger leaves a back door unlocked and comes and goes as they please. Windows shows, at best, a tiny warning icon that is easy to miss. This is how a PC gets taken over without a single virus, and very little on a normal PC is watching for it.

## The solution: a bodyguard for your settings

Invisibly makes sure your PC's locks stay locked.

- **It remembers how "safe" looks.** It saves a sealed snapshot of your healthy security settings and watches them around the clock.
- **It spots tampering fast.** Changes to start-up spots are noticed within seconds. Everything else is usually noticed within a minute or two.
- **It fixes things (Pro).** It switches your protections back on. If a fix ever breaks your internet, it undoes its own fix.
- **Plain words.** You see one calm status: *Protected*. It only speaks up when you need to decide something, and it asks in one plain sentence.

Invisibly isn't something you use. It is a problem that stays solved.

## Vision: a live map of your protections

Vision is free for everyone. It is a live 3D map in the dashboard of every protection Invisibly checks (59 checks), grouped into 6 rings. Each dot is one check: green means protecting, amber needs a look, and red is a problem.

The map also shows your Integrity and Trust scores, the Windows defences it watches (Firewall, Antivirus and Anti-malware), and how little CPU and memory Invisibly itself uses. Click a dot to see what happened and step-by-step what to do.

Vision works fully offline, and everything stays on your PC.

## Light on your PC

You shouldn't notice it running.

| Metric    | Value                                                                                        |
|-----------|----------------------------------------------------------------------------------------------|
| Memory    | About 30 MB                                                                                  |
| Processor | Under 1% when idle                                                                           |
| Disk      | Under 20 MB                                                                                  |
| Network   | The dashboard stays on your own PC. Internet use is limited to the three small things below. |

## Offline

*Invisibly lives on your computer. It does its watching, judging and fixing without the internet.*

We live online, and attacks are more frequent and more automated every year. A lot of today's security has moved into the cloud. It asks a server what to do, sends information about your PC to be checked, and needs a connection to do its best work. That leaves a gap:

- **Attackers often cut protection off from its cloud first.** Blocking security websites and updates is a common early step. A PC that needs the cloud to decide what is safe is weakest at exactly that moment.
- **Your PC isn't always online.** On a plane, on weak café Wi-Fi, in an outage or on a locked-down network, cloud-reliant protection gets worse.
- **Cloud protection means sharing.** Every lookup is a piece of information about your PC leaving your hands.
- **A security setting doesn't need the cloud to be judged.** Whether your firewall is on, your DNS is yours, or a new program starts with Windows can all be answered on your own PC, instantly.

Invisibly fits that gap. You are protected the same way on a plane, at home or on weak Wi-Fi, and even if someone blocks your connection on purpose.

**What uses the internet.** Only four small things, and the protection works without any of them:

- **A once-a-day list download (optional).** Invisibly can fetch a signed list of newly found bad programs and websites. It sends nothing back, not even who you are. Switch it off in the Protections tab.
- **App updates (Pro, optional).** If a common risky app (a browser, Zoom, a PDF reader, an archiver or a media player) is far out of date and not open, Invisibly updates it through the Windows package tool (winget), at most once a day per app. Invisibly sends nothing about you; the Windows package source and the app maker's download server see your internet address and which app is being updated, like any download. Switch it off in the Protections tab.
- **Safe Browsing (optional).** Your website lookups go to Quad9, a free, privacy-minded service that refuses to give out the addresses of known bad websites. Quad9 sees the website names you look up, and your internet address, like any DNS service does. It is on by default only where it can't override anyone, and is left off when you or your company set your own DNS. Switch it off any time in the dashboard.
- **A repair safety check.** Before and after a repair that can change how your network behaves, Invisibly checks your internet still works. It makes a brief connection (no data is sent) to three public DNS services (Cloudflare 1.1.1.1, Google 8.8.8.8 and Quad9 9.9.9.9) and looks up Microsoft's connection-test name. Those services can see a connection from your internet address, like with any connection. If the internet worked before and stopped after, the old setting is put back.

## Private

*No account. No sign-in. Nothing about you is collected or sent.*

- **Never captured:** your name, email, phone, location, passwords, browsing history, documents or file contents.
- **No tracking of any kind:** no device IDs, ad IDs, crash reports, usage statistics, analytics or tracking code.
- **No cloud, no telemetry, no AI.** Everything runs on your PC.
- **Everything stays on your device.** Every check is read, judged and saved in `C:\ProgramData\Invisibly`. After you uninstall, delete that folder and nothing is left.

Full details: [Privacy Policy](privacy.html).

## Protected

*It guards the settings everything else depends on, and tells you in plain words when something changes.*

Invisibly works alongside your antivirus as a second layer of defense. It doesn't need to recognise a specific attack. If your security settings change in a way you didn't choose, it notices, even for attacks nobody has seen before.

- **Keeps your antivirus awake.** It notices when something turns Windows Defender off or tells it to ignore a folder, and turns it back on (Pro).
- **Watches the "address book" (DNS).** Attackers can change the list that decides which website you reach, so you land on a look-alike scam page. Invisibly notices and puts it back. It does the same for the hosts file, a local list that can override the address book.
- **Spots remote-control tools.** It alerts you when a new remote-access tool appears, and when Remote Desktop is switched on without you. Remote Desktop is turned back off automatically.
- **Catches programs hiding in your startup list.** Malware uses startup spots, scheduled tasks and background services to come back after every restart. Invisibly watches all of them.
- **Notices a fake security certificate.** A bad certificate lets an attacker read traffic you think is private, and the padlock still shows. Invisibly flags it.
- **Notices protections switched off.** Tamper Protection (stops other programs from turning Defender off), the shield around your Windows sign-in secrets, and the old unsafe file-sharing method (SMBv1). Invisibly notices and, where it's safe, switches them back.

**A real example.** Malware doesn't need to install anything you'd notice. It turns off your firewall and adds itself to startup so it survives a restart. Windows won't warn you about either, and your antivirus has nothing to scan, because no known bad file was ever dropped. Invisibly spots both changes and puts them back.

**Quiet by design.** Invisibly only interrupts you when a person has to make a call.

- **Fixed on its own (where it's safe):** the changes above, plus hidden start-up hooks and a stopped Windows Event Log (the PC's activity diary).
- **Noted quietly:** harmless changes, like a new program installed, a Wi-Fi network switch or a new Bluetooth device. They are accepted as normal and counted in the **This week** summary. No pop-up.
- **Alerts you:** only what needs a human decision. A new user account, a new remote-access tool, a new trusted certificate, a risky browser extension, a website on the known-bad list, a cleared event log, BitLocker or Secure Boot switched off.

Automatic repair is a Pro feature. On Free, Invisibly detects and alerts as before.

## Honest FAQ

**Does Invisibly replace my antivirus?** No. Your antivirus checks who comes in. Invisibly makes sure nobody taped the locks open. Use them together. To be exact, Invisibly is not an antivirus, an EDR (enterprise endpoint detection and response), a SIEM (a company-wide log system), a vulnerability scanner or a network IDS (intrusion detection system). It doesn't scan files or hunt on your network. It is the smoke alarm for your computer's security settings, not a fire extinguisher for viruses.

**Does it use the internet?** Four small things: a daily list of known bad websites, Safe Browsing, a quick safety check around repairs, and, on Pro, updates for a few risky apps through the Windows package tool. The protection itself works offline.

**What if my PC is already infected?** Invisibly treats the way your PC looks on day one as normal. If something was already wrong then, it may not call it out. Run a full antivirus scan and clean the PC first, then install Invisibly.

## What Invisibly can not do (honest limits)

No security tool can promise to catch everything. Invisibly makes your PC harder to take over and tells you fast when something changes. It can not make a PC unhackable. It can miss a threat or occasionally flag something harmless, so use your own judgment before you act on an alert, allow an item or reset your baseline. It is one layer next to Windows Security, updates, strong passwords with two-step login, and backups of files you can't afford to lose. It is not a substitute for professional security advice.

- **It reports changes.** Most checks compare against how your PC looked when Invisibly first saw it. If something was already weak at that moment, a check may not call it out. Where this matters (for example BitLocker already off) it shows a quiet warning, but not every check can.
- **It watches settings and start-up points, not what programs do.** Attacks that change no setting are outside its scope: using Windows' own built-in tools for harm (so-called "living off the land"), stealing passwords from memory, or scanning your network. That is why it works alongside your antivirus. Where an attack does change a setting or a start-up point, our own lab tests showed Invisibly picking it up and having a real, positive effect.
- **It is not instant for everything.** Changes to start-up spots are usually noticed within seconds. Other changes are usually noticed within a minute or two, and longer on a slow or busy PC. Ransomware is the exception. It reacts in seconds (see *Real-Time Ransomware Watch*).
- **It can not stop brand-new malware, and it can not stop a program running as you from reading your own files.** The optional theft guard places fake secret files and tells you if a program touches them. It also reminds you when real keys or passwords are lying around unprotected. It warns. It does not lock your files.
- **Website-name checks read Windows' recent lookups.** Very short-lived names, and made-up names that don't exist, can be missed. A browser using its own secure DNS (switched on inside the browser) doesn't put its lookups in Windows' list, so Invisibly can't see those sites.
- **It runs as a normal Windows program, not a deep system driver.** It can watch Windows' list of known-dangerous drivers, put that setting back if it is switched off, and warn about a driver loaded from a user folder. It can't stop a driver from loading, and it can't defend against malware that already has the deepest level of control.
- **The fake "I am not a robot" check is narrow.** On Free it sees a pasted command in the Windows Run box after it has run, and only warns. On Pro, *ClickFix Stop* also stops a download-and-run command at the moment Windows Explorer (or an Office app, PDF reader or browser) starts it. It misses a command that finishes in a fraction of a second, and it never reads what you type.
- **Its own saved data is protected, not unbreakable.** The key is tied to your Windows account, and only Invisibly's administrator-level program can read its file. That stops other accounts and ordinary programs running as you. Malware you allow to run as administrator can still reach it.
- **Not yet independently audited.** Treat it as an extra pair of eyes, not a guarantee.

*For the curious:* saved baselines, timeline entries and Invisibly's own lists of accounts, tasks, services and allowed items use one AES-256-GCM layer plus an HMAC-SHA256 signature chain, keyed by a random master key wrapped with Windows DPAPI (user scope). There is no password-based layer.

## How Invisibly compares

**The biggest difference: Invisibly works fully offline.** Its checks and repairs work with no internet, no account and no cloud (only the optional list download, Safe Browsing and app updates use the internet). Antivirus and EDR products rely on cloud lookups and online management consoles to do their best work. (Invisibly's only internet use is three small things: a once-a-day signed-list download and Safe Browsing, both switchable, and a short repair safety check.)

| Capability                                       | Antivirus                                      | Windows Firewall    | Enterprise EDR   | **Invisibly**                                            |
|--------------------------------------------------|:----------------------------------------------:|:-------------------:|:----------------:|:--------------------------------------------------------:|
| Works fully offline, no account, no cloud        | ⚠️ scans yes, best protection needs cloud      | ✅                  | ❌ cloud-managed | ✅                                                       |
| Scans files for known viruses                    | ✅                                             | ❌                  | ✅               | ❌ *(by design, see the FAQ)*                            |
| Stops unknown malware as it runs                 | ✅                                             | ❌                  | ✅               | ❌ *(only ransomware, miners, fork bombs, data thieves)* |
| Blocks network connections by rule               | ⚠️ suites only                                 | ✅                  | ⚠️               | ⚠️ *(brute-force blocks, Ghost Mode)*                    |
| Watches your security **settings** for tampering | ⚠️ its own settings and Windows' main switches | ❌                  | ✅ with setup    | ✅                                                       |
| Fixes settings back automatically                | ⚠️ re-enables itself                           | ❌                  | ✅ with setup    | ✅ *(Pro; Free alerts only)*                             |
| Works out of the box, no IT admin needed         | ✅                                             | ✅                  | ❌               | ✅                                                       |
| Central management for many PCs                  | ⚠️ business editions                           | ⚠️ via Group Policy | ✅               | ❌                                                       |
| Independently audited / certified                | ✅                                             | ✅                  | ✅               | ❌ not yet                                               |
| Typical memory use                               | 200–500 MB                                     | <50 MB              | 500 MB–2 GB      | ~30 MB                                                   |

*The full breakdown of all 59 monitored signals is in the collapsible table near the end.*

## What Invisibly monitors

Invisibly keeps an eye on everything an attacker is likely to touch first, grouped below by topic. It watches the security settings attackers target. That is 59 signals in total. Some bullets cover more than one check.

**Network (20 signals)**

*Your internet connection. Why it matters: change this and an attacker can send you to fake sites or listen in.*

- DNS configuration (the address book that turns website names into addresses)
- Hosts file (a local list that can quietly override that address book)
- Proxy settings (a middleman your traffic is sent through)
- ARP table (who is who on your local network. Spoofing it lets someone pretend to be your router)
- Network adapters
- WiFi SSID and network profile (public/private)
- VPN state
- New network devices
- DHCP configuration (the router's hand-out of addresses)
- DNS-over-HTTPS and IPv6 status
- DNS server or proxy matches a signed known-bad threat feed
- Wi-Fi safety (open or weak network, fake copy of a trusted network, changed router)
- Website names looked up: crypto-coin mining servers (on by default); free dynamic-DNS addresses, machine-generated looking names, and risky names such as .zip/.mov, throw-away names or one-letter-off copies of famous sites (off by default)
- Data smuggling through DNS: many long, random-looking lookups under one website (on by default, can be switched off; remembers the last 15 minutes of lookups so a quick burst is not missed)

**Security Controls (16 signals)**

*Windows' own protections. Why it matters: these are the first things malware tries to switch off.*

- Windows Firewall
- Windows Defender, and its exclusions (a new folder, program or file type Defender is told to ignore. Risky ones are removed automatically)
- User Account Control (UAC, the "do you allow this?" prompt), Windows Update, System Restore and SmartScreen
- Secure Boot and Credential Guard (protect the PC's startup and stored sign-ins)
- BitLocker *(requires a BitLocker-capable Windows edition and a TPM, see note below)*
- LAPS (a company-network feature. A change is simply noted quietly)
- Windows Event Log (the PC's activity diary. A stopped log is restarted automatically)
- Trusted root certificate authorities (a new one can enable silent HTTPS interception)
- Far out-of-date risky apps (browser, Zoom, PDF reader... a gentle reminder to update)
- Security settings switched off later (Defender Tamper Protection, the Windows sign-in secrets shield, old SMBv1 file sharing, Office macro safety, Windows Script Host, Windows' list of known-dangerous drivers, the Windows sign-in (NTLM) strength, the web-folder (WebDAV) client that sign-in leak attacks use. Put back automatically where that is safe)
- Known-dangerous drivers (driver files on a published list of ones attackers use to switch off security tools. Alert only, nothing is removed)

**Persistence (6 signals)**

*Things that start by themselves. Why it matters: it's how a bad program keeps coming back after you restart.*

- Startup entries, with each new startup program checked by its digital signature (proof of who made it) and where it lives
- Scheduled tasks and Windows Services
- Hidden start-up hooks (a changed sign-in shell or Userinit, a debugger planted on another program, AppInit DLLs, start-up policy entries, a driver loaded from a user folder such as Downloads or Temp, which is how attackers switch security tools off. The first three are put back automatically, a suspicious driver only raises an alert)
- Risky browser extensions and hijacked browser settings (Chrome, Edge, Brave: add-ons installed outside the official store, changed search engine, home page or proxy)

**Accounts (2 signals)**

*Who can sign in to your PC. Why it matters: a secret new account is a back door.*

- New user account on this PC (or the built-in Administrator account switched on)
- New member of the Administrators group

**Hardware (4 signals)**

*Devices plugged into your PC. Why it matters: some gadgets pretend to be something harmless.*

- Keyboard/mouse (HID) and Bluetooth devices
- Fake keyboards: a new keyboard-type device, such as a USB gadget that pretends to be a keyboard to type commands by itself ("BadUSB")
- Android emulators (BlueStacks, Nox, LDPlayer... optional, off by default)

**Active Attacks (7 signals)**

*Signs that something bad is happening right now.*

- Brute force login attempts (someone guessing your password over and over), automatically blocked at the firewall
- Remote Desktop (RDP) unexpectedly enabled, automatically disabled
- Suspicious processes (running from Temp/Downloads/Desktop)
- Unexpected new software installed (noted quietly, no pop-up)
- Remote-access / tunnel tools that weren't there before (AnyDesk, TeamViewer, ngrok... the tech-support-scam step)
- Camera or microphone used by an unsigned program, or one running from Downloads/Temp (spyware)
- Data-thief trap: fake secret files (a fake key, a fake password list) that no honest program opens. If a program reads, changes or deletes one, you are told. With key-folder protection on, you are also told when an unknown program tries to open your browser's saved logins and cookies, your chat-app and crypto-wallet folders, your password-manager folders or your key folders (the way data thieves take over accounts). Each folder's own program (Firefox for Firefox, Discord for Discord) is never flagged. Pro also ends a program that opens 3 or more different fake files, which only a thief sweeping the PC does (see Secret-Thief Stop below). It also reminds you when real keys or passwords are lying around unprotected (file names only, never contents). On by default, can be switched off, and switching it off removes the fake files

**Social Engineering (4 signals)**

*Tricks designed to fool you, not the computer.*

- Homoglyph domains (website names that swap in look-alike letters, like a Cyrillic "о" for an "o")
- Unicode bidi / zero-width character attacks (hidden characters disguising a redirect)
- Fake file extensions (e.g. `invoice.pdf.exe`)
- Fake "I am not a robot" tricks (ClickFix): reads the Windows Run-box history and warns if a pasted download-and-run command was run. It never stores the command, and only alerts, because you may have typed it on purpose

> **Note on BitLocker:** BitLocker Drive Encryption isn't available on every Windows setup. It needs a BitLocker-capable edition (Pro/Enterprise/Education) or Windows Home Device encryption, and a TPM. Where Windows cannot report the status at all, that check has nothing to report and stays quiet rather than alerting on a status it can't determine. Where Windows reports that protection is off (for example a drive that is encrypted but has no key protector), Invisibly shows a quiet warning instead of saying "enabled". Every other signal is unaffected.

## Newer checks (hardening and break-in tripwires)

These watch for the quiet changes attackers make after they get in. Each reads settings and names only, never file contents. Free detects and alerts. Pro puts the setting back where a safe fix exists, and tells you in the timeline.

- **First-run fix (Pro).** If five settings that ship safe in Windows were already switched off when Invisibly first looked (WDigest password caching, Mark of the Web, the Windows recovery environment, Defender cloud protection, the driver blocklist), Invisibly puts them back right away instead of learning them as normal, and writes it in the timeline. Settings that are legitimately weak on some PCs are not touched.
- **Weakened settings.** Mark of the Web switched off, Remote Registry, WinRM, SSH server or Remote Assistance switched on, Defender cloud protection, PUA protection or Network Protection turned off, Windows recovery turned off. Pro puts each back to the Windows default.
- **Break-in tripwires.** An Event Log being cleared (alert only, a cleared log cannot be restored), shadow copies (restore points) disappearing (alert only), a new inbound-allow firewall rule for a program in a user folder or a script host (Pro switches the rule off, never deletes it), a service pointing its DLL at a user folder, a user-level override of a machine-wide COM class (Pro removes it), and a change to the protected system-DLL list (alert only).
- **Local AI tools.** An AI server (Ollama, LM Studio, Gradio, ComfyUI) left open to your whole network is blocked from outside on Pro, and a risky tool server added to an AI tool's config file is flagged. Day-one exposure is learned, not alerted.
- **Look-alike websites.** A site name that mixes alphabets (for example Latin and Cyrillic letters) or spells a famous brand with look-alike letters is reported. Alert only.
- **Port scans.** On public Wi-Fi, one address trying many of your PC's ports in a short time raises one calm alert (read from the Windows Firewall dropped-packet log, only if you have that logging on; Invisibly never turns it on). Alert only.
- **Advice tips.** Short, quiet tips when Memory Integrity, the firewall's inbound default, the TPM security chip, Kernel DMA Protection or a BitLocker PIN are not as strong as they could be, and when you use an administrator account every day. Advice only. Nothing is changed.

*Honest limits:* a setting that was already weak on day one is learned, not repaired, except the five first-run settings above. These checks do not see an attack that changes no setting and leaves nothing behind.

## Score, timeline and baseline

- **Integrity Score:** one number from 0 to 100 that says how healthy your PC's protection is right now. 100 means everything is as it should be. It is based on how things are now, not on past events. For example: Firewall healthy, Defender healthy, DNS warning (-12 points), System Health 88/100.
- **Security Timeline:** a diary of what happened and what Invisibly did about it. It can only be added to, and any edit shows, so nobody can quietly rewrite the past. For example: *14:02 DNS changed, restored. 14:03 Integrity Score 100. 14:05 RDP enabled, disabled automatically.*
- **Baseline:** the saved snapshot of how your settings should look. Everything is compared against it, so it has to be tamper-proof. It is digitally signed so any edit shows, old copies can't be swapped back in, and the key is protected by Windows and tied to your account instead of left as a plain file. It repairs itself after harmless problems (a locked-down data folder, a stale signature from a harmless cause). A genuinely tampered program file never repairs itself. It is always shown to you instead.

If the baseline is tampered with and the program file itself checks out clean, Invisibly rebuilds the baseline automatically. If the program file fails its own signature check, automatic repair switches off and you get a clear alert (dashboard banner, tray icon, notification). Nothing is fixed silently.

## Ghost Mode (public Wi-Fi)

On café or airport Wi-Fi, other people on the same network can try to reach your PC. Ghost Mode switches on automatically there to shut that door, and switches off when you're back on a network you trust. It only blocks incoming traffic and never touches outgoing traffic, so it can't break your internet.

- Blocks risky incoming ports
- Blocks incoming ping requests
- Turns off Network Discovery and file sharing

## Safe Browsing and the known-bad site stop

**Safe Browsing.** Quad9 refuses to give out the address of websites known to spread malware or steal logins, so a bad site simply doesn't load. It is **on by default**, but only where it can't override anyone: when your PC takes its DNS from your router or provider, and is not joined to a company network. A DNS you typed in yourself, or a company one, is left alone. If the internet stops working after switching, the old setting is put back automatically. Switch it off any time in the dashboard. Once you do, it never comes back on by itself. *Honest limits:* Quad9 sees the website names you look up (it says it does not keep your IP address). Browsers with their own secure-DNS setting skip it. A brand-new bad site that isn't on any list yet is not stopped.

**Known-bad site stop.** The fast bad-site check (every 2 seconds) already tells you when your PC looks up a site on the signed bad-sites list. In Pro, Invisibly also makes Windows refuse to look that **one exact name** up again for 24 hours, so it can't load. After 24 hours the block removes itself. Only that single name is affected, never a whole shared host that thousands of good sites use, and never Microsoft, Windows Update, GitHub or Invisibly's own list. Free tells you and leaves the blocking to you. *Honest limits:* it needs administrator approval. A browser with its own secure-DNS setting never asks Windows, so it is neither seen nor stopped. A page that is already open keeps working until you close it. The block is by name, so a bad site reached by its raw address is not stopped.

## Keeping itself up to date (without new code)

Once a day Invisibly can fetch one signed file. It holds new bad programs and websites, and a short list of tuning rules. It never downloads or runs code, and it never sends anything about you.

- **The signed list** (bad programs, websites, remote-access tools, out-of-date apps) is checked against a built-in public key. A file with a wrong signature, or one older than you already have, is ignored.
- **Two download hosts.** The file is fetched from GitHub. Only if GitHub cannot be reached, Invisibly tries the same public file through the jsDelivr content network. The second host gets no extra trust: the file must pass the same signature, size and age checks, or it is ignored.
- **The rules** are only names and numbers: extra programs and sites that must never be touched, extra well-known developer tools, and stricter limits for the runaway-program and secret-thief stops. A rule can only make Invisibly **more** careful. The built-in numbers are the lowest allowed, so a rule can never make a guard trigger more easily.
- **New weak-setting checks and Store notes** can arrive in the same signed file as plain data rules: a registry setting to watch, which values are bad, and (on Pro) the safe value to put back. A rule can only make Invisibly **more** careful, and a bad rule is skipped. The file can also tell Invisibly that a newer version is waiting in the Microsoft Store, so it can show a note. It never installs anything. New *kinds* of checks still arrive through a normal Store update.
- It learns your PC on your PC too. The saved baseline accepts what you accept, and the **Allow** button teaches it about one item you own. Nothing from your PC is ever sent back to improve it.

## Everyday helpers

- **This week:** a plain-English summary of the last 7 days (what was found, what was fixed), worked out on your PC from the timeline.
- **Needs your attention:** a short list of the alert-only findings worth a look (a new user account, a new remote-access tool...), each in one plain sentence.
- **Allow ("This is mine"):** for the few alerts that can be your own doing (such as a browser add-on you built), accept that single item instead of resetting everything. It is deliberately **not** offered for anything a thief could use to hide: new keyboards, remote tools, startup entries, accounts, the secret-theft guard.
- **Safe repairs:** before a repair that can change how the network behaves (DNS, hosts, proxy, firewall), Invisibly saves the old setting and tests the connection. If the internet worked before and stopped after the repair, the old setting is put back.
- **No repair loops:** a repair that keeps failing waits 2, 4, 8 minutes... (up to 6 hours) before trying again, so it never hammers your PC or fills the timeline.
- **Stopped-unexpectedly notice:** if Invisibly stopped in a way that is not a restart, a log-off or an update (for example something ended it on purpose), it tells you the next time it starts.
- **Locked dashboard:** every request except the page itself needs a code that changes every 30 seconds (each code works for up to a minute), so another program on your PC cannot press the buttons.

## Guards that act on their own

Each of these guards can be switched off in the Protections tab. In Pro they stop the program. On Free they record it and tell you. See the safety valve at the bottom to make every guard alert-only.

### Real-Time Ransomware Watch

Ransomware locks your files and demands money. This watches your most important folders live (Documents, Desktop, Pictures and Downloads), not on the usual 30-second check. If a program starts scrambling files, it freezes (pauses) that program before it does more damage. Nothing is deleted, and you decide what happens next. It reacts to either of two signs of mass locking:

- A **guard file** (one hidden, harmless file Invisibly places in each watched folder) being changed, renamed or deleted. Nothing legitimate does that
- A burst of 20 or more file changes within 10 seconds

On either, it measures which program is writing the most data. If that program is **not validly signed** and is not a Windows or Invisibly program, and either it touched a guard file or the changed files also look scrambled, Invisibly **pauses** it (reversible, nothing is deleted) and shows a card on the dashboard plus a tray notice:

- **Stop it** ends the program. **It's fine, resume** continues it and remembers it, so it is never paused again. No answer means it stays paused.
- Signed programs (backup tools, sync clients, archivers) and Windows itself are never paused. They only raise the alert
- The alert comes straight away and has the highest priority, above even a tamper alert. It clears by itself once file activity settles down
- The alert is on Free. Pausing the program is a Pro feature. It works offline: signature checks never touch the network
- It covers these four folders on purpose. You can't change them yet, and it is deliberately not extended to a whole drive (more folders means more background noise, and Windows can start silently dropping change notifications under heavy load)
- Guard files are hidden system files named `!0_invisibly_guard_do_not_edit.docx`. If you uninstall Invisibly they stay behind, and are safe to delete

### Secret-Thief Stop

A data thief sweeps a PC for anything that looks like a key, a password list or a wallet. Invisibly leaves 5 fake ones that no honest program opens. A person may open one by mistake, so one touch is only an alert. A program that opens **3 or more different** fake files in a short time is sweeping.

When that program runs from a folder any user can write to (Downloads, Temp, AppData), Invisibly freezes it, ends it and records it in the timeline. It never touches Windows, Program Files, Invisibly or Defender. It only ends the program whose full file path matches the event, never another program with the same name.

*Honest limits:* it only stops a thief that is still running when the next scan reads the event (about 30 seconds). A smash-and-grab that already uploaded and exited is only reported. It ends that one program, not other programs it started. The watch on real secret folders (browser, wallets, key folders) relies on Windows' Controlled Folder Access reporting the access. Windows may not report every read, so this is an extra alarm, not a lock.

### Runaway-Program Stop

A "fork bomb" is a program that keeps starting copies of itself, each copy starting more, until Windows runs out of room and the whole PC freezes. This stops one before that happens.

Every 2 seconds Invisibly looks at the list of running programs. It acts only when at least 150 new copies of the same program started within 15 seconds **and** they started each other in a chain at least 4 generations deep. A browser opening many tabs or a build tool starting helpers does not match, because those start from one parent, a chain only 2 generations deep. Only the copies in that chain are touched. Anything already running is not. Core Windows programs (sign-in, services, Explorer and similar) and Invisibly itself are never touched.

In Pro, Invisibly first freezes the whole chain so it can't start more copies, catches the copies started in the meantime, then ends them, and records it in the timeline.

*Honest limit:* it runs as a normal program. A bomb that freezes the PC faster than a 2-second look, or one with the deepest level of control, can still win. It ends nothing outside the detected chain.

### Hidden Crypto-Miner Pause

Crypto-miners secretly use your PC's power (and electricity) to make money for someone else, leaving it slow and hot. Every 15 seconds Invisibly checks CPU use. A program is **paused** when it is unsigned, runs from a user-writable folder (Temp, Downloads, AppData, ProgramData), has no visible window, and keeps the processor heavily busy (35% or more of the whole processor) for 10 minutes straight. It gets the same Stop it / It's fine, resume card. Signed apps, programs with a window, Windows and Invisibly itself are never touched. Pro feature.

### ClickFix Stop (Pro)

The fake "I am not a robot" trick makes you paste a command into the Windows Run box. Invisibly looks at a command at the moment it starts. If Windows Explorer, an Office app, a PDF reader, a browser or a script host has just launched PowerShell, cmd, mshta, curl or similar with a command that downloads and runs something, hides itself or looks scrambled, Invisibly freezes and ends that one program before it fetches anything. Commands you type in a terminal, installers, services, scheduled tasks and management tools are never touched. Nothing is stored except one plain-English timeline line (never the command). Free writes the timeline line only. A command you paste on purpose can be stopped too, and the timeline line says what happened.

### Download-Script Stop (Pro)

A script file (.js, .vbs, .hta and similar) that you open from Downloads or a temp folder is a common way in. Invisibly ends it when you double-click it and Windows Script Host or mshta starts it from one of those folders. The same script in your Documents folder is left alone. Free records a timeline note.

## System tray

The small icon near your clock tells you the state at a glance.

| Color     | Status                                                                                                                                       |
|-----------|----------------------------------------------------------------------------------------------------------------------------------------------|
| 🟢 Green  | System maintained                                                                                                                            |
| 🟡 Yellow | Drift detected                                                                                                                               |
| 🔴 Red    | Critical issues; a security alert (executable tamper check failed); or (highest priority) possible ransomware activity detected in real time |
| 🔵 Blue   | Ghost Mode active                                                                                                                            |
| ⚪ Gray   | Daemon offline, or running without admin rights (limited protection)                                                                         |

## Quick start (Microsoft Store)

1. **Download and install.** Open the **Microsoft Store**, search for **Invisibly** and click Install. The Store handles installation, updates and (for Pro) the subscription.
2. **Launch.** Open Invisibly from the Start menu and accept the privacy terms. Until you approve full protection, the dashboard header says **Limited protection**: only about half of the checks can read your settings, and nothing is repaired.
3. **Allow full protection.** Click the one button on the dashboard and approve the Windows prompt once. Invisibly then runs with full privileges at every login with no further prompts. When the first full check finishes (this can take several minutes on a slow PC), a short summary shows what was found on your PC, why it matters and what to do. Close it with **Got it**; it only appears once.
4. From then on it starts by itself at every login. No manual launch needed.
5. **Optional, set Home WiFi:** supported through the local API (`POST /home`). It isn't a dashboard button yet.

## Requirements

- **Windows 10 or 11** (64-bit)
- **Administrator rights** for automatic repair

## Dashboard

The control panel. You never have to open it. It's there if you want to look. Right-click the tray icon, or open `http://127.0.0.1:12790/dashboard`.

- Enable/Disable Ghost Mode
- Run Auto-Repair
- Reset Baseline (accept how your PC is right now as the new "normal")
- Rollback Changes
- Allow (accept one alert that is yours)
- Pause Invisibly for 1 hour (it always switches itself back on)
- Safe Browsing switch (Quad9 DNS)
- Protections tab: a switch for each optional protection
- This week, and Needs your attention
- Copy or save a plain-text report (the "This week" card, or the full report)
- See which folders the ransomware watch is guarding
- A quiet notice when a newer version of Invisibly is available
- Verify Trust
- Restart Daemon
- Scan for Issues (read-only check of every signal. Changes nothing)

## Free and Pro

| Feature                                                    | Free | Pro (Microsoft Store subscription) |
|------------------------------------------------------------|:----:|:----------------------------------:|
| Detects changes to all 59 security signals                 | ✅   | ✅                                 |
| Alerts, integrity score, trust level, dashboard            | ✅   | ✅                                 |
| Safe Browsing (Quad9 DNS) and the signed list updates      | ✅   | ✅                                 |
| Automatic repair of unsafe changes                         | ❌   | ✅                                 |
| Ghost Mode (public Wi-Fi lock-down)                        | ❌   | ✅                                 |
| Ransomware and hidden crypto-miner pause                   | ❌   | ✅                                 |
| Runaway-program stop (fork bombs)                          | ❌   | ✅                                 |
| Secret-thief stop (program sweeping the fake secret files) | ❌   | ✅                                 |
| Known-bad site stop (24-hour name block)                   | ❌   | ✅                                 |

## Security testing results

We ran Invisibly through independent security checkers to confirm it's safe. The few warnings are the checkers being cautious about any program that, like a security tool, changes system settings.

| Test platform           | Result                                                                           |
|-------------------------|----------------------------------------------------------------------------------|
| VirusTotal (70 engines) | 65/70 clean. 5 false positives from behavioral/AI engines                        |
| CAPE Sandbox            | 0/100 malicious score. All behaviors are by design                               |
| MITRE ATT&CK Mapping    | 33 techniques observed. All expected for a security tool                         |
| Sigma Rules             | 1 HIGH, 1 MEDIUM, 3 LOW. All false positives from expected PowerShell monitoring |

## Full technical comparison (59 Signals)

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
| Automatic Security Repair | ⚠️ | ❌ | ⚠️ | ✅ *(Pro)* |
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
| Known-Bad Site / DNS / Proxy Match (signed threat list) + Known-Bad Site Stop (Pro) | ✅ | ❌ | ✅ | ✅ |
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

© 2026 DeltaIQx LLP

> **Safety valve:** create an empty file `C:\ProgramData\Invisibly\guard_disabled.txt` and Invisibly will only alert. It will never pause a program until the file is deleted. To free a program that is still paused (for example after uninstalling), end it in Task Manager or restart the PC.
