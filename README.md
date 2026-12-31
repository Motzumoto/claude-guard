# Claude guard

A small PowerShell script for Windows that looks inside the Claude apps on your PC for hidden device checks, blocks what it can, and tells you when a new version brings one along.

In December 2026 people found out that the Claude desktop app had carried a hidden, encrypted device scanner called **Umber Finch**. Anthropic says it was a fraud prevention test that ran from December 15 to 27, and has [removed it](https://support.claude.com/en/articles/19289096-removing-a-fraud-prevention-test-from-claude). A script from the fraud detection company **Sift**, which builds a fingerprint of your device, is [still in there](https://enjoy.dev/blog/claude-desktop-umber-finch/).

## What it does

- **Looks** through the Claude desktop app and Claude Code for Umber Finch, Glistening Summit, Sift and Anthropic's `device_check_token`.
- **Blocks Sift** in your hosts file. In Claude it hides behind an Anthropic address, `s-cdn.anthropic.com`, so the block works in your browser too.
- **Looks up every Anthropic address** it finds in those apps. If one secretly leads to a known fingerprinting company, it gets blocked as well.
- **Takes the desktop app offline** with a firewall rule if that version contains Umber Finch or Glistening Summit. A clean update works again by itself.
- **Checks again** at every sign-in and every day at noon. You get a notification only when something is new.

It sends nothing anywhere, apart from ordinary DNS lookups.

## Use it

Look first. This blocks nothing:

```powershell
git clone https://github.com/Motzumoto/claude-guard
cd claude-guard
powershell -ExecutionPolicy Bypass -File claude-guard.ps1
```

To turn it on, open PowerShell with **Run as administrator**, go to the same folder and run:

```powershell
powershell -ExecutionPolicy Bypass -File claude-guard.ps1 -Install
```

To take everything out again, do the same with `-Uninstall`.

It's one script, so read it before you give it admin rights. If you installed the very first version, from the morning of December 31, 2026, run `-Install` again: its daily check could be tricked into giving another program admin rights.

## How it stays out of trouble

The daily check has to change your hosts file, so it needs full rights. It runs as SYSTEM and not as you, because a program without admin rights can change your environment variables and PowerShell modules, but not SYSTEM's. Everything it runs or reads back is in Program Files, where only an admin can write. Only plain host names can get into your hosts file, whatever the apps contain. The notification comes from a second task without admin rights.

## What it can't do

- **It only knows what's on its list.** A new check with a new name gets past it until somebody adds it. If you find one, open an issue.
- **It can't stop a check inside Claude Code.** That would report to the same address your chats use, so it can only warn you.
- **It can't see Anthropic's servers**, or what claude.ai loads in your browser beyond the addresses it blocks.
- **It doesn't cover phones, Macs or Linux.**
- **Blocking a fraud check might have side effects.** Nobody outside Anthropic knows if it changes how they see your account. If a Claude page stops working, try `-Uninstall`.
- **If nobody is signed in** when it finds something, there's no notification. It's still in `log.txt`.

## What has been tested

On Windows 11: finding the checks, the Sift block, the daily run and its notification, installing, uninstalling, and that your own hosts file entries stay as they were. The firewall rule was tried on a stand-in program, not on a real copy of the app that contains Umber Finch.

`test.ps1` runs the guard on a made-up app and hosts file, without admin rights and without touching your real ones.

## Files it uses

| Where | What |
|---|---|
| `C:\Program Files\ClaudeGuard` | the copy that runs every day, the log, the last result, and your hosts file from before |
| `hosts` | lines that end in `# claude-guard` |
| Task Scheduler | "Claude guard", and "Claude guard note" for the notification |

## Who worked this out

The research isn't mine. [LiteLoaderCC](https://github.com/LiteLoaderCC/claude-risk-control-report) found Umber Finch and took it apart, and [Sulat](https://news.sulat.com/2026/12/30/claude-desktop-sift/) and [Enjoy](https://enjoy.dev/blog/claude-desktop-umber-finch/) looked into Sift and Glistening Summit.

Not affiliated with Anthropic. MIT license.
