# Privacy Policy

NULL — The Minimal Vault
Effective date: 5 December 2026 (version 1.0.5 and later)
Publisher: [Publisher Name]
Contact: niteshjhauiux@yahoo.com · 8390569833

## The short version
NULL collects nothing. It doesn't send, sell or share any data, because it can't connect to the internet at all. Your photos stay encrypted on your own phone. We never see them and have no way to get to them.

## What we can promise
• Your photos never leave your phone through NULL. The app has no internet permission, so Android won't let it connect to anything.
• We can't see your photos. There is no server, no account and no copy anywhere but your phone.
• Nobody can reset your PIN, including us. That also means nobody can use a reset to get in.
• Everything in the vault is encrypted before it's written to storage.
• No tracking of any kind: no analytics, ads, crash reporting or third-party code that collects data.

## What the app stores, and where
Only on your phone, inside storage that belongs to the app and that other apps can't read:
• Photos you take in NULL, encrypted with AES-256, each with its own key.
• Small preview images, encrypted the same way.
• Each photo's name, date and size, in an encrypted list inside the vault.
• A count of wrong PIN attempts, used only for the waiting time after wrong guesses.
• Hardware keys created in your phone's security chip. They can't be read or copied out by anyone, including NULL.
Your PIN is never stored in any form that could be turned back into the PIN.

## What the app doesn't do
No internet access, account or sign-up. No analytics, advertising, crash reporting or third-party tracking code. Photos taken in NULL aren't saved to your gallery and aren't visible to other apps. NULL's data is excluded from Google backup and from phone-to-phone transfer. NULL doesn't read your contacts, location, files, existing photos or anything else on your phone.

## Permissions
Camera is the only permission NULL asks for. It's used only to take photos inside the app when you tap the shutter. If you refuse it, NULL can't take photos but nothing else changes.

## How your data is protected
• Encryption: every photo and preview is encrypted with AES-256-GCM under its own key. Any change to a stored file is detected, and NULL refuses to open it.
• PIN tied to your phone: your PIN is combined with a key held in your phone's security chip, then run through a slow calculation (PBKDF2, 250,000 rounds). Copying the vault files to another computer doesn't help anyone guess the PIN.
• Wrong-PIN waits: after 5 wrong PINs NULL makes you wait (30 seconds, 1 minute, 5 minutes, 15 minutes, then 1 hour per try). Restarting the app doesn't reset the wait.
• Auto-lock: leaving the app locks the vault and wipes its key from memory.
• Screen protection: screenshots and screen recording of NULL are blocked, and the app-switcher preview is blank.
• Real deletion: deleting a photo destroys its key. NULL's internal files are re-locked under new hardware keys whenever they change, so older copies left in storage can't be opened.
The security-chip PIN key and re-locking apply to vaults created with version 1.0.5 or later. An older vault keeps working; creating a new vault gives it these protections.

## If your phone is hacked
What still protects you: while NULL is closed, your photos are encrypted and the key that opens them isn't in memory. Files copied off your phone can't be opened without your PIN, and your PIN only works with your own phone's security chip. NULL can't be used to send your photos anywhere, because it has no internet permission.
What it can't protect against: spyware with full control of your phone can record your PIN as you type it. While a photo is open on screen, a fully compromised phone can read it. Someone who knows your PIN can open the vault.
No app can be more secure than the phone it runs on. Keep your phone updated, install apps only from sources you trust, and if you think your phone has been compromised, don't open NULL on it until the problem is fixed.

## Your control over your data
You can delete any photo inside the app at any time. Uninstalling NULL, or clearing its data in Android settings, permanently removes the app and everything stored in it. Because we hold no copy of anything, we can't recover, export, correct or delete your data for you. It exists only on your phone, under your control.

## Forgotten PIN
There is no PIN reset. If you forget your PIN, your photos can't be recovered by anyone, including us. The same applies if you lose, reset or replace your phone: the vault can't be moved to another device.

## Our website
NULL's website (codevilla0.github.io/null) uses no cookies, analytics, tracking or outside services and collects nothing from you. It is hosted on GitHub Pages, and GitHub may keep standard server logs for security.

## Children
NULL isn't directed at children under 13, and it collects no personal information from anyone.

## Changes to this policy
If this policy changes, the new version will be published on our website and shown in the app, with a new effective date.

## Contact
Questions about this policy or your privacy:
Email: niteshjhauiux@yahoo.com
Phone: 8390569833
We have no access to your photos or PIN, so we can't open, recover or delete them for you, but we're happy to explain how the app works.
