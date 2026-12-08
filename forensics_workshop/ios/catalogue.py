# SPDX-License-Identifier: LicenseRef-All-Rights-Reserved
"""iOS stores this build recognises but does not parse yet — listed, never
dropped (house rule 10), each with the plan phase that will parse it.

Paths are LEADS from the published literature (house rule 12): VAR is
`private/var/` (or `var/`); `group:<id>` / `app:<id>` mean "inside that app
group's / app's container"; a bare name is searched for anywhere."""

from __future__ import annotations

from .profile import container_of

#: (what, phase, how to find it, locked?)
LEADS = (
    ("KnowledgeC (app use, screen, plug-in — iOS ≤ 15)", "I5",
     "VAR/mobile/Library/CoreDuet/Knowledge/knowledgeC.db", False),
    ("Biome streams (iOS 16+ pattern of life, SEGB)", "I5",
     "VAR/mobile/Library/Biome/", False),
    ("Biome (system)", "I5", "VAR/db/biome/", False),
    ("interactionC (who the user talks to)", "I5",
     "VAR/mobile/Library/CoreDuet/People/interactionC.db", False),
    ("Photos library (assets, people, places, deleted)", "I6",
     "VAR/mobile/Media/PhotoData/Photos.sqlite", False),
    ("Significant locations / routined", "I6",
     "VAR/mobile/Library/Caches/com.apple.routined/", False),
    ("PowerLog (app activity, battery, screen)", "I5",
     "name:CurrentPowerlog.PLSQL", False),
    ("Screen Time", "I5", "VAR/mobile/Library/Application Support/"
     "com.apple.remotemanagementd/RMAdminStore-Local.sqlite", False),
    ("Data usage per app", "I5",
     "VAR/wireless/Library/Databases/DataUsage.sqlite", False),
    ("Notes", "I4", "group:group.com.apple.notes", False),
    ("Calendar", "I4", "VAR/mobile/Library/Calendar/Calendar.sqlitedb", False),
    ("Reminders", "I4", "group:group.com.apple.reminders", False),
    ("Health", "I6", "VAR/mobile/Library/Health/healthdb_secure.sqlite",
     False),
    ("Accounts", "I4", "VAR/mobile/Library/Accounts/Accounts3.sqlite", False),
    ("Installed apps / app state", "I4",
     "VAR/mobile/Library/FrontBoard/applicationState.db", False),
    ("Wi-Fi known networks", "I4",
     "VAR/preferences/com.apple.wifi.known-networks.plist", False),
    ("Wi-Fi (older)", "I4",
     "VAR/preferences/SystemConfiguration/com.apple.wifi.plist", False),
    ("Bluetooth paired devices", "I4",
     "VAR/mobile/Library/Preferences/com.apple.MobileBluetooth.devices.plist",
     False),
    ("Mail envelope index", "I4", "VAR/mobile/Library/Mail/Envelope Index",
     False),
    ("Voicemail", "I4", "VAR/mobile/Library/Voicemail/voicemail.db", False),
    ("Unified logs (tracev3)", "I8", "VAR/db/diagnostics/", False),
    ("WhatsApp", "I7", "group:group.net.whatsapp.WhatsApp.shared", False),
    ("Signal (SQLCipher)", "I7", "group:group.org.whispersystems.signal",
     True),
    ("Telegram", "I7", "group:group.ph.telegra.Telegraph", False),
    ("Keychain (items encrypted with device class keys)", "I9",
     "VAR/Keychains/keychain-2.db", True),
)


def survey(run) -> None:
    ctx = run.ctx
    names = None
    for what, phase, how, locked in LEADS:
        where = []
        if how.startswith("group:"):
            where = container_of(ctx, how[6:], "group")
        elif how.startswith("app:"):
            where = container_of(ctx, how[4:], "data")
        elif how.startswith("name:"):
            if names is None:
                names = ctx.tree.names()
            base = how[5:]
            where = [ctx.rel(n) for n in names if n.endswith("/" + base)][:5]
        else:
            rel = how.replace("VAR/", ctx.var)
            if rel.endswith("/"):
                if ctx.under(rel):
                    where = [rel]
            elif ctx.exists(rel):
                where = [rel]
        for w in where:
            entry = {"source": w, "what": what,
                     "why": (f"found — encrypted on the device; readable only "
                             f"with its keys (phase {phase})") if locked else
                            f"found — parser to come (phase {phase})"}
            (run.locked if locked else run.not_parsed).append(entry)
