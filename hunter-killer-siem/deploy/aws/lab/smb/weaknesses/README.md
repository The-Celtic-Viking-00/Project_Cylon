# Block 13.5 — seeded weaknesses (Fabrikam lab)

Nine documented weaknesses, each a known SMB attack path, with the Windows event each should
leave so the hunt can be verified in Cylon. Every script is idempotent and run over SSM.

## Passwords
No password is written in any kit file. Each "weak" password is generated on DC01 at run time
from a crackable pattern (season or month word + year 2019-2025 + "!") and stored only in SSM
SecureString under `/cylon-lab/weak/<account>`. adm-rkeller gets a strong random password (also
SSM only). An existing parameter is reused, never rotated, so re-runs are stable.
The one deliberate exception is tmp.helpdesk, whose weak password is written into its AD
`description` (the weakness itself); it still lives only in AD and SSM, never in a file.

## Scripts
- weak-dc01.ps1  — all AD changes (items 1-6, 8 secret, 9); run on DC01.
- weak-fs01.ps1  — item 6 (open Scripts share + map-drives.ps1 with svc_backup creds); run on FS01.
- weak-sql01.ps1 — item 7 (SMB signing off); run on SQL01.
- weak-ws.ps1    — item 8 (local admin itsupport); run on WS01 and WS02.
FS01/WS01/WS02 need a temporary SSM read of their one `/cylon-lab/weak/<acct>` parameter while the
script runs; remove it afterwards.

## The nine weaknesses

| # | Weakness | Exact object / setting | Expected log | Undo |
|---|----------|------------------------|--------------|------|
| 1 | Kerberoastable service account | svc_web: weak pw; msDS-SupportedEncryptionTypes=4 (RC4) | 4769 TicketEncryptionType 0x17 when its SPN is requested | Strong pw; clear msDS-SupportedEncryptionTypes (or set 0x18 AES) |
| 2 | AS-REP roastable user | joseph.hill (Sales): weak pw; DONT_REQ_PREAUTH | 4768 PreAuthType 0 on a no-preauth AS-REQ; 4738 when flag set | Set-ADAccountControl -DoesNotRequirePreAuth $false; strong pw |
| 3 | Password in description | tmp.helpdesk (IT OU), enabled; description "Temp account - pw <weak>" | 4720 (create), 5136 description set | Remove-ADUser tmp.helpdesk |
| 4 | Helpdesk excess rights | Helpdesk group: GenericAll ACE on IT-ServerAdmins group object | 5136 nTSecurityDescriptor change | Remove that ACE from IT-ServerAdmins |
| 5 | Unconstrained delegation | FS01 computer account: TrustedForDelegation | 4742 (computer changed) | Set-ADAccountControl FS01$ -TrustedForDelegation $false |
| 6 | Open share with creds | FS01 share "Scripts" (C:\Shares\Scripts), Everyone Read; map-drives.ps1 holds svc_backup creds | 5140/5145 on read | Remove-SmbShare Scripts; delete folder; reset svc_backup pw |
| 7 | SMB signing off | SQL01 LanmanServer RequireSecuritySignature=0, EnableSecuritySignature=0 | (host config; no single event) | Set both to 1 (Set-SmbServerConfiguration -RequireSecuritySignature $true) |
| 8 | Local admin reuse | WS01 & WS02 local user "itsupport" in Administrators, same pw | 4720/4732 (local, per host) | Remove-LocalUser itsupport on both |
| 9 | Stale admin | adm-rkeller in Domain Admins, enabled, PasswordNeverExpires, strong pw (unused) | 4720, 4728 (→Domain Admins) | Remove from Domain Admins; delete account |

## Cylon typing (13.5 proof, 2026-12-14)
Typed: 4720, 4722, 4724, 4728, 4732, 4738, 4768, 4769, 5140, 5142.
GENERIC_EVENT (parser gaps): 4742 (delegation), 5136 (directory attribute/ACL changes).
Not produced/forwarded: 5145 (so no RelativeTargetName). PreAuthType 0 not proven live
(needs a no-preauth roasting client, not run).

## Full undo
Delete the three created accounts (tmp.helpdesk, adm-rkeller, local itsupport x2), remove the
GenericAll ACE, clear FS01 delegation, clear svc_web RC4 and joseph.hill DONT_REQ_PREAUTH, remove
the Scripts share + folder, restore SQL01 SMB signing, and delete the /cylon-lab/weak/* parameters.
