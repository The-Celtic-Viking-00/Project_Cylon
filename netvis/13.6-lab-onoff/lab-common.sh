# Shared config for lab-up / lab-down (Block 13.6). Sourced by both.
# Run from the Mac operator session: AWS CLI, us-east-2.
export AWS_PROFILE="${AWS_PROFILE:-agent-toolkit}"
export AWS_REGION="${AWS_REGION:-us-east-2}"

# Core lab hosts the lab-up/down manage (CYLON01 is always-on and NOT listed).
# Attacker (KALI01/ATK01) and VULN01 are started on demand, not by default.
CORE_INSTANCES=(
  i-REDACTED   # NSM01  packet sensor (mgmt zone)
  i-REDACTED   # DC01   AD / DNS
  i-REDACTED   # WS01   workstation
  i-REDACTED   # WS02   workstation
  i-REDACTED   # FS01   file server
  i-REDACTED   # SQL01  SQL Server
  i-REDACTED   # WEB01  DMZ intranet
  i-REDACTED   # LNX01  linux target (host Zeek/Suricata)
  i-REDACTED   # SIEM01 Wazuh/Velociraptor server
)

# Traffic mirroring (Block 13.6). Target + filter are free and persist; only SESSIONS are
# created/deleted by lab-up/lab-down. Source ENI -> session is 1:1.
MIRROR_TARGET="tmt-REDACTED"   # NSM01 ENI eni-REDACTED
MIRROR_FILTER="tmf-REDACTED"   # accept all, both directions
# host : source primary ENI : session-number
MIRROR_SOURCES=(
  "DC01:eni-REDACTED:1"
  "WS01:eni-REDACTED:2"
  "WS02:eni-REDACTED:3"
  "FS01:eni-REDACTED:4"
  "SQL01:eni-REDACTED:5"
  "WEB01:eni-REDACTED:6"
)
