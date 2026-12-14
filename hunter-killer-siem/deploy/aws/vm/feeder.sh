#!/bin/bash
# Hands logs to Cylon's inbox. Runs every minute (cylon-feeder.timer) as the cylon user.
#  - Windows event files and pfirewall.log files from the rsyslog staging folders, once rsyslog
#    has left them alone.
#  - CloudTrail, VPC flow and Route 53 Resolver query log files from S3, every 5 minutes
#    (today and yesterday); GuardDuty's exported findings too (Phase 13, Block 13.10).
#    `feeder.sh backfill N` fetches the last N days once.
set -uo pipefail
INBOX=/var/lib/cylon/inbox; MIR=/var/lib/cylon/mirror; ST=/var/lib/cylon/state
ACCT=ACCOUNT_ID; REGION=us-east-2
export AWS_DEFAULT_REGION=$REGION

for kind in WINEVTLOG WINDOWS_FIREWALL; do  # WINDOWS_FIREWALL: pfirewall.log lines (Phase 12)
  [ -d "/var/lib/cylon/staging/$kind" ] || continue
  find "/var/lib/cylon/staging/$kind" -maxdepth 1 -type f -mmin +1 -print0 |
    while IFS= read -r -d '' f; do mv -n "$f" "$INBOX/$kind/"; done
done

days="0 1"
if [ "${1:-}" = backfill ]; then days=$(seq 0 "${2:-7}");
elif [ $(( 10#$(date -u +%M) % 5 )) -ne 0 ]; then exit 0; fi

hand_over() {  # $1 mirror folder, $2 inbox log type
  local done="$ST/$2.done"; touch "$done"
  find "$1" -type f ! -name '.*' | sort > "$ST/$2.now"
  sort -u "$done" -o "$done"
  comm -23 "$ST/$2.now" "$done" | while IFS= read -r f; do
    b=$(basename "$f")
    cp -p "$f" "$INBOX/$2/.in-$b" && mv "$INBOX/$2/.in-$b" "$INBOX/$2/$b" && echo "$f" >> "$done"
  done
}
for d in $days; do
  day=$(date -u -d "-$d day" +%Y/%m/%d)
  aws s3 sync --only-show-errors "s3://threathunt-cloudtrail-$ACCT/AWSLogs/$ACCT/CloudTrail/$REGION/$day/" "$MIR/ct/$day/"
  aws s3 sync --only-show-errors "s3://threathunt-vpcflow-$ACCT/AWSLogs/$ACCT/vpcflowlogs/$REGION/$day/" "$MIR/vpc/$day/"
  # Phase 11: Resolver query logs land under vpcdnsquerylogs/<vpc-id>/YYYY/MM/DD/ in the same bucket.
  aws s3 sync --only-show-errors --exclude '*' --include "*/$day/*" \
    "s3://threathunt-vpcflow-$ACCT/AWSLogs/$ACCT/vpcdnsquerylogs/" "$MIR/dns/"
  # Phase 13: GuardDuty exports one gzipped JSON line per finding (KMS-encrypted; the role may decrypt).
  aws s3 sync --only-show-errors "s3://cylon-guardduty-findings-$ACCT/AWSLogs/$ACCT/GuardDuty/$REGION/$day/" "$MIR/gd/$day/"
done
hand_over "$MIR/ct" AWS_CLOUDTRAIL
hand_over "$MIR/vpc" AWS_VPC_FLOW
[ -d "$MIR/dns" ] && hand_over "$MIR/dns" AWS_ROUTE_53
[ -d "$MIR/gd" ] && hand_over "$MIR/gd" GUARDDUTY
# keep the mirror small: only today and yesterday are synced again
find "$MIR" -type f -mtime +3 -delete; find "$MIR" -mindepth 1 -type d -empty -delete
