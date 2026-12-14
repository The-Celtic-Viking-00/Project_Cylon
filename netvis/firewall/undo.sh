#!/bin/bash
# Undo Phase 13 Stage A (firewall on): put every host back in its old group and remove the rules Stage A added.
# Backup: backup-20261214T0817Z/ (sgs.json, instance-groups.json). Nothing was deleted, so this is all it takes.
set -euo pipefail
export AWS_PROFILE=${AWS_PROFILE:-agent-toolkit} AWS_REGION=${AWS_REGION:-us-east-2}
CORP=sg-REDACTED
for i in i-REDACTED i-REDACTED i-REDACTED i-REDACTED; do
  aws ec2 modify-instance-attribute --instance-id $i --groups $CORP; echo "$i -> Corp-Internal-SG"; done
C=sg-REDACTED; P="{GroupId=sg-REDACTED},{GroupId=sg-REDACTED},{GroupId=sg-REDACTED},{GroupId=sg-REDACTED},{GroupId=sg-REDACTED}"
# Put back CYLON01-SG's Corp-Internal-SG sources (no-op error if still present), then drop the zone sources.
aws ec2 authorize-security-group-ingress --group-id $C --ip-permissions "IpProtocol=tcp,FromPort=514,ToPort=514,UserIdGroupPairs=[{GroupId=$CORP}]" "IpProtocol=udp,FromPort=514,ToPort=514,UserIdGroupPairs=[{GroupId=$CORP}]" "IpProtocol=tcp,FromPort=5515,ToPort=5515,UserIdGroupPairs=[{GroupId=$CORP}]" 2>/dev/null || true
aws ec2 revoke-security-group-ingress --group-id $C --ip-permissions "IpProtocol=tcp,FromPort=514,ToPort=514,UserIdGroupPairs=[$P]" "IpProtocol=udp,FromPort=514,ToPort=514,UserIdGroupPairs=[$P]" "IpProtocol=tcp,FromPort=5515,ToPort=5515,UserIdGroupPairs=[$P]"
aws ec2 revoke-security-group-ingress --group-id sg-REDACTED --ip-permissions 'IpProtocol=udp,FromPort=123,ToPort=123,UserIdGroupPairs=[{GroupId=sg-REDACTED}]' || true
echo undone
