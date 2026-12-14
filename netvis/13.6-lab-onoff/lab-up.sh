#!/usr/bin/env bash
# Block 13.6: bring the lab up. Starts the core hosts (incl. NSM01) and (re)creates the six
# traffic-mirror sessions that feed NSM01. Idempotent: existing sessions are left in place.
set -euo pipefail
cd "$(dirname "$0")"; . ./lab-common.sh

echo "== starting core instances =="
aws ec2 start-instances --instance-ids "${CORE_INSTANCES[@]}" \
  --query 'StartingInstances[].{Id:InstanceId,Now:CurrentState.Name}' --output text

echo "== ensuring the six mirror sessions exist =="
existing=$(aws ec2 describe-traffic-mirror-sessions \
  --filters "Name=traffic-mirror-target-id,Values=${MIRROR_TARGET}" \
  --query 'TrafficMirrorSessions[].NetworkInterfaceId' --output text 2>/dev/null || true)
for entry in "${MIRROR_SOURCES[@]}"; do
  host="${entry%%:*}"; rest="${entry#*:}"; eni="${rest%%:*}"; num="${rest##*:}"
  if echo "$existing" | tr '\t' '\n' | grep -qx "$eni"; then
    echo "  $host ($eni): session already present"
  else
    sid=$(aws ec2 create-traffic-mirror-session --network-interface-id "$eni" \
      --traffic-mirror-target-id "$MIRROR_TARGET" --traffic-mirror-filter-id "$MIRROR_FILTER" \
      --session-number "$num" --description "$host -> NSM01 (Block 13.6)" \
      --tag-specifications "ResourceType=traffic-mirror-session,Tags=[{Key=Name,Value=mirror-$host},{Key=CylonLab,Value=sensor},{Key=SourceHost,Value=$host}]" \
      --query 'TrafficMirrorSession.TrafficMirrorSessionId' --output text)
    echo "  $host ($eni): created $sid"
  fi
done
echo "== lab up. Mirror sessions now:"
aws ec2 describe-traffic-mirror-sessions --filters "Name=traffic-mirror-target-id,Values=${MIRROR_TARGET}" \
  --query 'TrafficMirrorSessions[].[Description,TrafficMirrorSessionId]' --output text
