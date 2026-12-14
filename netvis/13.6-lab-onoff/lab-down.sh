#!/usr/bin/env bash
# Block 13.6: take the lab down. Deletes every traffic-mirror session feeding NSM01 (they cost
# while they exist), then stops the core hosts. CYLON01 is left running. Target + filter persist.
set -euo pipefail
cd "$(dirname "$0")"; . ./lab-common.sh

echo "== deleting mirror sessions on target ${MIRROR_TARGET} =="
for sid in $(aws ec2 describe-traffic-mirror-sessions \
    --filters "Name=traffic-mirror-target-id,Values=${MIRROR_TARGET}" \
    --query 'TrafficMirrorSessions[].TrafficMirrorSessionId' --output text); do
  aws ec2 delete-traffic-mirror-session --traffic-mirror-session-id "$sid" >/dev/null && echo "  deleted $sid"
done

echo "== stopping core instances (CYLON01 stays up) =="
aws ec2 stop-instances --instance-ids "${CORE_INSTANCES[@]}" \
  --query 'StoppingInstances[].{Id:InstanceId,Now:CurrentState.Name}' --output text
echo "== lab down."
