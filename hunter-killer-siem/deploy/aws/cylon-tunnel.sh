#!/bin/bash
# Opens Cylon on CYLON01-SIEM (AWS, us-east-2) at http://127.0.0.1:8000 on this Mac.
# Needs: the Session Manager plugin (brew install --cask session-manager-plugin)
#        and a current AWS sign-in (aws login --profile agent-toolkit).
# Usage: cylon-tunnel.sh   (local port is always 8000). Stop it with Ctrl-C. Nothing on the VM is open to the network: this tunnel goes through
# AWS Systems Manager, and Cylon only listens on the VM's 127.0.0.1.
set -euo pipefail
INSTANCE=i-REDACTED
LOCAL_PORT=8000
# Cylon's Host guard accepts only Host headers with its own port (HK_API_PORT=8000), so the
# local end of the tunnel must also be 8000: on another port every page answers 400.
if [ $# -gt 0 ] && [ "$1" != 8000 ]; then
  echo "cylon-tunnel: the local port must be 8000 (Cylon refuses other Host ports with 400)." >&2
  echo "Free port 8000 first, e.g. stop the local demo server, then run this again." >&2
  exit 2
fi
if lsof -nP -iTCP:8000 -sTCP:LISTEN >/dev/null 2>&1; then
  echo "cylon-tunnel: port 8000 on this Mac is already in use:" >&2
  lsof -nP -iTCP:8000 -sTCP:LISTEN >&2
  echo "Stop that program (for the local demo: kill <PID>), then run this again." >&2
  exit 2
fi
export AWS_PROFILE=agent-toolkit AWS_REGION=us-east-2

state=$(aws ec2 describe-instances --instance-ids "$INSTANCE" --query 'Reservations[0].Instances[0].State.Name' --output text)
if [ "$state" != running ]; then
  echo "CYLON01-SIEM is $state; starting it..."
  aws ec2 start-instances --instance-ids "$INSTANCE" >/dev/null
  aws ec2 wait instance-running --instance-ids "$INSTANCE"
  sleep 30  # give the SSM agent and Cylon time to come up
fi
( sleep 4; open "http://127.0.0.1:${LOCAL_PORT}/" ) &
aws ssm start-session --target "$INSTANCE" \
  --document-name AWS-StartPortForwardingSession \
  --parameters "portNumber=8000,localPortNumber=${LOCAL_PORT}"
