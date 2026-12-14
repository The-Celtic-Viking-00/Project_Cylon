# Cylon log-bucket lockdown, GuardDuty and CloudTrail (2026-12-14)

Project ACCOUNT_ID, us-east-2. Done by Claude from Don's Mac (agent-toolkit profile = role/managed/AccountFullAccessRole).

## What changed
- S3 gateway endpoint vpce-REDACTED (default full-access endpoint policy) on the route tables of 10.0.2-10.0.6:
  rtb-REDACTED, rtb-REDACTED, rtb-REDACTED, rtb-REDACTED, rtb-REDACTED.
- CloudTrail threathunt-lab-trail: now multi-region (validation was already on). Advanced selectors: all management events,
  plus S3 object data events on threathunt-vpcflow-ACCOUNT_ID/ and cylon-guardduty-findings-ACCOUNT_ID/.
- GuardDuty detector GUARDDUTY_DETECTOR_ID: 15-minute frequency, S3 Protection and EBS Malware Protection on;
  Runtime, EKS, RDS and Lambda off. Exports to s3://cylon-guardduty-findings-ACCOUNT_ID (destination 1ad138f80715c1b0d3b1212af550ffa0).
- KMS key alias/cylon-guardduty (key 8e1512dd-52ea-4ffa-b4db-4fe8a97d9076, rotation on). GuardDuty may GenerateDataKey for this
  detector; CYLON01-Role and AccountFullAccessRole may Decrypt.
- New bucket cylon-guardduty-findings-ACCOUNT_ID: Block Public Access, versioning, SSE-KMS with that key, BucketOwnerEnforced.
- Versioning turned on for threathunt-cloudtrail- and threathunt-vpcflow-. Account-level S3 Block Public Access on.
  EBS encryption by default on (new volumes only). IAM Access Analyzer cylon-account-analyzer (account).
- CYLON01-Role inline policy CylonReadLogBuckets: adds the GuardDuty bucket and kms:Decrypt on the key (old copy in backups).
- Bucket policies on all three buckets = the service statements, plus:
  DenyInsecureTransport; DenyAllButAllowList (non-AWS-service callers other than AccountFullAccessRole, CYLON01-Role and the
  account root); DenyCylonOutsideEndpoint (CYLON01-Role only through vpce-REDACTED).

## IP pin removed (2026-12-14 00:45Z, Don's request: he is moving in 3 months)
From 00:26Z to 00:45Z the policies also had DenyToolkitOutsideMacIp (AccountFullAccessRole only from 104.30.179.211, except the
bucket-policy actions). It was removed on all three buckets; the live policies now equal <bucket>.locked-without-ip-pin.json.
The pinned versions are kept in backups-20261214T0045Z-pinned/ (and as <bucket>.locked.json).
To pin again later (e.g. after the move): set MACIP in make_policies.py to the new public IP (curl https://checkip.amazonaws.com;
turn off WARP / iCloud Private Relay first, or the address is a shared Cloudflare one), run it, then for each bucket:
    aws s3api put-bucket-policy --bucket <bucket> --policy file://<bucket>.locked.json

## Files here
- backups-20261214T0025Z/: the bucket and role policies as they were, and before-state.txt.
- <bucket>.locked-without-ip-pin.json: what is applied now.
- <bucket>.locked.json: the same plus DenyToolkitOutsideMacIp (the pinned version, not applied).

## If a pin is re-added and the Mac's IP changes
The policy actions are not covered by the IP pin, so AccountFullAccessRole can still replace the policy from anywhere
(console, CloudShell, or this Mac):
    aws s3api put-bucket-policy --bucket <bucket> --policy file://<bucket>.locked-without-ip-pin.json
Then re-pin with the new IP: edit MACIP in make_policies.py, run it, and put <bucket>.locked.json.
104.30.179.211 is a Cloudflare address (WARP / iCloud Private Relay style egress). If that service changes the egress IP, the pin
will lock data reads from the Mac until the policy is updated.

## Full undo
- Bucket policies: put the files in backups-20261214T0025Z/ (cloudtrail, vpcflow). The GuardDuty bucket: policy-at-creation.json.
- CYLON01-Role: put-role-policy with backups-20261214T0025Z/CYLON01-Role.CylonReadLogBuckets.json.
- Trail: update-trail --no-is-multi-region-trail, and put-event-selectors back to basic management events only.
- delete-vpc-endpoints vpce-REDACTED; delete-detector; schedule-key-deletion; delete-analyzer;
  put-bucket-versioning Suspended; delete-public-access-block (account); disable-ebs-encryption-by-default.
