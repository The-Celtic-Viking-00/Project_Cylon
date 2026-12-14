import json, copy, sys
A='ACCOUNT_ID'; VPCE='vpce-REDACTED'; MACIP='104.30.179.211/32'
TOOLKIT=f'arn:aws:iam::{A}:role/managed/AccountFullAccessRole'; CYL=f'arn:aws:iam::{A}:role/CYLON01-Role'; ROOT=f'arn:aws:iam::{A}:root'
DET=f'arn:aws:guardduty:us-east-2:{A}:detector/GUARDDUTY_DETECTOR_ID'
B='backups-20261214T0025Z'
svc={
 f'threathunt-cloudtrail-{A}': json.load(open(f'{B}/threathunt-cloudtrail-{A}.policy.json'))['Statement'],
 f'threathunt-vpcflow-{A}': json.load(open(f'{B}/threathunt-vpcflow-{A}.policy.json'))['Statement'],
 f'cylon-guardduty-findings-{A}': [
  {'Sid':'GuardDutyGetLocation','Effect':'Allow','Principal':{'Service':'guardduty.amazonaws.com'},'Action':'s3:GetBucketLocation','Resource':f'arn:aws:s3:::cylon-guardduty-findings-{A}','Condition':{'StringEquals':{'aws:SourceAccount':A,'aws:SourceArn':DET}}},
  {'Sid':'GuardDutyPut','Effect':'Allow','Principal':{'Service':'guardduty.amazonaws.com'},'Action':'s3:PutObject','Resource':f'arn:aws:s3:::cylon-guardduty-findings-{A}/*','Condition':{'StringEquals':{'aws:SourceAccount':A,'aws:SourceArn':DET}}}],
}
for b, st in svc.items():
    res=[f'arn:aws:s3:::{b}', f'arn:aws:s3:::{b}/*']
    lock=[
     {'Sid':'DenyInsecureTransport','Effect':'Deny','Principal':'*','Action':'s3:*','Resource':res,'Condition':{'Bool':{'aws:SecureTransport':'false'}}},
     {'Sid':'DenyAllButAllowList','Effect':'Deny','Principal':'*','Action':'s3:*','Resource':res,'Condition':{'Bool':{'aws:PrincipalIsAWSService':'false'},'ArnNotEquals':{'aws:PrincipalArn':[TOOLKIT,CYL,ROOT]}}},
     {'Sid':'DenyCylonOutsideEndpoint','Effect':'Deny','Principal':'*','Action':'s3:*','Resource':res,'Condition':{'ArnEquals':{'aws:PrincipalArn':CYL},'StringNotEquals':{'aws:SourceVpce':VPCE}}}]
    pin={'Sid':'DenyToolkitOutsideMacIp','Effect':'Deny','Principal':'*','NotAction':['s3:GetBucketPolicy','s3:PutBucketPolicy','s3:DeleteBucketPolicy','s3:GetBucketPolicyStatus'],'Resource':res,'Condition':{'ArnEquals':{'aws:PrincipalArn':TOOLKIT},'NotIpAddress':{'aws:SourceIp':MACIP}}}
    full={'Version':'2012-10-17','Statement':st+lock+[pin]}
    unpin={'Version':'2012-10-17','Statement':st+lock}
    json.dump(full,open(f'{b}.locked.json','w'),indent=1)
    json.dump(unpin,open(f'{b}.locked-without-ip-pin.json','w'),indent=1)
    print(b, len(json.dumps(full)))
