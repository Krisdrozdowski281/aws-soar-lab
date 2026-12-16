"""Writes the sample GuardDuty findings in ..\\samples (EventBridge event format, same shape AWS sends).

    python make_samples.py

IPs are from the documentation ranges (198.51.100.0/24, 203.0.113.0/24) and account 111122223333 is AWS's example account.
"""
import json
import pathlib

OUT = pathlib.Path(__file__).parent.parent / "samples"
ACCOUNT, REGION, DETECTOR = "111122223333", "eu-west-2", "12abc34d567e8fa901bc2d34e56789f0"
T1, T2 = "2026-12-14T21:40:11.000Z", "2026-12-14T21:55:42.000Z"


def remote(ip, country, org):
    return {"ipAddressV4": ip, "organization": {"asn": "64496", "asnOrg": org, "isp": org, "org": org},
            "country": {"countryName": country}, "city": {"cityName": "Unknown"}, "geoLocation": {"lat": 0, "lon": 0}}


def instance(iid, tags, sample=False):
    return {"resourceType": "Instance", "instanceDetails": {
        "instanceId": iid, "instanceType": "t3.micro", "launchTime": "2026-12-10T09:00:00.000Z", "platform": None, "productCodes": [],
        "networkInterfaces": [{"networkInterfaceId": "eni-0abc1234def567890", "privateIpAddress": "10.20.1.15", "subnetId": "subnet-0abc1234", "vpcId": "vpc-0abc1234",
                               "securityGroups": [{"groupName": "soar-lab-web", "groupId": "sg-0aaa1111bbb22222c"}], "publicIp": None}],
        "tags": [{"key": k, "value": v} for k, v in tags.items()], "instanceState": "running",
        "availabilityZone": REGION + "a", "imageId": "ami-99999999" if sample else "ami-0abc1234def567890"}}


def event(fid, ftype, severity, title, desc, resource, action, count=1, sample=False):
    detail = {"schemaVersion": "2.0", "accountId": ACCOUNT, "region": REGION, "partition": "aws", "id": fid,
              "arn": f"arn:aws:guardduty:{REGION}:{ACCOUNT}:detector/{DETECTOR}/finding/{fid}", "type": ftype, "resource": resource,
              "service": {"serviceName": "guardduty", "detectorId": DETECTOR, "action": action, "resourceRole": "TARGET",
                          "additionalInfo": {"sample": True, "value": "{\"sample\":true}", "type": "default"} if sample else {"value": "{}", "type": "default"},
                          "eventFirstSeen": T1, "eventLastSeen": T2, "archived": False, "count": count},
              "severity": severity, "createdAt": T1, "updatedAt": T2, "title": ("[SAMPLE] " if sample else "") + title, "description": desc}
    return {"version": "0", "id": "e1f2a3b4-" + fid[:4] + "-4c5d-8e9f-" + fid[:12], "detail-type": "GuardDuty Finding", "source": "aws.guardduty",
            "account": ACCOUNT, "time": T2, "region": REGION, "resources": [], "detail": detail}


def net(direction, rem, rport, rname, lport, blocked=False):
    return {"actionType": "NETWORK_CONNECTION", "networkConnectionAction": {"connectionDirection": direction, "remoteIpDetails": rem,
            "remotePortDetails": {"port": rport, "portName": rname}, "localPortDetails": {"port": lport, "portName": "Unknown"},
            "protocol": "TCP", "blocked": blocked}}


LAB = {"Name": "soar-lab-target", "soar-lab": "true"}
key = {"resourceType": "AccessKey", "accessKeyDetails": {"accessKeyId": "AKIAIOSFODNN7EXAMPLE", "principalId": "AIDACKCEVSQ6C2EXAMPLE", "userType": "IAMUser", "userName": "ci-deploy"}}

SAMPLES = {
    "01-unauthorizedaccess-ssh-bruteforce": event("01a7c9e2b4d6f8a0c2e4b6d8f0a1c3e5", "UnauthorizedAccess:EC2/SSHBruteForce", 2,
        "198.51.100.23 is performing SSH brute force attacks against i-0a1b2c3d4e5f67890.",
        "198.51.100.23 is performing SSH brute force attacks against i-0a1b2c3d4e5f67890. Brute force attacks are used to gain unauthorized access to your instance by guessing the SSH password.",
        instance("i-0a1b2c3d4e5f67890", LAB), net("INBOUND", remote("198.51.100.23", "China", "Example Cloud"), 51234, "Unknown", 22), count=47),
    "02-backdoor-c2-lab-instance": event("02b8d0f3c5e7a9b1d3f5c7e9a1b2d4f6", "Backdoor:EC2/C&CActivity.B", 8,
        "EC2 instance i-0a1b2c3d4e5f67890 is querying an IP address associated with a known command and control server.",
        "EC2 instance i-0a1b2c3d4e5f67890 is communicating with IP address 198.51.100.0 that is associated with a known command and control server.",
        instance("i-0a1b2c3d4e5f67890", LAB), net("OUTBOUND", remote("198.51.100.0", "Russia", "Example Bulletproof Hosting"), 443, "HTTPS", 39677), count=12),
    "03-backdoor-c2-aws-sample-untagged": event("03c9e1a4d6f8b0c2e4a6d8f0b2c3e5a7", "Backdoor:EC2/C&CActivity.B", 8,
        "EC2 instance i-99999999 is querying an IP address associated with a known command and control server.",
        "EC2 instance i-99999999 is communicating with IP address 198.51.100.0 that is associated with a known command and control server.",
        instance("i-99999999", {"GeneratedFindingInstaceTag1": "GeneratedFindingInstaceValue1"}, sample=True),
        net("OUTBOUND", remote("198.51.100.0", "GeneratedFindingCountryName", "GeneratedFindingORG"), 80, "HTTP", 39677), sample=True),
    "04-trojan-blackhole-medium": event("04d0f2b5e7a9c1d3f5b7e9a1c3d4f6b8", "Trojan:EC2/BlackholeTraffic", 5,
        "EC2 instance i-0a1b2c3d4e5f67890 is attempting to communicate with a black hole IP address.",
        "EC2 instance i-0a1b2c3d4e5f67890 is attempting to communicate with the IP address 203.0.113.50 which is a black hole.",
        instance("i-0a1b2c3d4e5f67890", LAB), net("OUTBOUND", remote("203.0.113.50", "Brazil", "Example Telecom"), 8080, "Unknown", 41022)),
    "05-exfiltration-s3-anomalous": event("05e1a3c6f8b0d2e4a6c8f0b2d4e5a7c9", "Exfiltration:S3/AnomalousBehavior", 8,
        "User ci-deploy is anomalously invoking S3 APIs commonly used in exfiltration.",
        "APIs commonly used in Exfiltration tactics were invoked by user IAMUser : ci-deploy under unusual circumstances. GetObject was called 4,812 times from 198.51.100.23.",
        dict(key, s3BucketDetails=[{"name": "soar-lab-customer-exports", "type": "Destination", "arn": "arn:aws:s3:::soar-lab-customer-exports"}]),
        {"actionType": "AWS_API_CALL", "awsApiCallAction": {"api": "GetObject", "serviceName": "s3.amazonaws.com", "callerType": "Remote IP",
                                                          "remoteIpDetails": remote("198.51.100.23", "China", "Example Cloud")}}, count=4812),
    "06-recon-port-probe": event("06f2b4d7a9c1e3f5b7d9a1c3e5f6b8d0", "Recon:EC2/PortProbeUnprotectedPort", 2,
        "Unprotected port on EC2 instance i-0a1b2c3d4e5f67890 is being probed.",
        "EC2 instance has an unprotected port which is being probed by a known malicious host.",
        instance("i-0a1b2c3d4e5f67890", LAB),
        {"actionType": "PORT_PROBE", "portProbeAction": {"blocked": False, "portProbeDetails": [{"localPortDetails": {"port": 3389, "portName": "RDP"},
                                                         "remoteIpDetails": remote("203.0.113.50", "Brazil", "Example Telecom")}]}}, count=3),
    "07-credentialaccess-iam-anomalous": event("07a3c5e8b0d2f4a6c8e0b2d4f6a7c9e1", "CredentialAccess:IAMUser/AnomalousBehavior", 5,
        "User ci-deploy is anomalously invoking APIs commonly used in CredentialAccess tactics.",
        "APIs commonly used in CredentialAccess tactics were invoked by user IAMUser : ci-deploy under unusual circumstances.",
        key, {"actionType": "AWS_API_CALL", "awsApiCallAction": {"api": "GetSecretValue", "serviceName": "secretsmanager.amazonaws.com", "callerType": "Remote IP",
                                                               "remoteIpDetails": remote("203.0.113.99", "United Kingdom", "Example Broadband")}}, count=6),
    "08-cryptocurrency-default-branch": event("08b4d6f9c1e3a5b7d9f1c3e5a7b8d0f2", "CryptoCurrency:EC2/BitcoinTool.B", 8,
        "EC2 instance i-0a1b2c3d4e5f67890 is querying an IP address associated with cryptocurrency activity.",
        "EC2 instance i-0a1b2c3d4e5f67890 is querying an IP address that is associated with Bitcoin or other cryptocurrency-related activity.",
        instance("i-0a1b2c3d4e5f67890", LAB), net("OUTBOUND", remote("198.51.100.23", "China", "Example Cloud"), 8333, "Unknown", 40211), count=9),
    "09-execution-malicious-file-hash": event("09c5e7a0d2f4b6c8e0a2d4f6b8c9e1a3", "Execution:EC2/MaliciousFile", 8,
        "A malicious file was detected on EC2 instance i-0a1b2c3d4e5f67890.",
        "GuardDuty Malware Protection detected a malicious file on an EBS volume attached to i-0a1b2c3d4e5f67890.",
        instance("i-0a1b2c3d4e5f67890", LAB), {"actionType": "NONE"}),
}
SAMPLES["09-execution-malicious-file-hash"]["detail"]["service"]["ebsVolumeScanDetails"] = {
    "scanId": "3ac8e5b2-1f4d-4a7b-9c6e-0d2f4b6a8c1e", "scanDetections": {"threatDetectedByName": {"itemCount": 1, "uniqueThreatNameCount": 1, "shortened": False,
        "threatNames": [{"name": "EICAR-Test-File (not a virus)", "severity": "HIGH", "itemCount": 1,
                         "filePaths": [{"filePath": "/tmp/eicar.com", "fileName": "eicar.com", "volumeArn": f"arn:aws:ec2:{REGION}:{ACCOUNT}:volume/vol-0abc1234def567890",
                                        "hash": "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"}]}]}}}

OUT.mkdir(exist_ok=True)
for name, ev in SAMPLES.items():
    (OUT / (name + ".json")).write_text(json.dumps(ev, indent=2), encoding="utf-8")
(OUT / "90-not-guardduty.json").write_text(json.dumps({"version": "0", "detail-type": "EC2 Instance State-change Notification", "source": "aws.ec2",
    "detail": {"instance-id": "i-0a1b2c3d4e5f67890", "state": "stopped"}}, indent=2), encoding="utf-8")
print("wrote", len(SAMPLES) + 1, "samples")
