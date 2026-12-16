"""SOAR lab responder: isolate one EC2 instance and snapshot its volumes.

Called by n8n with {"action": "contain", "instance_id", "incident_id", "finding_id"}.
Refuses any instance that is not tagged soar-lab=true (the IAM policy refuses too).
"""
import os
import re

TAG_KEY, TAG_VALUE = "soar-lab", "true"


def _client():
    import boto3
    return boto3.client("ec2")


def handler(event, context=None, ec2=None):
    ec2 = ec2 or _client()
    qsg = os.environ["QUARANTINE_SG_ID"]
    iid = str(event.get("instance_id", ""))
    incident = str(event.get("incident_id", ""))[:64]
    finding = str(event.get("finding_id", ""))[:64]
    if event.get("action") != "contain":
        return {"ok": False, "error": "unknown action"}
    if not re.fullmatch(r"i-[0-9a-f]{8,17}", iid) or not re.fullmatch(r"IR-[0-9A-Za-z-]{6,40}", incident):
        return {"ok": False, "error": "bad instance_id or incident_id"}

    res = ec2.describe_instances(InstanceIds=[iid])["Reservations"]
    if not res or not res[0]["Instances"]:
        return {"ok": False, "error": "instance not found"}
    inst = res[0]["Instances"][0]
    tags = {t["Key"]: t["Value"] for t in inst.get("Tags", [])}
    if tags.get(TAG_KEY) != TAG_VALUE:
        return {"ok": False, "error": "refused: instance is not tagged soar-lab=true"}

    groups = [g["GroupId"] for g in inst.get("SecurityGroups", [])]
    if groups == [qsg]:
        return {"ok": True, "instance_id": iid, "already_quarantined": True, "quarantine_sg": qsg,
                "original_sgs": tags.get("IR-OriginalSGs", "").split(","), "snapshots": []}

    # Tag first, so the original groups are recorded even if the next call fails.
    ir = [{"Key": "IR-Status", "Value": "Quarantined"}, {"Key": "IR-Incident", "Value": incident},
          {"Key": "IR-Finding", "Value": finding}, {"Key": "IR-OriginalSGs", "Value": ",".join(groups)}]
    ec2.create_tags(Resources=[iid], Tags=ir)
    ec2.modify_instance_attribute(InstanceId=iid, Groups=[qsg])

    snaps = []
    for m in inst.get("BlockDeviceMappings", []):
        vol = m.get("Ebs", {}).get("VolumeId")
        if not vol:
            continue
        s = ec2.create_snapshot(
            VolumeId=vol, Description=f"SOAR forensic snapshot {incident} {iid} {m.get('DeviceName', '')}",
            TagSpecifications=[{"ResourceType": "snapshot", "Tags": [
                {"Key": TAG_KEY, "Value": TAG_VALUE}, {"Key": "IR-Incident", "Value": incident},
                {"Key": "IR-Finding", "Value": finding}, {"Key": "IR-Instance", "Value": iid}]}])
        snaps.append({"volume_id": vol, "snapshot_id": s["SnapshotId"], "started": str(s.get("StartTime", ""))})
    return {"ok": True, "instance_id": iid, "already_quarantined": False, "quarantine_sg": qsg,
            "original_sgs": groups, "snapshots": snaps}
