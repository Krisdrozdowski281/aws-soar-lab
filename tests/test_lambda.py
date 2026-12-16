"""Unit tests for the containment Lambda, using a fake EC2 client (no AWS account needed).

    python tests\\test_lambda.py
"""
import os
import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).parent.parent / "aws" / "lambda"))
os.environ["QUARANTINE_SG_ID"] = "sg-0quarantine000000"
import soar_responder as L  # noqa: E402


class FakeEc2:
    def __init__(self, tags, groups=("sg-0web",), volumes=("vol-0aaa", "vol-0bbb")):
        self.calls = []
        self.inst = {"InstanceId": "i-0a1b2c3d4e5f67890", "Tags": [{"Key": k, "Value": v} for k, v in tags.items()],
                     "SecurityGroups": [{"GroupId": g} for g in groups],
                     "BlockDeviceMappings": [{"DeviceName": f"/dev/xvd{chr(97 + i)}", "Ebs": {"VolumeId": v}} for i, v in enumerate(volumes)]}

    def describe_instances(self, **kw):
        self.calls.append(("describe_instances", kw))
        return {"Reservations": [{"Instances": [self.inst]}]}

    def create_tags(self, **kw):
        self.calls.append(("create_tags", kw))

    def modify_instance_attribute(self, **kw):
        self.calls.append(("modify_instance_attribute", kw))

    def create_snapshot(self, **kw):
        self.calls.append(("create_snapshot", kw))
        return {"SnapshotId": "snap-" + kw["VolumeId"][4:], "StartTime": "2026-12-14T22:00:00Z"}


EVENT = {"action": "contain", "instance_id": "i-0a1b2c3d4e5f67890", "incident_id": "IR-20261214-02b8d0f3", "finding_id": "02b8d0f3"}


class Tests(unittest.TestCase):
    def test_contains_lab_instance(self):
        ec2 = FakeEc2({"soar-lab": "true"})
        r = L.handler(EVENT, ec2=ec2)
        names = [c[0] for c in ec2.calls]
        self.assertTrue(r["ok"])
        self.assertEqual(names, ["describe_instances", "create_tags", "modify_instance_attribute", "create_snapshot", "create_snapshot"])
        self.assertEqual(ec2.calls[2][1], {"InstanceId": "i-0a1b2c3d4e5f67890", "Groups": ["sg-0quarantine000000"]})
        tags = {t["Key"]: t["Value"] for t in ec2.calls[1][1]["Tags"]}
        self.assertEqual((tags["IR-Status"], tags["IR-OriginalSGs"]), ("Quarantined", "sg-0web"))
        self.assertEqual([s["snapshot_id"] for s in r["snapshots"]], ["snap-0aaa", "snap-0bbb"])

    def test_refuses_untagged_instance(self):
        ec2 = FakeEc2({"Name": "production-db"})
        r = L.handler(EVENT, ec2=ec2)
        self.assertFalse(r["ok"])
        self.assertIn("soar-lab", r["error"])
        self.assertEqual([c[0] for c in ec2.calls], ["describe_instances"])      # nothing was changed

    def test_second_call_changes_nothing(self):
        ec2 = FakeEc2({"soar-lab": "true", "IR-OriginalSGs": "sg-0web"}, groups=("sg-0quarantine000000",))
        r = L.handler(EVENT, ec2=ec2)
        self.assertTrue(r["ok"] and r["already_quarantined"])
        self.assertEqual([c[0] for c in ec2.calls], ["describe_instances"])

    def test_rejects_bad_input(self):
        for bad in ({"action": "terminate"}, {"instance_id": "i-123; rm -rf"}, {"incident_id": "x"}):
            ec2 = FakeEc2({"soar-lab": "true"})
            self.assertFalse(L.handler(dict(EVENT, **bad), ec2=ec2)["ok"])
            self.assertEqual(ec2.calls, [])


if __name__ == "__main__":
    unittest.main(verbosity=2)
