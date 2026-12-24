import tempfile
from pathlib import Path
from unittest.mock import Mock

import pytest

from aegisforge.remediator import remediate_security_group_ssh_rdp


def session_with(sts_account="123456789012", security_groups=None):
    session = Mock()
    sts = Mock()
    sts.get_caller_identity.return_value = {
        "Account": sts_account,
        "Arn": "arn:aws:iam::123456789012:user/test",
    }
    ec2 = Mock()
    ec2.describe_security_groups.return_value = {
        "SecurityGroups": security_groups or []
    }

    def client(service, **kwargs):
        if service == "sts":
            return sts
        if service == "ec2":
            return ec2
        raise AssertionError(service)

    session.client.side_effect = client
    return session, ec2


def test_plan_includes_public_ipv4_and_ipv6_permissions():
    session, ec2 = session_with(
        security_groups=[{
            "GroupId": "sg-normal",
            "GroupName": "application",
            "IpPermissions": [{
                "IpProtocol": "tcp",
                "FromPort": 22,
                "ToPort": 22,
                "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
                "Ipv6Ranges": [{"CidrIpv6": "::/0"}],
            }],
        }]
    )
    with tempfile.TemporaryDirectory() as directory:
        result = remediate_security_group_ssh_rdp(
            security_group_id="sg-normal",
            port=22,
            expected_account="123456789012",
            confirm_account=None,
            confirm_action=None,
            apply=False,
            session=session,
            audit_path=Path(directory) / "audit.jsonl",
            rollback_path=Path(directory) / "rollback.json",
            reason="Test public IPv4/IPv6 planning",
        )

    assert result["status"] == "planned"
    permissions = result["planned_changes"]["revoke_ip_permissions"]
    assert permissions[0]["IpRanges"] == [{"CidrIp": "0.0.0.0/0"}]
    assert permissions[0]["Ipv6Ranges"] == [{"CidrIpv6": "::/0"}]
    ec2.revoke_security_group_ingress.assert_not_called()


def test_honeypot_security_group_name_is_protected():
    session, ec2 = session_with(
        security_groups=[{
            "GroupId": "sg-decoy",
            "GroupName": "lab-linux-honeypot",
            "IpPermissions": [],
        }]
    )

    with pytest.raises(ValueError, match="Refusing protected security group"):
        remediate_security_group_ssh_rdp(
            security_group_id="sg-decoy",
            port=22,
            expected_account="123456789012",
            confirm_account=None,
            confirm_action=None,
            apply=False,
            session=session,
            audit_path="unused-audit.jsonl",
            rollback_path="unused-rollback.json",
            reason="Test protected decoy",
        )

    ec2.revoke_security_group_ingress.assert_not_called()
