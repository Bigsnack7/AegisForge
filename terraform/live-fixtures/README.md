# AegisForge Live Fixtures

This Terraform root creates no resources unless explicitly enabled. It is not
part of the normal deployment composition.

Potential AWS resources:

- One unattached security group with public TCP 22 ingress.
- One unattached IAM policy containing `Action: "*"`; it is never attached.
- One empty S3 bucket with Public Access Block disabled and versioning suspended.
- Optional account-wide weak IAM password policy.
- Optional IAM user and active access key.

All listed items are intended for a separately approved live proof. EC2
instances, NAT gateways, load balancers, RDS, and extra CloudTrail trails are
not created. IAM/S3 resources may be $0, but account policies and IAM keys
must still be explicitly approved before apply.

Destroy steps:

```powershell
terraform -chdir=terraform/live-fixtures destroy
terraform -chdir=terraform/live-fixtures output
```

If the weak password policy is enabled, capture the original state and restore
it before destroying the fixture. If an access key is enabled, deactivate or
destroy it as the approved teardown plan requires.
