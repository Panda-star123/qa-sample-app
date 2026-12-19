"""Expected scan outcomes for the shipped inventories, derived by hand from the specification.

These are the oracle for both the scanner tests and the API tests (the API suite reads this module
as plain data; it does not import the SUT).
"""

AWS_PROD = "445566778899"
AWS_SANDBOX = "998877665544"
AZURE_CORE = "3d7c1b2e-9a40-4f18-8c2d-7e6f5a4b3c21"
GCP_PLATFORM = "acme-gcp-platform"
GLOBEX_AWS = "102030405060"

# (check_id, account_id, resource_id) -> status
ACME_EXPECTED: dict[tuple[str, str, str | None], str] = {
    ("AWS-S3-01", AWS_PROD, "acme-prod-assets"): "PASS",
    ("AWS-S3-01", AWS_PROD, "acme-public-exports"): "FAIL",
    ("AWS-S3-01", AWS_PROD, "acme-audit-logs"): "FAIL",  # null block
    ("AWS-EC2-01", AWS_PROD, "sg-acme-web-01"): "PASS",  # 443 only
    ("AWS-EC2-01", AWS_PROD, "sg-acme-ssh-v6"): "FAIL",  # ssh from ::/0  (BUG-01)
    ("AWS-EC2-01", AWS_PROD, "sg-acme-range-rdp"): "FAIL",  # 3380-3400 covers 3389
    ("AWS-EC2-01", AWS_PROD, "sg-acme-corp-ssh"): "PASS",  # office CIDR
    ("AWS-EC2-01", AWS_PROD, "sg-acme-udp-dns"): "PASS",  # UDP only
    ("AWS-EC2-01", AWS_PROD, "sg-acme-all-open"): "FAIL",  # protocol -1
    ("AWS-IAM-01", AWS_PROD, "deploy-bot"): "PASS",  # exactly 90 days (BUG-02)
    ("AWS-IAM-01", AWS_PROD, "legacy-sync"): "FAIL",  # 90 days + 1 s
    ("AWS-IAM-01", AWS_PROD, "ex-vendor"): "PASS",  # inactive
    ("AWS-S3-01", AWS_SANDBOX, "acme-sandbox-artifacts"): "PASS",
    ("AWS-EC2-01", AWS_SANDBOX, "sg-sbx-bad-port"): "CANNOT_SCAN",  # from_port "ssh"
    ("AWS-IAM-01", AWS_SANDBOX, None): "CANNOT_SCAN",  # errors: AccessDenied
    ("AZ-NSG-01", AZURE_CORE, "nsg-app-tier"): "PASS",
    ("AZ-NSG-01", AZURE_CORE, "nsg-bastion-open"): "FAIL",
    ("AZ-NSG-01", AZURE_CORE, "nsg-egress-deny"): "PASS",  # Deny + Outbound
    ("GCP-GCS-01", GCP_PLATFORM, "acme-gcp-media"): "FAIL",  # allUsers
    ("GCP-GCS-01", GCP_PLATFORM, "acme-gcp-warehouse"): "PASS",
    ("GCP-GCS-02", GCP_PLATFORM, "acme-gcp-media"): "PASS",
    ("GCP-GCS-02", GCP_PLATFORM, "acme-gcp-warehouse"): "FAIL",
    ("GCP-VPC-01", GCP_PLATFORM, "fw-iap-ssh"): "PASS",
    ("GCP-VPC-01", GCP_PLATFORM, "fw-vendor-rdp"): "FAIL",
    ("GCP-VPC-01", GCP_PLATFORM, "fw-legacy-disabled"): "PASS",
    ("GCP-VPC-01", GCP_PLATFORM, "fw-outbound-ssh"): "PASS",
}

# Keys whose actual result differs from the spec in rc-2.4.0, with the bug that causes it.
ACME_KNOWN_DEVIATIONS = {
    ("AWS-EC2-01", AWS_PROD, "sg-acme-ssh-v6"): "BUG-01",
    ("AWS-IAM-01", AWS_PROD, "deploy-bot"): "BUG-02",
}

ACME_COUNTS = {"PASS": 14, "FAIL": 10, "CANNOT_SCAN": 2}
ACME_SCORE = 58.3  # 14 / 24
ACME_FAIL_BY_SEVERITY = {"CRITICAL": 5, "HIGH": 3, "MEDIUM": 1, "LOW": 1}
ACME_ACCOUNT_SCORES = {
    AWS_PROD: 50.0,  # 6 / 12
    AWS_SANDBOX: 100.0,  # 1 / 1 (2 CANNOT_SCAN excluded)
    AZURE_CORE: 66.7,  # 2 / 3
    GCP_PLATFORM: 62.5,  # 5 / 8
}

GLOBEX_EXPECTED = {
    ("AWS-S3-01", GLOBEX_AWS, "globex-backups-private"): "PASS",
    ("AWS-EC2-01", GLOBEX_AWS, "sg-globex-ssh-open"): "FAIL",
}
GLOBEX_COUNTS = {"PASS": 1, "FAIL": 1, "CANNOT_SCAN": 0}
GLOBEX_SCORE = 50.0

ACME_ACCOUNTS = [AWS_PROD, AWS_SANDBOX, AZURE_CORE, GCP_PLATFORM]
GLOBEX_ACCOUNTS = [GLOBEX_AWS]
