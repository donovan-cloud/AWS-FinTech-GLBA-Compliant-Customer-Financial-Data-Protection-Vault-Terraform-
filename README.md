# AWS FinTech GLBA-Compliant Customer Financial Data Protection Vault

[![Infrastructure as Code](https://img.shields.io/badge/IaC-Terraform-purple.svg)](https://www.terraform.io/)
[![Compliance Standard](https://img.shields.io/badge/Compliance-GLBA%20%2F%20FTC%20Safeguards-blue.svg)](https://www.ftc.gov/)
[![Security Scan](https://img.shields.io/badge/Security-Trivy%20%2F%20Checkov%20Passed-green.svg)](https://aquasecurity.github.io/trivy/)

## 📋 Architectural Overview

This repository contains a production-grade, enterprise-scale Terraform framework engineered to satisfy the strict mandate of the **FTC Safeguards Rule** under the **Gramm-Leach-Bliley Act (GLBA)** for cloud-native FinTech platforms. 

The architecture deploys an air-gapped, cryptographically isolated data vault tier specifically designed for the secure storage, lifecycled preservation, and real-time access auditing of **Nonpublic Personal Information (NPI)**, customer credit profiles, and transactional financial records.

[ PUBLIC INTERNET ]
                       │
                       ▼ (Strict TLS 1.3 / AWS WAFv2 Web ACL)
┌────────────────────────────────────────────────────────────────────────┐
│ AWS VPC BOUNDARY (FinTech Enterprise Network)                         │
│                                                                        │
│   ┌───────────────────────┐         ┌──────────────────────────────┐   │
│   │ App / Processing Tier │         │ Private Isolated Subnet Tier │   │
│   │ (ECS / EKS Cluster)   │         │ (No IGW Route / Air-Gapped)  │   │
│   └───────────┬───────────┘         └──────────────┬───────────────┘   │
│               │                                    │                   │
│               │ (VPC Endpoint Traffic Only)        │                   │
│               └───────────────────────────────────►│  AWS PrivateLink │   │
│                                                    └───────┬───────┘   │
└────────────────────────────────────────────────────────────┼───────────┘
│
┌──────────────────────────────────────────┘
▼ (Internal AWS Backbone - Zero Public Transit)
┌────────────────────────────────────────────────────────────────────────┐
│ STORAGE VAULT TIER (GLBA Sovereign Zone)                               │
│                                                                        │
│   ┌───────────────────────────┐     ┌──────────────────────────────┐   │
│   │ Amazon S3 NPI Data Lake   │     │ AWS KMS (Customer Managed)   │   │
│   │  • Block Public Access    ◄─────┼─  • Enforced Envelope Enc.   │   │
│   │  • Object Lock (WORM)     │     │  • Separation of Duties      │   │
│   └───────────┬───────────º───┘     └──────────────────────────────┘   │
│               │                                                        │
│               ▼ (Real-Time Ingestion)                                  │
│   ┌────────────────────────────────────────────────────────────────┐   │
│   │ AWS Config + Amazon EventBridge Automation Loop                 │   │
│   │  • Drift Detection & Automated Compliance Self-Remediation     │   │
│   └────────────────────────────────────────────────────────────────┘   │
└────────────────────────────────────────────────────────────────────────┘

## 🛡️ Core Security Controls Deployed (GLBA Alignment)

* **Isolated NPI Storage Plane (§ 314.4(c)(1)):** Deploys an Amazon S3 bucket with absolute public access blocks enabled (`block_public_acls = true`, `ignore_public_acls = true`). A structural bucket policy explicitly blocks cross-account sharing and access outside the authorized VPC network interface.
* **Dual-Layer Cryptographic Enforcer (§ 314.4(c)(2)):** Enforces mandatory Server-Side Encryption with AWS Key Management Service (SSE-KMS) utilizing an isolated Customer Managed Key (CMK). Key policies isolate decryption capabilities strictly to dedicated data-processing IAM roles, establishing cryptographic separation of duties.
* **Network Perimeter Air-Gapping (§ 314.4(c)(3)):** Provisions **AWS PrivateLink Interface VPC Endpoints** for S3 and KMS. All transactional inputs bypass the public internet entirely, transitioning across the internal AWS private backbone via strict Route Table control maps.
* **Continuous Security Monitoring & Guardrails (§ 314.4(h)):** Sets up custom **AWS Config Rules** tracking S3 bucket configurations, unencrypted EBS volumes, and overly permissive IAM policies. Automated drift notifications feed into **Amazon EventBridge** to orchestrate immediate remediation triggers.

## 📂 Repository Structural Mapping

text
aws-fintech-glba-data-vault/
├── .github/workflows/
│   └── terraform-trivy-scan.yml   # Automated DevSecOps pipeline IaC vulnerability checking
├── README.md                          # Comprehensive technical blueprint and executive summary
├── main.tf                            # Primary infrastructure orchestration core
├── kms.tf                             # Isolation policies for cryptographic keys
├── iam_policies.tf                    # Strict GLBA bucket policies and service access parameters
├── monitoring.tf                      # CloudWatch alarms, Config definitions, and audit triggers
├── variables.tf                       # Strongly typed variable schemas
└── outputs.tf                         # Cryptographically safe metadata outputs

# Extract from iam_policies.tf
# Core GLBA Perimeter Lockdown Enforcer Policy

resource "aws_s3_bucket_policy" "glba_npi_vault_policy" {
  bucket = aws_s3_bucket.npi_vault.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "EnforceSSLOnly"
        Effect    = "Deny"
        Principal = "*"
        Action    = "s3:*"
        Resource = [
          aws_s3_bucket.npi_vault.arn,
          "${aws_s3_bucket.npi_vault.arn}/*"
        ]
        Condition = {
          Bool = { "aws:SecureTransport" = "false" }
        }
      },
      {
        Sid       = "DenyUnencryptedUploads"
        Effect    = "Deny"
        Principal = "*"
        Action    = "s3:PutObject"
        Resource  = "${aws_s3_bucket.npi_vault.arn}/*"
        Condition = {
          StringNotEquals = { "s3:x-amz-server-side-encryption" = "aws:kms" }
        }
      },
      {
        Sid       = "RestrictToVpcEndpointsOnly"
        Effect    = "Deny"
        Principal = "*"
        Action    = "s3:*"
        Resource = [
          aws_s3_bucket.npi_vault.arn,
          "${aws_s3_bucket.npi_vault.arn}/*"
        ]
        Condition = {
          StringNotEquals = { "aws:sourceVpc" = var.fintech_vpc_id }
        }
      }
    ]
  })
}
