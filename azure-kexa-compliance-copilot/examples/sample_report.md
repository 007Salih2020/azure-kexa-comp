# Azure Kexa Compliance Copilot Sample Report

## Executive Summary

The sample run processed four Azure findings from Kexa. One finding is critical, two are high, and one is medium. The highest-risk issue is direct internet exposure of management ports on a network security group.

## Key Findings

| Severity | Rule | Resource |
| --- | --- | --- |
| Critical | nsg-allows-internet-to-management-ports | nsg-prod-01 |
| High | storage-account-https-only-disabled | prodsa01 |
| High | vm-disk-encryption-not-enabled | prod-vm-01 |
| Medium | orphaned-public-ip-address | pip-orphaned-01 |

## Compliance Coverage

- CIS Azure Foundations Benchmark: 4 mapped controls
- Azure Security Benchmark: 4 mapped controls
- ISO 27001: 4 mapped controls

## Auditor Note

All statements in this sample report are derived from the supplied Kexa alert payload. No resource counts or control mappings are inferred from external telemetry.
