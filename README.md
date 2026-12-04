# Microsoft Entra ID Security Monitoring & Sign-in Detection Lab

## 1. Project Overview

This project demonstrates how Microsoft Entra ID sign-in logs can be analyzed to identify unusual authentication activity using PowerShell.

The goal was to build a small security monitoring lab similar to the work performed by a Security Operations Center (SOC) analyst.

## 2. Lab Environment

- **Identity platform:** Microsoft Entra ID (Free)
- **Operating system:** Windows
- **Scripting language:** PowerShell 7
- **Data source:** Microsoft Entra ID sign-in logs
- **Output:** Sanitized CSV investigation reports

## 3. What I Built

I developed a PowerShell script that analyzes exported Entra ID sign-in logs.

The script performs the following tasks:

- Imports and analyzes sign-in log records.
- Identifies failed and successful sign-ins.
- Groups failed attempts by user account.
- Checks whether failed attempts are followed by successful sign-ins using correlation IDs.
- Detects repeated failures within a rolling five-minute window.
- Generates CSV reports for further investigation.

## 4. Investigation Findings

The exported dataset contained **62 sign-in events**.

| Sign-in status | Events |
|---|---:|
| Successful | 39 |
| Failed | 9 |
| Interrupted | 14 |
| **Total** | **62** |

### Breakglass Administrator

- Recorded 8 failed sign-in events.
- All 8 failures had error code `50199`.
- The error indicated that user interaction was required to complete authentication.
- Each failure had a matching successful event with the same correlation ID within five minutes.
- The maximum number of failures in any rolling five-minute window was 3.

**Assessment:** The activity was consistent with the device-code authentication attempts made during the lab. It was not confirmed as a malicious attack.

### Lab Administrator

- Recorded 1 failed sign-in event.
- Error code: `90095`.
- The error indicated that administrator consent was required for the requested application permissions.
- No matching successful event with the same correlation ID was identified within five minutes.

**Assessment:** The failure was related to application permission consent during lab testing.

## 5. Detection Results

The analyzer produced the following summary:

| Detection | Result |
|---|---:|
| Total events analyzed | 62 |
| Failed events | 9 |
| Successful events | 39 |
| Correlated failures | 8 |
| Uncorrelated failures | 1 |
| Groups meeting the five-minute threshold | 0 |
| High-priority groups | 0 |

The rolling five-minute detection threshold was set to five or more failures.

No account met this threshold in the analyzed dataset.

## 6. Project Structure

```text
Entra-SOC-Detection/
│
├── Entra-SignIn-Analyzer.ps1
├── README.md
├── Investigation-Report.md
├── .gitignore
│
├── public-reports/
│   ├── Entra-Repeated-Failure-Results.csv
│   └── Entra-SignIn-Correlation-Results.csv
│
└── screenshots/
    ├── 01-sign-in-events-overview.png
    ├── 02-authentication-details.png
    ├── 03-conditional-access-evaluation.png
    ├── 04-bob-successful-sign-in.png
    ├── 05-security-defaults-enabled.png
    ├── 06-authentication-method-policies.png
    ├── 07-failed-sign-in-events.png
    ├── 08-powershell-analyzer.png
    └── 09-public-sanitized-reports.png
```

## 7. Skills Demonstrated

- Microsoft Entra ID administration
- Identity and access management
- Authentication log analysis
- PowerShell scripting
- Security event investigation
- Failed login detection
- Correlation-based analysis
- SOC investigation and reporting

## 8. Limitations and Future Improvements

This project uses exported sign-in logs rather than continuous live monitoring.

Possible future improvements include:

- Detecting sign-ins from unusual locations.
- Identifying suspicious IP addresses.
- Monitoring privileged account activity.
- Creating automated alerts.
- Building a dashboard for security events.

## 9. Conclusion

This lab provided practical experience in analyzing authentication events and investigating failed sign-in attempts.

It demonstrates how PowerShell can help automate basic security monitoring tasks and support SOC-style investigations.

**Note:** The findings are based on the exported lab dataset. A matching successful sign-in does not, by itself, prove that an earlier failed attempt was legitimate.