\# Microsoft Entra ID – Sign-in Investigation Report



\## 1. Investigation Overview



\*\*Investigation type:\*\* Authentication and failed sign-in analysis  

\*\*Platform:\*\* Microsoft Entra ID  

\*\*Analysis tool:\*\* PowerShell 7  

\*\*Dataset:\*\* Exported Entra ID sign-in logs  

\*\*Total events analyzed:\*\* 62



\### Objective



The objective was to investigate failed authentication attempts, identify repeated login failures, and determine whether failed attempts were followed by successful sign-ins.



\## 2. Dataset Summary



The exported dataset contained 62 sign-in events.



| Status | Count |

|---|---:|

| Success | 39 |

| Failure | 9 |

| Interrupted | 14 |

| \*\*Total\*\* | \*\*62\*\* |



\## 3. Finding 1 – Repeated Failures on Breakglass Administrator



\*\*Account:\*\* breakglass-admin  

\*\*Failed attempts:\*\* 8  

\*\*Error code:\*\* 50199  

\*\*Application:\*\* Microsoft Graph Command Line Tools  

\*\*Authentication flow:\*\* Device Code Flow  

\*\*Source IP:\*\* 203.0.113.10  

\*\*Reported location:\*\* Darmstadt-Kranichstein, Hessen, Germany



\### Observation



Eight failed sign-in events were recorded for the emergency administrator account.



The error message indicated that user confirmation was required to complete authentication.



The investigation script identified successful sign-in events with matching correlation IDs within five minutes of all eight failures.



The maximum number of failures within any rolling five-minute window was three.



\### Assessment



The activity was consistent with the device-code authentication attempts performed during the lab's PowerShell and Microsoft Graph setup.



The available evidence does not confirm a malicious attack.



\## 4. Finding 2 – Administrator Consent Failure



\*\*Account:\*\* lab-admin  

\*\*Failed attempts:\*\* 1  

\*\*Error code:\*\* 90095  

\*\*Application:\*\* Microsoft Graph Command Line Tools  

\*\*Authentication flow:\*\* Device Code Flow  

\*\*Source IP:\*\* 203.0.113.10



\### Observation



One failed sign-in was recorded for the Lab Administrator account.



The error indicated that administrator consent was required for the permissions requested by the application.



No successful event with the same correlation ID was identified within five minutes.



\### Assessment



The failure was consistent with an application permission consent issue during lab testing. It does not independently indicate malicious activity.



\## 5. Detection Logic



The PowerShell analyzer implemented two main detection methods.



\### Detection 1 – Failure and Success Correlation



The script compared failed and successful sign-in events using their correlation IDs.



A failed event was marked as correlated when a successful event with the same correlation ID occurred within five minutes after the failure.



\*\*Result:\*\* 8 correlated failures and 1 uncorrelated failure.



\### Detection 2 – Rolling Five-Minute Failure Detection



The script grouped failed sign-ins by username and IP address and calculated the maximum number of failures within any rolling five-minute window.



The configured detection threshold was five or more failures.



\*\*Result:\*\* No account and IP group reached the configured threshold.



\## 6. Overall Investigation Results



| Metric | Result |

|---|---:|

| Total events | 62 |

| Failed events | 9 |

| Successful events | 39 |

| Interrupted events | 14 |

| Correlated failures | 8 |

| Uncorrelated failures | 1 |

| Groups meeting five-minute threshold | 0 |

| High-priority groups | 0 |



\## 7. Conclusion



The investigation identified authentication failures affecting two administrator accounts.



The eight failures associated with the emergency administrator were correlated with successful events from the same authentication transactions. The Lab Administrator failure was related to missing application permission consent.



No account reached the configured repeated-failure threshold.



Based on the available lab data, neither finding was confirmed as a malicious attack.



\## 8. Limitations



\- The investigation used an exported dataset rather than continuous monitoring.

\- Correlation IDs help connect authentication events but do not independently prove that activity is legitimate.

\- The five-minute threshold is a basic detection rule and may not identify every attack pattern.

\- Further investigation would be required to determine whether unexpected activity was malicious.



\## 9. Skills Demonstrated



\- Microsoft Entra ID sign-in log investigation

\- PowerShell automation

\- Authentication event correlation

\- Repeated failed-login detection

\- Privileged account monitoring

\- Security incident documentation

\- SOC investigation and reporting


