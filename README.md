# IAM Access Review with Python

**Identity Access Audit | Python, CSV Data Analysis**

## Project Overview

This project is an identity and access management (IAM) access review for Qorvane Consulting, a fictional professional services firm invented for this project. I wrote a Python script that reads a snapshot of employee access data and flags six common identity risks automatically.

It is the companion to my Microsoft Entra ID tenant lab. That project covers preventing weak access through provisioning and Conditional Access. This one covers detecting weak access that already exists, which is what a periodic access review is for.

## Business Problem

Access accumulates quietly. People change roles, leave the company, or collect permissions they no longer need, and nobody notices until an audit or an incident. A periodic access review answers one question for every account: does this person's access still match their job?

The specific risks this review looks for:

- Former employees whose accounts were never disabled
- Active accounts without multifactor authentication (MFA)
- Dormant accounts that nobody has used in months
- Privileged roles held by people whose job does not need them
- Group membership belonging to a different department
- Segregation-of-duties conflicts, where one person controls two steps of a sensitive process

## Objectives

- Build a repeatable script that audits access data against six defined checks.
- Identify every account that fails a check, with employee ID, name, title, and department.
- Assess each finding's risk and define the remediation.
- Document the limitations of rule-based detection honestly.

## Tools & Technologies

- **Python** - audit script, using only the standard library (`csv`, `datetime`)
- **CSV** - employee access snapshot, 18 accounts
- **PyCharm** - development environment

## Dataset Scope

| Item | Value |
| --- | --- |
| Organisation | Qorvane Consulting (fictional) |
| Accounts reviewed | 18 |
| Departments | IT, Finance, HR, Operations, Consulting |
| Fields per account | Employee ID, name, department, job title, employment status, account status, last login date, MFA status, groups, permissions, privileged role, manager |
| Dormancy threshold | 90 days without login |

The first six accounts match the users in my Entra ID tenant lab, with the same employee IDs, titles, and departments. The dataset extends the same fictional company to 18 people for a realistic review population.

## Approach

Before writing code, I read the dataset row by row and predicted which accounts each check should flag. That prediction step mattered: it meant the script had to match my own reading of the data, and any mismatch would have shown a bug in one or the other.

Each check is a separate function with the same shape: loop through the accounts, apply one rule, collect the failures. The rules:

1. **Former employees with active accounts:** employment status is former but account status is still active.
2. **Active accounts without MFA:** account is active and MFA is not enabled.
3. **Dormant accounts:** active account whose last login is 90 or more days before the review date.
4. **Excessive privileged roles:** a privileged role is held by a job title outside the approved list. Only Systems Administrator legitimately needs one in this dataset.
5. **Cross-department group access:** a group membership belongs to a different department than the person's own.
6. **Segregation-of-duties conflicts:** one person holds both create-supplier and approve-payment permissions.

## Results

![Access review output](screenshots/access-review-output.png)

*Script output: 18 accounts reviewed, 10 findings across six checks.*

| Check | Findings |
| --- | --- |
| Former employees with active accounts | 1 |
| Active accounts without MFA | 4 |
| Dormant accounts (90+ days) | 2 |
| Excessive privileged roles | 1 |
| Cross-department group access | 1 |
| Segregation-of-duties conflicts | 1 |

## Findings and Remediation

### Samir Patel (QV-016): former employee, account still active

The most serious finding. Samir is a former consultant whose account was never disabled, MFA is off, and he retains permission to view client reports. A departed employee with working credentials and client data access is exactly the account an attacker wants, because nobody monitors it.

**Remediation:** block sign-in immediately, remove group membership and permissions, then retain the disabled account for audit before deletion under policy. This is the leaver process from my Entra ID lab, applied to a real finding. **Verification:** confirm the account shows sign-in blocked and re-run the review to confirm zero former-employee findings.

### Four accounts without MFA

Tom Alvarez (Finance), Amara Diallo (Consulting), Samir Patel (former), and Jack Donovan (Operations) have MFA disabled. A stolen or guessed password is enough to sign in as any of them. Tom is the highest risk of the three current staff because he works in Finance.

**Remediation:** enforce MFA by policy rather than asking users to enable it, which is what the Conditional Access policy in my Entra ID lab does. **Verification:** re-run the review and confirm the count reaches zero, then check authentication method registration per user.

### Ruby Clarke (QV-015) and Nina Brooks (QV-019): dormant accounts

Ruby, Office Manager, last logged in on 20 August. Nina, Recruiter, on 1 September. Both accounts are still active with their permissions intact. Dormant accounts are attractive targets because unusual activity on them goes unnoticed, and they often belong to people on leave or who changed roles without their access being reviewed.

**Remediation:** confirm with each manager whether the account is still needed. Disable if not, or require a fresh sign-in with MFA if it is. **Verification:** re-run the review after the next cycle and confirm no account crosses the threshold without a documented reason.

### Felix Wagner (QV-014): excessive privileged role

Felix is a Network Technician holding Global Administrator, the most powerful role in a Microsoft tenant. His job needs network monitoring, not tenant-wide control. By contrast, Daniel Kerr, Systems Administrator, holding User Administrator is legitimate, and Maya Osei, IT Support Analyst, holding no privileged role is correct least privilege. The check distinguishes those cases by job title, which is the point.

**Remediation:** remove Global Administrator and grant only the network-related permissions the role requires. **Verification:** confirm the role assignment list shows no Global Administrator outside approved titles.

### Lucas Meyer (QV-010): cross-department access

Lucas is a Consultant in the Consulting department but belongs to the Finance group, giving him view access to the Finance ledger. Consultants have no business need for ledger visibility, and access like this usually arrives through a temporary project and never gets removed.

**Remediation:** remove the Finance group membership unless a current, documented business need exists with an expiry date. **Verification:** re-run the review and confirm group membership matches department for every account.

### Tom Alvarez (QV-004): segregation-of-duties conflict

Tom, Accounts Payable Clerk, can both create a supplier and approve payment. One person who can invent a supplier and approve paying it can commit payment fraud alone, with no second pair of eyes. He also has MFA disabled, which compounds the risk on the same account.

**Remediation:** remove one of the two permissions so creation and approval sit with different people. Priya Nair already holds create-supplier and Oliver Grant holds approve-payment, so the process still works with Tom holding only one. **Verification:** re-run the review and confirm no account holds both permissions.

## Framework Mapping

I mapped the six checks to CIS Controls v8 account and access-management safeguards to show which control each finding tests. The segregation-of-duties finding also maps to NIST Cybersecurity Framework 2.0 PR.AA-05, which covers least privilege and separation of duties.

| Access-review check | Framework reference | Control gap |
| --- | --- | --- |
| Former employee with an active account | CIS 6.2: Establish an Access Revoking Process | The leaver process did not disable access when employment ended. |
| Active accounts without MFA | CIS 6.3: Require MFA for Externally-Exposed Applications | Cloud application access relied on passwords without a second authentication factor. |
| Dormant accounts | CIS 5.3: Disable Dormant Accounts | Accounts remained active after extended inactivity. CIS uses 45 days where supported, while this review used a documented 90-day threshold. |
| Excessive privileged role | CIS 5.4: Restrict Administrator Privileges to Dedicated Administrator Accounts; CIS 6.8: Define and Maintain Role-Based Access Control | A standard user held tenant-wide administrator access beyond the needs of the role. |
| Cross-department group access | CIS 6.1: Establish an Access Granting Process; CIS 6.8: Define and Maintain Role-Based Access Control | Group membership did not match the user's department or documented business need. |
| Segregation-of-duties conflict | CIS 6.8: Define and Maintain Role-Based Access Control; NIST CSF 2.0 PR.AA-05 | One user could complete two sensitive payment steps that should be separated. |

This mapping turns the script output into a small access-control gap analysis: each finding identifies the failed safeguard, the business risk, the recommended remediation and the verification step in the findings above.

## Key Learnings

### Reading the data before coding catches what code cannot

I predicted most findings by reading the dataset first. The script's job is to make that review repeatable and complete, not to replace judgement about which findings matter most. Samir and Tom are the priority fixes; the script alone does not rank them.

### Thresholds are decisions, not facts

The 90-day dormancy threshold is a policy choice. At 60 days, Samir's account also counts as dormant. A shorter threshold catches risk earlier and creates more false positives for people on leave. Documenting the threshold and its effect is part of the review.

### Rule-based checks have blind spots

This script only finds what its six rules describe. It cannot tell whether Lucas's Finance access was approved for a legitimate project, whether Ruby is on parental leave, or whether a permission is used daily or never. Real access reviews pair automated checks with manager attestation for exactly this reason.

### Findings compound on single accounts

Tom appears in two checks and Samir in three. Risk concentrates where weaknesses overlap, and remediation should be prioritised by account, not just by check.

## Recommendations

1. Run access reviews on a fixed cycle, quarterly for privileged access, and track findings to closure.
2. Automate the leaver process so account disabling does not depend on someone remembering.
3. Enforce MFA by Conditional Access policy for all users, not by individual enrolment.
4. Require expiry dates on temporary cross-department access.
5. Pair automated checks with manager attestation to cover the blind spots rules cannot see.

## Data Note

Qorvane Consulting and all 18 people in the dataset are fictional, created for this project. The dataset is a snapshot taken before remediation, which is why accounts can show MFA as not enabled here while my Entra ID lab is where I practise enforcing it. No real company or employee data was used.

## Project Context

My background is first-line IT support with a master's in business data analytics, and I am building toward identity and access management work. This project combines both: the identity judgement to define what risky access looks like, and the data skills to detect it systematically. Together with the Entra ID tenant lab, it covers the two halves of access governance: preventing weak access, and finding it where it already exists.
