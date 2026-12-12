"""IAM access review for Qorvane Consulting.

Qorvane Consulting and every person in the dataset are fictional.
The script reads a snapshot of employee access data and flags six
common identity risks: former employees with active accounts, active
accounts without MFA, dormant accounts, excessive privileged roles,
cross-department group access, and segregation-of-duties conflicts.
"""

import csv
from datetime import date

REVIEW_DATE = date(2026, 12, 11)
DORMANT_DAYS = 90
DATA_FILE = "employee-access-data.csv"

# Which department each group belongs to. Used by the cross-department check.
GROUP_DEPARTMENT = {
    "IT Support": "IT",
    "Finance": "Finance",
    "HR": "Human Resources",
    "Operations": "Operations",
    "Consulting": "Consulting",
}

# Job titles that legitimately need a privileged Entra role in this review.
PRIVILEGED_TITLES = {"Systems Administrator"}


def load_rows():
    with open(DATA_FILE, newline="", encoding="utf-8") as f:
        return list(csv.DictReader(f))


def split_list(value):
    """Turn 'Finance;Consulting' into ['Finance', 'Consulting']."""
    return [item.strip() for item in value.split(";") if item.strip()]


def check_former_employees(rows):
    """A former employee should not have an active account."""
    findings = []
    for row in rows:
        if row["employment_status"] == "former" and row["account_status"] == "active":
            findings.append(row)
    return findings


def check_missing_mfa(rows):
    """Every active account should have MFA enabled."""
    findings = []
    for row in rows:
        if row["account_status"] == "active" and row["mfa_enabled"] == "no":
            findings.append(row)
    return findings


def check_dormant_accounts(rows):
    """Active accounts with no login for DORMANT_DAYS or more."""
    findings = []
    for row in rows:
        if row["account_status"] != "active":
            continue
        last_login = date.fromisoformat(row["last_login_date"])
        days_since_login = (REVIEW_DATE - last_login).days
        if days_since_login >= DORMANT_DAYS:
            findings.append(row)
    return findings


def check_excessive_privilege(rows):
    """Privileged role held by a job title that does not need it."""
    findings = []
    for row in rows:
        if row["privileged_role"] != "none" and row["job_title"] not in PRIVILEGED_TITLES:
            findings.append(row)
    return findings


def check_cross_department_access(rows):
    """Group membership that belongs to a different department."""
    findings = []
    for row in rows:
        for group in split_list(row["groups"]):
            if GROUP_DEPARTMENT[group] != row["department"]:
                findings.append(row)
                break
    return findings


def check_segregation_of_duties(rows):
    """One person holding both create-supplier and approve-payment."""
    findings = []
    for row in rows:
        permissions = split_list(row["permissions"])
        if "create-supplier" in permissions and "approve-payment" in permissions:
            findings.append(row)
    return findings


def print_findings(title, findings):
    print(f"\n{title}: {len(findings)}")
    for row in findings:
        print(f"  {row['employee_id']}  {row['name']}  ({row['job_title']}, {row['department']})")


def main():
    rows = load_rows()
    print(f"Qorvane Consulting access review, {REVIEW_DATE.isoformat()}")
    print(f"Accounts reviewed: {len(rows)}")

    print_findings("Former employees with active accounts", check_former_employees(rows))
    print_findings("Active accounts without MFA", check_missing_mfa(rows))
    print_findings(f"Dormant accounts ({DORMANT_DAYS}+ days)", check_dormant_accounts(rows))
    print_findings("Excessive privileged roles", check_excessive_privilege(rows))
    print_findings("Cross-department group access", check_cross_department_access(rows))
    print_findings("Segregation-of-duties conflicts", check_segregation_of_duties(rows))


if __name__ == "__main__":
    main()
