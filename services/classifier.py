"""Transparent rule-based severity classification for AWS CloudTrail events.

Every alert produced by this module represents a *potential risk* requiring
analyst review, not a confirmed attack. Rules are declarative and inspectable
via ``get_rule_catalog()``.
"""

from __future__ import annotations

from dataclasses import dataclass
import json
from typing import Any

SEVERITY_ORDER = ("Critical", "High", "Medium", "Low", "Info")
SEVERITY_RANK = {name: idx for idx, name in enumerate(SEVERITY_ORDER)}


@dataclass(frozen=True)
class RuleDefinition:
    """Metadata describing a classification rule for transparency in UI/API."""

    rule_id: str
    title: str
    severity: str
    category: str
    description: str


RULE_CATALOG: tuple[RuleDefinition, ...] = (
    RuleDefinition(
        rule_id="FAILED_SIGNIN",
        title="Failed Console Sign-In Attempt",
        severity="Critical",
        category="Failed Sign-In",
        description=(
            "Detects ConsoleLogin or AWS Sign-In events with Failure response or "
            "authentication error indicators. Potential brute-force or credential issue."
        ),
    ),
    RuleDefinition(
        rule_id="CONSOLE_LOGIN_NO_MFA",
        title="Console Sign-In Without MFA",
        severity="High",
        category="Failed Sign-In",
        description=(
            "Detects successful AWS Console sign-ins where MFAUsed is explicitly 'No'."
        ),
    ),
    RuleDefinition(
        rule_id="ROOT_HIGH_RISK_ACTION",
        title="Root Account Security / IAM / Deletion Action",
        severity="Critical",
        category="Root Activity",
        description=(
            "Root account performed a mutating IAM, security configuration, or "
            "resource deletion action. Root credentials carry unrestricted privilege."
        ),
    ),
    RuleDefinition(
        rule_id="ROOT_WRITE_ACTION",
        title="Root Account Mutating API Call",
        severity="High",
        category="Root Activity",
        description=(
            "Root account performed a state-changing (non-read-only) AWS API call."
        ),
    ),
    RuleDefinition(
        rule_id="ROOT_READ_ACTIVITY",
        title="Root Account Read-Only Activity",
        severity="Medium",
        category="Root Activity",
        description=(
            "Root account used for read-only console or API operations. AWS best "
            "practices recommend using least-privilege IAM roles/users instead."
        ),
    ),
    RuleDefinition(
        rule_id="IAM_PERMISSION_CHANGE",
        title="IAM / Identity Permission Change",
        severity="High",
        category="IAM Changes",
        description=(
            "Mutating IAM identity, role, policy, access key, or KMS grant operation "
            "that can alter access boundaries."
        ),
    ),
    RuleDefinition(
        rule_id="SEC_HIGH_IMPACT_CHANGE",
        title="High-Impact Security Configuration Change",
        severity="High",
        category="Security Config",
        description=(
            "Changes to security group ingress/egress, S3 policies/public access, "
            "CloudTrail logging, KMS key state, SSH keys, or SSM Session Manager."
        ),
    ),
    RuleDefinition(
        rule_id="SEC_CONFIG_HARDENING",
        title="Security Configuration Update",
        severity="Medium",
        category="Security Config",
        description=(
            "Security configuration updates such as creating security groups, "
            "revoking ingress rules, enabling encryption, or blocking public S3 access."
        ),
    ),
    RuleDefinition(
        rule_id="RESOURCE_DELETION",
        title="Resource Deletion or Termination",
        severity="High",
        category="Resource Deletion",
        description=(
            "Destructive or state-stopping operation (Delete*, Terminate*, StopInstances) "
            "initiated by an IAM/Root/AssumedRole principal."
        ),
    ),
    RuleDefinition(
        rule_id="SERVICE_RESOURCE_CLEANUP",
        title="Service-Initiated Resource Deletion",
        severity="Medium",
        category="Resource Deletion",
        description=(
            "Resource deletion or cleanup executed directly by an AWS service principal."
        ),
    ),
    RuleDefinition(
        rule_id="ACCESS_DENIED",
        title="Access Denied / Authorization Failure",
        severity="Medium",
        category="Access Denied",
        description=(
            "API call failed with AccessDenied or UnauthorizedOperation, which may "
            "indicate permission probing or misconfigured IAM policies."
        ),
    ),
    RuleDefinition(
        rule_id="WRITE_MUTATION",
        title="Standard Resource Mutation",
        severity="Low",
        category="Write Activity",
        description="Non-read-only AWS API operation outside higher-risk categories.",
    ),
    RuleDefinition(
        rule_id="READ_ONLY_ACTIVITY",
        title="Normal Read-Only Activity",
        severity="Info",
        category="Read-Only Activity",
        description="Standard read-only Describe, List, Get, or Lookup API call.",
    ),
)

RULE_BY_ID: dict[str, RuleDefinition] = {rule.rule_id: rule for rule in RULE_CATALOG}

IAM_MUTATING_EVENTS = {
    "AddClientIDToOpenIDConnectProvider",
    "AddRoleToInstanceProfile",
    "AddUserToGroup",
    "AttachGroupPolicy",
    "AttachRolePolicy",
    "AttachUserPolicy",
    "ChangePassword",
    "CreateAccessKey",
    "CreateAccountAlias",
    "CreateGroup",
    "CreateInstanceProfile",
    "CreateLoginProfile",
    "CreateOpenIDConnectProvider",
    "CreatePolicy",
    "CreatePolicyVersion",
    "CreateRole",
    "CreateSAMLProvider",
    "CreateServiceLinkedRole",
    "CreateUser",
    "CreateVirtualMFADevice",
    "DeactivateMFADevice",
    "DeleteAccessKey",
    "DeleteAccountPasswordPolicy",
    "DeleteGroup",
    "DeleteGroupPolicy",
    "DeleteInstanceProfile",
    "DeleteLoginProfile",
    "DeletePolicy",
    "DeletePolicyVersion",
    "DeleteRole",
    "DeleteRolePermissionsBoundary",
    "DeleteRolePolicy",
    "DeleteSAMLProvider",
    "DeleteUser",
    "DeleteUserPermissionsBoundary",
    "DeleteUserPolicy",
    "DeleteVirtualMFADevice",
    "DetachGroupPolicy",
    "DetachRolePolicy",
    "DetachUserPolicy",
    "EnableMFADevice",
    "PassRole",
    "PutGroupPolicy",
    "PutRolePermissionsBoundary",
    "PutRolePolicy",
    "PutUserPermissionsBoundary",
    "PutUserPolicy",
    "RemoveRoleFromInstanceProfile",
    "RemoveUserFromGroup",
    "SetDefaultPolicyVersion",
    "UpdateAccessKey",
    "UpdateAccountPasswordPolicy",
    "UpdateAssumeRolePolicy",
    "UpdateGroup",
    "UpdateLoginProfile",
    "UpdateOpenIDConnectProviderThumbprint",
    "UpdateRole",
    "UpdateRoleDescription",
    "UpdateSAMLProvider",
    "UpdateUser",
}

KMS_PERMISSION_EVENTS = {
    "CreateGrant",
    "PutKeyPolicy",
    "RetireGrant",
    "RevokeGrant",
}

SECURITY_HIGH_IMPACT_EVENTS = {
    "AuthorizeSecurityGroupEgress",
    "AuthorizeSecurityGroupIngress",
    "CreateKeyPair",
    "DeleteBucketPolicy",
    "DeleteBucketPublicAccessBlock",
    "DeleteConfigurationRecorder",
    "DeleteDetector",
    "DeleteFlowLogs",
    "DeleteKeyPair",
    "DeleteNetworkAclEntry",
    "DeleteSecurityGroup",
    "DeleteTrail",
    "DisableEbsEncryptionByDefault",
    "DisableKey",
    "ImportKeyPair",
    "ModifySnapshotAttribute",
    "ModifyVpcEndpointServicePermissions",
    "PutBucketAcl",
    "PutBucketPolicy",
    "PutEventSelectors",
    "ReplaceNetworkAclEntry",
    "ScheduleKeyDeletion",
    "SendSSHPublicKey",
    "StartSession",
    "StopConfigurationRecorder",
    "StopLogging",
    "UpdateDetector",
    "UpdateTrail",
}

SECURITY_MEDIUM_EVENTS = {
    "CreateNetworkAcl",
    "CreateNetworkAclEntry",
    "CreateSecurityGroup",
    "DeleteBucketEncryption",
    "EnableEbsEncryptionByDefault",
    "PutAccountPublicAccessBlock",
    "PutBucketEncryption",
    "PutBucketPublicAccessBlock",
    "RevokeSecurityGroupEgress",
    "RevokeSecurityGroupIngress",
}

DELETION_PREFIXES = (
    "Delete",
    "Terminate",
    "Destroy",
    "Purge",
    "Deregister",
    "Remove",
)

DELETION_EXPLICIT_EVENTS = {
    "StopInstances",
    "DisableAlarmActions",
    "BatchDeleteImage",
}

ACCESS_DENIED_CODES = {
    "AccessDenied",
    "AccessDeniedException",
    "AuthorizationError",
    "Client.UnauthorizedOperation",
    "UnauthorizedOperation",
}

SIGNIN_EVENT_NAMES = {
    "ConsoleLogin",
    "CheckMfa",
    "SwitchRole",
    "ExitRole",
    "CredentialVerification",
}


def get_rule_catalog() -> list[dict[str, str]]:
    """Return the transparent classification rule catalog as serializable dicts."""
    return [
        {
            "rule_id": r.rule_id,
            "title": r.title,
            "severity": r.severity,
            "category": r.category,
            "description": r.description,
        }
        for r in RULE_CATALOG
    ]


def _contains_open_cidr(request_params: Any) -> bool:
    """Return True when request parameters reference wide-open 0.0.0.0/0 or ::/0 CIDRs."""
    if not request_params:
        return False
    try:
        serialized = json.dumps(request_params)
    except (TypeError, ValueError):
        serialized = str(request_params)
    return "0.0.0.0/0" in serialized or "::/0" in serialized


def _is_failed_signin(event: dict[str, Any]) -> bool:
    """Check whether an event represents a failed AWS sign-in / console login."""
    event_name = event.get("eventName", "")
    event_source = event.get("eventSource", "")
    if event_name not in SIGNIN_EVENT_NAMES and "signin.amazonaws.com" not in event_source:
        return False

    response_elements = event.get("responseElements")
    if isinstance(response_elements, dict):
        login_result = str(response_elements.get(event_name) or response_elements.get("ConsoleLogin") or "")
        if login_result.lower() == "failure":
            return True

    if event.get("errorCode") or event.get("errorMessage"):
        return True

    return False


def _is_console_login_no_mfa(event: dict[str, Any]) -> bool:
    """Check whether a successful ConsoleLogin occurred without MFA."""
    if event.get("eventName") != "ConsoleLogin":
        return False
    response_elements = event.get("responseElements")
    if isinstance(response_elements, dict) and str(response_elements.get("ConsoleLogin", "")).lower() == "failure":
        return False
    additional = event.get("additionalEventData")
    if isinstance(additional, dict):
        return str(additional.get("MFAUsed", "")).lower() == "no"
    return False


def classify_event(event: dict[str, Any]) -> dict[str, Any]:
    """Classify a normalized CloudTrail event using transparent deterministic rules.

    Returns a dictionary with ``severity``, ``risk_category``, ``is_failed_login``,
    ``is_high_risk``, ``triggered_rules``, and ``risk_reason``.
    """
    event_name = str(event.get("eventName") or "UnknownEvent")
    event_source = str(event.get("eventSource") or "unknown.amazonaws.com")
    user_type = str(event.get("userType") or "Unknown")
    read_only = event.get("readOnly")
    error_code = str(event.get("errorCode") or "")
    request_params = event.get("requestParameters")

    triggered: list[RuleDefinition] = []
    notes: list[str] = []

    is_failed_login = _is_failed_signin(event)
    if is_failed_login:
        triggered.append(RULE_BY_ID["FAILED_SIGNIN"])
        notes.append("Failed authentication/sign-in indicator detected")
    elif _is_console_login_no_mfa(event):
        triggered.append(RULE_BY_ID["CONSOLE_LOGIN_NO_MFA"])
        notes.append("Console sign-in recorded without MFA")

    is_iam_change = (
        (event_source == "iam.amazonaws.com" and event_name in IAM_MUTATING_EVENTS)
        or (event_source == "kms.amazonaws.com" and event_name in KMS_PERMISSION_EVENTS)
        or (event_source == "sts.amazonaws.com" and event_name in {"GetFederationToken", "GetSessionToken"} and read_only is False)
    )
    if is_iam_change:
        triggered.append(RULE_BY_ID["IAM_PERMISSION_CHANGE"])
        notes.append(f"Identity/permission mutation ({event_name})")

    is_sec_high = event_name in SECURITY_HIGH_IMPACT_EVENTS
    is_sec_med = event_name in SECURITY_MEDIUM_EVENTS
    if is_sec_high:
        triggered.append(RULE_BY_ID["SEC_HIGH_IMPACT_CHANGE"])
        if _contains_open_cidr(request_params):
            notes.append("Includes wide-open CIDR (0.0.0.0/0 or ::/0)")
        else:
            notes.append(f"High-impact security setting operation ({event_name})")
    elif is_sec_med:
        triggered.append(RULE_BY_ID["SEC_CONFIG_HARDENING"])
        notes.append(f"Security configuration modified ({event_name})")

    is_deletion = (
        event_name.startswith(DELETION_PREFIXES) or event_name in DELETION_EXPLICIT_EVENTS
    ) and not is_iam_change and not is_sec_high and not is_sec_med
    if is_deletion:
        if user_type in {"AWSService", "Unknown"} and event.get("invokedBy"):
            triggered.append(RULE_BY_ID["SERVICE_RESOURCE_CLEANUP"])
            notes.append(f"Service-initiated resource removal ({event_name})")
        else:
            triggered.append(RULE_BY_ID["RESOURCE_DELETION"])
            notes.append(f"Resource deletion/stop requested ({event_name})")

    is_root = user_type == "Root"
    if is_root:
        if is_iam_change or is_sec_high or is_deletion:
            triggered.append(RULE_BY_ID["ROOT_HIGH_RISK_ACTION"])
            notes.append("Root account performed sensitive security/IAM/deletion action")
        elif read_only is False:
            triggered.append(RULE_BY_ID["ROOT_WRITE_ACTION"])
            notes.append("Root account performed mutating API action")
        else:
            triggered.append(RULE_BY_ID["ROOT_READ_ACTIVITY"])
            notes.append("Root account performed read-only activity")

    if error_code in ACCESS_DENIED_CODES or "AccessDenied" in error_code or "Unauthorized" in error_code:
        triggered.append(RULE_BY_ID["ACCESS_DENIED"])
        notes.append(f"Authorization error ({error_code})")

    # Escalate open CIDR security group ingress to Critical when combined with public exposure.
    escalate_open_cidr = is_sec_high and _contains_open_cidr(request_params) and event_name in {
        "AuthorizeSecurityGroupIngress",
        "AuthorizeSecurityGroupEgress",
    }

    if not triggered:
        if read_only is False:
            triggered.append(RULE_BY_ID["WRITE_MUTATION"])
            notes.append(f"State-changing call ({event_name})")
        else:
            triggered.append(RULE_BY_ID["READ_ONLY_ACTIVITY"])
            notes.append("Standard read-only API activity")

    # Highest severity wins (lowest index in SEVERITY_ORDER).
    highest_rule = min(triggered, key=lambda r: SEVERITY_RANK[r.severity])
    severity = "Critical" if escalate_open_cidr else highest_rule.severity

    # Pick the most specific non-generic category as the primary category.
    primary_rule = highest_rule
    if is_root and (is_iam_change or is_sec_high or is_deletion):
        # Preserve specific domain category when available, while keeping Root rule visible.
        domain_rules = [
            r for r in triggered
            if r.category in {"Failed Sign-In", "IAM Changes", "Security Config", "Resource Deletion"}
        ]
        if domain_rules:
            primary_rule = domain_rules[0]

    reason_prefix = "Potential risk: " if severity in {"Critical", "High", "Medium"} else ""
    deduped_notes = list(dict.fromkeys(notes))
    risk_reason = f"{reason_prefix}{'; '.join(deduped_notes)}. Requires analyst review." if severity in {"Critical", "High", "Medium"} else "; ".join(deduped_notes)

    return {
        "severity": severity,
        "risk_category": primary_rule.category,
        "is_failed_login": is_failed_login,
        "is_high_risk": severity in {"Critical", "High"},
        "triggered_rules": [
            {"rule_id": r.rule_id, "title": r.title, "severity": r.severity}
            for r in triggered
        ],
        "risk_reason": risk_reason,
    }
