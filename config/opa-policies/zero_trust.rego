package zero_trust.network_access

import rego.v1

default allow = false

# Core zero trust policy - device must meet all requirements
allow if {
    input.device.patch_level == data.latest_patch_level
    input.user.mfa_verified == true
    input.request.risk_score < 0.5
    input.device.selinux_enforcing == true
    input.device.anomaly_score > -2.5
}

# Time-based access control
allow if {
    input.user.role == "admin"
    input.time.hour >= 8
    input.time.hour <= 18
    input.device.location == "corporate_office"
    input.request.risk_score < 0.3
    input.user.mfa_verified == true
}

# Emergency access (with higher risk threshold)
allow if {
    input.user.role == "emergency_responder"
    input.user.mfa_verified == true
    input.request.risk_score < 0.7
    input.device.patch_level != "outdated"
}

# Data source for latest patch level
data.latest_patch_level = "2024-05-20T00:00:00Z"

# Auto-quarantine policy
quarantine contains device_id if {
    some device_id
    device := input.devices[device_id]
    device.anomaly_score < -3.0
}

# Risk scoring
risk_score := input.request.risk_score if {
    input.request.risk_score
} else {
    0.0
}

