package network_segmentation

import rego.v1

# Default deny for network communication
default allow_communication = false

# Allow communication within same segment
allow_communication if {
    source_segment := data.segments[input.source_device]
    dest_segment := data.segments[input.destination_device]
    source_segment == dest_segment
    input.service != "deny"
}

# Allow communication if explicitly allowed
allow_communication if {
    comm_rule := data.device_communication[input.source_device][input.destination_device]
    comm_rule.allowed == true
    input.service in comm_rule.services
}

# Deny communication if explicitly denied
deny_communication if {
    comm_rule := data.device_communication[input.source_device][input.destination_device]
    comm_rule.allowed == false
}

# Check if device is in quarantine
device_quarantined[device_id] {
    isolation := data.network_isolation[device_id]
    isolation.type == "quarantine"
}

# Allow basic services (DNS, NTP) even for isolated devices
allow_communication if {
    input.service in ["dns", "ntp"]
    input.port in [53, 123]
}

# Inter-segment communication policy
allow_inter_segment_communication if {
    source_segment := data.segments[input.source_device]
    dest_segment := data.segments[input.destination_device]
    source_segment != dest_segment
    
    segment_policy := data.segments[source_segment]
    segment_policy.policy.inter_segment_allowed == true
    input.service in segment_policy.policy.allowed_services
}

# Network isolation rules
isolation_rules[device_id] = rules {
    isolation := data.network_isolation[device_id]
    
    # Allow intra-segment communication
    rules := {
        "allow": [device | 
            device := data.segments[_]
            device == data.segments[device_id]
        ],
        "deny": ["*"],
        "policy": isolation.policy
    }
}

# Quarantine rules - deny all
isolation_rules[device_id] = rules {
    isolation := data.network_isolation[device_id]
    isolation.type == "quarantine"
    
    rules := {
        "allow": [],
        "deny": ["*"],
        "policy": {
            "default_action": "deny",
            "allowed_services": [],
            "allowed_ports": []
        }
    }
}

