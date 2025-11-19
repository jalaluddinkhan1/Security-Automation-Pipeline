# Network Segmentation Guide

## Overview

The Network Segmentation Engine implements zero trust micro-segmentation and dynamic network isolation using OPA policies and graph-based topology analysis.

## Key Features

### 1. Micro-Segmentation
Create isolated network segments for groups of devices:
```python
from network_segmentation import NetworkSegmentationEngine

engine = NetworkSegmentationEngine()
result = engine.create_micro_segment(
    segment_name="Production Web Servers",
    devices=[device1, device2, device3],
    policy={
        'default_action': 'deny',
        'intra_segment_allowed': True,
        'inter_segment_allowed': False,
        'allowed_services': ['http', 'https'],
        'allowed_ports': [80, 443]
    }
)
```

### 2. Risk-Based Segmentation
Devices are automatically segmented by risk level:
- **High Risk** (anomaly_score < -3.0): Quarantine segment (complete isolation)
- **Medium Risk** (-3.0 ≤ anomaly_score < -2.0): Restricted segment (intra-segment only)
- **Low Risk** (anomaly_score ≥ -2.0): Normal segment (policy-based access)

### 3. Device Isolation
Enforce network isolation for specific devices:
```python
# Quarantine a device (isolate from all)
result = engine.enforce_network_isolation(device_id, quarantine=True)

# Segment-level isolation
result = engine.enforce_network_isolation(device_id, quarantine=False)
```

### 4. Communication Rules
Allow or deny specific device-to-device communication:
```python
# Allow communication
engine.allow_device_communication(
    source_device_id="server-01",
    destination_device_id="db-01",
    services=["mysql"],
    ports=[3306]
)

# Deny communication
engine.deny_device_communication(
    source_device_id="server-01",
    destination_device_id="untrusted-device"
)
```

### 5. Network Topology Analysis
Analyze network topology for segmentation opportunities:
```python
analysis = engine.analyze_network_topology()
print(f"Segments identified: {analysis['num_segments']}")
print(f"Critical devices: {analysis['critical_path_devices']}")
print(f"Recommendations: {analysis['segmentation_recommendations']}")
```

## OPA Policies

### Zero Trust Policy (`zero_trust.rego`)
Enforces access decisions based on:
- Device patch level
- MFA verification
- Risk scores
- Time-based access
- Device posture

### Network Segmentation Policy (`network_segmentation.rego`)
Enforces network communication rules:
- Intra-segment communication (allowed within segment)
- Inter-segment communication (policy-based)
- Quarantine enforcement (deny all)
- Basic services (DNS, NTP) always allowed

## Integration with Zero Trust Enforcer

The Zero Trust Policy Enforcer automatically:
1. Analyzes device posture
2. Creates risk-based segments
3. Enforces isolation for high-risk devices
4. Generates firewall rules
5. Applies policies via OPA

## Firewall Rule Generation

The engine generates vendor-agnostic firewall rules:
```json
{
  "action": "allow",
  "source": "server-01",
  "destination": "db-01",
  "service": "mysql",
  "port": 3306,
  "description": "Intra-segment communication"
}
```

These rules can be translated to vendor-specific formats using the Policy Translation Engine.

## Network Graph

The engine maintains a NetworkX graph of network topology:
- **Nodes**: Devices
- **Edges**: Allowed communication paths
- **Properties**: Services, ports, policies

Graph analysis provides:
- Connected components (potential segments)
- Highly connected devices (security risks)
- Critical network paths
- Segmentation recommendations

## Production Deployment

### OPA Configuration
1. Load network segmentation policies into OPA
2. Configure OPA data API endpoint
3. Set authentication token

### Network Controller Integration
For dynamic enforcement, integrate with:
- **Open vSwitch (OVS)**: Software-defined networking
- **OpenDaylight**: SDN controller
- **Network Function Virtualization (NFV)**: Virtual network functions

### Monitoring
- Monitor segment creation events
- Track isolation enforcement
- Alert on policy violations
- Visualize network topology in Grafana

## Best Practices

1. **Start with High-Risk Devices**: Isolate devices with high anomaly scores first
2. **Use Micro-Segments**: Create small, focused segments (5-10 devices)
3. **Allow Basic Services**: Always allow DNS and NTP for network functionality
4. **Monitor Performance**: Ensure segmentation doesn't impact network performance
5. **Regular Review**: Analyze topology regularly and adjust segments

## Example Workflow

```python
# 1. Analyze network topology
analysis = engine.analyze_network_topology()

# 2. Create segments based on recommendations
for rec in analysis['segmentation_recommendations']:
    if rec['type'] == 'segment_large_component':
        devices = [get_device(did) for did in rec['devices']]
        engine.create_micro_segment(
            segment_name=f"Segment-{rec['priority']}",
            devices=devices,
            policy={'default_action': 'deny', 'intra_segment_allowed': True}
        )

# 3. Isolate high-risk devices
for device_id in analysis['highly_connected_devices']:
    engine.enforce_network_isolation(device_id, quarantine=True)

# 4. Allow necessary communication
engine.allow_device_communication(
    source_device_id="web-server",
    destination_device_id="database",
    services=["mysql"],
    ports=[3306]
)
```

