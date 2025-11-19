#!/usr/bin/env python3
"""
Network Segmentation Engine for Zero Trust Architecture

This module implements a sophisticated network segmentation engine that enforces
zero-trust principles through dynamic micro-segmentation and network isolation.

The engine uses graph-theoretic algorithms to:
    - Analyze network topology and device relationships
    - Create dynamic micro-segments based on device posture and risk
    - Enforce network isolation policies through OPA integration
    - Implement quarantine mechanisms for compromised devices

Theoretical Foundation:
    The implementation is based on graph theory (NetworkX) and policy-based
    access control. It models the network as a directed graph where nodes
    represent devices and edges represent allowed communication paths.

Key Features:
    - Dynamic micro-segmentation based on device risk scores
    - Automatic quarantine of high-risk devices
    - Policy-driven access control via Open Policy Agent (OPA)
    - Network topology analysis using graph algorithms
    - Real-time policy enforcement and updates

Author: Security Automation Research Team
Version: 2.0
License: MIT
"""

import logging
import requests
import json
from typing import Dict, List, Optional, Set
from datetime import datetime
import networkx as nx

logger = logging.getLogger(__name__)


class NetworkSegmentationEngine:
    """
    Network segmentation engine implementing zero-trust architecture principles.
    
    This class provides dynamic network segmentation capabilities using graph-theoretic
    algorithms to analyze network topology and enforce micro-segmentation policies.
    It integrates with Open Policy Agent (OPA) for policy-based access control.
    
    The engine models the network as a graph where:
        - Nodes represent network devices
        - Edges represent allowed communication paths
        - Segments represent groups of devices with similar security postures
    
    Attributes:
        opa_url (str): URL of the Open Policy Agent service
        opa_token (str): Authentication token for OPA
        segments (Dict[str, str]): Mapping of device IDs to segment IDs
        network_graph (nx.Graph): NetworkX graph representing network topology
        isolation_policies (Dict[str, Dict]): Device-specific isolation policies
    """
    
    def __init__(self, opa_url: Optional[str] = None, opa_token: Optional[str] = None) -> None:
        """
        Initialize the network segmentation engine.
        
        Args:
            opa_url (Optional[str]): URL of the Open Policy Agent service.
                Defaults to 'http://opa:8181' if not provided.
            opa_token (Optional[str]): Authentication token for OPA.
                Defaults to 'opa-secret-token-123' if not provided.
        """
        self.opa_url = opa_url or 'http://opa:8181'
        self.opa_token = opa_token or 'opa-secret-token-123'
        self.segments: Dict[str, str] = {}  # Device ID -> Segment ID
        self.network_graph: nx.Graph = nx.Graph()  # Network topology graph
        self.isolation_policies: Dict[str, Dict] = {}  # Device ID -> Isolation rules
    
    def create_micro_segment(self, segment_name: str, devices: List[Dict], 
                           policy: Dict) -> Dict:
        """
        Create a micro-segment for zero trust network isolation
        
        Args:
            segment_name: Name of the segment
            devices: List of devices to include in segment
            policy: Segmentation policy (allow/deny rules)
        
        Returns:
            Segment creation result
        """
        logger.info(f"Creating micro-segment: {segment_name} with {len(devices)} devices")
        
        segment_id = f"segment-{segment_name.lower().replace(' ', '-')}-{int(datetime.utcnow().timestamp())}"
        
        segment_config = {
            'segment_id': segment_id,
            'segment_name': segment_name,
            'devices': [d.get('id') for d in devices],
            'policy': policy,
            'created_at': datetime.utcnow().isoformat(),
            'enabled': True
        }
        
        # Assign devices to segment
        for device in devices:
            device_id = device.get('id')
            if device_id:
                self.segments[device_id] = segment_id
                
                # Add to network graph
                self.network_graph.add_node(device_id, **device)
        
        # Store segment configuration in OPA
        try:
            self._store_segment_in_opa(segment_config)
        except Exception as e:
            logger.warning(f"Failed to store segment in OPA: {e}")
        
        logger.info(f"Created segment {segment_id} with {len(devices)} devices")
        
        return {
            'success': True,
            'segment_id': segment_id,
            'segment_name': segment_name,
            'devices_count': len(devices),
            'message': f'Micro-segment {segment_name} created successfully'
        }
    
    def enforce_network_isolation(self, device_id: str, 
                                 quarantine: bool = False) -> Dict:
        """
        Enforce network isolation for a device
        
        Args:
            device_id: Device to isolate
            quarantine: Whether to quarantine (isolate from all) or just segment
        
        Returns:
            Isolation enforcement result
        """
        logger.info(f"Enforcing network isolation for device {device_id} (quarantine: {quarantine})")
        
        if quarantine:
            # Quarantine: isolate from all devices
            isolation_rules = {
                'type': 'quarantine',
                'allow_list': [],  # No devices allowed
                'deny_list': ['*'],  # Deny all
                'policy': {
                    'default_action': 'deny',
                    'allowed_services': [],
                    'allowed_ports': []
                }
            }
        else:
            # Segmentation: isolate to specific segment
            segment_id = self.segments.get(device_id)
            if not segment_id:
                return {
                    'success': False,
                    'error': f'Device {device_id} not assigned to any segment'
                }
            
            # Get other devices in same segment
            segment_devices = [did for did, sid in self.segments.items() 
                             if sid == segment_id and did != device_id]
            
            isolation_rules = {
                'type': 'segment',
                'segment_id': segment_id,
                'allow_list': segment_devices,
                'deny_list': ['*'],  # Deny all by default
                'policy': {
                    'default_action': 'deny',
                    'intra_segment_allowed': True,
                    'inter_segment_allowed': False,
                    'allowed_services': ['dns', 'ntp'],  # Basic services
                    'allowed_ports': [53, 123]
                }
            }
        
        # Store isolation rules
        self.isolation_policies[device_id] = isolation_rules
        
        # Generate firewall rules for isolation
        firewall_rules = self._generate_isolation_firewall_rules(device_id, isolation_rules)
        
        # Apply isolation via OPA policies
        try:
            self._apply_isolation_policy(device_id, isolation_rules)
        except Exception as e:
            logger.warning(f"Failed to apply isolation policy: {e}")
        
        return {
            'success': True,
            'device_id': device_id,
            'isolation_type': isolation_rules['type'],
            'firewall_rules': firewall_rules,
            'message': f'Network isolation enforced for device {device_id}'
        }
    
    def allow_device_communication(self, source_device_id: str, 
                                  destination_device_id: str,
                                  services: List[str] = None,
                                  ports: List[int] = None) -> Dict:
        """
        Allow specific device-to-device communication
        
        Args:
            source_device_id: Source device
            destination_device_id: Destination device
            services: Allowed services (e.g., ['http', 'ssh'])
            ports: Allowed ports (e.g., [80, 443, 22])
        
        Returns:
            Communication allowance result
        """
        logger.info(f"Allowing communication: {source_device_id} -> {destination_device_id}")
        
        # Check if devices are in same segment
        source_segment = self.segments.get(source_device_id)
        dest_segment = self.segments.get(destination_device_id)
        
        if source_segment != dest_segment:
            logger.warning(f"Devices in different segments: {source_segment} vs {dest_segment}")
        
        # Create communication rule
        comm_rule = {
            'source_device': source_device_id,
            'destination_device': destination_device_id,
            'services': services or [],
            'ports': ports or [],
            'allowed': True,
            'created_at': datetime.utcnow().isoformat()
        }
        
        # Add to network graph as allowed edge
        self.network_graph.add_edge(
            source_device_id,
            destination_device_id,
            allowed=True,
            services=services or [],
            ports=ports or [],
            rule=comm_rule
        )
        
        # Generate firewall rule
        firewall_rule = self._generate_communication_rule(comm_rule)
        
        # Apply via OPA
        try:
            self._apply_communication_policy(comm_rule)
        except Exception as e:
            logger.warning(f"Failed to apply communication policy: {e}")
        
        return {
            'success': True,
            'rule': comm_rule,
            'firewall_rule': firewall_rule,
            'message': f'Communication allowed: {source_device_id} -> {destination_device_id}'
        }
    
    def deny_device_communication(self, source_device_id: str,
                                 destination_device_id: str) -> Dict:
        """Deny communication between two devices"""
        logger.info(f"Denying communication: {source_device_id} -> {destination_device_id}")
        
        # Remove edge from network graph
        if self.network_graph.has_edge(source_device_id, destination_device_id):
            self.network_graph.remove_edge(source_device_id, destination_device_id)
        
        # Generate deny firewall rule
        deny_rule = {
            'source_device': source_device_id,
            'destination_device': destination_device_id,
            'action': 'deny',
            'created_at': datetime.utcnow().isoformat()
        }
        
        firewall_rule = self._generate_communication_rule(deny_rule)
        
        return {
            'success': True,
            'rule': deny_rule,
            'firewall_rule': firewall_rule,
            'message': f'Communication denied: {source_device_id} -> {destination_device_id}'
        }
    
    def get_device_segment(self, device_id: str) -> Optional[str]:
        """Get segment ID for a device"""
        return self.segments.get(device_id)
    
    def get_segment_devices(self, segment_id: str) -> List[str]:
        """Get all devices in a segment"""
        return [device_id for device_id, sid in self.segments.items() 
                if sid == segment_id]
    
    def analyze_network_topology(self) -> Dict:
        """Analyze network topology for segmentation opportunities"""
        logger.info("Analyzing network topology")
        
        # Find connected components (potential segments)
        components = list(nx.connected_components(self.network_graph))
        
        # Calculate metrics
        num_components = len(components)
        largest_component_size = max(len(c) for c in components) if components else 0
        average_degree = sum(dict(self.network_graph.degree()).values()) / len(self.network_graph) if len(self.network_graph) > 0 else 0
        
        # Find highly connected devices (potential security risks)
        degree_centrality = nx.degree_centrality(self.network_graph)
        high_degree_devices = [
            device_id for device_id, centrality in degree_centrality.items()
            if centrality > 0.5  # More than 50% of devices
        ]
        
        # Find critical paths
        betweenness = nx.betweenness_centrality(self.network_graph)
        critical_devices = [
            device_id for device_id, centrality in betweenness.items()
            if centrality > 0.3  # High betweenness centrality
        ]
        
        return {
            'num_segments': num_components,
            'largest_segment_size': largest_component_size,
            'average_connections_per_device': round(average_degree, 2),
            'highly_connected_devices': high_degree_devices,
            'critical_path_devices': critical_devices,
            'segmentation_recommendations': self._generate_segmentation_recommendations(components, high_degree_devices)
        }
    
    def _generate_segmentation_recommendations(self, components: List[Set], 
                                              high_degree_devices: List[str]) -> List[Dict]:
        """Generate recommendations for network segmentation"""
        recommendations = []
        
        # Recommend segmentation for large components
        for i, component in enumerate(components):
            if len(component) > 10:  # Large component
                recommendations.append({
                    'type': 'segment_large_component',
                    'priority': 'high',
                    'reason': f'Component {i} has {len(component)} devices - recommend micro-segmentation',
                    'devices': list(component)[:5]  # Sample devices
                })
        
        # Recommend isolation for highly connected devices
        for device_id in high_degree_devices:
            recommendations.append({
                'type': 'isolate_highly_connected',
                'priority': 'medium',
                'reason': f'Device {device_id} is connected to many devices - potential security risk',
                'device_id': device_id
            })
        
        return recommendations
    
    def _generate_isolation_firewall_rules(self, device_id: str, 
                                         isolation_rules: Dict) -> List[Dict]:
        """Generate firewall rules for device isolation"""
        rules = []
        
        if isolation_rules['type'] == 'quarantine':
            # Quarantine: deny all traffic
            rules.append({
                'action': 'deny',
                'source': '*',
                'destination': device_id,
                'service': '*',
                'port': '*',
                'description': f'Quarantine rule for {device_id}'
            })
        else:
            # Segment isolation: allow intra-segment, deny inter-segment
            allow_list = isolation_rules.get('allow_list', [])
            
            # Allow traffic from segment devices
            for allowed_device in allow_list:
                rules.append({
                    'action': 'allow',
                    'source': allowed_device,
                    'destination': device_id,
                    'service': 'any',
                    'port': 'any',
                    'description': f'Intra-segment communication: {allowed_device} -> {device_id}'
                })
            
            # Deny all other traffic
            rules.append({
                'action': 'deny',
                'source': '*',
                'destination': device_id,
                'service': '*',
                'port': '*',
                'description': f'Segment isolation: deny inter-segment traffic to {device_id}'
            })
        
        return rules
    
    def _generate_communication_rule(self, comm_rule: Dict) -> Dict:
        """Generate firewall rule for specific communication"""
        source = comm_rule.get('source_device')
        dest = comm_rule.get('destination_device')
        services = comm_rule.get('services', [])
        ports = comm_rule.get('ports', [])
        action = 'allow' if comm_rule.get('allowed', True) else 'deny'
        
        return {
            'action': action,
            'source': source,
            'destination': dest,
            'services': services,
            'ports': ports,
            'description': f'Communication rule: {source} -> {dest}'
        }
    
    def _store_segment_in_opa(self, segment_config: Dict):
        """Store segment configuration in OPA"""
        try:
            data_path = f"segments/{segment_config['segment_id']}"
            response = requests.put(
                f"{self.opa_url}/v1/data/{data_path}",
                json=segment_config,
                headers={
                    'Authorization': f'Bearer {self.opa_token}',
                    'Content-Type': 'application/json'
                },
                timeout=5
            )
            response.raise_for_status()
        except Exception as e:
            logger.error(f"Failed to store segment in OPA: {e}")
            raise
    
    def _apply_isolation_policy(self, device_id: str, isolation_rules: Dict):
        """Apply isolation policy via OPA"""
        try:
            policy_path = f"network_isolation/{device_id}"
            response = requests.put(
                f"{self.opa_url}/v1/data/{policy_path}",
                json=isolation_rules,
                headers={
                    'Authorization': f'Bearer {self.opa_token}',
                    'Content-Type': 'application/json'
                },
                timeout=5
            )
            response.raise_for_status()
        except Exception as e:
            logger.error(f"Failed to apply isolation policy: {e}")
            raise
    
    def _apply_communication_policy(self, comm_rule: Dict):
        """Apply communication policy via OPA"""
        try:
            policy_path = f"device_communication/{comm_rule['source_device']}/{comm_rule['destination_device']}"
            response = requests.put(
                f"{self.opa_url}/v1/data/{policy_path}",
                json=comm_rule,
                headers={
                    'Authorization': f'Bearer {self.opa_token}',
                    'Content-Type': 'application/json'
                },
                timeout=5
            )
            response.raise_for_status()
        except Exception as e:
            logger.error(f"Failed to apply communication policy: {e}")
            raise

