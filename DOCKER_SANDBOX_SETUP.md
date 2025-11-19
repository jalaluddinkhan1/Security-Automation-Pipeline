# Docker Sandbox Setup for Patch Validation

## Overview

The Patch Validation Sandbox uses Docker containers to create isolated testing environments for patches before deployment.

## Requirements

- Docker installed and running
- Docker API accessible from orchestrator
- Sufficient resources (2GB RAM, 1 CPU core per sandbox)

## Base Images

The sandbox automatically selects base images based on device type:

### Linux Distributions
- Ubuntu: `ubuntu:22.04`
- Debian: `debian:latest`
- RHEL: `redhat/ubi8:latest`
- CentOS: `centos:7`
- Fedora: `fedora:latest`

### Network Devices
- Cisco: Uses `ubuntu:22.04` as base for network testing
- Palo Alto: Uses `ubuntu:22.04` as base for PAN-OS testing
- Juniper: Uses `ubuntu:22.04` as base for JunOS testing

## Container Configuration

Each sandbox container has:
- **Memory Limit**: 2GB
- **CPU Limit**: 50% of one core
- **Network**: Isolated network (prevents external access)
- **Environment Variables**:
  - `DEVICE_VENDOR`: Device vendor
  - `DEVICE_PRODUCT`: Device product
  - `DEVICE_VERSION`: Device version

## Validation Checks

1. **Patch File Validity**: Verifies patch files exist and are accessible
2. **Device Compatibility**: Checks vendor/product/version compatibility
3. **CVE Coverage**: Validates patch covers target CVEs (80% threshold)
4. **Exploit Simulation**: Tests if vulnerabilities are still exploitable
5. **Service Health**: Verifies services remain healthy
6. **Performance Impact**: Monitors CPU/memory usage
7. **Zero Trust Compliance**: Ensures patch maintains security

## Usage

The sandbox is automatically invoked during patch validation:

```python
from patch_sandbox import PatchSandbox

sandbox = PatchSandbox()
result = sandbox.validate_patch(patch_info, device_info)
```

## Cleanup

Sandbox containers are automatically cleaned up after validation:
- Containers are stopped and removed
- Network resources are released
- Temporary files are cleaned

## Troubleshooting

### Docker Not Available
- Ensure Docker is installed: `docker --version`
- Check Docker daemon is running: `docker ps`
- Verify Docker socket is accessible

### Container Creation Fails
- Check available disk space
- Verify base images are pulled: `docker pull ubuntu:22.04`
- Check Docker resource limits

### Validation Timeout
- Increase timeout in validation code
- Check container logs: `docker logs <container_id>`
- Verify network connectivity in container

