"""
Unit tests for DeviceService.
Tests device registration, status management, risk scoring, and queries.
"""
import pytest
from datetime import datetime

from app.models.device import Device, DeviceStatus
from app.services.device_service import DeviceService


class TestDeviceRegistration:
    """Test register_device and related methods."""

    def test_register_new_device(self, db):
        service = DeviceService(db)
        device = service.register_device(
            mac_address="11:22:33:44:55:66",
            ip_address="10.0.0.1",
            hostname="new-camera",
            device_type="camera",
            manufacturer="Hikvision",
            model="DS-2CD",
        )
        assert device.id is not None
        assert device.mac_address == "11:22:33:44:55:66"
        assert device.status == DeviceStatus.ACTIVE

    def test_register_duplicate_mac_updates(self, db):
        service = DeviceService(db)
        device1 = service.register_device(
            mac_address="AA:AA:AA:AA:AA:01",
            ip_address="10.0.0.2",
            hostname="cam-v1",
        )
        device2 = service.register_device(
            mac_address="AA:AA:AA:AA:AA:01",
            ip_address="10.0.0.3",
            hostname="cam-v2",
        )
        # Should return same device, updated
        assert device1.id == device2.id
        assert device2.ip_address == "10.0.0.3"

    def test_bulk_register_devices(self, db):
        service = DeviceService(db)
        devices_data = [
            {
                "mac_address": "BB:BB:BB:BB:BB:01",
                "ip_address": "10.0.0.10",
                "hostname": "bulk-1",
                "device_type": "sensor",
            },
            {
                "mac_address": "BB:BB:BB:BB:BB:02",
                "ip_address": "10.0.0.11",
                "hostname": "bulk-2",
                "device_type": "sensor",
            },
        ]
        nuevos, actualizados = service.bulk_register_devices(devices_data)
        assert nuevos + actualizados == 2


class TestDeviceStatusManagement:
    """Test update_device_status."""

    def test_update_to_suspicious(self, db, make_device):
        device = make_device()
        service = DeviceService(db)
        updated = service.update_device_status(
            device.id, DeviceStatus.SUSPICIOUS, reason="Anomaly detected"
        )
        assert updated.status == DeviceStatus.SUSPICIOUS

    def test_update_to_blocked(self, db, make_device):
        device = make_device()
        service = DeviceService(db)
        updated = service.update_device_status(
            device.id, DeviceStatus.BLOCKED, reason="Malicious traffic"
        )
        assert updated.status == DeviceStatus.BLOCKED

    def test_update_to_quarantined(self, db, make_device):
        device = make_device()
        service = DeviceService(db)
        updated = service.update_device_status(
            device.id, DeviceStatus.QUARANTINED, reason="Investigation"
        )
        assert updated.status == DeviceStatus.QUARANTINED


class TestDeviceQueries:
    """Test query methods."""

    def test_get_all_devices(self, db, make_device):
        make_device(hostname="q-device-1")
        make_device(hostname="q-device-2")
        service = DeviceService(db)
        devices = service.get_all_devices()
        assert len(devices) >= 2

    def test_get_device_by_id(self, db, make_device):
        device = make_device()
        service = DeviceService(db)
        found = service.get_device_by_id(device.id)
        assert found is not None
        assert found.id == device.id

    def test_get_device_by_mac(self, db, make_device):
        device = make_device(mac_address="CC:CC:CC:CC:CC:01")
        service = DeviceService(db)
        found = service.get_device_by_mac("CC:CC:CC:CC:CC:01")
        assert found is not None
        assert found.mac_address == "CC:CC:CC:CC:CC:01"

    def test_search_devices(self, db, make_device):
        make_device(hostname="living-room-camera")
        service = DeviceService(db)
        results = service.search_devices("living-room")
        assert len(results) >= 1

    def test_get_all_devices_by_type(self, db, make_device):
        make_device(device_type="router")
        make_device(device_type="router")
        make_device(device_type="camera")
        service = DeviceService(db)
        routers = service.get_all_devices(device_type="router")
        assert len(routers) >= 2
        for d in routers:
            assert d.device_type == "router"


class TestDeviceStatistics:
    """Test get_device_statistics."""

    def test_statistics_structure(self, db, make_device):
        make_device(status=DeviceStatus.ACTIVE)
        make_device(status=DeviceStatus.BLOCKED)
        service = DeviceService(db)
        stats = service.get_device_statistics()
        assert "total" in stats
        assert "by_status" in stats
        assert stats["total"] >= 2


class TestDeviceRiskScore:
    """Test risk score calculation."""

    def test_calculate_risk_score(self, db, make_device):
        device = make_device(status=DeviceStatus.ACTIVE)
        service = DeviceService(db)
        score = service.calculate_risk_score(device.id)
        assert isinstance(score, (int, float))
        assert 0 <= score <= 100

    def test_risk_score_higher_for_blocked(self, db, make_device):
        active_device = make_device(status=DeviceStatus.ACTIVE)
        blocked_device = make_device(status=DeviceStatus.BLOCKED)
        service = DeviceService(db)
        active_score = service.calculate_risk_score(active_device.id)
        blocked_score = service.calculate_risk_score(blocked_device.id)
        assert blocked_score >= active_score
