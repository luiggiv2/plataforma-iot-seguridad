"""
Unit tests for NVDService local DB methods.
Tests the newly added methods: get_vulnerability_by_cve, get_vulnerabilities_since,
search_vulnerabilities, sync_recent_cves.
"""
import pytest
from datetime import datetime, timedelta

from app.models.vulnerability import Vulnerability
from app.services.nvd_service import NVDService


class TestNVDServiceConstructor:
    """Test constructor parameter order."""

    def test_constructor_db_first(self, db):
        service = NVDService(db)
        assert service.db_session is db
        assert service.api_key is None

    def test_constructor_with_api_key(self, db):
        service = NVDService(db, api_key="test-key")
        assert service.db_session is db
        assert service.api_key == "test-key"

    def test_constructor_keyword_args(self, db):
        service = NVDService(db_session=db, api_key="k")
        assert service.db_session is db
        assert service.api_key == "k"


class TestGetVulnerabilityByCVE:
    """Test get_vulnerability_by_cve method."""

    def test_find_existing(self, db, make_vulnerability):
        vuln = make_vulnerability(cve_id="CVE-2024-1111")
        service = NVDService(db)
        found = service.get_vulnerability_by_cve("CVE-2024-1111")
        assert found is not None
        assert found.id == vuln.id

    def test_not_found(self, db):
        service = NVDService(db)
        found = service.get_vulnerability_by_cve("CVE-9999-0000")
        assert found is None

    def test_no_session_returns_none(self):
        service = NVDService()
        found = service.get_vulnerability_by_cve("CVE-2024-0001")
        assert found is None


class TestGetVulnerabilitiesSince:
    """Test get_vulnerabilities_since method."""

    def test_returns_recent_vulns(self, db, make_vulnerability):
        make_vulnerability(cve_id="CVE-2024-1001")
        make_vulnerability(cve_id="CVE-2024-1002")
        service = NVDService(db)
        cutoff = datetime.utcnow() - timedelta(days=365)
        results = service.get_vulnerabilities_since(cutoff)
        assert len(results) >= 2

    def test_filters_old_vulns(self, db):
        old_vuln = Vulnerability(
            cve_id="CVE-2020-0001",
            severity="low",
            cvss_score=2.0,
            published_date=datetime(2020, 1, 1),
            last_modified_date=datetime(2020, 1, 1),
        )
        db.add(old_vuln)
        db.flush()

        service = NVDService(db)
        cutoff = datetime.utcnow() - timedelta(days=30)
        results = service.get_vulnerabilities_since(cutoff)
        cve_ids = [v.cve_id for v in results]
        assert "CVE-2020-0001" not in cve_ids

    def test_no_session_returns_empty(self):
        service = NVDService()
        results = service.get_vulnerabilities_since(datetime.utcnow())
        assert results == []


class TestSearchVulnerabilities:
    """Test search_vulnerabilities method."""

    def test_search_by_description(self, db, make_vulnerability):
        make_vulnerability(cve_id="CVE-2024-2001")
        vuln = Vulnerability(
            cve_id="CVE-2024-2002",
            severity="high",
            cvss_score=8.0,
            description="Buffer overflow in camera firmware",
            published_date=datetime.utcnow(),
            last_modified_date=datetime.utcnow(),
        )
        db.add(vuln)
        db.flush()

        service = NVDService(db)
        results = service.search_vulnerabilities("camera")
        cve_ids = [v.cve_id for v in results]
        assert "CVE-2024-2002" in cve_ids

    def test_search_by_cve_id(self, db, make_vulnerability):
        make_vulnerability(cve_id="CVE-2024-3333")
        service = NVDService(db)
        results = service.search_vulnerabilities("CVE-2024-3333")
        assert len(results) >= 1
        assert results[0].cve_id == "CVE-2024-3333"

    def test_search_no_results(self, db):
        service = NVDService(db)
        results = service.search_vulnerabilities("xyznonexistent")
        assert len(results) == 0

    def test_no_session_returns_empty(self):
        service = NVDService()
        results = service.search_vulnerabilities("test")
        assert results == []


class TestParseAndSaveCVE:
    """Test parse_cve_data and save_cve_to_db."""

    def test_parse_cve_data(self, db):
        service = NVDService(db)
        raw = {
            "cve": {
                "id": "CVE-2024-4444",
                "descriptions": [
                    {"lang": "en", "value": "A test vulnerability"}
                ],
                "metrics": {
                    "cvssMetricV31": [{
                        "cvssData": {
                            "baseScore": 7.5,
                            "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"
                        },
                        "baseSeverity": "HIGH"
                    }]
                },
                "published": "2024-01-15T10:00:00Z",
                "lastModified": "2024-01-16T12:00:00Z",
                "configurations": [],
                "references": [{"url": "https://example.com", "source": "test"}],
                "weaknesses": [
                    {"description": [{"value": "CWE-79"}]}
                ],
            }
        }
        parsed = service.parse_cve_data(raw)
        assert parsed["cve_id"] == "CVE-2024-4444"
        assert parsed["cvss_score"] == 7.5
        assert parsed["severity"] == "high"
        assert "CWE-79" in parsed["cwe_ids"]

    def test_save_cve_to_db_creates_new(self, db):
        service = NVDService(db)
        data = {
            "cve_id": "CVE-2024-5555",
            "description": "Test vuln",
            "severity": "medium",
            "cvss_score": 5.0,
            "cvss_vector": "",
            "published_date": datetime.utcnow(),
            "last_modified_date": datetime.utcnow(),
            "affected_products": [],
            "references": [],
            "cwe_ids": [],
        }
        vuln = service.save_cve_to_db(data)
        assert vuln is not None
        assert vuln.cve_id == "CVE-2024-5555"

    def test_save_cve_to_db_updates_existing(self, db, make_vulnerability):
        existing = make_vulnerability(cve_id="CVE-2024-6666", cvss_score=5.0)
        service = NVDService(db)
        data = {
            "cve_id": "CVE-2024-6666",
            "description": "Updated description",
            "severity": "critical",
            "cvss_score": 9.8,
            "cvss_vector": "",
            "published_date": datetime.utcnow(),
            "last_modified_date": datetime.utcnow() + timedelta(days=1),
            "affected_products": [],
            "references": [],
            "cwe_ids": [],
        }
        updated = service.save_cve_to_db(data)
        assert updated.cvss_score == 9.8
        assert updated.description == "Updated description"


class TestVulnerabilityStats:
    """Test get_vulnerability_stats."""

    def test_stats_structure(self, db, make_vulnerability):
        make_vulnerability(severity="critical")
        make_vulnerability(severity="high")
        make_vulnerability(severity="medium")
        service = NVDService(db)
        stats = service.get_vulnerability_stats()
        assert stats["total"] >= 3
        assert "critical" in stats
        assert "high" in stats
        assert "medium" in stats
        assert "low" in stats


class TestGetExposureAnalysis:
    """Test get_exposure_analysis method."""

    def test_returns_correct_structure(self, db, make_vulnerability):
        make_vulnerability(severity="critical", cvss_score=9.5)
        make_vulnerability(severity="high", cvss_score=7.5)
        make_vulnerability(severity="medium", cvss_score=5.0)
        service = NVDService(db)
        result = service.get_exposure_analysis(days=365)

        assert "total_vulnerabilities" in result
        assert result["total_vulnerabilities"] >= 3
        assert "severity_distribution" in result
        assert "cvss_stats" in result
        assert "top_cwes" in result
        assert "top_exposed_devices" in result

    def test_severity_distribution_percentages(self, db, make_vulnerability):
        make_vulnerability(severity="critical", cvss_score=9.0)
        make_vulnerability(severity="critical", cvss_score=9.5)
        make_vulnerability(severity="high", cvss_score=7.0)
        make_vulnerability(severity="low", cvss_score=2.0)
        service = NVDService(db)
        result = service.get_exposure_analysis(days=365)

        dist = result["severity_distribution"]
        assert dist["critical"]["count"] >= 2
        assert dist["critical"]["percentage"] > 0

    def test_cvss_stats(self, db, make_vulnerability):
        make_vulnerability(severity="high", cvss_score=8.0)
        make_vulnerability(severity="medium", cvss_score=4.0)
        service = NVDService(db)
        result = service.get_exposure_analysis(days=365)

        stats = result["cvss_stats"]
        assert stats["average"] > 0
        assert stats["median"] > 0
        assert stats["max"] >= 4.0

    def test_top_cwes(self, db):
        v1 = Vulnerability(
            cve_id="CVE-2024-CWE1",
            severity="high",
            cvss_score=7.0,
            published_date=datetime.utcnow(),
            last_modified_date=datetime.utcnow(),
            cwe_ids=["CWE-79", "CWE-89"],
        )
        v2 = Vulnerability(
            cve_id="CVE-2024-CWE2",
            severity="high",
            cvss_score=8.0,
            published_date=datetime.utcnow(),
            last_modified_date=datetime.utcnow(),
            cwe_ids=["CWE-79"],
        )
        db.add_all([v1, v2])
        db.flush()

        service = NVDService(db)
        result = service.get_exposure_analysis(days=365)

        top_cwes = result["top_cwes"]
        assert len(top_cwes) >= 1
        # CWE-79 should appear with count >= 2
        cwe79 = next((c for c in top_cwes if c["cwe_id"] == "CWE-79"), None)
        assert cwe79 is not None
        assert cwe79["count"] >= 2

    def test_empty_database(self, db):
        service = NVDService(db)
        result = service.get_exposure_analysis(days=1)

        assert result["total_vulnerabilities"] == 0
        assert result["cvss_stats"]["average"] == 0.0
        assert result["cvss_stats"]["median"] == 0.0
        assert result["cvss_stats"]["max"] == 0.0
        assert result["top_cwes"] == []

    def test_no_session_returns_empty(self):
        service = NVDService()
        result = service.get_exposure_analysis(days=365)
        assert result == {}


class TestGetVulnerabilityTimeline:
    """Test get_vulnerability_timeline method."""

    def test_returns_timeline_entries(self, db, make_vulnerability):
        make_vulnerability(severity="critical")
        make_vulnerability(severity="high")
        service = NVDService(db)
        result = service.get_vulnerability_timeline(days=365)

        assert isinstance(result, list)
        assert len(result) >= 1
        entry = result[0]
        assert "period" in entry
        assert "critical" in entry
        assert "high" in entry
        assert "medium" in entry
        assert "low" in entry
        assert "total" in entry

    def test_chronological_order(self, db):
        v1 = Vulnerability(
            cve_id="CVE-2024-TL01",
            severity="high",
            cvss_score=7.0,
            published_date=datetime(2024, 1, 15),
            last_modified_date=datetime(2024, 1, 15),
        )
        v2 = Vulnerability(
            cve_id="CVE-2024-TL02",
            severity="critical",
            cvss_score=9.0,
            published_date=datetime(2024, 3, 10),
            last_modified_date=datetime(2024, 3, 10),
        )
        db.add_all([v1, v2])
        db.flush()

        service = NVDService(db)
        result = service.get_vulnerability_timeline(days=1825)
        periods = [entry["period"] for entry in result]
        assert periods == sorted(periods)

    def test_empty_database(self, db):
        service = NVDService(db)
        result = service.get_vulnerability_timeline(days=1)
        assert result == []

    def test_no_session_returns_empty(self):
        service = NVDService()
        result = service.get_vulnerability_timeline(days=365)
        assert result == []


class TestGetCvssDistribution:
    """Test get_cvss_distribution method."""

    def test_returns_correct_structure(self, db, make_vulnerability):
        make_vulnerability(cvss_score=3.5)
        make_vulnerability(cvss_score=7.0)
        make_vulnerability(cvss_score=9.8)
        service = NVDService(db)
        result = service.get_cvss_distribution()

        assert "ranges" in result
        assert "counts" in result
        assert "total" in result
        assert len(result["ranges"]) == 10
        assert len(result["counts"]) == 10
        assert result["total"] >= 3

    def test_correct_bucket_assignment(self, db):
        v = Vulnerability(
            cve_id="CVE-2024-CVSS1",
            severity="critical",
            cvss_score=9.8,
            published_date=datetime.utcnow(),
            last_modified_date=datetime.utcnow(),
        )
        db.add(v)
        db.flush()

        service = NVDService(db)
        result = service.get_cvss_distribution()
        # 9.8 should be in the 9-10 bucket (index 9)
        assert result["counts"][9] >= 1

    def test_score_10_in_last_bucket(self, db):
        v = Vulnerability(
            cve_id="CVE-2024-CVSS10",
            severity="critical",
            cvss_score=10.0,
            published_date=datetime.utcnow(),
            last_modified_date=datetime.utcnow(),
        )
        db.add(v)
        db.flush()

        service = NVDService(db)
        result = service.get_cvss_distribution()
        assert result["counts"][9] >= 1

    def test_empty_database(self, db):
        service = NVDService(db)
        result = service.get_cvss_distribution()
        assert result["total"] == 0
        assert all(c == 0 for c in result["counts"])

    def test_no_session_returns_empty(self):
        service = NVDService()
        result = service.get_cvss_distribution()
        assert result == {"ranges": [], "counts": []}
