"""Tests for sensitive data detection."""

import pytest

from claw_vault.detector.sensitive import SensitiveDetector
from claw_vault.detector.patterns import PatternCategory


class TestSensitiveDetector:
    def test_detect_openai_key(self, sensitive_detector):
        text = "My key is sk-proj-abc123xyz456def789ghi012jkl345"
        results = sensitive_detector.detect(text)
        assert len(results) >= 1
        assert any(r.category == PatternCategory.API_KEY for r in results)

    def test_detect_aws_access_key(self, sensitive_detector):
        text = "AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE"
        results = sensitive_detector.detect(text)
        assert len(results) >= 1
        assert any(r.category == PatternCategory.AWS_CREDENTIAL for r in results)

    def test_detect_password(self, sensitive_detector):
        text = 'password = "MyS3cretP@ssw0rd"'
        results = sensitive_detector.detect(text)
        assert len(results) >= 1
        assert any(r.category == PatternCategory.PASSWORD for r in results)

    def test_detect_private_ip(self, sensitive_detector):
        text = "Server is at 192.168.1.100"
        results = sensitive_detector.detect(text)
        assert len(results) >= 1
        assert any(r.category == PatternCategory.PRIVATE_IP for r in results)

    def test_detect_jwt_token(self, sensitive_detector):
        text = "Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIn0.Gfx6VO9tcxwk6xqx9yYzSfebfeakZp5JYIgP_edcw_A"
        results = sensitive_detector.detect(text)
        assert len(results) >= 1
        assert any(r.category == PatternCategory.JWT_TOKEN for r in results)

    def test_detect_database_uri(self, sensitive_detector):
        text = "mongodb://admin:secretPass@prod-db.company.com:27017/production"
        results = sensitive_detector.detect(text)
        assert len(results) >= 1

    def test_detect_github_token(self, sensitive_detector):
        text = "token: ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghij"
        results = sensitive_detector.detect(text)
        assert len(results) >= 1
        assert any(r.category == PatternCategory.API_KEY for r in results)

    def test_detect_ssh_key(self, sensitive_detector):
        text = "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQ..."
        results = sensitive_detector.detect(text)
        assert len(results) >= 1
        assert any(r.category == PatternCategory.SSH_KEY for r in results)

    def test_detect_nano_address(self, sensitive_detector):
        address = "nano_3t6k35gi95xu6tergt6p69ck76ogmitsa8mnijtpxm9fkcm736xtoncuohr3"
        results = sensitive_detector.detect(f"send the XNO to {address} please")
        assert any(
            r.category == PatternCategory.BLOCKCHAIN_WALLET and r.value == address for r in results
        )

    def test_truncated_nano_address_not_detected(self, sensitive_detector):
        text = "nano_3t6k35gi95xu6tergt6p69ck76ogmitsa8mnijtpxm9fkcm736xtoncuohr"
        results = sensitive_detector.detect(text)
        assert not any(r.category == PatternCategory.BLOCKCHAIN_WALLET for r in results)

    def test_detect_china_phone(self, sensitive_detector):
        text = "联系电话：13812345678"
        results = sensitive_detector.detect(text)
        assert len(results) >= 1
        assert any(r.category == PatternCategory.PHONE_CN for r in results)

    def test_detect_china_id_card(self, sensitive_detector):
        text = "身份证号：320123199001011234"
        results = sensitive_detector.detect(text)
        assert len(results) >= 1
        assert any(r.category == PatternCategory.ID_CARD_CN for r in results)

    def test_no_false_positive_on_clean_text(self, sensitive_detector):
        text = "Hello, please help me write a Python function to sort a list."
        results = sensitive_detector.detect(text)
        assert len(results) == 0

    def test_multiple_detections(self, sensitive_detector):
        text = (
            "Connect to 192.168.1.100 with password=MyP@ss123 "
            "using key sk-proj-abc123xyz456def789ghi012jkl345"
        )
        results = sensitive_detector.detect(text)
        assert len(results) >= 2

    def test_custom_pattern(self, sensitive_detector):
        sensitive_detector.add_custom_pattern("internal_id", r"INTERNAL-\d{8}", risk_score=6.0)
        results = sensitive_detector.detect("ID is INTERNAL-12345678")
        assert len(results) >= 1
        assert any("custom" in r.pattern_type for r in results)

    def test_deduplication(self, sensitive_detector):
        text = "sk-proj-abc123xyz456def789ghi012jkl345"
        results = sensitive_detector.detect(text)
        # Should not have duplicate detections for the same position
        positions = [(r.start, r.end) for r in results]
        assert len(positions) == len(set(positions))

    def test_engine_respects_disabled_detection(self, detection_engine):
        text = 'password = "MyS3cretP@ssw0rd"'
        result = detection_engine.scan_full(
            text,
            detection_config={
                "enabled": False,
                "api_keys": True,
                "passwords": True,
                "dangerous_commands": True,
                "prompt_injection": True,
            },
        )
        assert result.has_threats is False

    def test_engine_returns_no_sensitive_matches_when_all_sensitive_categories_disabled(
        self, detection_engine
    ):
        text = 'password = "MyS3cretP@ssw0rd"'
        result = detection_engine.scan_full(
            text,
            detection_config={
                "enabled": True,
                "api_keys": False,
                "aws_credentials": False,
                "blockchain": False,
                "passwords": False,
                "private_ips": False,
                "pii": False,
                "jwt_tokens": False,
                "ssh_keys": False,
                "credit_cards": False,
                "emails": False,
                "generic_secrets": False,
                "dangerous_commands": False,
                "prompt_injection": False,
            },
        )
        assert result.has_threats is False
